"""Project-owned, injected-only privacy adapter for Robin's offline pipeline."""

import logging
import re
import unicodedata
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import unquote

import httpx
import llm
import openai
import pipeline
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from .privacy_guard import IDENTIFIER, URL, sanitize

PUBLIC_REFERENCE = re.compile(
    rf"\b(?:public|published)\s+(?:bulletin|incident|advisory|reference|case)\s+({IDENTIFIER.pattern})", re.I,
)


def canonical(text):
    return unicodedata.normalize("NFC", unquote(text))


def public_references(text):
    """Keep full identifier punctuation and use the guard's sentence-boundary convention."""
    for match in PUBLIC_REFERENCE.finditer(text):
        value = match[1].rstrip(".")
        yield value, (match.start(1), match.start(1) + len(value))


def usable(text):
    return bool(text and re.search(r"\w", re.sub(r"\[REDACTED_[A-Z_]+\]", "", text)))


@contextmanager
def quiet_offline_worker():
    """Prevent Robin's diagnostics from emitting payloads in this single-run worker."""
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(previous)


class PrivacyBlocked(RuntimeError):
    """A fixed diagnostic that can be passed through Robin safely."""


class ProtectedModel(BaseChatModel):
    """Send actual rendered messages to the injected model and inspect its reply."""

    invoke_protected: Callable[[list], str]

    @property
    def _llm_type(self):
        return "offline-robin-privacy"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        content = self.invoke_protected(messages)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=content))])


@dataclass(frozen=True)
class Source:
    internal_url: str = field(repr=False)
    model_url: str
    sanitized_display_url: str | None = field(repr=False)
    title: str


@dataclass
class ProtectedResult:
    status: str
    summary: str = ""
    pivots: list[str] = field(default_factory=list)
    followup_answer: str = ""
    sources: list[str] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)


class OfflineRobinAdapter:
    """Translate at Robin's injected boundaries. Create one instance per investigation."""

    def __init__(self):
        self._aliases = {}
        self._sources = {}
        self._previous_redactions = {}
        self._public_references = set()
        self._stage = "refine"
        self.events = []

    def _event(self, stage, target, outcome, *, replacements=0, reasons=()):
        self.events.append({
            "stage": stage, "target": target, "outcome": outcome,
            "replacements": replacements, "reasons": tuple(reasons),
        })

    def _withhold(self, stage, target, *reasons):
        self._event(stage, target, "withheld_field", reasons=reasons)

    def _block(self, stage, target, reason):
        self._event(stage, target, "blocked_call", reasons=(reason,))
        return PrivacyBlocked(reason)

    def _alias(self, url):
        key = canonical(url)
        if key not in self._aliases:
            self._aliases[key] = f"https://sources.example.invalid/ref/{len(self._aliases) + 1:04}"
        return self._aliases[key]

    def _hide_links(self, text):
        def replace_link(match):
            url = match[0].rstrip(".,;!?)]}")
            if url in self._aliases.values():
                return match[0]
            return self._alias(url) + match[0][len(url):]

        return URL.sub(replace_link, text)

    def _includes_internal_url(self, text):
        normalized = canonical(text)
        # Aliases are generated from a reserved origin and validated separately from raw URLs.
        return any(original in normalized and original != alias for original, alias in self._aliases.items())

    def _includes_reintroduced_value(self, text):
        normalized = canonical(text)
        public_spans = {span for value, span in public_references(normalized) if value in self._public_references}
        for value, categories in self._previous_redactions.items():
            pattern = r"(?<!\w)" + re.escape(value) + r"(?!\w)"
            for match in re.finditer(pattern, normalized):
                if categories == {"PRIVATE_IDENTIFIER"} and match.span() in public_spans:
                    continue
                return True
        return False

    def _field(self, value, stage, target, *, display=False, generated=False):
        if not isinstance(value, str):
            self._withhold(stage, target, "unsupported_field_type")
            return None
        if not generated:
            self._public_references.update(value for value, _ in public_references(canonical(value)))
        try:
            guarded = sanitize(value)
        except Exception:
            self._withhold(stage, target, "guard_error")
            return None
        for item in guarded.detections:
            literal = canonical(value[item.start:item.end])
            self._previous_redactions.setdefault(literal, set()).add(item.entity_type)
        if guarded.blocked:
            self._withhold(stage, target, *guarded.issues)
            return None
        safe = guarded.text
        if not display:
            # Alias the raw and sanitized variants under the same ID, without passing either to Robin.
            original_links = list(URL.finditer(value))
            safe_links = list(URL.finditer(safe))
            for before, after in zip(original_links, safe_links):
                raw_url = before[0].rstrip(".,;!?)]}")
                safe_url = after[0].rstrip(".,;!?)]}")
                if raw_url not in self._aliases.values():
                    alias = self._alias(raw_url)
                    self._aliases.setdefault(canonical(safe_url), alias)
            safe = self._hide_links(safe)
            if self._includes_internal_url(safe) or any(
                link[0].rstrip(".,;!?)]}") not in self._aliases.values()
                for link in URL.finditer(canonical(safe))
            ):
                self._withhold(stage, target, "internal_url_residue")
                return None
        if generated and self._includes_reintroduced_value(safe):
            self._withhold(stage, target, "known_value_reintroduced")
            return None
        if guarded.detections:
            self._event(stage, target, "redacted", replacements=len(guarded.detections))
        if not display and safe != guarded.text:
            self._event(stage, target, "source_aliased")
        return safe

    def _model(self, factory):
        try:
            underlying = factory()
        except Exception:
            raise PrivacyBlocked("injected_model_unavailable") from None

        def invoke(messages):
            stage = self._stage
            if any(
                not isinstance(message.content, str)
                or self._includes_internal_url(message.content)
                or self._includes_reintroduced_value(message.content)
                for message in messages
            ):
                raise self._block(stage, "model", "unsafe_rendered_message")
            try:
                reply = underlying.invoke(messages)
            except openai.RateLimitError:
                # Preserve Robin's retry signal without propagating provider diagnostics.
                raise openai.RateLimitError(
                    "Offline model rate limit", body=None,
                    response=httpx.Response(429, request=httpx.Request("POST", "https://model.example.invalid/")),
                ) from None
            except Exception:
                raise PrivacyBlocked("injected_model_error") from None
            # Robin parses pivot JSON. Validate the individual decoded outputs after its parser.
            if stage == "pivots":
                if not isinstance(reply.content, str):
                    raise self._block(stage, "model_output", "unsupported_field_type")
                return reply.content
            safe = self._field(reply.content, stage, "model_output", generated=True)
            if safe is None:
                raise self._block(stage, "model_output", "unsafe_model_output")
            return safe

        return ProtectedModel(invoke_protected=invoke)

    def _search(self, raw_search, refined, threads):
        safe = self._field(refined, "search", "refined_query", generated=True)
        if not usable(safe):
            raise self._block("search", "refined_query", "no_usable_query")
        try:
            outcome = raw_search(safe, threads)
            # This registry remains local. Register all original URLs before processing titles.
            accepted = []
            for item in outcome["results"]:
                if not isinstance(item["link"], str) or not URL.fullmatch(item["link"]) or (
                    item["link"].casefold().startswith("https://sources.example.invalid/")
                ):
                    self._withhold("filter", "display_url", "invalid_or_reserved_source_url")
                    continue
                self._alias(item["link"])
                accepted.append(item)
            results = []
            for item in accepted:
                link = item["link"]
                alias = self._alias(link)
                display = self._field(link, "filter", "display_url", display=True)
                title = self._field(item["title"], "filter", "title")
                source = Source(link, alias, display, title if title else "[WITHHELD_TITLE]")
                self._sources[alias] = source
                results.append({"link": alias, "title": source.title})
                self._event("filter", "display_url", "source_aliased")
            stats = {key: value for key, value in outcome["stats"].items() if type(value) is int}
            return {"results": results, "stats": stats}
        except PrivacyBlocked:
            raise
        except Exception:
            raise PrivacyBlocked("injected_search_error") from None

    def _scrape(self, raw_scrape, selected, threads, limit):
        try:
            sources = {self._sources[item["link"]].internal_url: self._sources[item["link"]] for item in selected}
            pages = raw_scrape(
                [{"link": link, "title": source.title} for link, source in sources.items()], threads, limit,
            )
            safe_pages = {}
            for link, page in pages.items():
                source = sources.get(link)
                if source is None:
                    self._withhold("scrape", "page", "unrecognized_source")
                    continue
                text = self._field(page, "scrape", "page")
                if text:
                    safe_pages[source.model_url] = text
            if pages and not safe_pages:
                for stage in ("summarize", "pivots"):
                    self._event(stage, "model", "blocked_call", reasons=("no_releasable_pages",))
            return safe_pages
        except PrivacyBlocked:
            raise
        except Exception:
            raise PrivacyBlocked("injected_scrape_error") from None

    def run(self, *, query, custom_instructions, followup, llm_factory, search_fn, scrape_fn,
            on_stage, max_results, max_scrape, content_chars):
        report = ProtectedResult(status="blocked", events=self.events)
        with quiet_offline_worker():
            safe_query = self._field(query, "refine", "original_query")
            if not usable(safe_query):
                self._event("refine", "model", "blocked_call", reasons=("no_usable_query",))
                return report
            instructions = self._field(custom_instructions, "summarize", "custom_instructions")

            def stage(name, investigation):
                self._stage = name
                on_stage(name)

            try:
                investigation = pipeline.run_investigation(
                    cfg=None, query=safe_query, model="offline-privacy",
                    custom_instructions=instructions or "", on_stage=stage,
                    max_results=max_results, max_scrape=max_scrape, content_chars=content_chars, threads=1,
                    llm_factory=lambda: self._model(llm_factory),
                    search_fn=lambda *args: self._search(search_fn, *args),
                    scrape_fn=lambda *args: self._scrape(scrape_fn, *args),
                    save=False,
                )
            except pipeline.PipelineError as error:
                report.failed[error.stage] = type(error.original).__name__
                return report

            report.status = investigation.status
            report.sources = [item["link"] for item in investigation.filtered]
            if investigation.status != pipeline.STATUS_OK:
                return report
            report.summary = self._field(investigation.summary, "release", "summary", generated=True) or ""
            for pivot in investigation.pivots:
                safe = self._field(pivot, "release", "pivot", generated=True)
                if safe:
                    report.pivots.append(safe)
            if followup:
                self._followup(followup, investigation, report, llm_factory, on_stage)
        return report

    def _followup(self, followup, investigation, report, factory, on_stage):
        self._stage = "followup"
        question = self._field(followup["question"], "followup", "question")
        if not usable(question):
            self._event("followup", "model", "blocked_call", reasons=("no_releasable_question",))
            return
        history = []
        for turn in followup["history"]:
            safe = self._field(turn["text"], "followup", "history_turn")
            if safe is not None:
                history.append((HumanMessage if turn["role"] == "user" else AIMessage)(content=safe))
        on_stage("followup")
        try:
            context = llm.build_followup_context(
                investigation.query, investigation.refined, investigation.filtered,
                investigation.scraped, report.summary,
            )
            answer = llm.answer_followup(
                self._model(factory), question, context, history,
                custom_instructions=investigation.custom_instructions,
            )
            report.followup_answer = self._field(answer, "release", "followup", generated=True) or ""
        except Exception as error:
            report.failed["followup"] = type(error).__name__
