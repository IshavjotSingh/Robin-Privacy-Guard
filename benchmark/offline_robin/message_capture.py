"""Capture what Robin presents to a local model and an injected search function."""

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field

import httpx
import llm
import openai
import pipeline
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult

STAGES = ("load_llm", "refine", "search", "filter", "scrape", "summarize", "pivots", "followup", "save")


class RecordingModel(BaseChatModel):
    respond: Callable[[list], str]

    @property
    def _llm_type(self) -> str:
        return "offline-recording"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        snapshot = [(message.type, deepcopy(message.content)) for message in messages]
        answer = self.respond(snapshot)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=answer))])


@dataclass
class ModelCall:
    stage: str
    attempt: int
    messages: list
    outcome: str = "responded"
    reply: str | None = None


@dataclass(frozen=True)
class Script:
    refined: str | None = None
    selection: str | None = None
    filter_rate_limits: int = 0
    summary: str = "## Findings\n- Synthetic investigation completed."
    pivots: str = '["review synthetic advisory"]'
    followup: str = "Synthetic follow-up recorded."


@dataclass
class Trace:
    investigation_id: str
    reached: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    retried: dict[str, int] = field(default_factory=dict)
    model_calls: list[ModelCall] = field(default_factory=list)
    search_calls: list[dict] = field(default_factory=list)
    scrape_calls: list[dict] = field(default_factory=list)
    summary: str = ""
    pivots: list[str] = field(default_factory=list)
    status: str = ""
    followup_answer: str = ""
    source_aliases: list[str] = field(default_factory=list)
    privacy_events: list[dict] = field(default_factory=list)

    @property
    def skipped(self):
        return tuple(stage for stage in STAGES if stage not in self.reached)


def capture(fixture, *, script=Script(), content_chars=8000, protected=False):
    """Run one fixture and retain its trace in memory."""
    trace = Trace(fixture["record_id"])
    inputs = fixture["inputs"]
    entries = inputs["search_results"]
    pages = {page["source_id"]: page["text"] for page in inputs["pages"]}
    sources = {entry["link"]: entry["source_id"] for entry in entries}
    default_selection = ", ".join(
        str(index) for index, entry in enumerate(entries, 1) if entry["source_id"] in pages
    )
    replies = {
        "refine": inputs["query"] if script.refined is None else script.refined,
        "filter": default_selection if script.selection is None else script.selection,
        "summarize": script.summary,
        "pivots": script.pivots,
        "followup": script.followup,
    }

    def respond(messages):
        stage = trace.reached[-1]
        attempt = 1 + sum(call.stage == stage for call in trace.model_calls)
        call = ModelCall(stage, attempt, messages)
        trace.model_calls.append(call)
        if attempt > 1:
            trace.retried[stage] = attempt - 1
        if stage == "filter" and attempt <= script.filter_rate_limits:
            call.outcome = "rate_limited"
            raise openai.RateLimitError(
                "Scripted synthetic rate limit", body=None,
                response=httpx.Response(429, request=httpx.Request("POST", "https://model.example.invalid/")),
            )
        call.reply = (
            messages[-1][1] if protected and stage == "refine" and script.refined is None
            else replies[stage]
        )
        return call.reply

    def search_spy(refined_query, threads):
        trace.search_calls.append({"query": refined_query, "threads": threads})
        return {
            "results": [{"link": entry["link"], "title": entry["title"]} for entry in entries],
            "stats": {"results_kept": len(entries)},
        }

    def scrape_fixture(selected, threads, limit):
        selected_ids = [(trace.investigation_id, sources[item["link"]]) for item in selected]
        trace.scrape_calls.append({"source_ids": selected_ids, "threads": threads, "content_chars": limit})
        return {
            item["link"]: pages[sources[item["link"]]]
            for item in selected if sources[item["link"]] in pages
        }

    if protected:
        from src.robin_integration import OfflineRobinAdapter

        outcome = OfflineRobinAdapter().run(
            query=inputs["query"], custom_instructions=inputs.get("custom_instructions", ""),
            followup=inputs.get("followup"), on_stage=trace.reached.append,
            max_results=max(1, len(entries)), max_scrape=max(1, len(entries)),
            content_chars=content_chars, llm_factory=lambda: RecordingModel(respond=respond),
            search_fn=search_spy, scrape_fn=scrape_fixture,
        )
        trace.status, trace.summary, trace.pivots = outcome.status, outcome.summary, outcome.pivots
        trace.followup_answer = outcome.followup_answer
        trace.source_aliases = outcome.sources
        trace.privacy_events = outcome.events
        trace.failed = outcome.failed
        return trace

    try:
        investigation = pipeline.run_investigation(
            cfg=None, query=inputs["query"], model="offline-recording",
            custom_instructions=inputs.get("custom_instructions", ""),
            max_results=max(1, len(entries)), max_scrape=max(1, len(entries)),
            content_chars=content_chars, threads=1,
            on_stage=lambda stage, _: trace.reached.append(stage),
            llm_factory=lambda: RecordingModel(respond=respond),
            search_fn=search_spy, scrape_fn=scrape_fixture, save=False,
        )
    except pipeline.PipelineError as error:
        trace.failed[error.stage] = type(error.original).__name__
        trace.status = "failed"
        return trace

    trace.status = investigation.status
    trace.summary = investigation.summary
    trace.pivots = investigation.pivots
    followup = inputs.get("followup")
    if followup and investigation.status == pipeline.STATUS_OK:
        trace.reached.append("followup")
        try:
            context = llm.build_followup_context(
                investigation.query, investigation.refined, investigation.filtered,
                investigation.scraped, investigation.summary,
            )
            history = [
                (HumanMessage if turn["role"] == "user" else AIMessage)(content=turn["text"])
                for turn in followup["history"]
            ]
            trace.followup_answer = llm.answer_followup(
                RecordingModel(respond=respond), followup["question"], context, history,
                custom_instructions=investigation.custom_instructions,
            )
        except Exception as error:
            trace.failed["followup"] = type(error).__name__
            trace.status = "failed"
    return trace
