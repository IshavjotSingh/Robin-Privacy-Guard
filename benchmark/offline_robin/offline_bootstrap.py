import json
import os
from pathlib import Path
import socket
import sys

import traceback
from contextlib import ExitStack, contextmanager
from unittest.mock import patch

network_attempts = []
expected_import_probes = {
    ('socket.gethostname', 'platform.py', '_node'),
    ('socket.__new__', 'connection.py', '_has_ipv6'),
}
unexpected_operations = []
isolation = {"phase": "self-check"}
blocked_label_files = set()
blocked_operations = []


def guard(event, args):
    phase = isolation["phase"]
    if event.startswith("socket."):
        network_attempts.append((phase, event))
        if phase != "self-check":
            frames = traceback.extract_stack(limit=9)[:-1]
            recognized = any(
                (event, Path(frame.filename).name, frame.name) in expected_import_probes
                for frame in frames
            )
            if phase != "dependency imports" or not recognized:
                unexpected_operations.append((phase, event))
            print("Blocked socket operation:", phase, event, flush=True)
        raise PermissionError("Offline verification blocked " + event)
    if event in {"subprocess.Popen", "os.system", "os.startfile", "os.spawn", "os.exec"}:
        blocked_operations.append(event)
        raise PermissionError("Offline verification blocked " + event)
    if event in {"os.mkdir", "os.rmdir", "os.remove", "os.rename"}:
        blocked_operations.append(event)
        raise PermissionError("Offline verification blocked " + event)
    if event == "open":
        path, _, flags = args
        if isinstance(path, (str, bytes)) and os.path.basename(os.fsdecode(path)).casefold() in blocked_label_files:
            blocked_operations.append("gold-label read")
            raise PermissionError("Offline verification blocked access to gold labels")
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            blocked_operations.append("file write")
            raise PermissionError("Offline verification blocked a file write")

sys.addaudithook(guard)
for operation in (socket.socket, lambda: socket.getaddrinfo("localhost", 0)):
    try:
        operation()
    except PermissionError:
        pass
    else:
        raise SystemExit("Offline guard self-check failed")
assert [event for _, event in network_attempts] == ["socket.__new__", "socket.getaddrinfo"], network_attempts
print("Socket and DNS guard self-check passed")
network_attempts.clear()
assert sys.version_info[:2] == (3, 13)
root = Path.cwd().parent
assert Path(sys.prefix).resolve() == (root / ".venv").resolve()
provenance = json.loads((root / "benchmark" / "offline_robin" / "step12.json").read_bytes())
assert sys.version.split()[0] == provenance["python_version"]
assert sys.dont_write_bytecode
assert os.environ.get("PYTHON_DOTENV_DISABLED") == "1"
print("Python", sys.version.split()[0], "| environment", sys.prefix)

sys.path.insert(0, str(root / "benchmark" / "offline_robin"))
sys.path.insert(0, str(root / "robin"))


def verify_isolation():
    assert not unexpected_operations, unexpected_operations
    assert not blocked_operations, blocked_operations
    print("Blocked socket operations by phase:", network_attempts)
    print("Zero socket operations during selected tests")


@contextmanager
def enforce_capture_boundaries():
    import pipeline
    import store

    with ExitStack() as stack:
        prohibited = [
            stack.enter_context(patch.object(module, name, side_effect=AssertionError(f"Unexpected call: {name}")))
            for module, name in (
                (pipeline, "get_llm"),
                (pipeline, "get_search_results_detailed"),
                (pipeline, "scrape_multiple"),
                (store, "save_investigation"),
            )
        ]
        yield
        for stub in prohibited:
            stub.assert_not_called()
    print("Default provider, search, scrape and persistence calls: 0")
