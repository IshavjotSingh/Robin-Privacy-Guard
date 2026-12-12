# Executed after offline_bootstrap.py by Invoke-Step12.ps1.
import importlib
import unittest
from unittest.mock import patch
from types import SimpleNamespace

names = ("config", "llm", "pipeline", "search", "scrape", "store", "prompts", "llm_utils", "model_registry")
isolation["phase"] = "dependency imports"
modules = {name: importlib.import_module(name) for name in names}
print("Imported:", ", ".join(modules))
from tests import test_pipeline as tests

selected = provenance["selected_tests"]
isolation["phase"] = "selected tests"
suite = unittest.defaultTestLoader.loadTestsFromNames(selected, tests)
assert not unittest.defaultTestLoader.errors, unittest.defaultTestLoader.errors
assert suite.countTestCases() == len(selected)
pipeline = modules["pipeline"]
run_investigation = pipeline.run_investigation
def run_without_saving(*args, **kwargs):
    kwargs["save"] = False
    return run_investigation(*args, **kwargs)

placeholder = os.path.join(os.getcwd(), ".step12-nonexistent-876a91")
assert not os.path.lexists(placeholder)
with patch.object(tests, "TemporaryDirectory", return_value=SimpleNamespace(name=placeholder, cleanup=lambda: None)), \
     patch.object(pipeline, "run_investigation", side_effect=run_without_saving), \
     patch.object(modules["store"], "save_investigation", side_effect=AssertionError("Unexpected persistence")) as save:
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    save.assert_not_called()
assert not os.path.lexists(placeholder)
print("Investigation persistence calls:", save.call_count)
verify_isolation()
raise SystemExit(0 if result.wasSuccessful() else 1)
