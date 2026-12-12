# Executed after offline_bootstrap.py by Invoke-Step12.ps1.
import unittest

blocked_label_files.update({"annotations.jsonl", "build_pilot.py"})
isolation["phase"] = "dependency imports"
import test_message_capture

isolation["phase"] = "selected tests"
suite = unittest.defaultTestLoader.loadTestsFromModule(test_message_capture)
assert suite.countTestCases() == 6
with enforce_capture_boundaries():
    result = unittest.TextTestRunner(verbosity=2).run(suite)
verify_isolation()
raise SystemExit(0 if result.wasSuccessful() else 1)
