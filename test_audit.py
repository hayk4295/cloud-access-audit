import copy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent


class AuditCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "input.json"
        self.fixture = json.loads((HERE / "inventory.example.json").read_text())

    def run_audit(self, data=None, *, raw=None, output="json"):
        if raw is None:
            raw = json.dumps(self.fixture if data is None else data)
        self.path.write_text(raw)
        return subprocess.run([sys.executable, "-B", str(HERE / "audit.py"),
                               str(self.path), "--format", output],
                              check=False, capture_output=True, text=True, timeout=5)

    def check_invalid(self, run, reason):
        self.assertEqual(run.returncode, 2, run)
        self.assertEqual(run.stdout, "")
        self.assertIn(reason, run.stderr)

    def test_example_categorizes_all_effective_grants_and_conflict(self):
        run = self.run_audit()
        self.assertEqual(run.returncode, 1)
        data = json.loads(run.stdout)
        self.assertEqual(data["summary"], {"approved": 3, "excess": 1,
                                           "unreviewed": 2, "blocked": 1})
        self.assertIn({"principal": "night-operator", "resource": "demo-backups",
                       "action": "read", "result": "blocked", "allows": ["night-read-all"],
                       "denies": ["backup-lock"]}, data["findings"])

    def test_text_names_source_statement(self):
        run = self.run_audit(output="text")
        self.assertEqual(run.returncode, 1)
        self.assertIn("EXCESS reports-reader write demo-reports (allow: old-report-import;", run.stdout)

    def test_documented_cleanup_is_clean(self):
        self.fixture["statements"] = [s for s in self.fixture["statements"]
                                      if s["id"] != "old-report-import"]
        next(s for s in self.fixture["statements"] if s["id"] == "night-read-all")["resources"] = ["demo-reports"]
        self.fixture["reviews"].append({"principal": "night-operator", "approved":
                                        [{"resource": "demo-reports", "actions": ["read"]}]})
        run = self.run_audit()
        self.assertEqual(run.returncode, 0)
        self.assertEqual(json.loads(run.stdout), {"summary": {"approved": 4, "excess": 0,
                                                               "unreviewed": 0, "blocked": 0},
                                                  "findings": []})

    def test_explicitly_empty_review_is_not_missing_review(self):
        self.fixture["reviews"].append({"principal": "night-operator", "approved": []})
        summary = json.loads(self.run_audit().stdout)["summary"]
        self.assertEqual((summary["excess"], summary["unreviewed"]), (3, 0))

    def test_deny_beats_later_allow_and_lists_all_sources(self):
        duplicate = copy.deepcopy(self.fixture["statements"][3])
        duplicate["id"] = "second-read"
        self.fixture["statements"].append(duplicate)
        run = self.run_audit()
        row = next(x for x in json.loads(run.stdout)["findings"] if x["result"] == "blocked")
        self.assertEqual(row["allows"], ["night-read-all", "second-read"])
        self.fixture["statements"].reverse()
        self.assertEqual(run.stdout, self.run_audit().stdout)

    def test_all_known_actions_wildcard(self):
        self.fixture["statements"][0]["actions"] = ["*"]
        summary = json.loads(self.run_audit().stdout)["summary"]
        self.assertEqual((summary["approved"], summary["excess"]), (3, 3))

    def test_unknown_action_rejects_document(self):
        self.fixture["statements"][0]["actions"] = ["scan"]
        self.check_invalid(self.run_audit(), "unknown identifier(s): scan")

    def test_unknown_resource_rejects_document(self):
        self.fixture["statements"][0]["resources"] = ["wrong-bucket"]
        self.check_invalid(self.run_audit(), "unknown identifier(s): wrong-bucket")

    def test_mixed_wildcard_rejects_document(self):
        self.fixture["statements"][0]["resources"] = ["*", "demo-reports"]
        self.check_invalid(self.run_audit(), "must appear alone")

    def test_duplicate_property_rejects_document(self):
        self.check_invalid(self.run_audit(raw='{"principals":[],"principals":[]}'), "duplicate JSON property")

    def test_unsupported_condition_rejects_instead_of_guessing(self):
        self.fixture["statements"][0]["condition"] = {"time": "business-hours"}
        self.check_invalid(self.run_audit(), "expected exactly")

    def test_repeated_review_rejects_ambiguity(self):
        self.fixture["reviews"].append(self.fixture["reviews"][0])
        self.check_invalid(self.run_audit(), "repeated review")


if __name__ == "__main__":
    unittest.main()
