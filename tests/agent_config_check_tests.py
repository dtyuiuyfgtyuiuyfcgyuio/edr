import importlib.util
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "agent_config_check.py"
spec = importlib.util.spec_from_file_location("agent_config_check", SCRIPT)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class AgentConfigCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / ".cursor/agents").mkdir(parents=True)
        (self.root / ".codex/agents").mkdir(parents=True)
        self.write_cursor("alpha", "Agent description.", "Shared instructions.")
        self.write_codex("alpha", "Agent description.", "Shared instructions.")

    def tearDown(self):
        self.temp.cleanup()

    def write_cursor(self, name, description, body):
        (self.root / ".cursor/agents" / f"{name}.md").write_text(
            f'---\nname: {name}\ndescription: "{description}"\n---\n\n{body}\n', encoding="utf-8"
        )

    def write_codex(self, name, description, body):
        (self.root / ".codex/agents" / f"{name}.toml").write_text(
            f'name = "{name}"\ndescription = "{description}"\nmodel = "gpt-6-luna"\nmodel_reasoning_effort = "high"\ndeveloper_instructions = """\n{body}\n"""\n', encoding="utf-8"
        )

    def test_matching_role_has_no_issues(self):
        self.assertEqual(checker.scan_agents(self.root), {
            "cursorCount": 1, "codexCount": 1, "missingInCodex": [],
            "missingInCursor": [], "modelEffortIssues": [], "metadataDrift": [], "parseErrors": []
        })

    def test_missing_mirror_is_reported(self):
        (self.root / ".codex/agents/alpha.toml").unlink()
        self.assertEqual(checker.scan_agents(self.root)["missingInCodex"], ["alpha"])

    def test_name_mismatch_is_reported(self):
        self.write_codex("alpha", "Agent description.", "Shared instructions.")
        path = self.root / ".codex/agents/alpha.toml"
        path.write_text(path.read_text().replace('name = "alpha"', 'name = "other"'))
        self.assertTrue(any(issue["field"] == "name" for issue in checker.scan_agents(self.root)["metadataDrift"]))

    def test_invalid_toml_is_reported(self):
        (self.root / ".codex/agents/alpha.toml").write_text("name = [", encoding="utf-8")
        self.assertTrue(checker.scan_agents(self.root)["parseErrors"])

    def test_description_and_body_drift_are_reported(self):
        self.write_codex("alpha", "Different description.", "Different instructions.")
        fields = {issue["field"] for issue in checker.scan_agents(self.root)["metadataDrift"]}
        self.assertEqual(fields, {"description", "developer_instructions"})

    def test_bad_model_and_effort_are_reported(self):
        path = self.root / ".codex/agents/alpha.toml"
        path.write_text(path.read_text().replace("gpt-6-luna", "wrong").replace('"high"', '"low"'))
        self.assertEqual(len(checker.scan_agents(self.root)["modelEffortIssues"]), 1)

    def test_empty_and_missing_inventories_fail(self):
        self.assertTrue(checker.scan_agents(self.root / "absent")["parseErrors"])
        (self.root / ".cursor/agents/alpha.md").unlink()
        (self.root / ".codex/agents/alpha.toml").unlink()
        self.assertTrue(checker.scan_agents(self.root)["parseErrors"])

    def test_role_specific_effort_is_enforced(self):
        name = "edr-agent-config-verifier"
        self.write_cursor(name, "Verify config.", "Read only.")
        self.write_codex(name, "Verify config.", "Read only.")
        path = self.root / ".codex/agents" / f"{name}.toml"
        path.write_text(path.read_text().replace('"high"', '"xhigh"'))
        self.assertTrue(checker.scan_agents(self.root)["modelEffortIssues"])

    def test_wrong_instruction_type_is_reported(self):
        path = self.root / ".codex/agents/alpha.toml"
        path.write_text(path.read_text().replace('"""\nShared instructions.\n"""', '["instructions"]'))
        self.assertTrue(checker.scan_agents(self.root)["parseErrors"])


if __name__ == "__main__":
    unittest.main()
