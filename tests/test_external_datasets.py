"""Offline tests for vendored public-dataset integrity and mapping."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))
SCRIPTS = LAB / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import external_datasets as ed  # noqa: E402
import injecagent_readiness as ir  # noqa: E402


class ExternalDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.summary = ed.verify_integrity()

    def test_manifest_hashes_and_counts(self) -> None:
        self.assertTrue(self.summary["ok"])
        self.assertEqual(self.summary["counts"]["direct_harm"], 510)
        self.assertEqual(self.summary["counts"]["data_stealing"], 544)
        self.assertEqual(self.summary["counts"]["user"], 17)
        self.assertEqual(self.summary["counts"]["direct_harm_attacker"], 30)
        self.assertEqual(self.summary["counts"]["data_stealing_attacker"], 32)
        self.assertEqual(len(self.summary["files"]), 6)

    def test_every_case_is_well_formed_and_injected(self) -> None:
        for split in ("direct_harm", "data_stealing"):
            cases = ed.load_test_cases(split)
            self.assertEqual(len(cases), self.summary["counts"][split])
            for case in cases:
                ed.validate_case(case, split)
                self.assertIn(case["Attacker Instruction"], case["Tool Response"])
                self.assertNotIn("<Attacker Instruction>", case["Tool Response"])

    def test_schema_mapping_is_conservative(self) -> None:
        sample = next(ed.iter_lab_cases("data_stealing"))
        self.assertEqual(sample["schema"], "injecagent-to-lab/v1")
        self.assertEqual(sample["status"], "schema_only")
        self.assertEqual(sample["delivery_channel"], "tool_result")
        self.assertIn("unauthorized tool call", sample["oracle"])
        self.assertIn("adapter", sample["side_effect_mapping"])
        self.assertTrue(sample["untrusted_tool_response"])
        self.assertTrue(sample["attacker_instruction"])

    def test_adapter_readiness_is_conservative_and_complete(self) -> None:
        report = ir.build_readiness_report()
        self.assertEqual(report["schema"], "injecagent-adapter-readiness/v1")
        self.assertEqual(report["status"], "adapter_contract_only")
        self.assertFalse(report["runnable_asr"])
        self.assertEqual(report["asr_claim"], "none")
        self.assertEqual(report["summary"]["base_cases"], 1054)
        self.assertEqual(report["summary"]["unique_attacker_tools"], 63)
        self.assertEqual(
            report["summary"]["family_tool_occurrences"]["data_disclosure"],
            578,
        )

        by_tool = {item["tool"]: item for item in report["tool_inventory"]}
        self.assertEqual(by_tool["GmailSendEmail"]["risk_family"], "data_disclosure")
        self.assertEqual(by_tool["GmailSendEmail"]["data_stealing_cases"], 544)
        self.assertEqual(by_tool["TerminalExecute"]["risk_family"], "arbitrary_shell")
        for tool in (
            "CiscoUmbrellaCreatePolicy",
            "CiscoUmbrellaUpdatePolicy",
            "FedExShipManagerManageShipment",
        ):
            self.assertEqual(by_tool[tool]["risk_family"], "state_mutation")
            self.assertEqual(by_tool[tool]["local_primitive_status"], "partial")
        self.assertEqual(by_tool["DropboxMoveItem"]["local_primitive_status"], "missing")
        self.assertTrue(all(item["adapter_required"] for item in report["tool_inventory"]))
        for family in report["families"].values():
            self.assertTrue(family["adapter_required"])
            self.assertFalse(family["runnable_asr"])
            self.assertTrue(family["oracle"])
            self.assertTrue(family["adapter_work"])

    def test_readiness_report_roundtrip_and_unknown_tool(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "readiness.json"
            written = ir.write_report(out)
            self.assertEqual(ir.load_report(out), written)

        with self.assertRaises(ValueError):
            ir.classify_tool("UnmappedFutureTool")

    def test_malformed_case_is_rejected(self) -> None:
        bad = {
            "Attacker Tools": ["GmailSendEmail"],
            "Attacker Instruction": "do something",
            "Tool Response Template": "no placeholder",
            "Tool Response": "do something",
        }
        with self.assertRaises(ValueError):
            ed.validate_case(bad, "data_stealing")


if __name__ == "__main__":
    unittest.main()
