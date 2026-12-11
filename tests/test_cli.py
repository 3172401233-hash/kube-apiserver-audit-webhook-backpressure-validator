import json
import tempfile
import unittest
from pathlib import Path

from audit_webhook_guard.cli import benchmark_main, chaos_main


class CliTests(unittest.TestCase):
    def test_chaos_cli_writes_passing_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "chaos-report.json"
            rc = chaos_main(["--out", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["oracle"]["checks"]["violationCount"], 0)

    def test_benchmark_cli_compact_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "slo-report.json"
            rc = benchmark_main(
                [
                    "--reads-baseline",
                    "200",
                    "--reads-incident",
                    "400",
                    "--writes",
                    "16",
                    "--workers",
                    "8",
                    "--out",
                    str(out),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(data["ok"])


if __name__ == "__main__":
    unittest.main()
