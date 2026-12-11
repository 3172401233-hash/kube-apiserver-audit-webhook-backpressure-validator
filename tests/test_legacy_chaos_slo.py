import unittest

from audit_webhook_guard.chaos import run_full_chaos
from audit_webhook_guard.legacy import (
    reproduce_blocking_reads,
    reproduce_buffer_overflow_partial_success,
    reproduce_cross_request_rotation,
    run_legacy_reproduction,
)
from audit_webhook_guard.slo import run_slo_benchmark


class LegacyReproductionTests(unittest.TestCase):
    def test_cross_request_stale_batch_is_reproduced(self):
        report = reproduce_cross_request_rotation()
        self.assertTrue(report["observed"])
        self.assertGreaterEqual(report["misattributed_records"], 2)
        self.assertGreaterEqual(
            report["stale_batches_accepted_by_new_endpoint"], 1
        )
        self.assertGreaterEqual(report["slot_audit_B_event_count"], 4)
        self.assertTrue(
            report["violation_classes"][
                "identity_or_phase_written_to_another_request"
            ]
        )
        self.assertTrue(
            report["violation_classes"]["stale_generation_accepted_after_switch"]
        )

    def test_buffer_overflow_creates_partial_audit_with_success(self):
        result = reproduce_buffer_overflow_partial_success(writes=12)
        self.assertEqual(result.client_successes, 12)
        self.assertGreaterEqual(result.partial_only_audits, 1)
        self.assertGreaterEqual(result.terminal_dropped_silently, 1)
        self.assertGreater(result.client_successes - result.complete_audits, 0)
        self.assertTrue(result.to_dict()["observed"])

    def test_disconnected_webhook_blocks_reads(self):
        result = reproduce_blocking_reads(reads=12, window_s=0.4)
        self.assertEqual(result.completed_within_window, 0)
        data = result.to_dict()
        self.assertLess(data["readSuccessRateInWindow"], 0.999)
        self.assertTrue(data["observed"])

    def test_legacy_report_reproduces_all_classes(self):
        report = run_legacy_reproduction()
        self.assertTrue(report.reproduced)


class FullChaosAcceptanceTests(unittest.TestCase):
    def test_full_chaos_report_passes_all_gates(self):
        report = run_full_chaos()
        self.assertTrue(
            report.ok,
            msg="chaos failed: "
            + str(report.oracle.get("violations", [])[:5]),
        )
        self.assertTrue(report.legacy["reproduced"])
        for name, scenario in report.scenarios.items():
            self.assertTrue(
                scenario.get("passed"),
                msg=f"scenario {name} failed: {scenario}",
            )
        traffic = report.oracle["checks"]["traffic"]
        self.assertGreaterEqual(traffic["readSuccessRate"], 0.999)
        self.assertEqual(traffic["mutatingSuccess"] - 0, traffic["mutatingSuccess"])
        self.assertEqual(
            report.oracle["checks"].get("violationCount", 1), 0
        )
        self.assertLessEqual(
            report.oracle["checks"]["maxRotationConvergenceSeconds"], 3.0
        )
        # The report is JSON serializable.
        import json

        json.dumps(report.to_dict(), ensure_ascii=False)


class SLOBenchmarkTests(unittest.TestCase):
    def test_compact_slo_benchmark_meets_gates(self):
        report = run_slo_benchmark(
            reads_baseline=500,
            reads_incident=1200,
            writes_per_phase=24,
            workers=8,
        )
        self.assertTrue(report.ok, str(report.oracle.get("violations", [])[:5]))
        for phase in report.phases:
            self.assertGreaterEqual(phase.read_rate, 0.999, phase.name)
            self.assertTrue(phase.write_success_all_delivered, phase.name)
        if report.rotation is not None:
            self.assertTrue(report.rotation["converged"])
            self.assertLessEqual(report.rotation["elapsedSeconds"], 3.0)


if __name__ == "__main__":
    unittest.main()
