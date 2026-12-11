"""Command line entry point for the audit webhook validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .chaos import run_full_chaos
from .slo import run_slo_benchmark


DEFAULT_ARTIFACT_DIR = Path("artifacts")


def _print_chaos_summary(report) -> None:
    print("=" * 72)
    print("kube-apiserver audit webhook backpressure validator — chaos")
    print("=" * 72)
    legacy = report.legacy
    print(f"legacy incident reproduced : {legacy.get('reproduced')}")
    cr = legacy.get("crossRequestRotation", {})
    print(
        f"  [legacy] cross-request misattributed records: "
        f"{cr.get('misattributed_records')}, stale batches accepted by new "
        f"endpoint: {cr.get('stale_batches_accepted_by_new_endpoint')}"
    )
    po = legacy.get("bufferOverflowPartialAudit", {})
    print(
        f"  [legacy] writes={po.get('writes')} successes={po.get('clientSuccesses')} "
        f"complete={po.get('completeAudits')} partial={po.get('partialOnlyAudits')} "
        f"silent terminal drops={po.get('terminalDroppedSilently')}"
    )
    br = legacy.get("blockingReads", {})
    print(
        f"  [legacy] reads completed in {br.get('windowSeconds')}s window: "
        f"{br.get('completedWithinWindow')}/{br.get('reads')}"
    )
    for name, scenario in report.scenarios.items():
        print(f"  [guarded] {name}: passed={scenario.get('passed')}")
    traffic = report.oracle.get("checks", {}).get("traffic", {})
    print(
        f"oracle: ok={report.oracle.get('ok')} violations="
        f"{report.oracle.get('checks', {}).get('violationCount')}"
    )
    print(
        f"traffic: mutating success={traffic.get('mutatingSuccess')}/"
        f"{traffic.get('mutatingTotal')}, read rate="
        f"{traffic.get('readSuccessRate'):.6f} "
        f"(threshold {report.thresholds['read_success_rate_min']})"
    )
    print(
        f"max rotation convergence: "
        f"{report.oracle.get('checks', {}).get('maxRotationConvergenceSeconds', 0.0):.4f}s "
        f"(deadline {report.thresholds['rotation_convergence_seconds_max']}s)"
    )
    print(f"elapsed: {report.elapsed_s:.2f}s")
    print(f"RESULT: {'PASS' if report.ok else 'FAIL'}")
    if not report.ok:
        for violation in report.oracle.get("violations", [])[:10]:
            print(f"  VIOLATION [{violation.get('code')}]: {violation.get('message')}")


def chaos_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="audit-webhook-chaos")
    parser.add_argument(
        "--out",
        default=str(DEFAULT_ARTIFACT_DIR / "chaos-report.json"),
        help="JSON report path (default artifacts/chaos-report.json)",
    )
    parser.add_argument("--no-legacy", action="store_true", help="skip legacy repro")
    args = parser.parse_args(argv)
    report = run_full_chaos(include_legacy=not args.no_legacy)
    path = report.write_json(args.out)
    _print_chaos_summary(report)
    print(f"report written: {path}")
    return 0 if report.ok else 1


def benchmark_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="audit-webhook-benchmark")
    parser.add_argument("--reads-baseline", type=int, default=4000)
    parser.add_argument("--reads-incident", type=int, default=12000)
    parser.add_argument("--writes", type=int, default=120)
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument(
        "--out",
        default=str(DEFAULT_ARTIFACT_DIR / "slo-report.json"),
        help="JSON report path (default artifacts/slo-report.json)",
    )
    args = parser.parse_args(argv)
    report = run_slo_benchmark(
        reads_baseline=args.reads_baseline,
        reads_incident=args.reads_incident,
        writes_per_phase=args.writes,
        workers=args.workers,
    )
    path = report.write_json(args.out)
    print("=" * 72)
    print("audit webhook SLO / memory benchmark")
    print("=" * 72)
    for phase in report.phases:
        print(
            f"  {phase.name:<28} reads {phase.read_success}/{phase.reads} "
            f"rate={phase.read_rate:.6f} p99={phase.read_latency_ms.get('p99', 0):.3f}ms "
            f"writes ok={phase.write_success}/{phase.writes} "
            f"rejected={phase.write_rejected} dropped-read-audit={phase.read_audit_dropped}"
        )
    if report.rotation:
        print(
            f"  rotation convergence: {report.rotation.get('elapsedSeconds'):.4f}s "
            f"converged={report.rotation.get('converged')}"
        )
    print(f"oracle ok={report.oracle.get('ok')}")
    print(f"RESULT: {'PASS' if report.ok else 'FAIL'}")
    print(f"report written: {path}")
    return 0 if report.ok else 1


def verify_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="audit-webhook-verify")
    parser.add_argument("--artifact-dir", default=str(DEFAULT_ARTIFACT_DIR))
    args = parser.parse_args(argv)
    artifact_dir = Path(args.artifact_dir)
    chaos_report = run_full_chaos()
    chaos_path = chaos_report.write_json(artifact_dir / "chaos-report.json")
    _print_chaos_summary(chaos_report)
    if not chaos_report.ok:
        print(f"chaos verification FAILED; report: {chaos_path}")
        return 1
    slo_report = run_slo_benchmark(
        reads_baseline=1000, reads_incident=3000, writes_per_phase=40, workers=12
    )
    slo_path = slo_report.write_json(artifact_dir / "slo-report.json")
    print(
        f"SLO benchmark: {'PASS' if slo_report.ok else 'FAIL'} "
        f"({slo_path})"
    )
    return 0 if slo_report.ok else 1


def demo_main(argv: list[str] | None = None) -> int:
    from .legacy import run_legacy_reproduction

    legacy = run_legacy_reproduction()
    print(json.dumps(legacy.to_dict(), ensure_ascii=False, indent=2))
    print("\nRun `python -m audit_webhook_guard chaos` for the guarded replay.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="audit_webhook_guard",
        description="kube-apiserver audit webhook backpressure & rotation validator",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    chaos_parser = sub.add_parser("chaos", help="run deterministic incident chaos acceptance")
    chaos_parser.add_argument("--out", default=str(DEFAULT_ARTIFACT_DIR / "chaos-report.json"))
    chaos_parser.add_argument("--no-legacy", action="store_true")
    chaos_parser.set_defaults(handler=lambda args: chaos_main([
        "--out", args.out, *([] if not args.no_legacy else ["--no-legacy"])
    ]))
    bench_parser = sub.add_parser("benchmark", help="run SLO and memory benchmark")
    bench_parser.add_argument("--reads-baseline", type=int, default=4000)
    bench_parser.add_argument("--reads-incident", type=int, default=12000)
    bench_parser.add_argument("--writes", type=int, default=120)
    bench_parser.add_argument("--workers", type=int, default=16)
    bench_parser.add_argument("--out", default=str(DEFAULT_ARTIFACT_DIR / "slo-report.json"))
    bench_parser.set_defaults(handler=lambda args: benchmark_main([
        "--reads-baseline", str(args.reads_baseline),
        "--reads-incident", str(args.reads_incident),
        "--writes", str(args.writes),
        "--workers", str(args.workers),
        "--out", args.out,
    ]))
    verify_parser = sub.add_parser("verify", help="run chaos + compact SLO verification")
    verify_parser.add_argument("--artifact-dir", default=str(DEFAULT_ARTIFACT_DIR))
    verify_parser.set_defaults(
        handler=lambda args: verify_main(["--artifact-dir", args.artifact_dir])
    )
    sub.add_parser("demo", help="print the legacy defect reproduction").set_defaults(
        handler=lambda args: demo_main()
    )
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
