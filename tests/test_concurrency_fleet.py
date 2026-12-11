import threading
import unittest

from audit_webhook_guard.chaos import endpoint_gen1, endpoint_gen2
from audit_webhook_guard.invariants import AuditOracle, OracleEvidence
from audit_webhook_guard.limits import Limits
from audit_webhook_guard.model import IdentitySnapshot
from audit_webhook_guard.pipeline import AuditPipeline
from audit_webhook_guard.server import GuardedReplica, Request
from audit_webhook_guard.store import ResourceStore
from audit_webhook_guard.webhook import SinkFault, WebhookSink


def make_write(i: int, replica_index: int) -> Request:
    return Request(
        identity=IdentitySnapshot(
            username=f"writer-{i % 5}", uid=f"u-{i % 5}", groups=("writers",)
        ),
        method="POST",
        verb="create",
        uri=f"/api/v1/namespaces/fleet-{i % 4}/configmaps/fleet-obj-{i:05d}",
        resource="configmaps",
        namespace=f"fleet-{i % 4}",
        name=f"fleet-obj-{i:05d}",
        payload={"replica": replica_index},
    )


def make_read(i: int) -> Request:
    return Request(
        identity=IdentitySnapshot(f"reader-{i % 9}", f"ur-{i % 9}"),
        method="GET",
        verb="list",
        uri=f"/api/v1/namespaces/fleet-{i % 4}/configmaps",
        resource="configmaps",
        namespace=f"fleet-{i % 4}",
    )


class FleetConcurrencyTests(unittest.TestCase):
    def test_three_replicas_mixed_load_with_rotation_oracle_passes(self):
        sink = WebhookSink("fleet-sink", active_generation=1)
        sink.set_fault(SinkFault(latency_s=0.005, serve_draining_generations=False))
        store = ResourceStore()
        ep1, ep2 = endpoint_gen1(), endpoint_gen2()
        limits = Limits(sender_workers=3, critical_ack_timeout_s=4.0)

        pipelines = []
        replicas = []
        for index in range(3):
            pipeline = AuditPipeline(
                limits, ep1, sink=sink, name=f"fleet-replica-{index}"
            )
            pipelines.append(pipeline)
            replicas.append(
                GuardedReplica(
                    f"fleet-replica-{index}", pipeline, store, wait_for_ack=True
                )
            )
            self.addCleanup(pipeline.shutdown)

        requests: dict[str, Request] = {}
        load_lock = threading.Lock()

        def run_replica(replica: GuardedReplica, replica_index: int, count: int) -> None:
            for i in range(count):
                if i % 4 == 0:
                    request = make_read(replica_index * 1000 + i)
                else:
                    request = make_write(replica_index * 1000 + i, replica_index)
                with load_lock:
                    requests[request.request_id] = request
                replica.handle(request)

        threads = [
            threading.Thread(
                target=run_replica, args=(replica, idx, 60), daemon=True
            )
            for idx, replica in enumerate(replicas)
        ]
        rotation_result = []

        def rotate_after() -> None:
            threading.Event().wait(0.08)
            sink.set_active_generation(2)
            for pipeline in pipelines:
                rotation_result.append(pipeline.rotate(ep2, deadline_s=3.0))

        rotator = threading.Thread(target=rotate_after, daemon=True)
        rotator.start()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        rotator.join(timeout=5)

        for pipeline in pipelines:
            drain = pipeline.drain(timeout_s=8.0)
            self.assertTrue(drain.ok, drain.to_dict())

        all_responses = [response for replica in replicas for response in replica.responses]
        read_responses = [r for r in all_responses if r.kind == "read"]
        read_ok = sum(r.success for r in read_responses)
        self.assertGreaterEqual(read_ok / len(read_responses), 0.999)

        write_success = [
            r for r in all_responses if r.kind == "mutating" and r.success
        ]
        self.assertTrue(write_success)
        self.assertTrue(all(r.audit_delivered for r in write_success))
        self.assertTrue(all(r.status == 201 for r in write_success))

        evidence = OracleEvidence(
            responses=all_responses,
            requests=requests,
            sinks=[sink],
            pipelines=pipelines,
            rotations=rotation_result,
            store=store,
            read_slo_threshold=0.999,
            convergence_deadline_s=3.0,
        )
        report = AuditOracle().evaluate(evidence)
        self.assertTrue(report.ok, "\n".join(str(v) for v in report.violations[:10]))
        self.assertTrue(all(r.converged for r in rotation_result))
        self.assertTrue(
            all(r.record.elapsed_s <= 3.0 for r in rotation_result)
        )

    def test_read_slo_under_sustained_slow_webhook(self):
        sink = WebhookSink("slo-read-sink", active_generation=1)
        sink.set_fault(SinkFault(latency_s=0.03))
        pipeline = AuditPipeline(
            Limits(
                sender_workers=4,
                max_read_pending_batches=256,
                max_read_queue_events=1024,
            ),
            endpoint_gen1(),
            sink=sink,
            name="slo-read-replica",
        )
        self.addCleanup(pipeline.shutdown)
        replica = GuardedReplica("slo-read-replica", pipeline, ResourceStore())

        total = 4000
        cursor = 0
        lock = threading.Lock()
        latencies: list[float] = []
        lat_lock = threading.Lock()

        def worker() -> None:
            nonlocal cursor
            while True:
                with lock:
                    if cursor >= total:
                        return
                    index = cursor
                    cursor += 1
                request = make_read(index)
                import time

                started = time.monotonic()
                response = replica.handle(request)
                elapsed_ms = (time.monotonic() - started) * 1000
                self.assertTrue(response.success)
                with lat_lock:
                    latencies.append(elapsed_ms)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)

        rate = sum(r.success for r in replica.responses) / len(replica.responses)
        self.assertGreaterEqual(rate, 0.999)
        ordered = sorted(latencies)
        p99 = ordered[int(0.99 * (len(ordered) - 1))]
        # Request-path read latency stays low because audit is decoupled.
        self.assertLess(p99, 250.0, f"read p99 too high: {p99:.2f}ms")


if __name__ == "__main__":
    unittest.main()
