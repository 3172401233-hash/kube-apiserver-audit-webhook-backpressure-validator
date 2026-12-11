import threading
import unittest

from audit_webhook_guard.connections import ConnectionPool
from audit_webhook_guard.errors import CapacityExceeded
from audit_webhook_guard.limits import TIGHT_LIMITS, Limits
from audit_webhook_guard.model import IdentitySnapshot
from audit_webhook_guard.pipeline import AuditPipeline, WaiterSlots
from audit_webhook_guard.server import GuardedReplica, Request
from audit_webhook_guard.store import ResourceStore
from audit_webhook_guard.webhook import SinkFault, WebhookSink
from audit_webhook_guard.chaos import endpoint_gen1


def write_request(index: int) -> Request:
    return Request(
        identity=IdentitySnapshot(f"user-{index % 3}", f"u-{index % 3}"),
        method="POST",
        verb="create",
        uri=f"/api/v1/namespaces/ns/{'cm'}-{index}",
        resource="configmaps",
        namespace="ns",
        name=f"cm-{index}",
    )


class PrimitiveCapTests(unittest.TestCase):
    def test_connection_pool_hard_caps(self):
        pool = ConnectionPool(Limits(max_webhook_connections=4, max_connections_per_endpoint=2))
        for _ in range(2):
            pool.acquire(generation=1, timeout=0.01)
        # Per-endpoint cap reached even though total has room.
        with self.assertRaises(CapacityExceeded):
            pool.acquire(generation=1, timeout=0.01)
        # Other endpoints can use the remaining total budget.
        pool.acquire(generation=2, timeout=0.01)
        pool.acquire(generation=3, timeout=0.01)
        self.assertEqual(pool.active_total(), 4)
        with self.assertRaises(CapacityExceeded):
            pool.acquire(generation=4, timeout=0.01)
        pool.release(1)
        pool.release(1)
        pool.release(2)
        pool.release(3)
        self.assertLessEqual(pool.snapshot()["peak_total"], 4)
        self.assertLessEqual(pool.snapshot()["peak_per_endpoint"][1], 2)

    def test_waiter_slots_hard_cap(self):
        slots = WaiterSlots(3)
        self.assertTrue(slots.try_acquire(timeout_s=0.01))
        self.assertTrue(slots.try_acquire(timeout_s=0.01))
        self.assertTrue(slots.try_acquire(timeout_s=0.01))
        started = threading.Event()
        rejected = threading.Event()

        def try_late() -> None:
            started.set()
            if not slots.try_acquire(timeout_s=0.05):
                rejected.set()

        thread = threading.Thread(target=try_late, daemon=True)
        thread.start()
        started.wait(1)
        thread.join(timeout=1)
        self.assertTrue(rejected.is_set())
        self.assertEqual(slots.peak, 3)
        slots.release()
        slots.release()
        slots.release()


class OverloadMemoryTests(unittest.TestCase):
    def test_overload_never_exceeds_caps_and_rejects_explicitly(self):
        sink = WebhookSink("memory-sink", active_generation=1)
        # Slow + down: batches accumulate and senders stay busy.
        sink.set_fault(SinkFault(down_generations={1}, latency_s=0.01))
        pipeline = AuditPipeline(
            TIGHT_LIMITS,
            endpoint_gen1(),
            sink=sink,
            name="memory-replica",
        )
        self.addCleanup(pipeline.shutdown)
        replica = GuardedReplica(
            "memory-replica", pipeline, ResourceStore(), wait_for_ack=True
        )

        responses: list = []
        lock = threading.Lock()
        barrier = threading.Barrier(24)

        def worker(index: int) -> None:
            barrier.wait(timeout=5)
            response = replica.handle(write_request(index))
            with lock:
                responses.append(response)

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(24)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(len(responses), 24)
        # With the webhook permanently down no privileged success is possible.
        self.assertEqual(sum(r.success for r in responses), 0)
        codes = {r.reject_code for r in responses}
        self.assertTrue(codes)
        # Every rejection is an explicit HTTP-style error, never a silent ok.
        self.assertTrue(all(r.status >= 400 for r in responses))

        snap = pipeline.memory_snapshot()
        self.assertLessEqual(snap["ledger"]["peak_events"], TIGHT_LIMITS.max_audit_events)
        self.assertLessEqual(
            snap["critical_queue"]["peak_outstanding"],
            TIGHT_LIMITS.max_pending_batches,
        )
        self.assertLessEqual(
            snap["read_queue"]["peak_outstanding"],
            TIGHT_LIMITS.max_read_pending_batches,
        )
        self.assertLessEqual(
            snap["connection_pool"]["peak_total"],
            TIGHT_LIMITS.max_webhook_connections,
        )
        self.assertLessEqual(snap["waiters"]["peak"], TIGHT_LIMITS.max_waiting_requests)

        # Metrics account for every rejection class.
        counters = pipeline.metrics.snapshot()["counters"]
        self.assertGreaterEqual(counters.get("write_rejections_total", 0), 1)

    def test_bounded_read_lane_drops_are_counted_not_blocking(self):
        sink = WebhookSink("read-memory-sink", active_generation=1)
        sink.set_fault(SinkFault(latency_s=0.05))
        limits = Limits(
            sender_workers=1,
            max_read_pending_batches=32,
            max_read_queue_events=64,
            max_pending_batches=8,
        )
        pipeline = AuditPipeline(limits, endpoint_gen1(), sink=sink, name="read-mem")
        self.addCleanup(pipeline.shutdown)
        replica = GuardedReplica("read-mem", pipeline, ResourceStore())
        requests = [
            Request(
                identity=IdentitySnapshot("reader", "u-r"),
                method="GET",
                verb="list",
                uri=f"/api/v1/namespaces/ns{i % 4}/configmaps",
                resource="configmaps",
                namespace=f"ns{i % 4}",
            )
            for i in range(500)
        ]
        responses = [replica.handle(request) for request in requests]
        self.assertEqual(sum(r.success for r in responses), 500)
        self.assertGreater(pipeline.metrics.counter("read_audit_batches_dropped"), 0)
        snap = pipeline.memory_snapshot()
        self.assertLessEqual(
            snap["read_queue"]["peak_outstanding"], limits.max_read_pending_batches
        )


if __name__ == "__main__":
    unittest.main()
