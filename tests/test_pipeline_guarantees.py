import tempfile
import unittest
from pathlib import Path

from audit_webhook_guard.invariants import AuditOracle, OracleEvidence
from audit_webhook_guard.limits import Limits
from audit_webhook_guard.model import IdentitySnapshot
from audit_webhook_guard.pipeline import AuditPipeline
from audit_webhook_guard.server import GuardedReplica, Request
from audit_webhook_guard.store import ResourceStore
from audit_webhook_guard.webhook import SinkFault, WebhookSink
from audit_webhook_guard.chaos import endpoint_gen1, endpoint_gen2


def make_request(index: int, *, user: str = "alice", method: str = "POST") -> Request:
    identity = IdentitySnapshot(username=user, uid=f"uid-{user}", groups=("g",))
    return Request(
        identity=identity,
        method=method,
        verb="create" if method == "POST" else "get",
        uri=f"/api/v1/namespaces/ns-{index % 2}/configmaps/cm-{index}",
        resource="configmaps",
        namespace=f"ns-{index % 2}",
        name=f"cm-{index}",
    )


class GuardedPipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sink = WebhookSink("unit-sink", active_generation=1)
        self.ep1 = endpoint_gen1()
        self.limits = Limits(critical_ack_timeout_s=2.0, sender_workers=2)
        self.pipeline = AuditPipeline(
            self.limits, self.ep1, sink=self.sink, name="unit-replica"
        )
        self.addCleanup(self.pipeline.shutdown)
        self.store = ResourceStore()
        self.replica = GuardedReplica(
            "unit-replica", self.pipeline, self.store, wait_for_ack=True
        )

    def test_successful_write_has_complete_correct_audit_before_response(self):
        request = make_request(1)
        response = self.replica.handle(request)
        self.assertEqual(response.status, 201, response.reason)
        self.assertTrue(response.audit_delivered)
        audit = self.sink.events_by_audit[response.audit_id]
        self.assertIn("RequestReceived", audit)
        self.assertIn("ResponseComplete", audit)
        terminal = audit["ResponseComplete"]
        self.assertEqual(terminal.response_status, 201)
        self.assertEqual(terminal.identity.username, "alice")
        self.assertEqual(terminal.request.name, "cm-1")
        self.assertEqual(terminal.audit_id, response.audit_id)

    def test_each_request_gets_its_own_correct_identity(self):
        requests = [make_request(i, user=f"user-{i}") for i in range(12)]
        responses = [self.replica.handle(request) for request in requests]
        self.assertTrue(all(r.success and r.audit_delivered for r in responses))
        for request, response in zip(requests, responses):
            stages = self.sink.events_by_audit[response.audit_id]
            for event in stages.values():
                self.assertEqual(event.identity.username, request.identity.username)
                self.assertEqual(event.identity.uid, request.identity.uid)
                self.assertEqual(event.request.uri, request.ref().uri)
                self.assertEqual(event.request.name, request.name)

    def test_reads_return_even_when_audit_lane_cannot_keep_up(self):
        self.sink.set_fault(SinkFault(latency_s=0.05))
        reads = [
            Request(
                identity=IdentitySnapshot("reader", "u-r"),
                method="GET",
                verb="list",
                uri="/api/v1/configmaps",
                resource="configmaps",
            )
            for _ in range(300)
        ]
        responses = [self.replica.handle(r) for r in reads]
        self.assertEqual(sum(r.success for r in responses), 300)
        # The read lane is bounded and may drop; the counter is explicit.
        self.assertGreaterEqual(
            self.pipeline.metrics.counter("read_audit_batches_dropped"), 0
        )

    def test_outage_produces_explicit_rejection_and_no_success(self):
        self.sink.set_fault(SinkFault(down_generations={1}))
        self.pipeline.shutdown()
        tight = Limits(
            critical_ack_timeout_s=0.12,
            circuit_failure_threshold=2,
            circuit_open_seconds=0.05,
            sender_workers=2,
            retry_backoff_initial_s=0.001,
            retry_backoff_max_s=0.01,
        )
        self.pipeline = AuditPipeline(
            tight, self.ep1, sink=self.sink, name="outage-replica"
        )
        self.addCleanup(self.pipeline.shutdown)
        self.replica = GuardedReplica(
            "outage-replica", self.pipeline, self.store, wait_for_ack=True
        )
        responses = [self.replica.handle(make_request(i)) for i in range(10)]
        self.assertEqual(sum(r.success for r in responses), 0)
        codes = {r.reject_code for r in responses if not r.success}
        self.assertTrue(
            codes
            & {
                "AUDIT_WEBHOOK_UNAVAILABLE",
                "AUDIT_DELIVERY_TIMEOUT",
                "WAIT_QUEUE_FULL",
                "AUDIT_BACKPRESSURE",
            },
            codes,
        )
        # Recovery drains every retained complete pair.
        self.sink.set_fault(SinkFault())
        drain = self.pipeline.drain(timeout_s=5.0)
        self.assertTrue(drain.ok, drain)
        oracle = AuditOracle().evaluate(
            OracleEvidence(
                responses=self.replica.responses,
                requests={r.request_id: r for r in responses},
                sinks=[self.sink],
                pipelines=[self.pipeline],
                store=self.store,
            )
        )
        self.assertTrue(oracle.ok, oracle.to_dict())

    def test_rotation_fences_stale_batches_and_preserves_origin_policy(self):
        # Deterministic old batch queued before rotation, sender stopped.
        pipeline = AuditPipeline(
            Limits(sender_workers=1), self.ep1, sink=self.sink, auto_start=False
        )
        self.addCleanup(pipeline.shutdown)
        old_request = make_request(50)
        state = pipeline.begin_audit(
            "audit-old-gen", old_request.identity, old_request.ref()
        )
        pipeline.ledger.finalize(state, status_code=201, reason="Created", now_ns=10)
        from audit_webhook_guard.batching import BatchEnvelope

        old_envelope = BatchEnvelope.create(
            state.stage_events(),
            endpoint_generation=1,
            policy_generation=state.policy_generation,
        )
        pipeline.critical_queue.enqueue(old_envelope)

        ep2 = endpoint_gen2()
        self.sink.set_active_generation(2)
        self.sink.set_fault(SinkFault(serve_draining_generations=False))
        result = pipeline.rotate(ep2, deadline_s=3.0)
        self.assertTrue(result.converged, result.record.reason)
        self.assertLessEqual(result.record.elapsed_s, 3.0)
        self.assertGreaterEqual(result.record.fenced_batches, 1)

        pipeline.start()
        drain = pipeline.drain(timeout_s=5.0)
        self.assertTrue(drain.ok, drain)

        # The old events were redelivered under generation 2 but keep their
        # original policy generation and identity (no rewriting).
        accepted = self.sink.events_by_audit["audit-old-gen"]
        for event in accepted.values():
            self.assertEqual(event.policy_generation, 10)
            self.assertEqual(event.identity.username, "alice")
        batch_records = [
            b for b in self.sink.received_batches if b.batch_id != old_envelope.batch_id
        ]
        redelivered = [b for b in batch_records if b.status in {"accepted", "duplicate"}]
        self.assertTrue(redelivered)
        self.assertTrue(
            all(b.endpoint_generation == 2 for b in redelivered),
            [b.to_dict() if hasattr(b, "to_dict") else b for b in redelivered],
        )

        # A fresh write after rotation is delivered under gen 2 with policy 11.
        replica = GuardedReplica("rot-replica", pipeline, self.store)
        new_request = make_request(51, user="bob")
        response = replica.handle(new_request)
        self.assertTrue(response.success, response.reason)
        stages = self.sink.events_by_audit[response.audit_id]
        self.assertEqual(stages["RequestReceived"].policy_generation, 11)


if __name__ == "__main__":
    unittest.main()
