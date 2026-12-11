import unittest

from audit_webhook_guard.batching import BatchAck, BatchEnvelope, BatchQueue
from audit_webhook_guard.errors import CapacityExceeded
from audit_webhook_guard.ledger import AuditLedger
from audit_webhook_guard.limits import Limits
from audit_webhook_guard.model import (
    AuditEvent,
    AuditStage,
    IdentitySnapshot,
    RequestClass,
    RequestRef,
    make_certificate,
)


def identity(name: str = "alice") -> IdentitySnapshot:
    return IdentitySnapshot(username=name, uid=f"uid-{name}", groups=("g1",))


def write_ref(name: str = "cm-1") -> RequestRef:
    return RequestRef(
        method="POST",
        verb="create",
        uri=f"/api/v1/namespaces/default/configmaps/{name}",
        resource="configmaps",
        namespace="default",
        name=name,
    )


class ModelTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(write_ref().classify(), RequestClass.MUTATING)
        read = RequestRef(
            method="GET", verb="list", uri="/api/v1/configmaps", resource="configmaps"
        )
        self.assertEqual(read.classify(), RequestClass.READ)
        delete = RequestRef(
            method="DELETE", verb="delete", uri="/x", resource="secrets", name="s"
        )
        self.assertTrue(delete.is_privileged_write)

    def test_event_key_and_fingerprint_stable(self):
        state_identity = identity()
        ref = write_ref()
        event = AuditEvent(
            audit_id="audit-1",
            stage=AuditStage.REQUEST_RECEIVED,
            identity=state_identity,
            request=ref,
            timestamp_ns=10,
            received_timestamp_ns=9,
            policy_generation=10,
        )
        self.assertEqual(event.event_key, "audit-1|RequestReceived|1")
        wire = event.to_wire()
        restored = AuditEvent.from_wire(wire)
        self.assertEqual(restored, event)
        self.assertEqual(restored.fingerprint(), event.fingerprint())

    def test_frozen_identity_cannot_rebind(self):
        import dataclasses

        snap = identity()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            snap.username = "bob"  # type: ignore[misc]

    def test_certificate_identity_distinct(self):
        old = make_certificate("serial-1")
        new = make_certificate("serial-2")
        self.assertNotEqual(old.fingerprint_sha256, new.fingerprint_sha256)


class LedgerTests(unittest.TestCase):
    def test_begin_and_finalize_binds_correlation(self):
        ledger = AuditLedger(Limits())
        state = ledger.begin(
            "audit-1", identity("alice"), write_ref(), policy_generation=10, now_ns=1
        )
        terminal = ledger.finalize(
            state, status_code=201, reason="Created", now_ns=2
        )
        self.assertTrue(state.is_complete)
        self.assertEqual(terminal.response_status, 201)
        self.assertTrue(state.client_success)
        keys = {event.event_key for event in state.stage_events()}
        self.assertEqual(keys, {"audit-1|RequestReceived|1", "audit-1|ResponseComplete|2"})

    def test_event_cap_is_hard(self):
        limits = Limits(max_audit_events=3, max_tracked_requests=10)
        ledger = AuditLedger(limits)
        state = ledger.begin("a1", identity(), write_ref("a"), 1, now_ns=1)
        # begin stored one received event; finalize stores the terminal -> 2.
        ledger.finalize(state, status_code=200, reason="OK", now_ns=2)
        self.assertEqual(ledger.event_count, 2)
        state2 = ledger.begin("a2", identity("bob"), write_ref("b"), 1, now_ns=3)
        # a2's received event brings the count to the cap of 3.
        self.assertEqual(ledger.event_count, 3)
        with self.assertRaises(CapacityExceeded) as ctx:
            ledger.finalize(state2, status_code=200, reason="OK", now_ns=4)
        self.assertEqual(ctx.exception.kind, "audit_events")

    def test_request_cap_is_hard(self):
        limits = Limits(max_tracked_requests=1, max_audit_events=100)
        ledger = AuditLedger(limits)
        ledger.begin("a1", identity(), write_ref("a"), 1, now_ns=1)
        with self.assertRaises(CapacityExceeded):
            ledger.begin("a2", identity("bob"), write_ref("b"), 1, now_ns=2)


class BatchQueueCapTests(unittest.TestCase):
    def _envelope(self, batch_index: int, generation: int = 1) -> BatchEnvelope:
        event = AuditEvent(
            audit_id=f"audit-{batch_index}",
            stage=AuditStage.RESPONSE_COMPLETE,
            identity=identity(),
            request=write_ref(f"cm-{batch_index}"),
            timestamp_ns=batch_index,
            received_timestamp_ns=0,
            policy_generation=10,
            response_status=200,
        )
        return BatchEnvelope.create(
            (event,), endpoint_generation=generation, policy_generation=10
        )

    def test_outstanding_cap_counts_inflight(self):
        queue = BatchQueue(Limits(max_pending_batches=3), "critical")
        for i in range(3):
            queue.enqueue(self._envelope(i))
        with self.assertRaises(CapacityExceeded):
            queue.enqueue(self._envelope(99))
        pending = queue.take_next(timeout=0.01)
        self.assertIsNotNone(pending)
        # Moving queued -> inflight does not free the outstanding slot.
        with self.assertRaises(CapacityExceeded):
            queue.enqueue(self._envelope(98))
        queue.mark_acked(
            pending,
            BatchAck(
                batch_id=pending.envelope.batch_id,
                accepted=True,
                status="accepted",
            ),
        )
        queue.enqueue(self._envelope(97))
        self.assertLessEqual(queue.snapshot()["peak_outstanding"], 3)

    def test_count_generation_and_fence_removal(self):
        queue = BatchQueue(Limits(max_pending_batches=10), "critical")
        queue.enqueue(self._envelope(1, generation=1))
        queue.enqueue(self._envelope(2, generation=2))
        self.assertEqual(queue.count_generation(1), 1)
        removed = queue.discard_generation(1)
        self.assertEqual(len(removed), 1)
        self.assertEqual(queue.count_generation(1), 0)
        self.assertEqual(queue.count_generation(2), 1)


if __name__ == "__main__":
    unittest.main()
