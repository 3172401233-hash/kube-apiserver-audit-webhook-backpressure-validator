import os
import shutil
import ssl
import tempfile
import unittest
from pathlib import Path

from audit_webhook_guard.batching import BatchEnvelope
from audit_webhook_guard.http_server import (
    WebhookHttpServer,
    generate_self_signed_cert,
)
from audit_webhook_guard.invariants import AuditOracle, OracleEvidence
from audit_webhook_guard.limits import Limits
from audit_webhook_guard.model import (
    AuditEvent,
    AuditStage,
    IdentitySnapshot,
    RequestRef,
    WebhookEndpoint,
    make_certificate,
)
from audit_webhook_guard.pipeline import AuditPipeline
from audit_webhook_guard.server import GuardedReplica, Request
from audit_webhook_guard.store import ResourceStore
from audit_webhook_guard.transport_http import HttpWebhookTransport
from audit_webhook_guard.webhook import SinkFault, WebhookSink


HAS_OPENSSL = shutil.which("openssl") is not None


def http_write(index: int, user: str = "alice") -> Request:
    return Request(
        identity=IdentitySnapshot(user, f"uid-{user}", ("masters",)),
        method="POST",
        verb="create",
        uri=f"/api/v1/namespaces/default/configmaps/http-cm-{index}",
        resource="configmaps",
        namespace="default",
        name=f"http-cm-{index}",
    )


class HttpWebhookRotationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sink_old = WebhookSink("http-old", active_generation=1)
        self.sink_new = WebhookSink("http-new", active_generation=2)
        self.server_old = WebhookHttpServer(self.sink_old).start()
        self.server_new = WebhookHttpServer(self.sink_new).start()
        self.addCleanup(self.server_old.stop)
        self.addCleanup(self.server_new.stop)
        self.ep_old = WebhookEndpoint(
            generation=1,
            url=self.server_old.url,
            cert=make_certificate("http-old-serial"),
            policy_generation=10,
            name="http-old",
        )
        self.ep_new = WebhookEndpoint(
            generation=2,
            url=self.server_new.url,
            cert=make_certificate("http-new-serial"),
            policy_generation=11,
            name="http-new",
        )
        self.server_old.endpoint = self.ep_old
        self.server_new.endpoint = self.ep_new
        self.transport = HttpWebhookTransport(
            Limits(connect_timeout_s=0.5, read_timeout_s=2.0)
        )
        self.pipeline = AuditPipeline(
            Limits(sender_workers=2, critical_ack_timeout_s=4.0),
            self.ep_old,
            transport=self.transport,
            name="http-replica",
        )
        self.addCleanup(self.pipeline.shutdown)
        self.store = ResourceStore()
        self.replica = GuardedReplica(
            "http-replica", self.pipeline, self.store, wait_for_ack=True
        )
        self.requests: dict[str, Request] = {}

    def _record(self, request: Request) -> Request:
        self.requests[request.request_id] = request
        return request

    def test_real_http_rotation_delivers_to_new_endpoint_and_oracle_passes(self):
        for index in range(10):
            response = self.replica.handle(self._record(http_write(index)))
            self.assertTrue(response.success, response.to_dict())
            self.assertTrue(response.audit_delivered)

        rotation = self.pipeline.rotate(self.ep_new, deadline_s=3.0)
        self.assertTrue(rotation.converged, rotation.record.reason)
        self.assertLessEqual(rotation.record.elapsed_s, 3.0)

        for index in range(10, 20):
            response = self.replica.handle(self._record(http_write(index)))
            self.assertTrue(response.success, response.to_dict())
            self.assertTrue(response.audit_delivered)

        drain = self.pipeline.drain(timeout_s=8.0)
        self.assertTrue(drain.ok, drain.to_dict())

        self.assertGreaterEqual(self.sink_old.snapshot()["accepted_events"], 20)
        self.assertGreaterEqual(self.sink_new.snapshot()["accepted_events"], 20)
        # Every write audit is complete and correctly attributed.
        oracle = AuditOracle().evaluate(
            OracleEvidence(
                responses=list(self.replica.responses),
                requests=self.requests,
                sinks=[self.sink_old, self.sink_new],
                pipelines=[self.pipeline],
                rotations=[rotation],
                store=self.store,
            )
        )
        self.assertTrue(oracle.ok, str(oracle.violations[:5]))

    def test_stale_generation_batch_gets_http_409_after_inplace_rotation(self):
        sink = WebhookSink(
            "inplace", active_generation=1, fault=SinkFault(serve_draining_generations=False)
        )
        server = WebhookHttpServer(sink).start()
        self.addCleanup(server.stop)
        ep1 = WebhookEndpoint(
            generation=1,
            url=server.url,
            cert=make_certificate("inplace-old"),
            policy_generation=10,
        )
        server.endpoint = ep1
        transport = HttpWebhookTransport(Limits(read_timeout_s=2.0))

        ref = RequestRef(
            method="POST", verb="create", uri="/x", resource="configmaps", name="x"
        )
        identity = IdentitySnapshot("alice", "u1")

        def envelope(audit_id: str, generation: int) -> BatchEnvelope:
            event = AuditEvent(
                audit_id=audit_id,
                stage=AuditStage.REQUEST_RECEIVED,
                identity=identity,
                request=ref,
                timestamp_ns=1,
                received_timestamp_ns=0,
                policy_generation=10,
            )
            return BatchEnvelope.create(
                (event,), endpoint_generation=generation, policy_generation=10
            )

        first = transport.send(ep1, envelope("audit-before", 1))
        self.assertTrue(first.is_success, first)

        # Certificate/endpoint generation rotates in place on the same URL.
        sink.set_active_generation(2)
        ep2 = WebhookEndpoint(
            generation=2,
            url=server.url,
            cert=make_certificate("inplace-new"),
            policy_generation=11,
        )
        server.endpoint = ep2

        stale = transport.send(ep2, envelope("audit-stale-after", 1))
        self.assertEqual(stale.status, "stale_generation")
        self.assertEqual(stale.error_code, "STALE_GENERATION")
        self.assertEqual(sink.posts_stale, 1)


@unittest.skipUnless(HAS_OPENSSL, "openssl CLI required for TLS test")
class TlsWebhookTests(unittest.TestCase):
    def test_self_signed_cert_rotation_over_https(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        certfile, keyfile, fingerprint = generate_self_signed_cert(
            Path(tmp.name), name="audit-webhook"
        )
        self.assertTrue(fingerprint)
        sink = WebhookSink("tls-sink", active_generation=3)
        server = WebhookHttpServer(sink).start()
        self.addCleanup(server.stop)
        server.enable_tls(certfile, keyfile)
        ep = WebhookEndpoint(
            generation=3,
            url=server.url,
            cert=make_certificate("tls-serial"),
            policy_generation=12,
        )
        server.endpoint = ep
        context = ssl.create_default_context(cafile=certfile)
        transport = HttpWebhookTransport(
            Limits(connect_timeout_s=1.0, read_timeout_s=3.0), ssl_context=context
        )
        self.assertTrue(transport.healthcheck(ep, timeout=3.0))

        pipeline = AuditPipeline(
            Limits(sender_workers=2, critical_ack_timeout_s=4.0),
            ep,
            transport=transport,
            name="tls-replica",
        )
        self.addCleanup(pipeline.shutdown)
        replica = GuardedReplica("tls-replica", pipeline, ResourceStore())
        response = replica.handle(http_write(7, user="tls-alice"))
        self.assertTrue(response.success, response.to_dict())
        self.assertTrue(response.audit_delivered)
        self.assertIn(response.audit_id, sink.events_by_audit)


if __name__ == "__main__":
    unittest.main()
