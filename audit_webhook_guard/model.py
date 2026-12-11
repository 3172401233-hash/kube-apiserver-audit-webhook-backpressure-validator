"""Core immutable domain model for audit events and webhook endpoints."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


def new_audit_id() -> str:
    """Kubernetes-style audit correlation id (shared by both stages)."""

    return "audit-" + uuid.uuid4().hex


def new_request_id() -> str:
    return "req-" + uuid.uuid4().hex


def new_batch_id() -> str:
    return "batch-" + uuid.uuid4().hex


class AuditStage(str, Enum):
    """kube-apiserver audit stages."""

    REQUEST_RECEIVED = "RequestReceived"
    RESPONSE_COMPLETE = "ResponseComplete"
    PANIC = "Panic"

    @property
    def seq(self) -> int:
        return {
            AuditStage.REQUEST_RECEIVED: 1,
            AuditStage.RESPONSE_COMPLETE: 2,
            AuditStage.PANIC: 3,
        }[self]


class RequestClass(str, Enum):
    READ = "read"
    MUTATING = "mutating"


MUTATING_VERBS = frozenset(
    {"create", "update", "patch", "delete", "deletecollection"}
)
READ_VERBS = frozenset({"get", "list", "watch"})


@dataclass(frozen=True)
class IdentitySnapshot:
    """Frozen authenticated identity captured once per request.

    The same snapshot object (equal value) is attached to every stage of the
    request. It can never be rebound to another request after creation; this
    is the structural fix for "identity was written into another request".
    """

    username: str
    uid: str
    groups: tuple[str, ...] = ()
    auth_method: str = "client-certificate"

    def canonical(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "uid": self.uid,
            "groups": sorted(self.groups),
            "authMethod": self.auth_method,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IdentitySnapshot":
        return cls(
            username=str(data["username"]),
            uid=str(data["uid"]),
            groups=tuple(data.get("groups", ())),
            auth_method=str(data.get("authMethod", "client-certificate")),
        )


@dataclass(frozen=True)
class RequestRef:
    """Immutable description of the API request being audited."""

    method: str
    verb: str
    uri: str
    resource: str
    namespace: str = ""
    name: str = ""
    api_version: str = "v1"
    subresource: str = ""

    def classify(self) -> RequestClass:
        verb = self.verb.lower()
        if verb in MUTATING_VERBS or self.method.upper() in {
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        }:
            return RequestClass.MUTATING
        return RequestClass.READ

    @property
    def is_privileged_write(self) -> bool:
        # Every resource/permission changing request is on the critical lane.
        return self.classify() is RequestClass.MUTATING

    def canonical(self) -> dict[str, Any]:
        return {
            "method": self.method.upper(),
            "verb": self.verb.lower(),
            "uri": self.uri,
            "resource": self.resource,
            "namespace": self.namespace,
            "name": self.name,
            "apiVersion": self.api_version,
            "subresource": self.subresource,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RequestRef":
        return cls(
            method=str(data["method"]),
            verb=str(data["verb"]),
            uri=str(data["uri"]),
            resource=str(data["resource"]),
            namespace=str(data.get("namespace", "")),
            name=str(data.get("name", "")),
            api_version=str(data.get("apiVersion", "v1")),
            subresource=str(data.get("subresource", "")),
        )


@dataclass(frozen=True)
class CertificateIdentity:
    """Stable identity of the webhook serving certificate generation."""

    serial: str
    fingerprint_sha256: str
    subject: str
    not_before_ns: int
    not_after_ns: int

    def canonical(self) -> dict[str, Any]:
        return {
            "serial": self.serial,
            "fingerprintSha256": self.fingerprint_sha256,
            "subject": self.subject,
            "notBeforeNs": self.not_before_ns,
            "notAfterNs": self.not_after_ns,
        }


@dataclass(frozen=True)
class WebhookEndpoint:
    """One generation of the audit webhook endpoint.

    Rotation installs a new instance with a higher ``generation`` (new
    certificate and/or URL and audit policy generation). Batches are pinned
    to the generation they were sealed under and can only be accepted by the
    matching endpoint generation; a new endpoint rejects stale generations.
    """

    generation: int
    url: str
    cert: CertificateIdentity
    policy_generation: int
    name: str = "audit-webhook"

    def canonical(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "url": self.url,
            "cert": self.cert.canonical(),
            "policyGeneration": self.policy_generation,
            "name": self.name,
        }


@dataclass(frozen=True)
class AuditEvent:
    """An immutable audit event for one stage of one request."""

    audit_id: str
    stage: AuditStage
    identity: IdentitySnapshot
    request: RequestRef
    timestamp_ns: int
    received_timestamp_ns: int
    policy_generation: int
    source_ips: tuple[str, ...] = field(default_factory=tuple)
    user_agent: str = "kube-apiserver"
    response_status: int | None = None
    response_reason: str = ""

    @property
    def event_seq(self) -> int:
        return self.stage.seq

    @property
    def event_key(self) -> str:
        """Globally unique deduplication/correlation key for this stage."""

        return f"{self.audit_id}|{self.stage.value}|{self.event_seq}"

    def to_wire(self) -> dict[str, Any]:
        """JSON-serializable audit event (kube-audit-like envelope)."""

        return {
            "auditID": self.audit_id,
            "eventKey": self.event_key,
            "stage": self.stage.value,
            "stageSeq": self.event_seq,
            "requestReceivedTimestampNs": self.received_timestamp_ns,
            "stageTimestampNs": self.timestamp_ns,
            "policyGeneration": self.policy_generation,
            "sourceIPs": list(self.source_ips),
            "userAgent": self.user_agent,
            "user": self.identity.canonical(),
            "request": self.request.canonical(),
            "responseStatus": (
                None
                if self.response_status is None
                else {"code": self.response_status, "reason": self.response_reason}
            ),
        }

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> "AuditEvent":
        status = data.get("responseStatus")
        return cls(
            audit_id=str(data["auditID"]),
            stage=AuditStage(str(data["stage"])),
            identity=IdentitySnapshot.from_dict(data["user"]),
            request=RequestRef.from_dict(data["request"]),
            timestamp_ns=int(data["stageTimestampNs"]),
            received_timestamp_ns=int(data["requestReceivedTimestampNs"]),
            policy_generation=int(data["policyGeneration"]),
            source_ips=tuple(data.get("sourceIPs", ())),
            user_agent=str(data.get("userAgent", "kube-apiserver")),
            response_status=(
                None if status is None else int(status["code"])
            ),
            response_reason=(
                "" if status is None else str(status.get("reason", ""))
            ),
        )

    def fingerprint(self) -> str:
        """Stable sha256 over the canonical event content."""

        payload = json.dumps(
            self.to_wire(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def make_certificate(
    serial: str,
    *,
    subject: str = "CN=kube-audit-webhook",
    not_before_ns: int = 1_700_000_000_000_000_000,
    not_after_ns: int = 1_700_100_000_000_000_000,
) -> CertificateIdentity:
    """Construct a certificate identity with a deterministic fingerprint."""

    digest = hashlib.sha256(f"{serial}|{subject}".encode("utf-8")).hexdigest()
    return CertificateIdentity(
        serial=serial,
        fingerprint_sha256=digest,
        subject=subject,
        not_before_ns=not_before_ns,
        not_after_ns=not_after_ns,
    )
