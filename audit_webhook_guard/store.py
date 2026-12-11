"""Thread-safe simulated Kubernetes resource store.

This stands in for etcd/the API server persistence layer. Writes are
versioned and record enough undo information for the guarded replica to
roll a mutation back when the audit fence rejects the response.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from .model import RequestRef


def resource_key(request: RequestRef) -> tuple[str, str, str]:
    return (request.resource, request.namespace or "", request.name or "")


@dataclass
class StoredObject:
    key: tuple[str, str, str]
    version: int
    data: dict[str, Any]


@dataclass
class MutationRecord:
    request_id: str
    audit_id: str
    key: tuple[str, str, str]
    kind: str  # create | update | patch | delete
    applied: bool
    status: int
    reason: str
    previous: StoredObject | None = None
    new_object: StoredObject | None = None
    rolled_back: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "requestId": self.request_id,
            "auditId": self.audit_id,
            "resource": self.key[0],
            "namespace": self.key[1],
            "name": self.key[2],
            "kind": self.kind,
            "applied": self.applied,
            "status": self.status,
            "reason": self.reason,
            "rolledBack": self.rolled_back,
            "version": self.new_object.version if self.new_object else None,
        }


class ResourceStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._objects: dict[tuple[str, str, str], StoredObject] = {}
        self._versions = 0
        self.mutations: list[MutationRecord] = []
        self.rollbacks = 0

    def read(self, request: RequestRef) -> StoredObject | None:
        with self._lock:
            if not request.name:
                # List: return a lightweight marker; callers only need status.
                return StoredObject(
                    key=resource_key(request),
                    version=0,
                    data={"items": list(self._objects.values())},
                )
            return self._objects.get(resource_key(request))

    def snapshot_objects(self) -> dict[str, int]:
        with self._lock:
            return {
                "objects": len(self._objects),
                "mutations": len(self.mutations),
                "rollbacks": self.rollbacks,
            }

    def apply(
        self, request: RequestRef, *, request_id: str, audit_id: str, payload: dict[str, Any] | None = None
    ) -> MutationRecord:
        key = resource_key(request)
        verb = request.verb.lower()
        with self._lock:
            existing = self._objects.get(key)
            if verb in {"create"} or request.method.upper() == "POST":
                if existing is not None:
                    record = MutationRecord(
                        request_id=request_id,
                        audit_id=audit_id,
                        key=key,
                        kind="create",
                        applied=False,
                        status=409,
                        reason="AlreadyExists",
                        previous=existing,
                    )
                    self.mutations.append(record)
                    return record
                self._versions += 1
                obj = StoredObject(
                    key=key,
                    version=self._versions,
                    data={"metadata": {"name": key[2], "namespace": key[1]}, **(payload or {})},
                )
                self._objects[key] = obj
                record = MutationRecord(
                    request_id=request_id,
                    audit_id=audit_id,
                    key=key,
                    kind="create",
                    applied=True,
                    status=201,
                    reason="Created",
                    new_object=obj,
                )
                self.mutations.append(record)
                return record

            if verb in {"delete", "deletecollection"} or request.method.upper() == "DELETE":
                if existing is None:
                    record = MutationRecord(
                        request_id=request_id,
                        audit_id=audit_id,
                        key=key,
                        kind="delete",
                        applied=False,
                        status=404,
                        reason="NotFound",
                    )
                    self.mutations.append(record)
                    return record
                self._objects.pop(key, None)
                record = MutationRecord(
                    request_id=request_id,
                    audit_id=audit_id,
                    key=key,
                    kind="delete",
                    applied=True,
                    status=200,
                    reason="OK",
                    previous=existing,
                )
                self.mutations.append(record)
                return record

            # update / patch / put
            if existing is None:
                record = MutationRecord(
                    request_id=request_id,
                    audit_id=audit_id,
                    key=key,
                    kind=verb or "update",
                    applied=False,
                    status=404,
                    reason="NotFound",
                )
                self.mutations.append(record)
                return record
            self._versions += 1
            updated = StoredObject(
                key=key,
                version=self._versions,
                data={**existing.data, **(payload or {})},
            )
            self._objects[key] = updated
            record = MutationRecord(
                request_id=request_id,
                audit_id=audit_id,
                key=key,
                kind=verb or "update",
                applied=True,
                status=200,
                reason="OK",
                previous=existing,
                new_object=updated,
            )
            self.mutations.append(record)
            return record

    def rollback(self, record: MutationRecord) -> None:
        with self._lock:
            if not record.applied or record.rolled_back:
                return
            if record.kind == "create":
                self._objects.pop(record.key, None)
            elif record.kind == "delete":
                if record.previous is not None:
                    self._objects[record.key] = record.previous
            else:
                if record.previous is not None:
                    self._objects[record.key] = record.previous
                else:
                    self._objects.pop(record.key, None)
            record.rolled_back = True
            self.rollbacks += 1
