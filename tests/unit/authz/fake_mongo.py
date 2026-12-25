"""Deterministic in-memory stand-in for ``AsyncIOMotorCollection``.

Only the small surface used by :mod:`registry.authz.store` is implemented. This
keeps the RBAC unit tests hermetic (no MongoDB, no ``mongomock``) and exercises
the real query/update shapes the repositories emit.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class _Result:
    matched_count: int = 0
    modified_count: int = 0
    upserted_id: Any = None
    deleted_count: int = 0


def _field_matches(value: Any, condition: Any) -> bool:
    if isinstance(condition, re.Pattern):
        return bool(condition.search(str(value or "")))
    if isinstance(condition, dict):
        if "$gt" in condition:
            return value is not None and value > condition["$gt"]
        if "$gte" in condition:
            return value is not None and value >= condition["$gte"]
        if "$in" in condition:
            return value in condition["$in"]
        if "$exists" in condition:
            return (value is not None) == bool(condition["$exists"])
        return False
    return value == condition


def doc_matches(document: dict[str, Any], query: dict[str, Any]) -> bool:
    """Evaluate the subset of Mongo query operators used by the repositories."""
    for key, condition in query.items():
        if key == "$or":
            if not any(doc_matches(document, sub) for sub in condition):
                return False
            continue
        if key == "$and":
            if not all(doc_matches(document, sub) for sub in condition):
                return False
            continue
        if not _field_matches(document.get(key), condition):
            return False
    return True


class _Cursor:
    def __init__(self, documents: list[dict[str, Any]]) -> None:
        self._documents = documents
        self._skip = 0
        self._limit: int | None = None

    def sort(self, key: str, direction: int = 1) -> _Cursor:
        self._documents.sort(
            key=lambda doc: (doc.get(key) is None, doc.get(key)),
            reverse=direction < 0,
        )
        return self

    def skip(self, count: int) -> _Cursor:
        self._skip = count
        return self

    def limit(self, count: int) -> _Cursor:
        self._limit = count
        return self

    def _page(self) -> list[dict[str, Any]]:
        end = None if self._limit is None else self._skip + self._limit
        return self._documents[self._skip : end]

    def __aiter__(self):
        async def _generate():
            for document in self._page():
                yield document

        return _generate()

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        page = self._page()
        return page if length is None else page[:length]


@dataclass
class FakeCollection:
    """Mutable collection backed by a list of dicts."""

    documents: list[dict[str, Any]] = field(default_factory=list)
    indexes: dict[str, dict[str, Any]] = field(default_factory=dict)

    async def create_index(self, keys, *, name: str = "", unique: bool = False, **kwargs):
        self.indexes[name or str(keys)] = {"keys": keys, "unique": unique}
        return name or str(keys)

    async def find_one(self, filter: dict[str, Any], *args, **kwargs):
        for document in self.documents:
            if doc_matches(document, filter):
                return copy.deepcopy(document)
        return None

    def find(self, filter: dict[str, Any], *args, **kwargs) -> _Cursor:
        matches = [copy.deepcopy(doc) for doc in self.documents if doc_matches(doc, filter)]
        return _Cursor(matches)

    async def insert_one(self, document: dict[str, Any]):
        self.documents.append(copy.deepcopy(document))
        return _Result(matched_count=1)

    async def update_one(self, filter: dict[str, Any], update: dict[str, Any], *args, **kwargs):
        upsert = bool(kwargs.get("upsert", False))
        for document in self.documents:
            if doc_matches(document, filter):
                if "$set" in update:
                    document.update(copy.deepcopy(update["$set"]))
                if "$setOnInsert" in update and document.get("_inserted") is None:
                    # setOnInsert only applies on insert; on an existing row it
                    # is a no-op, which is what the store relies on.
                    pass
                return _Result(matched_count=1, modified_count=1)
        if not upsert:
            return _Result()
        new_document: dict[str, Any] = {}
        for key, value in filter.items():
            if not key.startswith("$") and not isinstance(value, dict):
                new_document[key] = copy.deepcopy(value)
        if "$setOnInsert" in update:
            new_document.update(copy.deepcopy(update["$setOnInsert"]))
        if "$set" in update:
            new_document.update(copy.deepcopy(update["$set"]))
        self.documents.append(new_document)
        return _Result(matched_count=1, upserted_id=new_document.get("_id"))

    async def delete_one(self, filter: dict[str, Any]):
        for index, document in enumerate(self.documents):
            if doc_matches(document, filter):
                del self.documents[index]
                return _Result(deleted_count=1)
        return _Result()

    async def count_documents(self, filter: dict[str, Any]) -> int:
        return sum(1 for document in self.documents if doc_matches(document, filter))


class FakeScopeRepository:
    """Minimal ``mcp_scopes`` store for service/policy tests."""

    def __init__(self, documents: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.documents = copy.deepcopy(documents or {})
        self.added: list[tuple[str, str, list[str], list[str] | None]] = []

    async def get_server_scopes(self, scope_name: str) -> list[dict[str, Any]]:
        return copy.deepcopy(self.documents.get(scope_name, []))

    async def get_server_scopes_bulk(
        self,
        scope_names: list[str],
    ) -> dict[str, list[dict[str, Any]]]:
        return {
            name: copy.deepcopy(self.documents[name])
            for name in scope_names
            if self.documents.get(name)
        }

    async def get_group_mappings_bulk(self, groups: list[str]) -> list[str]:
        out: list[str] = []
        mappings = self.documents.get("__group_mappings__", {})
        if not isinstance(mappings, dict):
            return out
        for group in groups:
            for scope in mappings.get(group, []):
                if scope not in out:
                    out.append(scope)
        return out

    async def list_scope_names(self) -> list[str]:
        return [name for name in self.documents if name != "__group_mappings__"]

    async def add_server_scope(
        self,
        server_path: str,
        scope_name: str,
        methods: list[str],
        tools: list[str] | None = None,
    ) -> bool:
        self.added.append((server_path, scope_name, methods, tools))
        self.documents.setdefault(scope_name, []).append(
            {"server": server_path.strip("/"), "methods": methods, "tools": tools}
        )
        return True
