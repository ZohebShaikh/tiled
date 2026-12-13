"""AccessGrantsFilter: node visibility decided by a join on access_grants."""

import collections

import pytest
import pytest_asyncio
from sqlalchemy.dialects import postgresql as postgresql_dialect

from tiled.access_control.access_tags import update_access_tags_tables
from tiled.access_control.protocols import ApprovedAccessTags
from tiled.catalog import orm as catalog_orm
from tiled.catalog.adapter import _access_tags_predicate
from tiled.queries import AccessGrantsFilter
from tiled.server.utils import filter_for_access
from tiled.structures.core import StructureFamily

# tag -> principal -> scopes
GRANTS = {
    "session:a": {"alice": ["read:metadata", "read:data"]},
    "session:a:processed": {"alice": ["read:metadata", "write:metadata"]},
    "session:b": {"bob": ["read:metadata"]},
    "instrument:i22": {"alice": ["read:metadata"], "bob": ["read:metadata"]},
}
PUBLIC = {"public"}


@pytest_asyncio.fixture
async def a(sqlite_or_postgres_uri, tmpdir):
    from tiled.catalog import from_uri

    adapter = from_uri(
        sqlite_or_postgres_uri, writable_storage=str(tmpdir), init_if_not_exists=True
    )
    await adapter.startup()
    await update_access_tags_tables(
        adapter.context.engine, {**GRANTS, "public": {}}, {}, PUBLIC
    )

    async def container(parent, key, *tags):
        return await parent.create_node(
            StructureFamily.container,
            metadata={},
            key=key,
            access_tags=ApprovedAccessTags(tags),
        )

    instrument = await container(adapter, "i22", "instrument:i22")
    for session in ("a", "b"):
        node = await container(instrument, session, f"session:{session}")
        await container(node, "processed", f"session:{session}:processed")
    await container(adapter, "open", "public")
    await container(adapter, "untagged")
    yield adapter
    await adapter.shutdown()


async def keys(adapter):
    return sorted(key for key, _ in await adapter.items_range(0, None))


@pytest.mark.asyncio
async def test_principal_sees_granted_and_public_nodes(a):
    assert await keys(a.search(AccessGrantsFilter("alice", ["read:metadata"]))) == [
        "i22",
        "open",
    ]
    instrument = await a.lookup_adapter(["i22"])
    for principal, expected in (("alice", ["a"]), ("bob", ["b"])):
        query = AccessGrantsFilter(principal, ["read:metadata"])
        assert await keys(instrument.search(query)) == expected


@pytest.mark.asyncio
async def test_every_scope_is_required(a):
    session = await a.lookup_adapter(["i22", "a"])
    assert await keys(
        session.search(AccessGrantsFilter("alice", ["read:metadata", "write:metadata"]))
    ) == ["processed"]
    # write:metadata is only granted on processed, not on the session itself
    instrument = await a.lookup_adapter(["i22"])
    assert (
        await keys(
            instrument.search(
                AccessGrantsFilter("alice", ["read:metadata", "write:metadata"])
            )
        )
        == []
    )


@pytest.mark.asyncio
async def test_public_can_be_excluded(a):
    query = AccessGrantsFilter("alice", ["read:metadata"], include_public=False)
    assert await keys(a.search(query)) == ["i22"]


@pytest.mark.asyncio
async def test_unknown_principal_sees_only_public(a):
    query = AccessGrantsFilter("mallory", ["read:metadata"])
    assert await keys(a.search(query)) == ["open"]
    # resolved to no id, as the server does for an unknown principal
    resolved = AccessGrantsFilter("mallory", ["read:metadata"])
    resolved.principal_id = await a.resolve_access_principal_id("mallory")
    resolved.resolved = True
    assert resolved.principal_id is None
    assert await keys(a.search(resolved)) == ["open"]


@pytest.mark.asyncio
async def test_resolved_principal_id_matches_name_join(a):
    query = AccessGrantsFilter("bob", ["read:metadata"])
    query.principal_id = await a.resolve_access_principal_id("bob")
    query.resolved = True
    assert query.principal_id is not None
    instrument = await a.lookup_adapter(["i22"])
    assert await keys(instrument.search(query)) == ["b"]


@pytest.mark.asyncio
async def test_deep_search_follows_grants(a):
    instrument = await a.lookup_adapter(["i22"])

    async def deep_keys(principal):
        query = AccessGrantsFilter(principal, ["read:metadata"])
        deep = instrument.search_deep().search(query)
        return sorted(
            "/".join(key) if isinstance(key, tuple) else key
            for key, _ in await deep.items_range(0, None)
        )

    assert await deep_keys("alice") == ["a", "a/processed"]
    # bob reads session b, but has no grant on b/processed
    assert await deep_keys("bob") == ["b"]


@pytest.mark.asyncio
async def test_filter_for_access_resolves_principal(a):
    class Policy:
        async def allowed_scopes(self, *args):
            return {"read:metadata"}

        async def filters(self, *args):
            return [AccessGrantsFilter("alice", ["read:metadata"])]

    filtered = await filter_for_access(
        a,
        Policy(),
        None,
        None,
        set(),
        ["read:metadata"],
        collections.defaultdict(lambda: {"dur": 0}),
    )
    (query,) = [q for q, _ in filtered.access_filters]
    assert query.resolved and query.principal_id is not None
    assert await keys(filtered) == ["i22", "open"]


def test_predicate_filters_on_principal_id_literal():
    query = AccessGrantsFilter("alice", ["read:metadata"])
    query.principal_id = 42
    query.resolved = True
    condition = _access_tags_predicate(query, catalog_orm.Node, 7, "postgresql")
    sql = str(
        condition.compile(
            dialect=postgresql_dialect.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "access_grants.principal_id = 42" in sql
    assert "access_tags_principals" not in sql
