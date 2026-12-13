"""update_access_tags_tables in batches, as it must for large tag sets."""

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine

from tiled.access_control import access_tags
from tiled.catalog import orm
from tiled.utils import ensure_specified_sql_driver


async def state(engine):
    statement = (
        select(orm.AccessTag.name, orm.AccessTagsPrincipal.name, orm.AccessGrant.scope)
        .join(orm.AccessTag, orm.AccessTag.id == orm.AccessGrant.tag_id)
        .join(
            orm.AccessTagsPrincipal,
            orm.AccessTagsPrincipal.id == orm.AccessGrant.principal_id,
        )
    )
    async with engine.connect() as conn:
        grants = {tuple(map(str, row)) for row in await conn.execute(statement)}
        principals = set(
            (await conn.execute(select(orm.AccessTagsPrincipal.name))).scalars()
        )
        tags = set((await conn.execute(select(orm.AccessTag.name))).scalars())
    return grants, principals, tags


@pytest.mark.asyncio
async def test_sync_in_batches(sqlite_or_postgres_uri, monkeypatch):
    monkeypatch.setattr(access_tags, "_BATCH", 3)
    engine = create_async_engine(ensure_specified_sql_driver(sqlite_or_postgres_uri))
    await access_tags.create_access_tags_tables(engine)

    def compiled(n_tags, users):
        return {
            f"t{i}": {user: ["read:metadata", "read:data"] for user in users}
            for i in range(n_tags)
        }

    first = compiled(10, ["a", "b", "c", "d"])
    await access_tags.update_access_tags_tables(engine, first, {"t0": ["a"]}, {"t1"})
    grants, principals, tags = await state(engine)
    assert len(grants) == 10 * 4 * 2
    assert principals == {"a", "b", "c", "d"}
    assert tags == {f"t{i}" for i in range(10)}

    second = compiled(4, ["a", "e"])
    await access_tags.update_access_tags_tables(engine, second, {}, set())
    grants, principals, tags = await state(engine)
    assert grants == {
        (f"t{i}", user, scope)
        for i in range(4)
        for user in ("a", "e")
        for scope in ("read:metadata", "read:data")
    }
    assert principals == {"a", "e"}
    assert tags == {f"t{i}" for i in range(4)}
    await engine.dispose()
