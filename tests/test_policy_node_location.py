"""
An access policy is told where a node is created and what data it registers.
"""

import pandas
import pytest
from starlette.status import HTTP_403_FORBIDDEN

from tiled.access_control.access_policies import DummyAccessPolicy
from tiled.access_control.protocols import normalize_access_tags
from tiled.catalog import in_memory
from tiled.client import Context, from_context
from tiled.server.app import build_app
from tiled.structures.core import StructureFamily
from tiled.structures.data_source import Asset, DataSource, Management
from tiled.structures.table import TableStructure
from tiled.utils import ensure_uri

from .utils import fail_with_status_code

df = pandas.DataFrame({"a": [1, 2, 3]})


class LocationPolicy(DummyAccessPolicy):
    "Tags a node with its path, and refuses files named 'secret.csv'."

    def _check(self, data_source):
        if any(asset.data_uri.endswith("secret.csv") for asset in data_source.assets):
            raise ValueError("secret")

    async def init_child_node(self, parent, key, data_sources, *args, access_tags=None):
        for data_source in data_sources:
            self._check(data_source)
        path = "/".join([*await parent.path_segments(), key])
        return True, normalize_access_tags([path])

    async def modify_data_source(self, node, data_source, *args):
        self._check(data_source)


@pytest.fixture
def client(tmp_path):
    for name in ("open.csv", "secret.csv"):
        df.to_csv(tmp_path / name, index=False)
    catalog = in_memory(readable_storage=[tmp_path])
    app = build_app(catalog, access_policy=LocationPolicy())
    with Context.from_app(app) as context:
        yield from_context(context)


def csv(path):
    return DataSource(
        mimetype="text/csv;header=present",
        assets=[
            Asset(
                data_uri=ensure_uri(path),
                is_directory=False,
                parameter="data_uris",
                num=0,
            )
        ],
        structure_family=StructureFamily.table,
        structure=TableStructure.from_pandas(df),
        management=Management.external,
    )


def test_policy_knows_path_of_new_node(client):
    child = client.create_container("a").create_container("b")

    assert set(child.access_tags) == {"a/b"}


def test_policy_sees_registered_data(client, tmp_path):
    client.new(StructureFamily.table, [csv(tmp_path / "open.csv")], key="open")
    with fail_with_status_code(HTTP_403_FORBIDDEN):
        client.new(StructureFamily.table, [csv(tmp_path / "secret.csv")], key="secret")

    assert list(client) == ["open"]


def test_policy_sees_updated_data_source(client, tmp_path):
    client.new(StructureFamily.table, [csv(tmp_path / "open.csv")], key="open")
    http = client.context.http_client
    url = "/api/v1/metadata/open?include_data_sources=true"
    (before,) = http.get(url).json()["data"]["attributes"]["data_sources"]
    secret = {**before["assets"][0], "data_uri": ensure_uri(tmp_path / "secret.csv")}

    response = http.put(
        "/api/v1/data_source/open",
        json={"data_source": {**before, "assets": [secret]}},
    )

    assert response.status_code == HTTP_403_FORBIDDEN
    (after,) = http.get(url).json()["data"]["attributes"]["data_sources"]
    assert after == before
