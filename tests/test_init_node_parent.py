"""Policies whose init_node takes `parent` are given the node a new node is
created in; others are called as before."""

from tiled.access_control.protocols import parent_kwarg


class Old:
    async def init_node(
        self, principal, authn_access_tags, authn_scopes, access_tags=None
    ):
        pass


class New:
    async def init_node(
        self, principal, authn_access_tags, authn_scopes, access_tags=None, parent=None
    ):
        pass


class Kwargs:
    async def init_node(self, *args, **kwargs):
        pass


def test_parent_given_only_to_policies_that_take_it():
    parent = object()
    assert parent_kwarg(Old(), parent) == {}
    assert parent_kwarg(New(), parent) == {"parent": parent}
    assert parent_kwarg(Kwargs(), parent) == {"parent": parent}
