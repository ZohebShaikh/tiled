import inspect
from abc import ABC, abstractmethod
from collections.abc import Iterable

from ..adapters.protocols import BaseAdapter
from ..server.schemas import Principal
from ..type_aliases import AccessTags, Filters, Scopes

# Prefixes of principal tags ('user:<id>', 'service:<uuid>'), which mark
# nodes as owned by a single principal.
PRINCIPAL_TAG_PREFIXES = ("user:", "service:")


class ApprovedAccessTags(frozenset[str]):
    "Access tags an access policy approved; only these get new rows on write."


def normalize_access_tags(tags: Iterable[str] = ()) -> AccessTags:
    """
    Validate tag names and normalize them to a frozenset.

    A bare string is rejected rather than accepted: frozenset("abc") would
    silently produce {'a', 'b', 'c'} instead of {'abc'}.
    """
    if isinstance(tags, str):
        raise TypeError(
            "access tags must be an iterable of strings, not a single string."
        )
    if isinstance(tags, frozenset):
        return tags  # keeps ApprovedAccessTags
    return frozenset(tags)


class AccessPolicy(ABC):
    @abstractmethod
    async def init_node(
        self,
        principal: Principal,
        authn_access_tags: AccessTags | None,
        authn_scopes: Scopes,
        access_tags: AccessTags | None = None,
    ) -> tuple[bool, AccessTags]:
        """The access tags of a new node.

        A policy whose init_node also takes a ``parent`` keyword argument is
        given the node the new one is being created in, so it can check the
        tags against where the node really goes.
        """
        pass

    async def modify_node(
        self,
        node: BaseAdapter,
        principal: Principal,
        authn_access_tags: AccessTags | None,
        authn_scopes: Scopes,
        access_tags: AccessTags | None,
    ) -> tuple[bool, AccessTags]:
        return (False, access_tags or normalize_access_tags())

    @abstractmethod
    async def allowed_scopes(
        self,
        node: BaseAdapter,
        principal: Principal,
        authn_access_tags: AccessTags | None,
        authn_scopes: Scopes,
    ) -> Scopes:
        pass

    @abstractmethod
    async def filters(
        self,
        node: BaseAdapter,
        principal: Principal,
        authn_access_tags: AccessTags | None,
        authn_scopes: Scopes,
        scopes: Scopes,
    ) -> Filters:
        pass


def parent_kwarg(policy, parent) -> dict:
    """{"parent": parent} if the policy's init_node accepts it, else {}."""
    try:
        parameters = inspect.signature(policy.init_node).parameters
    except (TypeError, ValueError):
        return {}
    accepts = "parent" in parameters or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()
    )
    return {"parent": parent} if accepts else {}
