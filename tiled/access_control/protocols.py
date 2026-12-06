from abc import ABC, abstractmethod
from collections.abc import Iterable

from ..adapters.protocols import BaseAdapter
from ..server.schemas import DataSource, Principal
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
        pass

    async def init_child_node(
        self,
        parent: BaseAdapter,
        key: str,
        data_sources: list[DataSource],
        principal: Principal,
        authn_access_tags: AccessTags | None,
        authn_scopes: Scopes,
        access_tags: AccessTags | None = None,
    ) -> tuple[bool, AccessTags]:
        """
        Like init_node, told where the node is being created and what it holds.

        The server calls this one. Override it if the decision depends on the
        node's place in the tree or on the location of the data it registers.
        Raise ValueError to refuse.
        """
        return await self.init_node(
            principal, authn_access_tags, authn_scopes, access_tags=access_tags
        )

    async def modify_data_source(
        self,
        node: BaseAdapter,
        data_source: DataSource,
        principal: Principal,
        authn_access_tags: AccessTags | None,
        authn_scopes: Scopes,
    ) -> None:
        """
        Check an update to a data source registered on a node, which may add
        assets to it. Raise ValueError to refuse.
        """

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
