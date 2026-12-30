from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol


class UserError(ValueError):
    """Invalid request; do not echo the input."""


class NotFound(LookupError):
    """Message disappeared or mailbox generation changed."""


class RateLimited(Exception):
    """Mail provider rate limited the request."""


class StaleCursor(Exception):
    """An incremental window cannot be resumed safely."""


class SyncUnavailable(Exception):
    """A transient failure must not advance a consumer checkpoint."""


@dataclass(frozen=True)
class DeferredPart:
    identity: str
    size: int
    fetch: Callable[[], bytes]


@dataclass
class Attachment:
    name: str
    content_type: str
    content: bytes
    inline: bool = False
    part: DeferredPart | None = None


@dataclass
class Message:
    id: str
    subject: str = ""
    sender: str = ""
    sender_name: str | None = None
    to: str | None = None
    cc: str | None = None
    date: str | None = None
    thread_id: str | None = None
    snippet: str = ""
    text: str = ""
    unread: bool = False
    has_attachments: bool = False
    labels: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    alternatives: list[str] = field(default_factory=list)
    complete: bool = True


@dataclass
class SearchPage:
    messages: list[Message]
    next_page_token: str | None


@dataclass
class SyncPage:
    messages: list[Message]
    state: dict
    has_more: bool


class Provider(Protocol):
    def search(self, query: str, wanted: int, page_token: str) -> SearchPage: ...

    def get(self, message_id: str, *, with_attachments: bool = False) -> Message: ...

    def sync(self, state: dict | None, wanted: int) -> SyncPage: ...
