"""Read tools only, via the Azure Connector Gateway streamable HTTP endpoint."""

import base64
import json
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request

from .azure import managed_identity_token, open_request
from .model import Attachment, Message, NotFound, RateLimited, SearchPage, StaleCursor, SyncPage, SyncUnavailable, UserError
from .sanitizer import redact
from .text import html_text

VERSION = "2025-03-26"
MAX_BYTES = 64 * 1024 * 1024


def _response(response, request_id):
    if "text/event-stream" in response.headers.get("Content-Type", ""):
        event = []
        remaining = MAX_BYTES
        while remaining > 0:
            line = response.readline(remaining + 1)
            remaining -= len(line)
            if not line.strip() and event:
                data = json.loads(b"\n".join(event))
                if data.get("id") == request_id:
                    return data
                event.clear()
            if not line:
                break
            if line.startswith(b"data:"):
                event.append(line[5:].strip())
        raise RuntimeError("Missing gateway event")
    raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise RuntimeError("Gateway response too large")
    return json.loads(raw)


class GatewayClient:
    def __init__(self, url: str, *, allow_retries: bool = True):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.fragment:
            raise ValueError("Invalid gateway endpoint")
        self.url = url
        self.allow_retries = allow_retries
        self.session = None
        self.sequence = 0
        self.initialized = False

    def _post(self, method: str, params: dict | None = None):
        headers = {"Authorization": "Bearer " + managed_identity_token("https://apihub.azure.com"),
                   "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if method != "initialize":
            headers["MCP-Protocol-Version"] = VERSION
        payload = dict(jsonrpc="2.0", method=method)
        if params is not None:
            self.sequence += 1
            payload.update(id=self.sequence, params=params)
        req = Request(self.url, data=json.dumps(payload).encode(), headers=headers)
        with open_request(req, timeout=120) as response:
            if method == "initialize":
                self.session = response.headers.get("Mcp-Session-Id")
            if params is None:
                return
            result = _response(response, self.sequence)
        if result.get("id") != self.sequence or "error" in result:
            raise RuntimeError("Gateway request failed")
        return result["result"]

    def call(self, name: str, arguments: dict) -> dict:
        if name not in {"gmail_SearchEmails", "gmail_GetEmail"}:
            raise ValueError("Unsupported tool")
        waits = iter((2, 5, 10) if self.allow_retries else ())
        can_restart = self.allow_retries
        while True:
            try:
                if not self.initialized:
                    self.session = None
                    self._post("initialize", dict(protocolVersion=VERSION, capabilities={},
                                                  clientInfo=dict(name="agent-mail-guard", version="1")))
                    self._post("notifications/initialized")
                    self.initialized = True
                result = self._post("tools/call", dict(name=name, arguments=arguments))
            except (URLError, TimeoutError) as exc:
                if isinstance(exc, HTTPError) and exc.code == 429:
                    delay = next(waits, None)
                    if delay is not None:
                        time.sleep(delay)
                        continue
                    raise RateLimited() from None
                if not can_restart or isinstance(exc, HTTPError) and exc.code not in (404, 502, 503, 504):
                    raise RuntimeError("Gateway unavailable") from None
                can_restart, self.initialized = False, False
                continue
            text = "".join(part.get("text", "") for part in result.get("content", []))
            if result.get("isError"):
                error = text
            else:
                data = json.loads(text) if text else result.get("structuredContent")
                if not isinstance(data, dict):
                    raise RuntimeError("Invalid gateway response")
                if "error" not in data:
                    return data
                error = str(data["error"])
            if "not found" in error.lower() or "404" in error:
                raise NotFound()
            if "too many requests" in error.lower():
                delay = next(waits, None)
                if delay is None:
                    raise RateLimited()
                time.sleep(delay)
                continue
            raise RuntimeError("Gmail operation failed")


def _message(data: dict, with_attachments: bool = False) -> Message:
    body = data.get("Body")
    text, links = html_text(body or "") if data.get("IsHtml", True) else ((body or "").strip(), [])
    files = []
    for item in data.get("Attachments") or []:
        mime = (item.get("ContentType") or "").partition(";")[0].strip().lower()
        content = b""
        if with_attachments and not mime.startswith("message/") and not item.get("IsTruncated"):
            content = base64.b64decode(item.get("ContentBytes") or "", validate=True)
            if item.get("Size") is not None and int(item["Size"]) != len(content):
                content = b""
        files.append(Attachment(item.get("Name") or "", mime, content,
                                bool(item.get("ContentId") or item.get("IsInline")) and mime.startswith("image/")))
    return Message(
        id=data["Id"], thread_id=data.get("ThreadId"), date=data.get("DateTimeReceived"),
        subject=data.get("Subject") or "", sender=data.get("From") or "", sender_name=data.get("SenderName"),
        to=data.get("To"), cc=data.get("Cc"), labels=data.get("LabelIds") or [],
        text=text, snippet=data.get("Snippet") or "", alternatives=links,
        complete=body is not None and not (data.get("IsTruncated") or data.get("BodyTruncated") or data.get("IsBodyTruncated")),
        unread=not data.get("IsRead", True), has_attachments=bool(data.get("HasAttachments") or files),
        attachments=files,
    )


class GmailBackend:
    def __init__(self, url: str | None = None, *, allow_retries: bool = True):
        self.client = GatewayClient(url or os.environ["GMAIL_GATEWAY_MCP_URL"], allow_retries=allow_retries)

    @staticmethod
    def original_url(msg: Message) -> str | None:
        key = msg.thread_id or msg.id
        if re.fullmatch(r"[a-fA-F0-9]{10,32}", key) and redact(key)[1] == 0:
            return f"https://mail.google.com/mail/u/0/#all/{key}"
        return None

    def get(self, message_id: str, *, with_attachments: bool = False) -> Message:
        args = {"id": message_id}
        if with_attachments:
            args["includeAttachments"] = True
        data = self.client.call("gmail_GetEmail", args)
        if data.get("Id") != message_id:
            raise RuntimeError("Message mismatch")
        return _message(data, with_attachments)

    def _page(self, query: str, wanted: int, page_token: str) -> SearchPage:
        args = {"maxResults": min(25, wanted)}
        if query:
            args["searchQuery"] = query
        if page_token:
            args["pageToken"] = page_token
        data = self.client.call("gmail_SearchEmails", args)
        rows = data["Emails"]
        if not isinstance(rows, list) or len(rows) > args["maxResults"]:
            raise RuntimeError("Invalid Gmail page")
        messages = []
        for row in rows:
            msg = _message(row)
            if not msg.complete:
                full = self.get(msg.id)
                full.alternatives.extend([msg.subject, msg.sender, msg.snippet, msg.text])
                msg = full
            messages.append(msg)
        token = data.get("NextPageToken") or data.get("nextPageToken")
        if token and (not isinstance(token, str) or token == page_token):
            raise RuntimeError("Invalid gateway cursor")
        return SearchPage(messages, token or None)

    def sync(self, state: dict | None, wanted: int) -> SyncPage:
        # The connector exposes search, not the Gmail history API. Freeze the
        # upper bound through pagination, then overlap the next window.
        now = int(time.time())
        start, end, token = 0, 0, ""
        if state is not None:
            start, end, token = (state.get(k) for k in ("start", "end", "token"))
            if (state.get("provider") != "gmail" or type(start) is not int or type(end) is not int
                    or not 0 <= start <= now or not 0 <= end <= now or not isinstance(token, str)
                    or len(token) > 4096 or bool(token) != bool(end) or (end and start >= end)):
                raise UserError()
        end = end or now - 30
        if end <= start:
            raise SyncUnavailable()
        query = f"after:{start} before:{end}"
        try:
            page = self._page(query, wanted, token)
        except NotFound:
            raise StaleCursor() from None
        if page.next_page_token:
            if len(page.next_page_token) > 4096:
                raise SyncUnavailable()
            checkpoint = dict(provider="gmail", start=start, end=end, token=page.next_page_token)
        else:
            checkpoint = dict(provider="gmail", start=max(0, end - 300), end=0, token="")
        return SyncPage(page.messages, checkpoint, bool(page.next_page_token))

    def search(self, query: str, wanted: int, page_token: str) -> SearchPage:
        messages, seen = [], set()
        while len(messages) < wanted:
            if page_token in seen:
                raise RuntimeError("Repeated gateway cursor")
            seen.add(page_token)
            page = self._page(query, wanted - len(messages), page_token)
            messages.extend(page.messages)
            page_token = page.next_page_token
            if not page_token or not page.messages:
                break
        return SearchPage(messages, page_token or None)
