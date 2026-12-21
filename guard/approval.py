"""One conditionally updated approval per mailbox. No bodies, files or tokens."""

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

from .quota import BlobStore, SQLiteStore

TTL = 300
INTERVAL = 5
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


class Unavailable(Exception):
    """Unknown, stale or incorrectly scoped request."""


class Busy(Exception):
    pass


class SlowDown(Exception):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


class Approvals:
    def __init__(self, store, mailbox, origin):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", mailbox):
            raise ValueError("Invalid mailbox alias")
        if not re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", origin):
            raise ValueError("Fixed lower-case HTTPS approval origin required")
        self.store = store
        self.mailbox = mailbox
        self.origin = origin
        self.key = "approval-" + digest(mailbox)

    @classmethod
    def configured(cls, *, azure):
        store = (BlobStore(os.environ["MAIL_APPROVAL_BLOB_URL"]) if azure
                 else SQLiteStore(os.environ["MAIL_APPROVAL_DB"]))
        return cls(store, os.environ["MAIL_MAILBOX_ID"], os.environ["MAIL_APPROVAL_ORIGIN"])

    def _update(self, transition):
        def change(state):
            now = int(time.time())
            item = state.get("request")
            if item and now >= item["expires"]:
                item = dict(id=item["id"], caller=item["caller"], origin=item["origin"],
                            expires=item["expires"], status="expired")
            issued = [t for t in state["issued"] if now - t < 900]
            updated = transition(item, now, issued)
            if updated["status"] in ("denied", "consumed"):
                for key in ("scope", "code", "challenge", "session"):
                    updated.pop(key, None)
            return dict(issued=issued, request=updated)

        return self.store.update(self.key, change, {"issued": []})["request"]

    def prepare(self, caller, scope):
        principal = digest(caller)

        def create(item, now, issued):
            if item and item["status"] in ("pending", "approved"):
                if (item["caller"], item["origin"], item["scope"]) == (principal, self.origin, scope):
                    return item
                raise Busy()
            if len(issued) >= 3:
                raise SlowDown()
            issued.append(now)
            code = "".join(secrets.choice(ALPHABET) for _ in range(8))
            return dict(id=secrets.token_urlsafe(24), caller=principal, origin=self.origin, scope=scope,
                        status="pending", code=code, attempts=0, expires=now + TTL)

        item = self._update(create)
        code = item["code"]
        return dict(status="pending", request_id=item["id"], user_code=code[:4] + "-" + code[4:],
                    verification_uri=self.origin + "/", expires_at=timestamp(item["expires"]), interval=INTERVAL)

    def review(self, code, session_id):
        # A wrong code must commit its attempt, including on concurrent replicas.
        challenge = secrets.token_urlsafe(32)

        def check(item, now, issued):
            if not item or item["origin"] != self.origin or item["status"] != "pending":
                raise Unavailable()
            item["attempts"] += 1
            if item["attempts"] > 5:
                item["status"] = "denied"
            elif hmac.compare_digest(code.replace("-", "").strip().upper().encode(), item["code"].encode()):
                item.update(challenge=challenge, session=digest(session_id))
            elif item["attempts"] == 5:
                item["status"] = "denied"
            return item

        item = self._update(check)
        if item.get("challenge") != challenge:
            raise Unavailable()
        return item

    def decide(self, session_id, challenge, approved):
        def finish(item, now, issued):
            if (not item or item["origin"] != self.origin or item["status"] != "pending"
                    or not challenge or challenge != item.get("challenge") or digest(session_id) != item.get("session")):
                raise Unavailable()
            item["status"] = "approved" if approved else "denied"
            del item["challenge"], item["session"]
            return item

        self._update(finish)

    def claim(self, caller, request_id, *, operation="history"):
        scope = None

        def take(item, now, issued):
            nonlocal scope
            if (not item or item["origin"] != self.origin or item["caller"] != digest(caller)
                    or item["id"] != request_id):
                raise Unavailable()
            if item["status"] in ("pending", "approved") and item["scope"].get("operation", "history") != operation:
                raise Unavailable()
            if item["status"] == "approved":
                scope = item["scope"]
                item["status"] = "consumed"
                item["claim"] = claim
            elif item["status"] == "pending":
                if now < item.get("next_poll", 0):
                    raise SlowDown()
                item["next_poll"] = now + INTERVAL
            elif item["status"] not in ("expired", "denied", "consumed"):
                raise Unavailable()
            return item

        # Only the winner of the conditional write may perform the operation.
        claim = secrets.token_urlsafe(24)
        item = self._update(take)
        if item.get("claim") == claim:
            return scope, item["expires"]
        return item["status"], None
