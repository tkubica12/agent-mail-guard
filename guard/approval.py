"""One conditionally updated approval per mailbox. No mail bodies, files or access tokens.

The shared store coordinates requests but cannot authorize them. The guard checks
its own issuance and the owner's passkey assertion with anchors only it holds.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .quota import BlobStore, SQLiteStore

TTL = 300
INTERVAL = 5
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
MAX_ASSERTION = 8192
MAX_CREDENTIAL_ID = 1023  # WebAuthn maximum


class Unavailable(Exception):
    """Unknown, stale or incorrectly scoped request."""


class Busy(Exception):
    pass


class SlowDown(Exception):
    pass


class NotConfigured(ValueError):
    """Required approval settings, anchors or verification libraries are unavailable."""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(value):
    """Canonical unpadded base64url only."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("Invalid base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if encode(raw) != value:
        raise ValueError("Invalid base64url")
    return raw


def passkey(credential_id, public_key):
    """Decoded credential ID and COSE public key, or None if either is invalid."""
    try:
        from webauthn.helpers import decode_credential_public_key, decoded_public_key_to_cryptography
        from webauthn.helpers.exceptions import WebAuthnException
    except ImportError:
        raise NotConfigured("WebAuthn library unavailable") from None
    if not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,4096}", v) for v in (credential_id, public_key)):
        return None
    try:
        raw_id, key = decode(credential_id), decode(public_key)
        decoded_public_key_to_cryptography(decode_credential_public_key(key))
    except (WebAuthnException, ValueError, TypeError, KeyError):
        return None
    return (raw_id, key) if 1 <= len(raw_id) <= MAX_CREDENTIAL_ID else None


class Approvals:
    def __init__(self, store, mailbox, origin):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", mailbox):
            raise ValueError("Invalid mailbox alias")
        if not re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", origin):
            raise ValueError("Fixed lower-case HTTPS approval origin required")
        self.store = store
        self.mailbox = mailbox
        self.origin = origin
        self.rp = urlsplit(origin).hostname
        self.key = "approval-" + digest(mailbox)
        self.owner_key = "owner-" + digest(mailbox)

    @classmethod
    def configured(cls, *, azure):
        store = (BlobStore(os.environ["MAIL_APPROVAL_BLOB_URL"]) if azure
                 else SQLiteStore(os.environ["MAIL_APPROVAL_DB"]))
        return cls(store, os.environ["MAIL_MAILBOX_ID"], os.environ["MAIL_APPROVAL_ORIGIN"])

    def _request_digest(self, item):
        return digest(["agent-mail-guard/request/v1", self.origin, self.mailbox, item["id"], item["caller"],
                       digest(item["scope"]), item["expires"], item["code"]])

    def _issued(self, item, now, issuer):
        from cryptography.exceptions import InvalidSignature

        proof = item.get("issuance")
        if (not isinstance(proof, str) or not re.fullmatch(r"[A-Za-z0-9_-]{86}", proof)
                or type(item.get("expires")) is not int or not now < item["expires"] <= now + TTL):
            return False
        try:
            issuer.verify(decode(proof), self._request_digest(item).encode("ascii"))
        except (InvalidSignature, KeyError, ValueError):
            return False
        return True

    def challenge(self, item):
        """WebAuthn challenge committing to one review of one immutable operation."""
        return bytes.fromhex(digest(["agent-mail-guard/approval/v2", self._request_digest(item), item["nonce"]]))

    def _verified(self, item, credential):
        from webauthn import verify_authentication_response
        from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidBackupFlags, InvalidJSONStructure

        credential_id, public_key = credential
        assertion = item.get("assertion")
        if (not isinstance(assertion, dict) or not isinstance(item.get("nonce"), str)
                or len(json.dumps(assertion)) > MAX_ASSERTION):
            return False
        try:
            # Checks type, challenge, origin, RP ID hash, UP, UV and the signature.
            result = verify_authentication_response(
                credential=assertion, expected_challenge=self.challenge(item), expected_rp_id=self.rp,
                expected_origin=self.origin, credential_public_key=public_key,
                credential_current_sign_count=0, require_user_verification=True)
        except (InvalidAuthenticationResponse, InvalidBackupFlags, InvalidJSONStructure):
            return False  # Expected for any record that does not prove the owner's consent.
        # Anything else (library or crypto backend failure) propagates: the claim
        # fails without changing the record and without granting access.
        return result.user_verified and hmac.compare_digest(result.credential_id, credential_id)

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
                for key in ("scope", "code", "nonce", "session", "assertion", "issuance"):
                    updated.pop(key, None)
            return dict(issued=issued, request=updated)

        return self.store.update(self.key, change, {"issued": []})["request"]

    def prepare(self, caller, scope, signer):
        issuer = signer.public_key()
        principal = digest(caller)

        def create(item, now, issued):
            if item and item["status"] in ("pending", "approved"):
                if not self._issued(item, now, issuer):
                    raise Unavailable()
                if (item["caller"], item["origin"], item["scope"]) == (principal, self.origin, scope):
                    return item
                raise Busy()
            if len(issued) >= 3:
                raise SlowDown()
            issued.append(now)
            code = "".join(secrets.choice(ALPHABET) for _ in range(8))
            item = dict(id=secrets.token_urlsafe(24), caller=principal, origin=self.origin, scope=scope,
                        status="pending", code=code, attempts=0, expires=now + TTL)
            item["issuance"] = encode(signer.sign(self._request_digest(item).encode("ascii")))
            return item

        item = self._update(create)
        code = item["code"]
        return dict(status="pending", request_id=item["id"], user_code=code[:4] + "-" + code[4:],
                    verification_uri=self.origin + "/", expires_at=timestamp(item["expires"]), interval=INTERVAL)

    def review(self, code, session_id, issuer):
        # A wrong code must commit its attempt, including on concurrent replicas.
        nonce = secrets.token_urlsafe(32)

        def check(item, now, issued):
            if (not item or item["origin"] != self.origin or item["status"] != "pending"
                    or not self._issued(item, now, issuer)):
                raise Unavailable()
            item["attempts"] += 1
            if item["attempts"] > 5:
                item["status"] = "denied"
            elif hmac.compare_digest(code.replace("-", "").strip().upper().encode(), item["code"].encode()):
                item.update(nonce=nonce, session=digest(session_id))
            elif item["attempts"] == 5:
                item["status"] = "denied"
            return item

        item = self._update(check)
        if item.get("nonce") != nonce:
            raise Unavailable()
        return dict(item, challenge=encode(self.challenge(item)))

    def decide(self, session_id, challenge, approved, issuer, assertion=None):
        if approved and (not isinstance(assertion, dict) or len(json.dumps(assertion)) > MAX_ASSERTION):
            raise Unavailable()

        def finish(item, now, issued):
            if (not item or item["origin"] != self.origin or item["status"] != "pending" or "nonce" not in item
                    or not isinstance(challenge, str) or digest(session_id) != item.get("session")
                    or not self._issued(item, now, issuer)
                    or not hmac.compare_digest(challenge.encode(), encode(self.challenge(item)).encode())):
                raise Unavailable()
            item["status"] = "approved" if approved else "denied"
            del item["session"]
            if approved:
                item["assertion"] = assertion
            return item

        self._update(finish)

    def claim(self, caller, request_id, anchors, *, operation="history"):
        """anchors: the guard's issuer public key and pinned passkey (None before enrollment)."""
        issuer, credential = anchors
        grant = None

        def take(item, now, issued):
            nonlocal grant
            # A failed conditional write may retry with a different record.
            grant = None
            if (not item or item["origin"] != self.origin or item["caller"] != digest(caller)
                    or item["id"] != request_id):
                raise Unavailable()
            if item["status"] in ("pending", "approved") and item["scope"].get("operation", "history") != operation:
                raise Unavailable()
            if item["status"] == "approved":
                if credential and self._issued(item, now, issuer) and self._verified(item, credential):
                    grant = item["scope"], item["expires"]
                    item["status"] = "consumed"
                else:
                    # The guard's own issuance and the owner's pinned passkey must both verify.
                    item["status"] = "denied"
            elif item["status"] == "pending":
                if not self._issued(item, now, issuer):
                    raise Unavailable()
                if now < item.get("next_poll", 0):
                    raise SlowDown()
                item["next_poll"] = now + INTERVAL
            elif item["status"] not in ("expired", "denied", "consumed"):
                raise Unavailable()
            return item

        item = self._update(take)
        return grant if grant is not None else (item["status"], None)
