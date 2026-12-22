"""One conditionally updated approval per mailbox. No bodies, files or tokens.

The store coordinates requests but cannot authorize them. The guard checks
both its original issuance and the owner's passkey assertion using local keys.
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
MAX_CREDENTIAL_ID = 1023  # WebAuthn maximum; the owner site registers only this range


class Unavailable(Exception):
    """Unknown, stale or incorrectly scoped request."""


class Busy(Exception):
    pass


class SlowDown(Exception):
    pass


class NotConfigured(ValueError):
    """Required approval keys or verification libraries are unavailable."""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def passkey(credential_id, public_key):
    """Decode a pinned owner credential (base64url ID and COSE public key)."""
    if not credential_id or not public_key:
        raise NotConfigured("Pinned approval passkey required")
    if not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,4096}", v) for v in (credential_id, public_key)):
        raise NotConfigured("Invalid pinned approval passkey")
    try:
        from webauthn.helpers import base64url_to_bytes, decode_credential_public_key, decoded_public_key_to_cryptography
        from webauthn.helpers.exceptions import WebAuthnException
    except ImportError:
        raise NotConfigured("WebAuthn library unavailable") from None
    try:
        raw_id, key = base64url_to_bytes(credential_id), base64url_to_bytes(public_key)
        decoded_public_key_to_cryptography(decode_credential_public_key(key))
    except (WebAuthnException, ValueError, TypeError, KeyError):
        raise NotConfigured("Invalid pinned approval passkey") from None
    if not 1 <= len(raw_id) <= MAX_CREDENTIAL_ID or encode(raw_id) != credential_id or encode(key) != public_key:
        raise NotConfigured("Invalid pinned approval passkey")
    return raw_id, key


def issuer_key(*, private):
    """Only the guard holds the signing key. The site pins its public half."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        raise NotConfigured("Approval signing library unavailable") from None
    value = os.getenv("MAIL_APPROVAL_ISSUER_PRIVATE_KEY" if private else "APPROVAL_ISSUER_PUBLIC_KEY", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise NotConfigured("Invalid approval issuer key")
    raw = base64.urlsafe_b64decode(value + "=")
    if encode(raw) != value:
        raise NotConfigured("Invalid approval issuer key")
    return Ed25519PrivateKey.from_private_bytes(raw) if private else Ed25519PublicKey.from_public_bytes(raw)


def guard_keys():
    pinned = passkey(os.getenv("MAIL_APPROVAL_CREDENTIAL_ID", ""), os.getenv("MAIL_APPROVAL_PUBLIC_KEY", ""))
    return pinned, issuer_key(private=True)


class Approvals:
    def __init__(self, store, mailbox, origin, *, keys=None, issuer=None):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", mailbox):
            raise ValueError("Invalid mailbox alias")
        if not re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", origin):
            raise ValueError("Fixed lower-case HTTPS approval origin required")
        self.store = store
        self.mailbox = mailbox
        self.origin = origin
        self.rp = urlsplit(origin).hostname
        self.passkey, self.signer = keys or (None, None)
        self.issuer = self.signer.public_key() if self.signer else issuer
        self.key = "approval-" + digest(mailbox)

    @classmethod
    def configured(cls, *, azure, keys=None, issuer=None):
        store = (BlobStore(os.environ["MAIL_APPROVAL_BLOB_URL"]) if azure
                 else SQLiteStore(os.environ["MAIL_APPROVAL_DB"]))
        return cls(store, os.environ["MAIL_MAILBOX_ID"], os.environ["MAIL_APPROVAL_ORIGIN"], keys=keys, issuer=issuer)

    def _request_digest(self, item):
        return digest(["agent-mail-guard/request/v1", self.origin, self.mailbox, item["id"], item["caller"],
                       digest(item["scope"]), item["expires"], item["code"]])

    def _issued(self, item, now):
        from cryptography.exceptions import InvalidSignature

        if self.issuer is None:
            raise NotConfigured("Approval issuer key required")
        proof = item.get("issuance")
        if (not isinstance(proof, str) or not re.fullmatch(r"[A-Za-z0-9_-]{86}", proof)
                or type(item.get("expires")) is not int or not now < item["expires"] <= now + TTL):
            return False
        signature = base64.urlsafe_b64decode(proof + "==")
        if encode(signature) != proof:
            return False
        try:
            self.issuer.verify(signature, self._request_digest(item).encode("ascii"))
        except (InvalidSignature, KeyError):
            return False
        return True

    def challenge(self, item):
        """WebAuthn challenge committing to one review of one immutable operation."""
        return bytes.fromhex(digest(["agent-mail-guard/approval/v2", self._request_digest(item), item["nonce"]]))

    def _verified(self, item):
        from webauthn import verify_authentication_response
        from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidBackupFlags, InvalidJSONStructure

        credential_id, public_key = self.passkey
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

    def prepare(self, caller, scope):
        if self.signer is None:
            raise NotConfigured("Approval signing key required")
        principal = digest(caller)

        def create(item, now, issued):
            if item and item["status"] in ("pending", "approved"):
                if not self._issued(item, now):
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
            item["issuance"] = encode(self.signer.sign(self._request_digest(item).encode("ascii")))
            return item

        item = self._update(create)
        code = item["code"]
        return dict(status="pending", request_id=item["id"], user_code=code[:4] + "-" + code[4:],
                    verification_uri=self.origin + "/", expires_at=timestamp(item["expires"]), interval=INTERVAL)

    def review(self, code, session_id):
        # A wrong code must commit its attempt, including on concurrent replicas.
        nonce = secrets.token_urlsafe(32)

        def check(item, now, issued):
            if not item or item["origin"] != self.origin or item["status"] != "pending" or not self._issued(item, now):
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

    def decide(self, session_id, challenge, approved, assertion=None):
        if approved and (not isinstance(assertion, dict) or len(json.dumps(assertion)) > MAX_ASSERTION):
            raise Unavailable()

        def finish(item, now, issued):
            if (not item or item["origin"] != self.origin or item["status"] != "pending" or "nonce" not in item
                    or not isinstance(challenge, str) or digest(session_id) != item.get("session")
                    or not self._issued(item, now)
                    or not hmac.compare_digest(challenge.encode(), encode(self.challenge(item)).encode())):
                raise Unavailable()
            item["status"] = "approved" if approved else "denied"
            del item["session"]
            if approved:
                item["assertion"] = assertion
            return item

        self._update(finish)

    def claim(self, caller, request_id, *, operation="history"):
        if self.passkey is None:
            raise NotConfigured("Pinned approval passkey required")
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
                if self._issued(item, now) and self._verified(item):
                    grant = item["scope"], item["expires"]
                    item["status"] = "consumed"
                else:
                    # Both the original issuance and the owner's consent must verify.
                    item["status"] = "denied"
            elif item["status"] == "pending":
                if not self._issued(item, now):
                    raise Unavailable()
                if now < item.get("next_poll", 0):
                    raise SlowDown()
                item["next_poll"] = now + INTERVAL
            elif item["status"] not in ("expired", "denied", "consumed"):
                raise Unavailable()
            return item

        item = self._update(take)
        return grant if grant is not None else (item["status"], None)
