"""Owner passkey enrollment, pinned by the guard in a store the owner site cannot write.

The site proposes a passkey. The guard pins it only if Google signed an ID token
for the allowlisted owner whose nonce commits to that passkey and to this
guard's issuance key. The first pinned passkey is never replaced.
"""

import hmac
import json
import os
import re
import time
from urllib.request import Request

from .approval import NotConfigured, decode, digest, encode, passkey
from .azure import open_request
from .quota import BlobStore, SQLiteStore

ENROLL = "agent-mail-guard/enroll/v1"
GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs"
PROPOSAL_TTL = 86400
MAX_PROPOSAL = 16384
CHALLENGE = r"[A-Za-z0-9_-]{43}"
# The guard's trust store and the decision store it must never share, per deployment mode.
STORES = (("MAIL_APPROVAL_TRUST_BLOB_URL", "MAIL_APPROVAL_BLOB_URL", lambda v: v.rstrip("/")),
          ("MAIL_APPROVAL_TRUST_DB", "MAIL_APPROVAL_DB", lambda v: os.path.normcase(os.path.abspath(v))))


def settings(*, guard=False):
    """Google client ID and the single allowlisted owner address of this mailbox."""
    client = os.getenv("MAIL_APPROVAL_GOOGLE_CLIENT_ID", "")
    email = os.getenv("MAIL_APPROVAL_OWNER_EMAIL", "").strip().lower()
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", client)
            or not re.fullmatch(r"[^@\s]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,63}", email)):
        raise NotConfigured("Owner enrollment settings required")
    if guard:
        stores = [(os.getenv(trust, ""), os.getenv(shared, ""), same) for trust, shared, same in STORES]
        if not any(trust for trust, _, _ in stores) or any(
                trust and shared and same(trust) == same(shared) for trust, shared, same in stores):
            raise NotConfigured("Separate approval trust store required")
    return client, email


def nonce(origin, mailbox, issuer, credential_id, public_key, challenge):
    return digest([ENROLL, origin, mailbox, issuer, credential_id, public_key, challenge])


def google_claims(token, *, client, email, expected_nonce, sub=None, max_age=None):
    """Claims of a Google ID token for the owner, or None. Key retrieval failures raise."""
    import jwt

    try:
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.InvalidTokenError:
        return None
    with open_request(Request(GOOGLE_KEYS), timeout=10) as response:
        keys = jwt.PyJWKSet.from_dict(json.load(response))
    key = next((k for k in keys.keys if k.key_id == kid), None)
    if key is None:
        return None
    try:
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=client, issuer=GOOGLE_ISSUERS,
                            options={"strict_aud": True, "verify_exp": False, "verify_iat": False,
                                     "require": ["exp", "iat", "sub", "nonce", "iss", "aud"]})
    except jwt.InvalidTokenError:
        return None
    now, iat, exp = time.time(), claims["iat"], claims["exp"]
    if (claims.get("azp", client) != client or claims.get("email_verified") is not True
            or not isinstance(claims.get("email"), str) or claims["email"].lower() != email
            or not isinstance(claims["sub"], str) or not isinstance(claims["nonce"], str)
            or not hmac.compare_digest(claims["nonce"].encode(), expected_nonce.encode())
            or (sub is not None and claims["sub"] != sub)
            or type(iat) is not int or type(exp) is not int or iat > now + 60
            or (now >= exp + 60 if max_age is None else iat < now - max_age)):
        return None
    return claims


def registration_json(value):
    """Only the registration fields that are verified, all strings, or None."""
    try:
        response = value["response"]
        result = dict(id=value["id"], rawId=value["rawId"], type=value["type"],
                      response=dict(clientDataJSON=response["clientDataJSON"],
                                    attestationObject=response["attestationObject"]))
    except (KeyError, TypeError):
        return None
    fields = [result["id"], result["rawId"], result["type"], *result["response"].values()]
    return result if all(isinstance(v, str) and len(v) <= 4096 for v in fields) else None


def registered(registration, challenge, origin, rp):
    """Credential ID and COSE key of a user-verified registration for this site, or None."""
    try:
        from webauthn import verify_registration_response
        from webauthn.helpers.exceptions import WebAuthnException
    except ImportError:
        raise NotConfigured("WebAuthn library unavailable") from None
    try:
        # Checks type, challenge, origin, RP ID hash, UP, UV and the key format.
        result = verify_registration_response(credential=registration, expected_challenge=decode(challenge),
                                              expected_origin=origin, expected_rp_id=rp,
                                              require_user_verification=True)
    except WebAuthnException:
        return None
    credential_id, public_key = encode(result.credential_id), encode(result.credential_public_key)
    return (credential_id, public_key) if passkey(credential_id, public_key) else None


class Trust:
    """Issuance key and pinned passkey. Only the guard has access to this store."""

    def __init__(self, store, approvals, client, email):
        self.store = store
        self.approvals = approvals
        self.client = client
        self.email = email
        self.key = "trust-" + digest([approvals.mailbox, approvals.origin, email])

    @classmethod
    def configured(cls, approvals, *, azure):
        client, email = settings(guard=True)
        location = os.getenv(STORES[0][0] if azure else STORES[1][0], "")
        if not location:
            raise NotConfigured("Separate approval trust store required")
        return cls(BlobStore(location) if azure else SQLiteStore(location), approvals, client, email)

    def _load(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        record = self.store.read(self.key)
        if record is None:
            new = dict(issuer=encode(Ed25519PrivateKey.generate().private_bytes_raw()), passkey=None)
            record = self.store.update(self.key, lambda current: current or new, {})
        issuer, pinned = (record.get("issuer"), record.get("passkey")) if isinstance(record, dict) else (None, None)
        key = pinned and isinstance(pinned, dict) and passkey(pinned.get("credential_id"), pinned.get("public_key"))
        if not isinstance(issuer, str) or not re.fullmatch(CHALLENGE, issuer) or (pinned is not None and not key):
            raise NotConfigured("Invalid approval trust record")
        return record, Ed25519PrivateKey.from_private_bytes(decode(issuer)), key or None

    def _publish(self, record, signer):
        """Advisory copy for the owner site. Writers of the shared store gain nothing by changing it."""
        public = encode(signer.public_key().public_bytes_raw())
        pinned = record["passkey"] and {k: record["passkey"][k] for k in ("credential_id", "public_key", "sub")}
        current = self.approvals.store.read(self.approvals.owner_key)
        if (isinstance(current, dict) and current.get("issuer") == public and current.get("passkey") == pinned
                and not (pinned and current.get("proposal"))):
            return

        def change(state):
            state = state if isinstance(state, dict) else {}
            keep = state.get("issuer") == public and not pinned
            return dict(issuer=public, passkey=pinned, proposal=state.get("proposal") if keep else None)

        self.approvals.store.update(self.approvals.owner_key, change, {})

    def signer(self):
        record, signer, _ = self._load()
        self._publish(record, signer)
        return signer

    def anchors(self):
        """Issuer public key and the pinned passkey, adopting a verified enrollment if none is pinned."""
        record, signer, key = self._load()
        return signer.public_key(), key if key else self._adopt(record, signer)

    def _adopt(self, record, signer):
        state = self.approvals.store.read(self.approvals.owner_key)
        proposal = state.get("proposal") if isinstance(state, dict) else None
        if not isinstance(proposal, dict) or "id_token" not in proposal:
            return None  # none yet, or the owner is still confirming it with Google
        enrolled = self._verify(proposal, encode(signer.public_key().public_bytes_raw()))
        if enrolled is None:
            def discard(state):
                state = state if isinstance(state, dict) else {}
                return dict(state, proposal=None) if state.get("proposal") == proposal else state

            self.approvals.store.update(self.approvals.owner_key, discard, {})
            return None

        def pin(current):
            if current.get("issuer") != record["issuer"]:
                raise NotConfigured("Approval trust changed")
            return current if current.get("passkey") else dict(current, passkey=enrolled)

        record = self.store.update(self.key, pin, {})
        self._publish(record, signer)
        pinned = record["passkey"]
        return passkey(pinned["credential_id"], pinned["public_key"])

    def _verify(self, proposal, issuer):
        approvals = self.approvals
        registration, challenge, token = (registration_json(proposal.get("registration")),
                                          proposal.get("challenge"), proposal.get("id_token"))
        if (len(json.dumps(proposal)) > MAX_PROPOSAL or registration is None or not isinstance(token, str)
                or not isinstance(challenge, str) or not re.fullmatch(CHALLENGE, challenge)):
            return None
        credential = registered(registration, challenge, approvals.origin, approvals.rp)
        if credential is None:
            return None
        expected = nonce(approvals.origin, approvals.mailbox, issuer, *credential, challenge)
        claims = google_claims(token, client=self.client, email=self.email, expected_nonce=expected,
                               max_age=PROPOSAL_TTL)
        if claims is None:
            return None
        return dict(credential_id=credential[0], public_key=credential[1], sub=claims["sub"], email=self.email,
                    enrolled=int(time.time()))
