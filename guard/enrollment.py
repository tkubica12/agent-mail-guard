"""Owner passkey enrollment, pinned by the guard in a store the owner site cannot write.

The site proposes a passkey. The guard pins it only if Google signed an ID token
for the allowlisted owner whose nonce commits to that passkey and to this
guard's issuance key. The first pinned passkey is never replaced.
"""

import hmac
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path
from urllib.request import Request

from .approval import Approvals, NotConfigured, SlowDown, Unavailable, decode, digest, encode, passkey
from .azure import open_request
from .quota import BlobStore, SQLiteStore

ENROLL = "agent-mail-guard/enroll/v1"
GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs"
TTL = 300
MAX_ENROLLMENT = 16384
CHALLENGE = r"[A-Za-z0-9_-]{43}"


def local_site_token(*, create=False):
    """Dedicated local channel, in a directory writable only by the guard."""
    path = Path(os.environ["MAIL_APPROVAL_SITE_TOKEN_FILE"])
    if not path.is_absolute() or path.is_symlink():
        raise NotConfigured("Invalid site token path")
    if create:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write("site-" + secrets.token_urlsafe(32))
    token = path.read_text(encoding="ascii")
    if not re.fullmatch("site-" + CHALLENGE, token):
        raise NotConfigured("Invalid site token")
    return token


def settings():
    """Google client ID and the single allowlisted owner address of this mailbox."""
    client = os.getenv("MAIL_APPROVAL_GOOGLE_CLIENT_ID", "")
    email = os.getenv("MAIL_APPROVAL_OWNER_EMAIL", "").strip().lower()
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", client)
            or not re.fullmatch(r"[^@\s]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,63}", email)):
        raise NotConfigured("Owner enrollment settings required")
    return client, email


def login_nonce(origin, mailbox, challenge):
    return digest(["agent-mail-guard/login/v1", origin, mailbox, challenge])


def nonce(origin, mailbox, issuer, credential_id, public_key, challenge):
    return digest([ENROLL, origin, mailbox, issuer, credential_id, public_key, challenge])


def google_claims(token, *, client, email, expected_nonce, sub=None, max_age=TTL):
    """Claims of a Google ID token for the owner, or None. Key retrieval failures raise."""
    import jwt

    if not isinstance(token, str) or not 0 < len(token) <= 8192:
        return None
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
            or not isinstance(claims["sub"], str) or not claims["sub"].strip() or not isinstance(claims["nonce"], str)
            or not hmac.compare_digest(claims["nonce"].encode(), expected_nonce.encode())
            or (sub is not None and claims["sub"] != sub)
            or type(iat) is not int or type(exp) is not int or iat > now + 60 or iat >= exp
            or now >= exp or iat <= now - max_age):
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
    if credential_id != registration["id"] or credential_id != registration["rawId"]:
        return None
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
        client, email = settings()
        location = os.getenv("MAIL_APPROVAL_TRUST_BLOB_URL" if azure else "MAIL_APPROVAL_TRUST_DB")
        if not location:
            raise NotConfigured("Separate approval trust store required")
        if azure:
            store = BlobStore(location)
            same = store.url == approvals.store.url
        else:
            store = SQLiteStore(location)
            shared = approvals.store.path
            same = (os.path.normcase(os.path.realpath(location)) == os.path.normcase(os.path.realpath(shared))
                    or os.path.exists(location) and os.path.exists(shared) and os.path.samefile(location, shared))
        if same:
            raise NotConfigured("Separate approval trust store required")
        return cls(store, approvals, client, email)

    def _load(self, *, initialize=True):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        record = self.store.read(self.key)
        if record is None:
            if not initialize:
                raise Unavailable()
            new = dict(issuer=encode(Ed25519PrivateKey.generate().private_bytes_raw()), passkey=None)
            record = self.store.update(self.key, lambda current: current or new, {})
        issuer, pinned = (record.get("issuer"), record.get("passkey")) if isinstance(record, dict) else (None, None)
        key = pinned and isinstance(pinned, dict) and passkey(pinned.get("credential_id"), pinned.get("public_key"))
        if (not isinstance(issuer, str) or not re.fullmatch(CHALLENGE, issuer) or "passkey" not in record
                or pinned is not None and (not key or not isinstance(pinned.get("sub"), str)
                                           or not pinned["sub"].strip() or pinned.get("email") != self.email)):
            raise NotConfigured("Invalid approval trust record")
        return record, Ed25519PrivateKey.from_private_bytes(decode(issuer)), key or None

    def signer(self):
        return self._load()[1]

    def anchors(self):
        _, signer, key = self._load()
        return signer.public_key(), key

    def rate_limit(self):
        def charge(current):
            now = int(time.time())
            recent = [t for t in current if now - t < 60]
            if len(recent) >= 20:
                raise SlowDown()
            return [*recent, now]

        self.store.update("enrollment-" + digest(self.approvals.mailbox), charge, [])

    def _claims(self, id_token, expected):
        claims = google_claims(id_token, client=self.client, email=self.email, expected_nonce=expected)
        if not claims:
            raise Unavailable()
        return claims

    def _login(self, challenge, id_token):
        expected = login_nonce(self.approvals.origin, self.approvals.mailbox, challenge)
        sub = self._claims(id_token, expected)["sub"]
        record, signer, _ = self._load()
        public = encode(signer.public_key().public_bytes_raw())

        def begin(current):
            if current.get("issuer") != record["issuer"]:
                raise Unavailable()
            pending = current.get("pending")
            now = int(time.time())
            if current.get("passkey") or (pending and pending["login"] == expected and pending["sub"] == sub
                                          and now < pending["expires"]):
                return current
            return dict(current, pending=dict(challenge=secrets.token_urlsafe(32), sub=sub,
                                              login=expected, expires=now + TTL))

        if not record["passkey"]:
            record = self.store.update(self.key, begin, {})
        if record["passkey"]:
            return self._confirmed(record, public, sub)
        pending = record["pending"]
        return dict(issuer=public, challenge=pending["challenge"], expires=pending["expires"])

    @staticmethod
    def _confirmed(record, public, sub, credential=None):
        pinned = record["passkey"]
        if (pinned["sub"] != sub or credential is not None
                and (pinned["credential_id"], pinned["public_key"]) != credential):
            raise Unavailable()
        return dict(issuer=public, credential_id=pinned["credential_id"], public_key=pinned["public_key"])

    def sync(self, challenge, id_token, registration=None):
        """Return only public anchors over the direct site channel. Never read a decision or issue mail access."""
        if not isinstance(challenge, str) or not re.fullmatch(CHALLENGE, challenge):
            raise Unavailable()
        if registration is None:
            return self._login(challenge, id_token)

        record, signer, _ = self._load(initialize=False)
        public = encode(signer.public_key().public_bytes_raw())
        pending = record.get("pending")
        if not record["passkey"] and (not pending or pending["challenge"] != challenge
                                      or time.time() >= pending["expires"]):
            raise Unavailable()
        clean = registration_json(registration)
        credential = clean and registered(clean, challenge, self.approvals.origin, self.approvals.rp)
        if not credential:
            raise Unavailable()
        expected = nonce(self.approvals.origin, self.approvals.mailbox, public, *credential, challenge)
        claims = self._claims(id_token, expected)
        sub = claims["sub"]

        def pin(current):
            if current.get("issuer") != record["issuer"]:
                raise Unavailable()
            if current.get("passkey"):
                return current
            now = int(time.time())
            if (current.get("pending") != pending or pending["sub"] != sub
                    or now >= min(pending["expires"], claims["exp"], claims["iat"] + TTL)):
                raise Unavailable()
            return dict(issuer=current["issuer"], passkey=dict(credential_id=credential[0],
                        public_key=credential[1], sub=sub, email=self.email, enrolled=now))

        if not record["passkey"]:
            record = self.store.update(self.key, pin, {})
        return self._confirmed(record, public, sub, credential)


def enrollment_response(raw, *, azure):
    """Dedicated owner channel; not part of the mail dispatcher or the agent's tool set."""
    if len(raw) > MAX_ENROLLMENT:
        return 413, {"error": "Request too large."}
    try:
        args = json.loads(raw.decode("utf-8"))
        if (not isinstance(args, dict) or args.keys() - {"challenge", "id_token", "registration"}
                or not {"challenge", "id_token"} <= args.keys()
                or "registration" in args and not isinstance(args["registration"], dict)):
            raise ValueError()
    except (ValueError, RecursionError):
        return 400, {"error": "Invalid enrollment request."}
    try:
        trust = Trust.configured(Approvals.configured(azure=azure), azure=azure)
        trust.rate_limit()
        return 200, trust.sync(**args)
    except SlowDown:
        return 429, {"error": "Enrollment rate limited."}
    except Unavailable:
        return 403, {"error": "Enrollment rejected."}
    except Exception:
        logging.error("Owner enrollment unavailable")
        return 503, {"error": "Enrollment unavailable."}
