"""Synthetic software authenticator and Google issuer: real signatures, no device or account."""

import hashlib
import io
import json
import secrets
import time

import cbor2
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from webauthn.helpers import bytes_to_base64url as encode

from guard.enrollment import GOOGLE_KEYS, login_nonce, nonce


def sha(data):
    return hashlib.sha256(data).digest()


class TestKey:
    __test__ = False

    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.raw_id = secrets.token_bytes(32)
        numbers = self.private.public_key().public_numbers()
        self.cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32), -3: numbers.y.to_bytes(32)})

    def response(self, challenge, *, origin="https://owner.example.org", rp="owner.example.org", uv=True, up=True,
                 enroll=False, kind=None):
        client = json.dumps(dict(type=kind or ("webauthn.create" if enroll else "webauthn.get"), challenge=challenge,
                                 origin=origin, crossOrigin=False)).encode()
        flags = (1 if up else 0) | (4 if uv else 0) | (64 if enroll else 0)
        auth = sha(rp.encode()) + bytes([flags]) + bytes(4)
        response = dict(clientDataJSON=encode(client))
        if enroll:
            auth += bytes(16) + len(self.raw_id).to_bytes(2) + self.raw_id + self.cose
            response.update(attestationObject=encode(cbor2.dumps(dict(fmt="none", attStmt={}, authData=auth))))
        else:
            signature = self.private.sign(auth + sha(client), ec.ECDSA(hashes.SHA256()))
            response.update(authenticatorData=encode(auth), signature=encode(signature))
        return json.dumps(dict(id=encode(self.raw_id), rawId=encode(self.raw_id), type="public-key", response=response))

    def assertion(self, challenge, **kwargs):
        return json.loads(self.response(challenge, **kwargs))


class GoogleIssuer:
    """RS256 ID tokens and the matching key set, served in place of Google's endpoint."""

    client = "sample.apps.googleusercontent.com"
    email = "owner@example.org"

    def __init__(self, private=None):
        self.private = private or rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self):
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        return {"keys": [dict(key, kid="synthetic", alg="RS256", use="sig")]}

    def token(self, value, **changes):
        """An ID token with the given nonce. A change to None removes that claim."""
        now = int(time.time())
        claims = dict(iss="https://accounts.google.com", aud=self.client, azp=self.client, sub="owner-sub",
                      email=self.email, email_verified=True, nonce=value, iat=now, exp=now + 3600)
        claims.update(changes)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.private, algorithm="RS256", headers={"kid": "synthetic"})

    def serve(self, req, timeout):
        assert req.full_url == GOOGLE_KEYS and req.get_method() == "GET"
        return io.BytesIO(json.dumps(self.jwks()).encode())


def login(*, origin="https://owner.example.org", mailbox="sample", **claims):
    challenge = encode(secrets.token_bytes(32))
    return dict(challenge=challenge, id_token=GOOGLE.token(login_nonce(origin, mailbox, challenge), **claims))


def enrollment(key, issuer, challenge, *, origin="https://owner.example.org", mailbox="sample", google=None,
               ceremony=None, **claims):
    """What the site sends directly to the guard to confirm a registration."""
    credential_id, public_key = encode(key.raw_id), encode(key.cose)
    token = (google or GOOGLE).token(nonce(origin, mailbox, issuer, credential_id, public_key, challenge), **claims)
    registration = json.loads(key.response(challenge, enroll=True, **(ceremony or {})))
    return dict(challenge=challenge, registration=registration, id_token=token)


OWNER = TestKey()
GOOGLE = GoogleIssuer()
