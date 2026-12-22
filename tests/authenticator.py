"""Synthetic software authenticator: real ECDSA P-256 signatures, no device or account."""

import hashlib
import json
import secrets

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from webauthn.helpers import bytes_to_base64url as encode


def sha(data):
    return hashlib.sha256(data).digest()


class TestKey:
    __test__ = False

    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.raw_id = secrets.token_bytes(32)
        numbers = self.private.public_key().public_numbers()
        self.cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32), -3: numbers.y.to_bytes(32)})

    def guard_settings(self):
        return dict(MAIL_APPROVAL_CREDENTIAL_ID=encode(self.raw_id), MAIL_APPROVAL_PUBLIC_KEY=encode(self.cose))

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


OWNER = TestKey()
ISSUER = Ed25519PrivateKey.generate()
