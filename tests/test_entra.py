"""Unit tests for Entra ID v2 app-only JWT auth, UAMI token cache, and unified azure/local server."""

import io
import json
import os
import secrets
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import local_server
from guard import azure
from guard.approval import local_secret
from guard.entra import AuthError, EntraAuthenticator
from guard.http import ROUTES
from guard.imap import ImapBackend
from guard.model import Message, SearchPage, SyncPage
from guard.service import Guard

TENANT_ID = "00000000-0000-0000-0000-000000000001"
AUDIENCE_GUID = "00000000-0000-0000-0000-000000000005"
CALLER_OID = "00000000-0000-0000-0000-000000000011"
SECOND_CALLER_OID = "00000000-0000-0000-0000-000000000012"
SITE_OID = "00000000-0000-0000-0000-000000000013"
UAMI_CLIENT_ID = "00000000-0000-0000-0000-000000000021"


class FakeSigningKey:
    def __init__(self, key, key_type="RSA"):
        self.key = key
        self.key_type = key_type


class FakeEntraIssuer:
    def __init__(self, tenant_id=TENANT_ID, audience=AUDIENCE_GUID):
        self.tenant_id = tenant_id
        self.audience = audience
        self.kid = "test-kid-1"
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()

    def get_signing_key(self, kid: str):
        if kid != self.kid:
            raise jwt.PyJWKClientError("Unknown kid")
        return FakeSigningKey(self.public_key, "RSA")

    def token(self, *, oid=CALLER_OID, roles=("MailGuard.Read",), headers=None, **overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": f"https://login.microsoftonline.com/{self.tenant_id}/v2.0",
            "aud": self.audience,
            "sub": oid,
            "tid": self.tenant_id,
            "oid": oid,
            "ver": "2.0",
            "idtyp": "app",
            "iat": now,
            "exp": now + 300,
        }
        if roles is not None:
            claims["roles"] = list(roles)
        for key, value in overrides.items():
            if value is None:
                claims.pop(key, None)
            else:
                claims[key] = value
        jwt_headers = {"kid": self.kid, "alg": "RS256"}
        if headers:
            jwt_headers.update(headers)
        return jwt.encode(claims, self.private_key, algorithm="RS256", headers=jwt_headers)


class _DummyProvider:
    def sync(self, state, wanted):
        return SyncPage([self.get("abc")], dict(provider="fake"), False)

    def search(self, query, wanted, page_token):
        return SearchPage([self.get("abc")], None)

    def get(self, key, *, with_attachments=False):
        return Message(key, "Receipt", text="Order 1034")


def _wsgi_call(app, *, method="POST", path="/api/policy", body=b"{}", auth=None,
               content_type="application/json", remote_addr="127.0.0.1", extra=None):
    env = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "REMOTE_ADDR": remote_addr,
        "wsgi.input": io.BytesIO(body),
    }
    if content_type is not None:
        env["CONTENT_TYPE"] = content_type
    if body is not None:
        env["CONTENT_LENGTH"] = str(len(body))
    if auth is not None:
        env["HTTP_AUTHORIZATION"] = auth
    if extra:
        env.update(extra)
    captured = {}

    def start_response(status, headers):
        captured["status"] = int(status[:3])
        captured["headers"] = dict(headers)

    payload = b"".join(app(env, start_response))
    return captured["status"], captured["headers"], json.loads(payload.decode("utf-8"))


class EntraAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = FakeEntraIssuer()

    def setUp(self):
        self.auth = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=f"api://{AUDIENCE_GUID}",
            caller_object_ids=[CALLER_OID, SECOND_CALLER_OID],
            site_object_id=SITE_OID,
            jwks_client=self.issuer,
        )

    def test_valid_caller_and_enrollment_tokens_and_strict_disjointness(self):
        caller_tok = self.issuer.token(oid=CALLER_OID, roles=["MailGuard.Read"])
        caller_no_idtyp = self.issuer.token(oid=SECOND_CALLER_OID.upper(), roles=["MailGuard.Read"], idtyp=None)
        enroll_tok = self.issuer.token(oid=SITE_OID, roles=["MailGuard.OwnerEnrollment"])

        self.assertEqual(self.auth.authenticate("Bearer " + caller_tok), CALLER_OID)
        self.assertEqual(self.auth.authenticate("Bearer " + caller_no_idtyp), SECOND_CALLER_OID)
        self.assertEqual(self.auth.authenticate("Bearer " + enroll_tok, enrollment=True), SITE_OID)

        # Mail caller cannot call owner_enrollment, even if it also had the enrollment role.
        caller_with_both = self.issuer.token(oid=CALLER_OID, roles=["MailGuard.Read", "MailGuard.OwnerEnrollment"])
        with self.assertRaises(AuthError) as ctx:
            self.auth.authenticate("Bearer " + caller_with_both, enrollment=True)
        self.assertEqual(ctx.exception.status_code, 403)

        # Enrollment site identity cannot call mail routes, even if it also had MailGuard.Read.
        site_with_both = self.issuer.token(oid=SITE_OID, roles=["MailGuard.Read", "MailGuard.OwnerEnrollment"])
        with self.assertRaises(AuthError) as ctx:
            self.auth.authenticate("Bearer " + site_with_both, enrollment=False)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_audience_normalization_in_config_and_token(self):
        for cfg_aud in (AUDIENCE_GUID, AUDIENCE_GUID.upper(), f"api://{AUDIENCE_GUID}", f"api://{AUDIENCE_GUID.upper()}"):
            auth = EntraAuthenticator(
                tenant_id=TENANT_ID,
                audience=cfg_aud,
                caller_object_ids=[CALLER_OID],
                jwks_client=self.issuer,
            )
            self.assertEqual(auth.audience, AUDIENCE_GUID)
            for tok_aud in (AUDIENCE_GUID, AUDIENCE_GUID.upper(), f"api://{AUDIENCE_GUID}"):
                tok = self.issuer.token(aud=tok_aud)
                self.assertEqual(auth.authenticate("Bearer " + tok), CALLER_OID)

        for bad_aud in ("", "not-a-guid", "https://example.org", f"api://{AUDIENCE_GUID}/extra"):
            with self.assertRaises(ValueError):
                EntraAuthenticator(
                    tenant_id=TENANT_ID,
                    audience=bad_aud,
                    caller_object_ids=[CALLER_OID],
                    jwks_client=self.issuer,
                )

    def test_rejects_invalid_headers_claims_and_delegated_tokens(self):
        for header in (None, "", "Basic abc", "Bearer ", "Bearer a b"):
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate(header)
            self.assertEqual(ctx.exception.status_code, 401)

        bad_401 = [
            self.issuer.token(aud="00000000-0000-0000-0000-000000000099"),
            self.issuer.token(aud=[AUDIENCE_GUID]),
            self.issuer.token(tid="00000000-0000-0000-0000-000000000099"),
            self.issuer.token(iss=f"https://sts.windows.net/{TENANT_ID}/"),
            self.issuer.token(ver="1.0"),
            self.issuer.token(exp=int(time.time()) - 10),
            self.issuer.token(headers={"kid": "unknown-kid"}),
            jwt.encode({"oid": CALLER_OID}, "x" * 32, algorithm="HS256", headers={"kid": self.issuer.kid}),
        ]
        for tok in bad_401:
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate("Bearer " + tok)
            self.assertEqual(ctx.exception.status_code, 401)

        bad_403 = [
            self.issuer.token(scp="Mail.Read"),
            self.issuer.token(idtyp="user"),
            self.issuer.token(roles=["Wrong.Role"]),
            self.issuer.token(roles=None),
            self.issuer.token(oid="00000000-0000-0000-0000-000000000099"),
        ]
        for tok in bad_403:
            with self.assertRaises(AuthError) as ctx:
                self.auth.authenticate("Bearer " + tok)
            self.assertEqual(ctx.exception.status_code, 403)

    def test_optional_caller_role_and_startup_validation(self):
        # Empty caller_role allows OID-only mail auth while still enforcing enrollment role & disjointness.
        auth = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=AUDIENCE_GUID,
            caller_object_ids=[CALLER_OID],
            caller_role="",
            site_object_id=SITE_OID,
            jwks_client=self.issuer,
        )
        self.assertIsNone(auth.caller_role)
        self.assertEqual(auth.authenticate("Bearer " + self.issuer.token(roles=None)), CALLER_OID)
        with self.assertRaises(AuthError) as ctx:
            auth.authenticate("Bearer " + self.issuer.token(oid=SITE_OID, roles=None), enrollment=True)
        self.assertEqual(ctx.exception.status_code, 403)

        # Overlapping site and caller OIDs fail at startup.
        with self.assertRaises(ValueError):
            EntraAuthenticator(
                tenant_id=TENANT_ID,
                audience=AUDIENCE_GUID,
                caller_object_ids=[CALLER_OID],
                site_object_id=CALLER_OID,
                jwks_client=self.issuer,
            )

        # Identical caller and enrollment role fail at startup.
        with self.assertRaises(ValueError):
            EntraAuthenticator(
                tenant_id=TENANT_ID,
                audience=AUDIENCE_GUID,
                caller_object_ids=[CALLER_OID],
                caller_role="Shared.Role",
                enrollment_role="Shared.Role",
                jwks_client=self.issuer,
            )

        # Enrollment disabled when site_object_id is omitted.
        no_site = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=AUDIENCE_GUID,
            caller_object_ids=[CALLER_OID],
            jwks_client=self.issuer,
        )
        with self.assertRaises(AuthError) as ctx:
            no_site.authenticate("Bearer " + self.issuer.token(oid=SITE_OID, roles=["MailGuard.OwnerEnrollment"]), enrollment=True)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_from_env_configuration(self):
        env = {
            "ENTRA_TENANT_ID": TENANT_ID,
            "ENTRA_AUDIENCE": f"api://{AUDIENCE_GUID}",
            "ALLOWED_CALLER_OBJECT_IDS": f"{CALLER_OID}, {SECOND_CALLER_OID}",
            "MAIL_APPROVAL_SITE_OBJECT_ID": SITE_OID,
        }
        with patch.dict(os.environ, env, clear=True):
            auth = EntraAuthenticator.from_env(jwks_client=self.issuer)
            self.assertEqual(auth.caller_role, "MailGuard.Read")
            self.assertEqual(auth.enrollment_role, "MailGuard.OwnerEnrollment")
            self.assertEqual(auth.authenticate("Bearer " + self.issuer.token()), CALLER_OID)
            self.assertEqual(
                auth.authenticate("Bearer " + self.issuer.token(oid=SITE_OID, roles=["MailGuard.OwnerEnrollment"]), enrollment=True),
                SITE_OID,
            )


class UnifiedServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = FakeEntraIssuer()

    def test_resolve_mode_defaults_and_validation(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(local_server.resolve_mode(), "local")
        with patch.dict(os.environ, {"WEBSITE_HOSTNAME": "guard.azurewebsites.net"}, clear=True):
            self.assertEqual(local_server.resolve_mode(), "azure")
        with patch.dict(os.environ, {"MAIL_GUARD_MODE": "azure"}, clear=True):
            self.assertEqual(local_server.resolve_mode(), "azure")
        with patch.dict(os.environ, {"MAIL_GUARD_MODE": "local", "WEBSITE_HOSTNAME": "guard.azurewebsites.net"}, clear=True):
            self.assertEqual(local_server.resolve_mode(), "local")
        with patch.dict(os.environ, {"MAIL_GUARD_MODE": "invalid"}, clear=True):
            self.assertRaises(ValueError, local_server.resolve_mode)

    def test_healthz_requires_no_auth_and_no_io_in_both_modes(self):
        token = secrets.token_urlsafe(32)
        auth = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=AUDIENCE_GUID,
            caller_object_ids=[CALLER_OID],
            jwks_client=self.issuer,
        )
        with patch("guard.http.configured", side_effect=AssertionError("No provider I/O on /healthz")):
            for app in (local_server.application(token.encode()), local_server.azure_application(auth)):
                status, headers, body = _wsgi_call(app, method="GET", path="/healthz", body=b"", content_type=None)
                self.assertEqual(status, 200)
                self.assertEqual(body, {"status": "ok"})
                self.assertEqual(headers["Cache-Control"], "no-store")
                status, _, _ = _wsgi_call(app, method="POST", path="/healthz", body=b"{}")
                self.assertEqual(status, 405)

    def test_azure_application_enforces_entra_jwt_and_ignores_easy_auth_headers(self):
        auth = EntraAuthenticator(
            tenant_id=TENANT_ID,
            audience=AUDIENCE_GUID,
            caller_object_ids=[CALLER_OID],
            site_object_id=SITE_OID,
            jwks_client=self.issuer,
        )
        app = local_server.azure_application(auth)
        correlation = secrets.token_hex(16)
        with patch("guard.http.configured", return_value=Guard(_DummyProvider())), \
                self.assertLogs("guard.approval", level="WARNING") as logs:
            # Easy Auth headers alone do NOT authenticate.
            status, _, _ = _wsgi_call(
                app, path="/api/policy",
                extra={"HTTP_X_MS_CLIENT_PRINCIPAL_ID": CALLER_OID, "HTTP_X_MS_CLIENT_PRINCIPAL_IDP": "aad"},
            )
            self.assertEqual(status, 401)

            caller_tok = "Bearer " + self.issuer.token(oid=CALLER_OID, roles=["MailGuard.Read"])
            site_tok = "Bearer " + self.issuer.token(oid=SITE_OID, roles=["MailGuard.OwnerEnrollment"])

            status, headers, body = _wsgi_call(app, path="/api/policy", auth=caller_tok)
            self.assertEqual(status, 200)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(body["access"], "read")

            status, _, body = _wsgi_call(app, path="/api/search", auth=caller_tok)
            self.assertEqual(status, 200)
            self.assertEqual(body["count"], 1)

            # Site identity rejected on all mail routes.
            for route in ROUTES:
                status, _, _ = _wsgi_call(app, path="/api/" + route, auth=site_tok)
                self.assertEqual(status, 403)

            # Mail caller rejected on owner_enrollment (without logging enrollment event).
            status, _, _ = _wsgi_call(app, path="/api/owner_enrollment", auth=caller_tok,
                                      extra={"HTTP_X_APPROVAL_DIAGNOSTIC_ID": correlation})
            self.assertEqual(status, 403)

            # Authorized site identity reaches owner_enrollment (invalid body -> 400 + logged).
            status, _, _ = _wsgi_call(app, path="/api/owner_enrollment", auth=site_tok, remote_addr="10.0.0.5",
                                      extra={"HTTP_X_APPROVAL_DIAGNOSTIC_ID": correlation})
            self.assertEqual(status, 400)

        only_record, = logs.records
        event = json.loads(only_record.getMessage())
        self.assertEqual((event["diagnostic_id"], event["http_status"]), (correlation, 400))

    def test_local_env_tokens_without_secret_volumes(self):
        tok = secrets.token_urlsafe(32)
        site_tok = secrets.token_urlsafe(32)
        api_tok = secrets.token_urlsafe(32)
        with patch.dict(os.environ, {
            "MAIL_TOKEN": tok,
            "MAIL_APPROVAL_SITE_TOKEN": site_tok,
            "MAIL_APPROVAL_API_TOKEN": api_tok,
        }, clear=True):
            app = local_server.create_app()
            status, _, body = _wsgi_call(app, path="/api/policy", auth="Bearer " + tok)
            self.assertEqual(status, 200)
            self.assertEqual(body["access"], "read")
            self.assertEqual(local_secret("MAIL_APPROVAL_API_TOKEN", "MAIL_APPROVAL_API_TOKEN_FILE"), api_tok)
            status, _, _ = _wsgi_call(app, path="/api/owner_enrollment", auth="Bearer " + site_tok,
                                      remote_addr="127.0.0.1")
            self.assertEqual(status, 400)

        # Duplicate tokens or mixed env+file sources fail closed.
        with patch.dict(os.environ, {"MAIL_TOKEN": tok, "MAIL_TOKEN_FILE": "/tmp/x"}, clear=True):
            self.assertRaises(ValueError, local_server.create_app)
        with patch.dict(os.environ, {"MAIL_TOKEN": tok, "MAIL_APPROVAL_SITE_TOKEN": tok}, clear=True):
            self.assertRaises(ValueError, local_server.create_app)
        with patch.dict(os.environ, {"MAIL_APPROVAL_API_TOKEN": api_tok, "MAIL_APPROVAL_API_TOKEN_FILE": "/tmp/x"}, clear=True):
            self.assertRaises(ValueError, local_secret, "MAIL_APPROVAL_API_TOKEN", "MAIL_APPROVAL_API_TOKEN_FILE")


class ManagedIdentityAndImapSecretsTests(unittest.TestCase):
    def test_uami_client_id_and_thread_safe_cache(self):
        class _Resp(io.BytesIO):
            status = 200

        calls = []
        lock = threading.Lock()

        def fake_open(req, timeout=30):
            with lock:
                calls.append(req.full_url)
            return _Resp(json.dumps({"access_token": f"tok-{len(calls)}", "expires_on": 4102444800}).encode())

        env = {
            "IDENTITY_ENDPOINT": "http://127.0.0.1/msi/token",
            "IDENTITY_HEADER": "secret-header",
            "AZURE_CLIENT_ID": UAMI_CLIENT_ID.upper(),
        }
        azure.clear_token_cache()
        self.addCleanup(azure.clear_token_cache)
        with patch.dict(os.environ, env, clear=True), patch.object(azure, "open_request", side_effect=fake_open):
            tok1 = azure.managed_identity_token("https://vault.azure.net")
            self.assertIn(f"client_id={UAMI_CLIENT_ID}", calls[-1])
            # Cached across concurrent calls for same (resource, client_id).
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: azure.managed_identity_token("https://vault.azure.net"), range(16)))
            self.assertTrue(all(r == tok1 for r in results))
            self.assertEqual(len(calls), 1)

            # Different client_id uses a distinct cache entry.
            other_id = "00000000-0000-0000-0000-000000000022"
            tok2 = azure.managed_identity_token("https://vault.azure.net", client_id=other_id)
            self.assertNotEqual(tok1, tok2)
            self.assertIn(f"client_id={other_id}", calls[-1])
            self.assertEqual(len(calls), 2)

            # Invalid AZURE_CLIENT_ID fails closed.
            os.environ["AZURE_CLIENT_ID"] = "not-a-guid"
            self.assertRaises(ValueError, azure.managed_identity_token, "https://vault.azure.net")

    def test_imap_vault_url_and_file_credentials(self):
        env = {
            "IMAP_HOST": "imap.seznam.cz",
            "IMAP_VAULT_URL": "https://example.vault.azure.net/",
            "IMAP_USER_SECRET_NAME": "custom-user",
            "IMAP_PASSWORD_SECRET_NAME": "custom-pass",
        }
        with patch.dict(os.environ, env, clear=True), patch("guard.imap.ReadOnlyIMAP") as client, \
                patch("guard.imap.key_vault_secret", side_effect=["alice@example.org", "pw"]) as lookup:
            conn = client.return_value.__enter__.return_value
            conn.capability.return_value = "OK", [b"IMAP4rev1"]
            with ImapBackend()._connect():
                pass
            self.assertEqual(lookup.call_args_list[0].args, ("https://example.vault.azure.net/", "custom-user"))
            self.assertEqual(lookup.call_args_list[1].args, ("https://example.vault.azure.net/", "custom-pass"))

        # Conflicting IMAP_VAULT_URL and KEY_VAULT_URI fails closed.
        with patch.dict(os.environ, {
            "IMAP_HOST": "imap.seznam.cz",
            "IMAP_VAULT_URL": "https://one.vault.azure.net",
            "KEY_VAULT_URI": "https://two.vault.azure.net",
        }, clear=True):
            with self.assertRaises(ValueError):
                with ImapBackend()._connect():
                    pass

        # IMAP_USER_FILE / IMAP_PASSWORD_FILE work directly without needing pre-loading.
        with tempfile.TemporaryDirectory() as tmp:
            u = Path(tmp) / "user"
            p = Path(tmp) / "pass"
            u.write_text("bob@example.org\n", encoding="utf-8")
            p.write_text("app-secret\r\n", encoding="utf-8")
            with patch.dict(os.environ, {
                "IMAP_HOST": "imap.seznam.cz",
                "IMAP_USER_FILE": str(u),
                "IMAP_PASSWORD_FILE": str(p),
            }, clear=True), patch("guard.imap.ReadOnlyIMAP") as client:
                conn = client.return_value.__enter__.return_value
                conn.capability.return_value = "OK", [b"IMAP4rev1"]
                with ImapBackend()._connect():
                    pass
                conn.login.assert_called_once_with('"bob@example.org"', "app-secret")


if __name__ == "__main__":
    unittest.main()
