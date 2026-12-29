"""In-app Microsoft Entra ID v2.0 app-only JWT authentication for Azure container deployments."""

import os
import re

import jwt

GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
AUDIENCE_RE = re.compile(r"^(?:api://)?([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$")
ROLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
DEFAULT_CALLER_ROLE = "MailGuard.Read"
DEFAULT_ENROLLMENT_ROLE = "MailGuard.OwnerEnrollment"


class AuthError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _extract_bearer(auth_header: str | None) -> str:
    if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
        raise AuthError(401, "Authentication required.")
    token = auth_header[7:]
    if not token or len(token) > 16384 or any(c.isspace() for c in token):
        raise AuthError(401, "Authentication required.")
    return token


def _normalize_audience(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid ENTRA_AUDIENCE")
    match = AUDIENCE_RE.fullmatch(value.strip())
    if not match:
        raise ValueError("Invalid ENTRA_AUDIENCE; expected '<guid>' or 'api://<guid>'")
    return match.group(1).lower()


def _validate_oid_set(values, name: str) -> frozenset[str]:
    result = frozenset(v.strip().lower() for v in values if isinstance(v, str) and v.strip())
    if not result:
        raise ValueError(f"{name} must contain at least one object ID")
    for oid in result:
        if not GUID_RE.fullmatch(oid):
            raise ValueError(f"Invalid object ID in {name}")
    return result


def _validate_role(role: str, name: str) -> str:
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise ValueError(f"Invalid role name for {name}")
    return role


class EntraAuthenticator:
    """Validates Microsoft Entra ID v2.0 app-only RS256 JWTs with strict caller/enrollment separation."""

    def __init__(
        self,
        *,
        tenant_id: str,
        audience: str,
        caller_object_ids,
        caller_role: str | None = DEFAULT_CALLER_ROLE,
        site_object_id: str | None = None,
        enrollment_role: str = DEFAULT_ENROLLMENT_ROLE,
        jwks_client=None,
    ):
        if not isinstance(tenant_id, str) or not GUID_RE.fullmatch(tenant_id.strip()):
            raise ValueError("Invalid ENTRA_TENANT_ID")
        self.tenant_id = tenant_id.strip().lower()
        self.audience = _normalize_audience(audience)
        self.issuer = f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

        self.caller_object_ids = _validate_oid_set(caller_object_ids, "ALLOWED_CALLER_OBJECT_IDS")

        if caller_role is None or (isinstance(caller_role, str) and not caller_role.strip()):
            self.caller_role = None
        else:
            self.caller_role = _validate_role(caller_role.strip() if isinstance(caller_role, str) else caller_role,
                                              "ENTRA_CALLER_ROLE")

        if site_object_id is None or (isinstance(site_object_id, str) and not site_object_id.strip()):
            self.site_object_id = None
        else:
            if not isinstance(site_object_id, str) or not GUID_RE.fullmatch(site_object_id.strip()):
                raise ValueError("Invalid MAIL_APPROVAL_SITE_OBJECT_ID")
            self.site_object_id = site_object_id.strip().lower()

        self.enrollment_role = _validate_role(enrollment_role.strip() if isinstance(enrollment_role, str) else enrollment_role,
                                              "ENTRA_ENROLLMENT_ROLE")

        if self.site_object_id and self.site_object_id in self.caller_object_ids:
            raise ValueError("MAIL_APPROVAL_SITE_OBJECT_ID must be disjoint from ALLOWED_CALLER_OBJECT_IDS")
        if self.caller_role is not None and self.enrollment_role == self.caller_role:
            raise ValueError("ENTRA_ENROLLMENT_ROLE must be distinct from ENTRA_CALLER_ROLE")

        self._jwks_client = jwks_client or jwt.PyJWKClient(
            f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys",
            timeout=3,
            lifespan=300,
            cache_keys=False,
            cooldown_duration=5,
        )

    @classmethod
    def from_env(cls, *, jwks_client=None) -> "EntraAuthenticator":
        tenant_id = os.environ["ENTRA_TENANT_ID"]
        audience = os.environ["ENTRA_AUDIENCE"]
        raw_callers = os.environ["ALLOWED_CALLER_OBJECT_IDS"].split(",")
        caller_role = (
            os.environ["ENTRA_CALLER_ROLE"].strip() or None
            if "ENTRA_CALLER_ROLE" in os.environ
            else DEFAULT_CALLER_ROLE
        )
        site_object_id = os.getenv("MAIL_APPROVAL_SITE_OBJECT_ID", "").strip() or None
        enrollment_role = (
            os.environ["ENTRA_ENROLLMENT_ROLE"]
            if "ENTRA_ENROLLMENT_ROLE" in os.environ
            else DEFAULT_ENROLLMENT_ROLE
        )
        return cls(
            tenant_id=tenant_id,
            audience=audience,
            caller_object_ids=raw_callers,
            caller_role=caller_role,
            site_object_id=site_object_id,
            enrollment_role=enrollment_role,
            jwks_client=jwks_client,
        )

    def authenticate(self, auth_header: str | None, *, enrollment: bool = False) -> str:
        if enrollment and self.site_object_id is None:
            raise AuthError(403, "Caller not allowed.")
        token = _extract_bearer(auth_header)

        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str) or not header["kid"]:
                raise AuthError(401, "Authentication required.")
            signing_key = self._jwks_client.get_signing_key(header["kid"])
            if signing_key.key_type != "RSA":
                raise AuthError(401, "Authentication required.")
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                options={
                    "verify_aud": False,
                    "require": ["iat", "exp", "iss", "aud", "sub", "tid", "oid", "ver"],
                },
            )
        except AuthError:
            raise
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, OSError):
            raise AuthError(401, "Authentication required.") from None

        raw_aud = claims.get("aud")
        if not isinstance(raw_aud, str):
            raise AuthError(401, "Authentication required.")
        aud_match = AUDIENCE_RE.fullmatch(raw_aud)
        if not aud_match or aud_match.group(1).lower() != self.audience:
            raise AuthError(401, "Authentication required.")

        if claims.get("ver") != "2.0":
            raise AuthError(401, "Authentication required.")
        if not isinstance(claims.get("tid"), str) or claims["tid"].lower() != self.tenant_id:
            raise AuthError(401, "Authentication required.")
        if "scp" in claims or claims.get("idtyp", "app") != "app":
            raise AuthError(403, "Caller not allowed.")

        oid = claims.get("oid")
        if not isinstance(oid, str) or not GUID_RE.fullmatch(oid):
            raise AuthError(403, "Caller not allowed.")
        oid_lower = oid.lower()

        if enrollment:
            if oid_lower != self.site_object_id or oid_lower in self.caller_object_ids:
                raise AuthError(403, "Caller not allowed.")
            roles = claims.get("roles")
            if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles) or self.enrollment_role not in roles:
                raise AuthError(403, "Caller not allowed.")
            return oid_lower

        if oid_lower not in self.caller_object_ids or oid_lower == self.site_object_id:
            raise AuthError(403, "Caller not allowed.")
        if self.caller_role is not None:
            roles = claims.get("roles")
            if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles) or self.caller_role not in roles:
                raise AuthError(403, "Caller not allowed.")
        return oid_lower
