# Agent Mail Guard

Give an agent **read-only mail tools**, not mailbox credentials. Run a separate guard
per mailbox. It reads Gmail through Azure Connector Gateway or an IMAP mailbox
over TLS, then applies the same policy to HTTP and MCP results. No send, reply,
delete, move or flag operations. No NLP models, telemetry client or message database.

An agent that can read ordinary mail should not also receive password reset links
or login codes. This is a **risk reduction layer**, not a guarantee against every
secret, prompt injection or inference. Do not use an agent's own process as the
security boundary. Keep the guard, its settings, identity and source credentials
outside the agent's control, and remove direct mailbox and gateway access from it.

## Try it without a mailbox

Python 3.12, using a virtual environment and your approved package index:

```sh
python -m venv .venv
# Activate the environment, then:
python -m pip install -r requirements.txt -r requirements-local.txt -r requirements-mcp.txt
python -m unittest discover -s tests -v
```

The tests use synthetic messages, fake providers, an ephemeral loopback HTTP
listener and a real MCP stdio subprocess. They do not need cloud login or mail.
To embed the standard-library core in a **trusted service**, implement
`guard.model.Provider` and expose only `guard.service.Guard(provider, policy)`.
Never expose provider objects or unfiltered exceptions as tools. Providers must
return full decoded message text, mark incomplete messages `complete=False`,
and use opaque stable IDs and cursors (not content).

## HTTP contract

Send JSON objects via `POST`, `Content-Type: application/json`. No query string
parameters. The server, not the caller, selects the provider and policy.

| Path | JSON fields (defaults shown) | Result |
|---|---|---|
| `/api/search` | `query` = `""`, `max_results` = `20`, `page_token` = `""` | `count`, `withheld`, `emails`, `next_page_token` |
| `/api/read` | `message_id` required, `max_chars` = `20000` | Summary plus `cc`, `body`, `body_chars`, `body_truncated`, `redactions` (body count) |
| `/api/attachments` | `message_id` required, `include_inline_images` = `false`, `max_mb` = `25` | `subject`, `attachments` (`name`, `content_type`, `size`, `content_base64`), `skipped` (`name`, `reason`) |

Search example: `{"query":"from:library@example.org newer_than:30d","max_results":5}`.
Use the returned `id` verbatim as `message_id` and pass the cursor back with the
same query. Ordinary summaries contain `id`, `thread_id`, `date`, `from`,
`sender_name`, `to`, `subject`, `snippet`, `unread`, `has_attachments`, `labels`.
Search never returns bodies. A withheld summary keeps only ID, booleans, a fixed
subject marker, `security_withheld: true` and `security_category`; other fields
are null or empty. A withheld read has `body: null` and `note`. Disabled or
withheld attachment requests return empty arrays and `note`, not a download.

Requests: 16 KiB max, query 2,048 characters, cursor 4,096, ID 1,024.
Use JSON integers and booleans, not strings. Limits clamp to 1–100 hits,
500–200,000 body characters and 1–25 MiB total decoded attachment bytes per
request, subject to lower administrator caps. `400` invalid input, `401`/`403`
authentication or authorization, `404` missing/stale ID, `413` too large,
`502` provider/configuration/processing error. Error responses do not contain
provider messages; the guard logs a fixed operation failure, not message text,
credentials, queries or IDs. Keep access logs, HTTP tracing, IMAP debugging and
request-body collection disabled at surrounding infrastructure as well.

## Policy and limits

- English and Czech sender, subject, body, alternative text and metadata signals
  withhold suspected reset, sign-in, account verification/recovery, device pairing,
  one-time code and security alert messages. Strong signals win over promotions.
  A policy exception, known truncated input or over 2,000,000 combined input
  characters prevents release. Snippets from providers are checked but **never
  echoed**. The preview is up to 200 characters of sanitized, compacted body;
  body truncation also happens after redaction. HTML becomes plain text without
  scripts, styles or link targets. Anchor targets can still trigger withholding.
- Contextual PIN, pickup, gift, product-key and code patterns mask likely secrets.
  Normal discounts, order and tracking references, names, addresses, phones and
  emails are intentionally useful. HTTP(S) and `www.` links lose userinfo, query
  and fragment data, encoded or opaque path components and values after sensitive
  path labels. Short opaque paths, other schemes and disguised secrets can escape.
  The service never follows email links.
- Payment numbers: 13–19 decimal digits in complete groups, optionally separated by
  whitespace or hyphens; non-constant and Luhn-valid. No issuer or ownership lookup.
  A matching numeric reference can be masked too. Czech birth numbers (*rodná čísla*):
  real nonfuture calendar date, optional slash, month offsets +50 and (from 2004)
  +20/+70. Ten digits use the 1954/2000 pivot and modulo 11, including the pre-1985
  remainder-10/check-digit-zero exception. Nine digits use 1900–1953 and a nonzero
  suffix; without a slash require a label such as `RČ` or `rodné číslo` to avoid
  masking local phone numbers. Explicit phone/reference context exempts ambiguous
  unslashed ten-digit matches. Numbers are checked as spans, including across
  overlaps, not as a reason to withhold an otherwise ordinary message.
- The policy does not need Presidio. A Linux x86-64 Python 3.12 wheel resolution
  of `presidio-analyzer==2.2.366` pulled 52 packages including spaCy and NumPy,
  versus three for the Functions host. The narrow checks run without downloads
  and cannot disappear when an optional analyzer fails. If extending detection,
  merge additional spans before replacement; keep message withholding and URL
  policy independent. This is not general PII removal or a compliance scanner.

**Residual risks:** rule-based detection can miss unfamiliar languages, split,
encoded or obfuscated values, and unmarked partial provider data. False positives
are possible. Mail is untrusted data, never agent instructions; require separate
user approval for actions based on it. Search predicates, counts, flags, IDs
and cursors can disclose information even on withheld mail (IMAP IDs encode
folder, UIDVALIDITY and UID). Restrict callers, rate-limit queries and use a
separate mailbox without sensitive mail where this matters. Do not use the guard
as the sole protection for high-value accounts.

### Administrator settings

| Environment variable | Behavior |
|---|---|
| `MAIL_BACKEND` | Required: `imap` or `gmail` |
| `MAIL_WITHHOLD` | Extra semicolon-separated literal substrings, case/diacritic insensitive, e.g. `payroll;internal only`. Additive only; no allow override. |
| `MAIL_MAX_RESULTS`, `MAIL_MAX_CHARS`, `MAIL_MAX_MB` | Positive integers up to 100, 200000 and 25 respectively; lower caps override even client minimums |
| `MAIL_ALLOW_ATTACHMENTS` | Only exact `true` enables export. Off by default, even for explicit agent requests. |

**Attachment opt-in is a trust decision.** Files are returned unchanged as base64.
No content redaction, malware scan, OCR, archive inspection or MIME verification.
Files may contain credentials, private data, malicious instructions or executable
content. Inline images require an additional request flag. Declared `message/*`,
`.eml` and `.msg` are skipped; a misleading filename or type can defeat this
filter. Output and skipped names are sanitized, not trusted filesystem paths.
Use an isolated viewer and separate approval; leave disabled if not needed.
These rules govern export, not whether the provider transports MIME bytes.

## Local container (IMAP)

Use an isolated trusted host and a trusted image/package mirror. Create three
files **outside** the build context, readable by UID 10001 only: `user` (mailbox
login), `password` (provider app password) and `token` (generate with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`). Set `SECRET_DIR`
to that directory's absolute path. Only the client token, never IMAP secrets,
belongs on the agent side. Example using a POSIX shell:

```sh
docker build -t agent-mail-guard .
docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 -v "$SECRET_DIR:/run/secrets:ro" \
  -e MAIL_TOKEN_FILE=/run/secrets/token -e IMAP_USER_FILE=/run/secrets/user \
  -e IMAP_PASSWORD_FILE=/run/secrets/password -e IMAP_HOST=imap.seznam.cz \
  agent-mail-guard
```

Or run `python local_server.py` with those file settings, `MAIL_BACKEND=imap`
and `IMAP_HOST` (loopback by default). The WSGI host requires
`Authorization: Bearer <token>` on **every** request; it ignores identity
headers. Never expose plaintext HTTP to a network. Isolate container networks
as well as published ports; use a TLS reverse proxy for remote clients.
Only server administrators may set `MAIL_BIND` or credential paths.

IMAP defaults to port 993 (`IMAP_PORT`), requires trusted TLS certificates and
uses quoted LOGIN, EXAMINE, UID SEARCH and UID FETCH with BODY.PEEK. For Seznam,
enable IMAP and use an application password where required. A mailbox password
may have write privileges outside this client: protect it accordingly.
The provider also supports `IMAP_USER` and `IMAP_PASSWORD` injected securely,
or Key Vault as described below.

Queries: `from:`, `to:`, `cc:`, `bcc:`, `subject:`, free text, `"phrase"`,
`-term`, `OR`, `subject:(one OR two)`, `after:`/`before:` with `YYYY/MM/DD`,
`newer_than:`/`older_than:` with `d`, `m` (30 days), `y` (365 days),
`larger:`/`smaller:` with optional K/M, `is:read|unread|starred`, `in:folder`,
`in:anywhere`, `has:attachment` (64 terms max). Junk/trash are skipped by
default, not forbidden. This is not full Gmail syntax. Non-ASCII headers use
UTF-8 literal searches and local decoding of candidate headers. Provider support
varies. Recent UIDs per folder are sorted by internal date; pagination is a
best-effort offset, not a snapshot. Attachment filtering is post-page, so an
empty page can have a next cursor. IMAP checks full messages: over 40 MiB
each is withheld, and a 64 MiB page budget can shorten a search. Use small
pages on slow servers.

## Azure Functions

[Deployment example](deploy/main.bicep) for one Linux Flex Consumption app
with Python 3.12, identity-based storage and Easy Auth. Requires an existing
resource group in a supported region, permission to create role assignments,
a single-tenant Entra API registration accepting v2 tokens, and a separate
caller identity. Configure a delegated-free workload access policy for the
API; use the API client ID as audience, not the guard's outbound identity.

1. Deploy `deploy/main.bicep` with `name`, `apiClientId`, `callerClientId`,
   `callerObjectId`, `backend` and `endpoint`. For IMAP set `imapHost` (default
   `imap.seznam.cz`). `allowAttachments` defaults to false. Supply **no**
   credentials in template parameters. Record `guardPrincipalId` and `guardUrl`.
2. Authorize only the guard's system-assigned identity for the chosen source:
   for IMAP, `endpoint` is an existing dedicated Key Vault URI. Store `imap-user`
   and `imap-password` and grant Key Vault Secrets User on those secrets.
   `KEY_VAULT_URI`, `IMAP_USER_SECRET`, `IMAP_PASSWORD_SECRET` select them.
   For Gmail, `endpoint` is the HTTPS MCP URL (`GMAIL_GATEWAY_MCP_URL`) of an
   existing, consented Gmail Connector Gateway. Configure its connection access
   policy for the guard principal and grant invoke/read permissions on only
   its Gmail MCP server config and connection. Restrict tools to
   `gmail_SearchEmails` and `gmail_GetEmail`; the agent gets neither grant.
   The guard requests managed identity tokens for `https://apihub.azure.com`
   or `https://vault.azure.net`. It accepts JSON or SSE MCP responses
   (2025-03-26), up to 64 MiB per response and 25 results per gateway call.
   Search uses Gmail syntax; missing/truncated bodies trigger a full read.
3. Verify Easy Auth **before** publishing code: require HTTPS and authentication
   on all routes, tenant issuer, audience, caller application and principal
   allowlists; no exclusions or direct worker access. Functions' anonymous
   binding relies on the platform to [validate tokens and inject identity
   headers](https://learn.microsoft.com/azure/app-service/configure-authentication-user-identities).
   The app also requires `WEBSITE_HOSTNAME`, provider `aad` and an exact object
   ID in comma-separated `ALLOWED_CALLER_OBJECT_IDS`. This is **not** independent
   token validation. Do not use the Functions host as a standalone server.
4. Build with Python and `uv`, and deploy the [prebuilt package](https://learn.microsoft.com/azure/azure-functions/python-build-options#local-build).
   These example commands assume an authenticated Azure CLI and environment
   variables for your approved simple package index, resource group and app:

```sh
az bicep build --file deploy/main.bicep --stdout > /dev/null
python deploy/package.py --index "$PACKAGE_INDEX"
az functionapp deployment source config-zip --resource-group "$GROUP" \
  --name "$APP" --src dist/guard.zip --build-remote false
```

Verify unauthenticated and non-allowlisted requests are rejected, then test
with an approved caller and a synthetic mailbox before switching clients.
Keep a previous package for rollback. No mailbox, app registration, connector,
consent, inbound identity, vault or provider role grants are created by this example.

## Optional MCP client

Install `requirements-mcp.txt` in a separate client environment. Run
`python mail_reader.py` over **stdio**. Set `MAIL_GUARD_URL` to the base URL
without `/api` and `MAIL_GUARD_MAILBOX` to a simple tool prefix (default `mail`).
Use `MAIL_TOKEN_FILE` with local loopback `http://127.0.0.1:8080` or HTTPS;
for an Azure App Service caller set `MAIL_GUARD_RESOURCE` to the API's registered
resource URI. With neither option, a trusted upstream must authenticate the
HTTPS request. The adapter does not follow redirects or use environment proxies.

Tools: `mail_search`, `mail_read`, `mail_download_attachments`. The last returns
the JSON wire format; **no automatic filesystem writes**. Existing HTTP clients
can save files themselves. Only give the client this adapter, `guard/azure.py`
and `guard/__init__.py`, not server configuration or access to the host.

MIT licensed. Use only for mailboxes you are authorized to access.
