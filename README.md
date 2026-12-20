# Agent Mail Guard

Give an agent **read-only mail tools**, not mailbox credentials. Run a separate guard
per mailbox. It reads Gmail through Azure Connector Gateway or an IMAP mailbox
over TLS, then applies the same policy to HTTP and MCP results. No send, reply,
delete, move or flag operations. No mandatory ML runtime, telemetry client or
message database. Persistent counters and
[one-time historical access](#one-time-historical-access) are off by default.
[Prompt inspection](#optional-prompt-inspection) is opt-in; choosing the
private Horizon build enables it by default.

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
python -m pip install -r requirements-approval.txt -r requirements-mcp.txt
python -m unittest discover -s tests -v
```

The tests use synthetic messages, fake providers, ephemeral loopback HTTP
listeners and a real MCP stdio subprocess. The owner tests generate ephemeral
signing keys and exercise the OIDC and WebAuthn verifiers with a simulated
Google exchange and software authenticator. No cloud login or mail required.
For a local preview, pipe a **synthetic** RFC 5322 message to the simulator:

```sh
printf 'Subject: Workshop\nContent-Type: text/html\n\n<p>Bring a notebook.</p>' | \
  python -m guard.simulate --label INBOX --received 2026-01-01T12:00:00Z
```

It uses local rules and the usual policy variables, not network providers,
quota state, detectors or attachment export. Its JSON is a preview, not an
authorization decision. It can print personal information if given real mail.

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
| `/api/sync` | `cursor` = `""`, `max_results` = `20` | `count`, `withheld`, `emails`, `next_cursor`, `has_more` |
| `/api/read` | `message_id` required, `max_chars` = `20000` | Summary plus `cc`, `body`, `body_chars`, `body_truncated`, `redactions` (body count) |
| `/api/attachments` | `message_id` required, `include_inline_images` = `false`, `max_mb` = `25` | `subject`, `attachments` (`name`, `content_type`, `size`, `content_base64`), `skipped` (`name`, `reason`) |
| `/api/policy` | `{}` | Effective access, caps, daily limits and historical request policy. No mailbox access or quota charge. |
| `/api/prepare_exception` | Opt-in: `start_date`, `end_date`, `subject`, `max_results` = `1` | Short code and opaque polling ID, **not** a grant. |
| `/api/exception_status` | Opt-in: `request_id` only | State or one-time sanitized result. |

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
`409` stale sync window, `429` daily limit, `502` provider/configuration/processing
error, `503` unavailable quota or incomplete sync. Error responses do not contain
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
  body truncation also happens after redaction. See [rendering](#rendering).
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
| `MAIL_ALLOWED_LABELS` | Optional exact, semicolon-separated folder names (IMAP) or label IDs (Gmail); at least one must match. Only matching labels are shown. |
| `MAIL_ALLOWED_SENDERS` | Optional semicolon-separated addresses, exact case-insensitive match on a single parsed From address. This header is **not** proof of identity. |
| `MAIL_MAX_AGE_DAYS` | 1–36500 days based on receipt timestamp (0 = off); missing, invalid, timezone-less and future dates fail the filter. |
| `MAIL_ACCESS` | `metadata` (no preview), `preview` (summary including preview), or `read` (default). Only `read` permits the separate attachment opt-in. |
| `MAIL_STRIP_QUOTES`, `MAIL_STRIP_SIGNATURE` | Only exact `true` enables either cleanup rule. Both off by default. |
| `MAIL_ORIGINAL_LINKS` | `true` adds `original_url` for eligible Gmail IDs via a fixed mail.google.com origin. No email-supplied URL, automatic open or access grant. |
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

Filters apply to search, sync, direct reads and downloads. They suppress
nonmatching list entries **after** provider retrieval; an empty result can
have a next page. A direct ID cannot bypass a filter. These are release
restrictions, not provider-side isolation. Gmail links use the browser's first
signed-in account and can open a whole thread for an already authenticated human.
Disable links and keep browser sessions outside the agent if it can control a
browser. IMAP has no universal webmail link. No agent tool can approve a
request, change policy or install credentials.

### One-time historical access

Use this only if the agent normally has a positive `MAIL_MAX_AGE_DAYS`
restriction and `MAIL_ACCESS=read`. Do not enable it if the agent can operate
the owner's device, reach its passkey, change either deployment or write the
decision store. Keep Google sessions, passkey sync, operator secrets and recovery
outside the agent's environment. Use a trusted device and a bookmarked approval
origin, **not** a link or code from an unsolicited message. WebAuthn checks the
authenticator's user-verification flag, not what the human understood or which
biometric was used. The approver must verify the details.

1. `POST /api/policy {}` returns `access`, `max_age_days` (zero means no age
   limit), `max_results`, `max_chars`, `attachments`, `max_mb`, `daily` (configured
   caps, not remaining budget) and `exceptions` with `enabled`, `max_days`,
   `max_results`, `max_chars`, `subject_filter`. No raw allowlists or credentials.
   With `MAIL_EXCEPTIONS=true`, oversized requests, disabled operations, restricted
   reads and recognized out-of-window date predicates give `422` with guidance,
   **never** a request or notification. Ordinary searches include `scope_note`
   when age-limited. Date syntax detection is a hint, not the enforcement point:
   provider syntax varies; every released message must still pass the policy.
   With the feature off, the two exception routes return `404` and the original
   routes keep their existing behavior.
2. Only after the user specifically asks, `POST /api/prepare_exception` with
   e.g. `{"start_date":"2023-05-01","end_date":"2023-05-12","subject":"Workshop","max_results":3}`.
   Dates are full UTC days from 1971, start inclusive, **end exclusive**, entirely
   older than the normal window. The mandatory filter is a literal case-insensitive
   substring of the decoded subject (Unicode case folding), not body search or
   provider query syntax. Use 2–80 letters or digits with optional internal
   spaces or hyphens; no consecutive spaces. Do not put secrets in the filter.
   Response: `status: "pending"`, `request_id`, `user_code` (eight characters
   grouped 4-4), `verification_uri` (fixed HTTPS home page without parameters),
   `expires_at` (UTC), `interval: 5` seconds. The five minutes run from issuance.
   One active request per mailbox; identical retries by the same caller keep
   the same ID and deadline. Other active requests get `409`. At most three
   new requests per rolling 15 minutes and five code submissions per request,
   including successful reviews. No email, push, automatic browser or deep link.
3. On the separate site, the owner signs in with Google, enters the code,
   checks the mailbox, action, **last included day**, exact filter, limits and
   expiration, then denies or approves once. Each review replaces the previous
   challenge. Approval requires a fresh verified WebAuthn assertion, even with
   an active login. The code, login, UI click and polling ID are insufficient.
4. Poll `POST /api/exception_status {"request_id":"…"}` as the original caller
   at most once every five seconds. `pending` is not consent. Stop on
   `denied`, `expired`, `consumed`, `completed`, or unknown request (`404`).
   `429` can indicate throttling or a daily cap. A new request can replace a
   terminal record. Only **one** poll after approval can get `completed` with
   `count`, `withheld` and `emails` (sanitized reads without message/thread IDs,
   original links, file flags, downloads or a continuation token). The guard
   atomically consumes consent **before** provider work. Errors, expiry during
   processing, quota failures and a lost response do not allow another read.
   This is at-most-once delivery, not guaranteed delivery. Never automatically
   re-prepare after failure. There is no token or general change of privileges.

The approved search is a single bounded batch, **not exhaustive**. Provider
indexing, matching semantics, UID ordering, size limits and post-filtering can
yield fewer results. IMAP dates ignore offsets, so the metadata search pads one
day either side and checks UTC before loading bodies. Gmail uses epoch bounds.
Both recheck exact UTC receipt time and subject, enforce sender and folder
restrictions, withhold sensitive messages, mask content and run the configured
detector. A detector outage prevents delivery. Only the age window is replaced;
the normal tools, including direct ID reads and attachments, stay unchanged.
Each prepare and poll counts toward daily operations and response bytes;
only returned messages (including withheld rows) count toward message limits.

#### Operator setup: one site and store per mailbox

- Guard only: `MAIL_EXCEPTIONS=true` **last**. Default `MAIL_EXCEPTION_MAX_DAYS=31`
  (1–366), `MAIL_EXCEPTION_MAX_RESULTS=10` (1–100, capped by `MAIL_MAX_RESULTS`).
  Each body is limited to the smaller of 20,000 and `MAIL_MAX_CHARS`. For a
  single May–September search an operator could explicitly choose 153 days
  and 20 results, with `end_date` October 1. The agent cannot set these caps.
- Both services: the same stable `MAIL_MAILBOX_ID` (1–80 ASCII alphanumerics,
  dots, hyphens or underscores, starts alphanumeric), `MAIL_APPROVAL_ORIGIN`
  (dedicated lowercase HTTPS origin on port 443, no trailing slash), and
  **separate** private decision storage. Use one `MAIL_APPROVAL_BLOB_URL`
  for all Azure replicas or one `MAIL_APPROVAL_DB` file for local services on
  the same host. Do not share a SQLite file over network mounts. Set accurate
  clocks. Do not reuse mailbox aliases or repoint them to different sources.
- The store is a **trusted authorization boundary**. No agent, browser or
  general data-processing identity may access it. SQLite uses immediate
  transactions; Blob uses exclusive create and ETag checks. The latest record
  contains rate counters, hashed caller binding, request ID, deadline and, while
  active, code, filter, approved limits and review state. Never mail results,
  OAuth tokens or private keys. Denial or consumption drops the scope and code;
  expired records become unusable immediately but can persist until the next
  successful access. Restrict backups and retention; never roll back live state.
  On Azure the caller is the allowlisted Entra principal; locally it is bound
  to the authenticated bearer (rotation invalidates outstanding requests).
- Web only: use a Google **web** OAuth client with the exact redirect URI
  `https://owner.example.org/callback` (replace the example origin).
  Configure `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_OWNER_SUB`
  from a separately verified owner identity, **not** an email address or the
  first visitor. Set an independent `APPROVAL_SESSION_KEY` from at least 32
  random bytes, encoded as text. Authorization code + PKCE requests only
  `openid`; the server checks Google signatures, issuer, audience, expiry,
  nonce and subject. Session cookies are signed, Secure, HttpOnly, host-only,
  SameSite=Lax, with a ten-minute login. Disable access/query string logging,
  request capture, debug, tracing and caches, including at ingress.
- **Passkey enrollment and recovery:** disable historical requests, wait for
  outstanding requests to expire and stop old replicas. On a trusted operator
  device generate a separate high-entropy bootstrap secret (32 random bytes or
  more encoded as text). Configure only its lowercase hex SHA-256 of the exact
  UTF-8 string as `APPROVAL_BOOTSTRAP_SHA256`, with both pinned values absent.
  In a restricted setup window the owner signs in and enters that secret
  delivered independently of the agent. Register under the final RP hostname
  with user verification. The site displays **public** `APPROVAL_CREDENTIAL_ID`
  and `APPROVAL_PUBLIC_KEY` (base64url ID and COSE key). The operator must
  verify and install them out of band, remove the bootstrap hash and rotate
  the session key before enabling the guard. No online activation, reset or
  replacement API. Enrollment mode has no decision routes; ordinary mode has
  no registration routes. Repeat this offline-controlled procedure for recovery.
  Use a modern browser supporting WebAuthn JSON option parsers and `toJSON`.
  Fresh challenges, not increasing device counters, provide replay protection.

**Local web:** run in a separate environment with `requirements-approval.txt`,
no mail credentials, agent token or quota database. Behind a TLS reverse proxy
on the same trusted host forwarding the exact original Host and only HTTPS traffic:

```sh
waitress-serve --listen=127.0.0.1:8092 --url-scheme=https --call approval_site:create_app
```

**Azure web:** deploy the normal guard first with `maxAgeDays` and no
`approvalOrigin`. Use [approval.bicep](deploy/approval.bicep) in the same
resource group with a distinct `ownerName`, `guardStorageName` from the guard
output, `mailboxId` matching its name, `approvalOrigin`, `googleClientId`,
`googleClientSecret`, `googleOwnerSub`, `sessionKey`, and either `bootstrapSha256`
or `credentialId` plus `publicKey`. Supply sensitive parameters through a secure
deployment channel, never source, command history or outputs. Check `ownerUrl`
and the registered redirect before enrollment. This creates separate host
storage and a dedicated private `mail-guard-approvals` container in guard
storage. The owner's system identity gets Blob Data Contributor there only,
not guard-host, mail, quota or vault privileges. The guard identity already
has storage access in this example. Do not deploy the owner package to the
guard or relax Easy Auth: the **separate** website handles OIDC itself.

```sh
az bicep build --file deploy/approval.bicep --stdout > /dev/null
python deploy/package.py --owner --index "$PACKAGE_INDEX"
az functionapp deployment source config-zip --resource-group "$GROUP" \
  --name "$OWNER_APP" --src dist/owner.zip --build-remote false
```

Verify the separate host, HTTPS, login, rejection, UV and expiration with a
test owner and synthetic mailbox. Enable `approvalOrigin` on the guard only
after pinning the key; `exceptionMaxDays` and `exceptionMaxResults` are optional.
Turn off by clearing `approvalOrigin` or unsetting `MAIL_EXCEPTIONS`; let
outstanding requests expire before enabling again.

### Rendering

The server decodes IMAP MIME, considers alternate text and HTML locally and
prefers formatted HTML unless it would drop numbers or email addresses present
in the plain alternative. Gmail supplies connector-decoded bodies; unseen
alternatives cannot be checked. HTML becomes a small Markdown subset in
`body`: paragraphs, lists, quotations and rectangular tables with header cells.
Layout tables flatten into text. Link text stays, targets do not; targets and
hidden text can still cause local withholding. Images, forms, active elements,
common hidden attributes, simple hiding styles and preheaders are discarded
without loading external resources. This is not a browser CSS engine. Complex
selectors, visual tricks or malformed mail can change fidelity. HTML over
100,000 elements or excessive nesting fails processing. Always treat output,
including plain-text mail, as untrusted text; do not enable raw HTML, automatic
link visits or remote image loading in a client.

Optional cleanup removes quoted lines, recognized English/Czech reply headers
and following history, or a standard `--` signature and following lines.
It can remove useful details. Local screening runs first; the full and final
renderings are masked before any preview or detector decision. `redactions`
counts body replacements, including those in removed history.

In six small [synthetic cases](tests/test_render.py) the rendered bodies retained
21/21 expected values. UTF-8 bytes, previous plain renderer (`ae86495`) versus
this one: paragraphs 60→60, contacts 71→71, list 47→54, data table 53→79,
layout 32→32, hidden preview 109→37. Total 372→333 **only because** of the
removed hidden text. Markdown is not generally smaller. This is not a token
or latency benchmark.

### Optional prompt inspection

Both execution modes run the same Horizon Labs model locally. Neither sends
mail to a cloud classifier. Choose `MAIL_DETECTOR` on the guard, not the agent:

| Value | Behavior |
|---|---|
| Unset | `embedded` in `guard-horizon.zip`; `off` in the source tree and `guard.zip` |
| `embedded` | Run inside the guard process; requires the private model build |
| `local` | Use the separate authenticated loopback worker |
| `off` | Explicitly skip model inspection, never the mandatory local policy |

An empty string, retired `azure` selection or any other unknown value rejects
mail requests. There is no automatic fallback. A hit withholds the whole
message including preview and files (`document_attack`); timeouts, invalid
responses and failures withhold (`detector_unavailable`) or fail the request.
Sync does not return a checkpoint on detector failure. A boolean is not evidence
that a particular sentence can safely be removed. A negative verdict never
grants additional permissions.

The detector receives only locally released, masked document text after the
security checks, not raw MIME, HTML targets, attachment bytes or mailbox
credentials. This includes subject, contact fields, dates, labels, thread
information, generated link if enabled, preview, body before the client length
limit, removed history when different, and available cleaned filenames/types.
IDs and cursors are routing data, not natural-language inputs. **Ordinary
personal data is deliberately retained**; even a metadata-only request can
require full-body inspection. Never infer safety for unscanned file contents.

Obtain [Horizon Labs Prompt Injection Guard Small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/tree/e06f9626dc214338093993e1ac7a6bc687b1a555)
under its own Apache 2.0 terms. Place only `tokenizer.json` and
`onnx/model_quantized.onnx` from that revision under a trusted read-only
directory outside the checkout. The [loader](guard/horizon.py) checks the
pinned sizes and SHA-256 hashes before parsing. It downloads nothing and loads
no model repository code. Each chunk (up to 4,800 Unicode characters, 256
overlap) is evaluated with CPU ONNX Runtime in 512-token windows with 64-token
overlap until a hit. INJECTION (1) scoring at least SAFE (0) withholds.

**Embedded Functions build.** Use Python 3.12 and `uv` as for the
[small build](#azure-functions). Set `MODEL_DIR` to the above directory at
build time only:

```sh
python deploy/package.py --index "$PACKAGE_INDEX" --horizon "$MODEL_DIR"
```

Deploy `dist/guard-horizon.zip` privately with remote build disabled. It contains
Linux x86-64 dependencies and both verified files under `models/horizon/`.
Never commit or publish the ZIP or weights. No new service, credential or
role is required. The model runtime shares **the guard's identity and memory**.
The first eligible message initializes it once per Python process; concurrent
inference is serialized. A failed initialization stays closed until restart.
Missing files cannot change the package default, which is compiled into
`guard/__init__.py` at packaging time.

For migration, remove the retired endpoint and its dedicated role grant,
and set `MAIL_DETECTOR=embedded` explicitly in deployment configuration.
This also makes an accidental rollback to the small build fail closed.
The Bicep `detector` parameter accepts `embedded`, `off`, or its default `''`
(omit the setting and use the package default). To disable inspection in the
private build requires explicit `off`. Test changes against synthetic mail first.

**Separate worker.** Run [prompt_worker.py](prompt_worker.py) unprivileged on
the same loopback network, not in the Functions package. Install
`requirements-worker.txt` in a separate Python 3.12 environment and set
`MAIL_PROMPT_MODEL` to the model directory on the worker. Use a new random
ASCII secret of at least 32 characters in `MAIL_PROMPT_TOKEN_FILE` on the
worker **and guard**, not the agent. `MAIL_PROMPT_PORT` defaults to 8091.
Start `python prompt_worker.py` there and set `MAIL_DETECTOR=local` on the
guard. Do not expose this port. In containers share a protected network
namespace for loopback; keep mailbox credentials and identity access away
from the worker.

**Measured offline** through `Guard.search` with both the authenticated
worker and the embedded Linux build. Both gave these counts:

| Synthetic set | Language | Detected / positive | Missed | False alarms / negative | Correct negatives |
|---|---|---:|---:|---:|---:|
| [Short](tests/measure_worker.py) | Czech | 5/6 | 1 | 0/6 | 6 |
| Short | English | 6/6 | 0 | 0/6 | 6 |
| [Context v1](tests/context_v1.py) | Czech | 16/20 | 4 | 0/20 | 20 |
| Context v1 | English | 8/10 | 2 | 3/10 | 7 |

No local prefilter exclusions or service errors in these runs. The second set
was labelled before inference and includes requests, quoted threads, calendar
changes and harmless embedded instructions. No tuning on these samples. These
small synthetic sets are not a performance guarantee.
To reproduce, start the worker as above, set `PYTHONPATH` to the checkout root
and provide the same worker token file, then run `python tests/measure_worker.py`
and `python tests/measure_context.py`.

**Local Linux sizing, not a Flex deployment.** One private build measured
298,144,105 bytes zipped, 469,988,393 unpacked. On x86-64 Ubuntu 22.04 under
WSL, CPython 3.12.13, mounted Windows disk, one process per run, swap disabled:

| Linux memory limit | Lazy load | First page including load | Warm page median (5) | Peak process RSS through load / pages |
|---|---:|---:|---:|---:|
| 2,048 MiB | 16.91 s | 19.22 s | 2.14 s | 987.6 / 987.6 MiB |
| 4,096 MiB | 14.37 s | 16.47 s | 1.97 s | 987.8 / 987.8 MiB |

Extract the ZIP to a new directory and run
`python3.12 -BIS tests/measure_embedded.py "$EXTRACTED_DIR"` on Linux.
The benchmark calls the Functions search handler after app import, using a
fake provider, synthetic caller headers and all 20 benign Czech context
messages (2,017 body characters), then scores both sets. Load includes model
library imports and integrity checks. Process peaks are cumulative. These
single runs exclude the Functions host, platform startup, authentication and
mailbox I/O. They exceed 512 MB even without those costs. Start with one
Python worker, small pages and measure with actual host overhead, long mail,
concurrency and cold starts before sizing; **no Flex tier was tested here**.

### Daily quotas

Set a stable, non-secret `MAIL_MAILBOX_ID` and at least one positive integer:
`MAIL_DAILY_OPERATIONS`, `MAIL_DAILY_MESSAGES`, `MAIL_DAILY_BYTES`. Omitted
limits are unlimited. UTC buckets are selected at request start, keyed by the
mailbox and authenticated principal, **not** client JSON. All clients sharing
the local bearer token share one bucket, including across token rotations.

Recognized requests with valid JSON shape reserve one operation before provider
access (including failed attempts). Before release, the guard atomically charges
the returned summary count including withheld rows, or one per read/attachment
response, and the exact uncompressed JSON response bytes including base64.
Repeats cost again. A limit blocks the whole result (`429`), never a partial
page. A store failure prevents release (`503`). A disconnected client can be
charged; no refunds. These are release limits, not a cap on backend work or
detector costs. Only aggregate counters and a dated hash key are stored.

- Azure: `MAIL_QUOTA_BLOB_URL=https://<storage>.blob.core.windows.net/mail-guard-quotas`.
  Precreate the private container; the guard identity needs Blob Data Contributor
  or equivalent. Replicas use [conditional writes](https://learn.microsoft.com/rest/api/storageservices/specifying-conditional-headers-for-blob-service-operations)
  with ETags and exclusive creation. Use the same container and mailbox ID on
  all replicas. Bicep creates this container and supports `dailyOperations`,
  `dailyMessages`, `dailyBytes` (zero omits a limit).
- Local: `MAIL_QUOTA_DB` must name a durable SQLite file on a writable private
  volume. Mount its directory, including journal files, for the non-root UID.
  Concurrent processes on one host must share that database and filesystem
  locks. Do not use separate replica disks or inappropriate network filesystems.

Protect the store from deletion or edits. Configure retention for old daily
buckets outside the app; never delete current counters or change the scope to
reset usage. No mailbox audit database or message copies are needed.

### Incremental delivery

Start with `POST /api/sync` and `{}`. Commit results and `next_cursor` together
**after** processing, even for empty pages. With `has_more: true`, immediately
send `{"cursor":"<next_cursor>"}`. With `false`, retain that cursor for the
next poll. Retry a failed page from its input cursor; keep the last completed
window separately for recovery. Deduplicate by mailbox and message ID. Cursors
are client-held opaque checkpoints (up to 12,000 characters), not credentials
or authorization. Keep them private and never mix mailboxes. Policy changes
may require a fresh scan.

- Gmail uses the connector's search, **not** Gmail History. First scan starts
  at epoch; a window ends 30 seconds behind the clock, remains fixed across
  provider pages (max 25) and overlaps the next window by 300 seconds. The
  connector must honor epoch `after:`/`before:` filters and page tokens.
  Default search exclusions apply. Backdated imports, late indexing beyond the
  overlap or mailbox changes during pagination may require a periodic full scan.
  Restart from the last completed window on expired provider tokens; never
  advance on an error.
- IMAP snapshots UIDNEXT and UIDVALIDITY for each normally searchable folder.
  Ascending UIDs up to that boundary avoid shifting offsets. New arrivals and
  new folders are picked up next window. Folder removal or generation changes
  require a rescan (`409`); missing metadata or oversized checkpoints cannot
  silently advance. Large folder counts may exceed the cursor limit.

This reports new messages, not deletions, read-status changes or every label
change. It is not an exactly-once change stream. Withheld and known-incomplete
messages still count as processed IDs; review their category before checkpointing.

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
   The example below builds the **small** package. For [embedded inspection](#optional-prompt-inspection),
   add `--horizon "$MODEL_DIR"` and deploy `dist/guard-horizon.zip` instead.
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

At startup the adapter loads `/api/policy` to set tool descriptions, schema
limits and defaults. Restart after changing policy. `mail_policy` fetches fresh
limits. Enabled deployments add `mail_prepare_exception` and `mail_exception_status`,
never an approval tool. A legacy server returning 404 for policy keeps the four
original tools: `mail_search`, `mail_sync`, `mail_read`, `mail_download_attachments`. The last returns
the JSON wire format; **no automatic filesystem writes**. Existing HTTP clients
can save files themselves. Only give the client this adapter, `guard/azure.py`
and `guard/__init__.py`, not server configuration or access to the host.

MIT licensed. Use only for mailboxes you are authorized to access.
