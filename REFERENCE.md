# Agent Mail Guard reference

[Overview and demo](README.md) · [Policy](#policy) · [Attachments](#attachments) · [Local IMAP](#local-imap) ·
[Azure Container Apps Express](#azure-container-apps-express) · [Azure Functions](#azure-functions) · [HTTP API](#http-api) · [MCP](#mcp) ·
[Sync](#sync) · [Quotas](#quotas) · [Horizon](#horizon) ·
[Historical access](#historical-access) · [Development](#development)

Run one guard per mailbox. Only the guard needs access to the provider.
Give the agent a way to authenticate to the guard, not to the mailbox,
connector, secret store or deployment. Keep browser sessions, configuration,
storage and logs outside its control. Disable request capture, query logging,
HTTP tracing and IMAP debugging, including at proxies.

## Build inputs

The Functions ZIP and Docker images include the Agent Approval Kit consumer
SDK, not its web service. For builds, source installs and tests, set `KIT_DIR`
to a trusted, full Git checkout of [Agent Approval Kit v0.2.4](https://github.com/tkubica12/agent-approval-kit/releases/tag/v0.2.4).
The history must include the [pinned SDK commit](https://github.com/tkubica12/agent-approval-kit/commit/0c517bdfe45f76128465412d964757ea13414c24).
A source ZIP alone lacks the Git objects. From the guard root:

```sh
python deploy/kit.py "$KIT_DIR"
```

[deploy/kit.py](deploy/kit.py) reads the pinned commit's Python files and MIT
license from Git objects, without running an installer. It creates an ignored
`approval_kit/` directory. Both builds check the pinned SHA-256 values.
The simulator and MCP client do not require this step.

## Policy

Set these variables on the guard. Boolean switches require exactly `true`.
Lists use semicolons. Omit unused allowlists; empty entries are invalid.

| Setting | Meaning |
|---|---|
| `MAIL_BACKEND` | Required: `imap` or `gmail`. |
| `MAIL_ACCESS` | `metadata` (no snippet), `preview` (with snippet) or `read` (default, allows bodies). |
| `MAIL_ALLOWED_LABELS` | Exact IMAP folder names or Gmail label IDs. At least one must match; only matching labels are shown. |
| `MAIL_ALLOWED_SENDERS` | Match a single parsed From address, case insensitive. This header does not prove identity. |
| `MAIL_MAX_AGE_DAYS` | Receipt age, 1–36500 days; `0` disables the limit (default). When active, missing, invalid, timezone-less or future dates do not qualify. |
| `MAIL_WITHHOLD` | Extra literal substrings, ignoring case and diacritics, e.g. `payroll;internal only`. Cannot override built-in rules. |
| `MAIL_MAX_RESULTS`, `MAIL_MAX_CHARS`, `MAIL_MAX_MB` | Positive integer caps for page size, body characters and decoded attachment MiB. Defaults and maxima: 100, 200000, 25. |
| `MAIL_ATTACHMENT_PREVIEWS` | Allow individual sanitized previews and [batches of up to five](#selective-previews) from one message. Off by default. |
| `MAIL_ATTACHMENT_ORIGINALS` | Permit requests for a single unredacted original with separate owner approval. Off by default. Both features require `read` and an [isolated converter](#converter-host). |
| `MAIL_CONVERTER_NATIVE` | `true` selects the [native Functions reader](#native-functions-reader) in a specially built ZIP. Unset or `false` by default. Does not enable either file feature. |
| `MAIL_STRIP_QUOTES`, `MAIL_STRIP_SIGNATURE` | Remove recognized reply history or signatures. Both off by default. |
| `MAIL_ORIGINAL_LINKS` | Off by default. Adds `original_url` for eligible Gmail IDs using a fixed mail.google.com origin. No IMAP equivalent. |

The same filters apply to search, sync, reads by ID and downloads. They limit
what leaves the guard, not what the provider retrieves. An empty page can
have a continuation token. An original link grants no access, but a browser
signed in to Gmail can open a whole thread in its first account. Keep links
off if the agent controls a browser.

### What reaches the client

1. **Withhold the message.** English and Czech rules check the sender, subject,
   body, alternatives and metadata for sign-in, reset, recovery, verification,
   device pairing and security alerts. Known incomplete messages, policy
   failures or more than 2,000,000 combined input characters prevent release.
2. **Render and mask.** The guard masks likely secrets such as PINs, pickup
   codes and product keys, validated payment card numbers and Czech birth
   numbers. It removes HTTP(S) and `www.` URL credentials, queries, fragments
   and sensitive or opaque path values. It never follows mail links.
3. **Inspect if enabled.** [Horizon](#horizon) checks masked text before release.
   The guard builds the snippet from up to 200 characters of compacted,
   sanitized text, never from the provider snippet. Body limits apply after
   masking. Even metadata-only requests can require reading the full message.

The guard aims to preserve names, contact details, order numbers and
tracking references. These checks are not anonymization.
In a recognized Czech or English parcel notice, the guard checks labeled
values across fields, including tables and filenames, before shortening
the body. It masks repeated pickup credentials, drops links and suppresses
`original_url`. `pickup_note` can suggest checking a carrier SMS, app or the
original notice; if uncertain it directs the reader to the carrier. A tracking
number repeated as a PIN is masked too. Ambiguous shared credentials may
withhold the entire message. There is no PIN release tool.

Unfamiliar languages, disguised values, short URL paths or unmarked partial
data can escape detection. Innocent text can also match. Even withheld
messages can reveal information through search predicates, counts, IDs,
flags and cursors. IMAP IDs encode folder, UIDVALIDITY and UID. Restrict
callers and consider a dedicated mailbox for sensitive workloads. Treat mail
as data, never instructions. Require separate approval for actions based on it.

**Number matching.** Cards require 13–19 nonconstant digits and a valid
Luhn checksum, with optional spaces or hyphens. This does not verify an
issuer or owner. Czech birth numbers (*rodná čísla*) require a real nonfuture
date, with optional slash and month offsets +50 or, from 2004, +20/+70.
Ten digits use the 1954/2000 pivot and modulo 11, including the pre-1985
remainder-10/check-digit-zero exception. Nine digits require 1900–1953 and
a nonzero suffix; without a slash they also need a label such as `RČ`.
Phone or reference context can exempt ambiguous unslashed ten-digit values.
Matching spans are masked, not grounds to withhold the whole message.

**HTML and threads.** IMAP decodes MIME alternatives and prefers formatted
HTML unless that would lose numbers or email addresses from plain text.
Gmail exposes only the alternatives returned by the connector. The renderer
keeps paragraphs, lists, quotations, link text and simple data tables as
Markdown. It flattens layout tables and discards link targets, images, forms,
active elements and common hidden content without fetching resources. Targets
and hidden text can still trigger withholding. Complex CSS and malformed mail
can affect fidelity; excessive nesting or over 100,000 elements fails processing.
Do not enable raw HTML, automatic navigation or remote images in the client.

Optional cleanup removes quoted lines, recognized English/Czech reply headers
and subsequent history, or a standard `--` signature and following lines.
It can remove useful details. Screening precedes cleanup. Both full and final
text are masked; `redactions` includes replacements in removed history.

### Attachments

`search` and `sync` include `has_attachments`, never a file list. With either
feature on, an eligible `read` includes `attachments` with
`attachment_id`, sanitized `name`, normalized `content_type`, `size` in
bytes, `format` and `status`. IDs are opaque, scoped to the message and
position, and distinguish identical names. They confer no access.
The guard does not convert documents until requested. Inventory is **not**
a verdict on the contents. At most 100
attachments per message. The smaller of `MAIL_MAX_MB` and 8 MiB applies to
each selected file. `available` means eligible for inspection; `unsupported`,
`limit` or `empty` means no content. Provider transport limits still apply.

`/api/attachments` returns this inventory only, and `attachments` in policy
is always false: there is no bulk download. Leave both file switches off until
the converter and, for originals, the owner site are ready. File IDs depend on
the provider and the enabled file features; always take them from a fresh
`read`. Consent to an original binds the converter mode and, for the native
reader, the exact launcher, reader, filter and dependency fingerprint. Keep
one build across replicas and let pending file approvals finish or expire
before changing either.

#### Selective previews

**One file:** submit one pair of IDs to `/api/attachment_preview`. The guard
rechecks the message, sends only that attachment to the configured converter,
then checks the returned text, names and tables against the local policy and
configured detector before truncation. `status: "ok"` includes `name` and
`format`, plus one of:

- `markdown`: numbered text PDF pages (up to 40; digitally signed and layered
  PDFs with `/AcroForm` and `/OCProperties` are read for visible page text
  while ignoring form/signature fields and `Tr=3` stamps; pure `Tr=3` OCR
  pages with no visible text still run through full screening, redaction and
  detection; `JavaScript`, `OpenAction`, `AA`, `EmbeddedFiles`, `Collection`,
  `AF`, encryption and ZIP polyglots stay blocked), or DOCX body paragraphs,
  headings and simple tables (visible text of `http://`, `https://` and
  `mailto:` hyperlinks is kept without emitting target URLs; hidden runs and
  vanish `rStyle`/`pStyle` references are dropped without rejecting standard
  `word/styles.xml`; macros, `vbaProject`, `/activeX/`, `/embeddings/`,
  `/externalLinks/` and non-hyperlink external relationships stay blocked).
- `sheets`: named worksheets with a populated `range`. Rectangles use `rows`
  of strings, including headers. Sparse or merged regions use `cells` such as
  `[["A2","Tea"],["C4","[cached] 56"]]` and `merges` such as `["A2:C2"]`.
  Values aren't repeated into merged cells. Hidden sheets, rows and columns
  are skipped. Stored values are not formatted like the spreadsheet UI.
  Formulas aren't evaluated: expect `[cached]` (possibly stale) or
  `[no cached result]`. CSV requires UTF-8 and at least two consistent
  columns separated by commas, semicolons or tabs; possible formula cells
  are marked `[formula omitted]`. Don't import results as executable formulas.
- ZIP `members`: `member_id`, sanitized basename, size, format and status.
  Send the same IDs plus one `member_id` to read just that document. The
  response includes `member` alongside the outer name. No nested archives,
  original ZIPs or original members. Names are never extraction paths.

`max_chars` limits Markdown or the approximate JSON size of complete rows
or individual `cells`; check `truncated`. `empty`, `limit`, `invalid`,
`unsupported`, `no_text`, `encrypted` and `withheld` never fall back to
bytes. Withheld content has a `security_category`. Unknown IDs, malformed
responses and transport or isolation failures stop the single-file request.
No OCR, image previews, embedded emails, macros,
external resource fetches or antivirus checks. Extraction is not a visual
renderer: it can lose layout, hidden or overlapping content can be misread,
and some valid files (including Office external relationships) are rejected.

**Several files:** with `access: "read"` and `attachment_previews: true`,
look for `attachment_preview_batch` in `/api/policy`. It contains
`max_files: 5`, `max_chars` (the configured `MAIL_MAX_CHARS`) and
`max_bytes: 1048576`. When advertised, send `POST /api/attachment_previews`
with one `message_id` and **1–5 distinct** `attachment_ids` (each 64 lowercase
hexadecimal characters) from the same `read`. No wildcard, `all`, `member_id`
or original-file fields.
For example, using values from a successful read:

```python
invoice, prices = message["attachments"][:2]
request = {
    "message_id": message["id"],
    "attachment_ids": [invoice["attachment_id"], prices["attachment_id"]],
    "max_chars": 12000,
}
```

`results` has one entry per ID **in request order**, each with `attachment_id`
and the same `status` and content fields as a single preview. Check every
status. Unknown, changed or foreign IDs give `not_found`; a failed converter
or invalid converter response gives `unavailable` for that item. A withheld
message gives only `withheld` results, without identifying matching files.
No result automatically requests consent. A ZIP contributes a **listing
only**. Use the singular endpoint with one `member_id` from that listing to
preview an entry. No other entry's contents are returned.

`max_chars` is an optional **total**, not a per-file allowance. Supply an
integer from 1 to the advertised maximum. The default is the smaller of
20,000 and that maximum. Divide by the number of requested IDs, rounding
down, with no redistribution: the example gives each file 6,000 characters.
The share covers Markdown, JSON characters of `sheets` with Unicode unescaped,
or the sum of member name lengths. A zero share or a sheet budget too small
for even one row or cell gives `limit`. Screening, including the configured
detector, precedes shortening. Pickup values recognized in one selected
document can mask repeats in another. If a tracking reference may also grant
pickup, the guard withholds all extracted items in the batch. Unselected
documents are not inspected.

The complete serialized HTTP response, including IDs, metadata and JSON
escapes, is capped at **1 MiB**. The guard reserves envelope space and divides
the byte budget equally; an oversized entry becomes `limit`, not partial JSON.
At most two conversions run concurrently per guard process across single
and batch requests. Provider access and screening within a batch are serial.
Invalid selections or budgets give `400`, a disabled batch or missing message
`404`. Provider failure can fail the entire request. [Quotas](#quotas)
charge per selected ID; `429` returns no partial results.

#### Provider transfers

Selecting a file controls **conversion**, not necessarily what travels from
the provider to the guard. Each batch rechecks the message once, including
the full body, available alternatives and all attachment names. The guard
does not cache files between calls.

- **Gmail via Connector Gateway:** `gmail_SearchEmails` does not request file
  contents. The guard cannot fetch individual attachments. An inventory
  read and a later batch each use one `gmail_GetEmail` with
  `includeAttachments: true` (apart from transport retries). The guard may
  receive all files each time, but converts only the selected ones.
- **IMAP:** on servers advertising both `OBJECTID` and `BINARY`, the guard
  can read MIME headers and the complete first body part, including text
  alternatives, without the other payloads. This requires a single-line
  `BODYSTRUCTURE`, canonical `multipart/mixed` framing and up to eight
  subsequent base64 attachments. The guard checks the reconstructed length
  against `RFC822.SIZE`. It relies on the server's immutable `EMAILID`,
  folder, UIDVALIDITY, UID, position, metadata and decoded `BINARY.SIZE`
  for preview IDs. Only matching, eligible sections are fetched with
  `BODY.PEEK` and verified against encoded and decoded lengths. Inconsistent
  section identity or incomplete selected data fails closed.
- **Full transfer:** other IMAP layouts or missing capabilities use one
  `BODY.PEEK[]` per message, not one per selected file. With original-file
  requests enabled, IMAP always takes this path for inventory and file
  operations. Full-transfer IDs bind the SHA-256 of the decoded contents.
  Original approval always binds and rechecks exact bytes independently.

#### One original

Configure the [owner site](#owner-site-setup) separately;
history access is not required. Only on explicit instruction prepare one
eligible standalone PDF, DOCX, XLSX or CSV. The guard requires a complete
successful preview check even if previews are disabled. Pickup notices,
blocked or unreadable files and truncated results are ineligible. Use the
same [five-minute code and review flow](#request-and-review), shared rate
limits and one active request per mailbox. The owner sees message metadata,
sanitized filename, position, size, type, SHA-256, expiry and an unredacted-file
warning, not the message body or file contents. A fresh verified passkey is
required. Poll the file route only. See the [one-file flow](docs/approval.md#one-original-file).

The first successful claim consumes consent **before** the guard reloads
and rechecks the caller-bound file, message, mailbox, policy and digest.
Only a matching result can return `status: "completed"` with one `attachment`
(`name`, `size`, `content_type`, `sha256`, `content_base64`). A changed file,
failed check, denial or expiry gives no bytes. A lost response is not
replayable. The bytes are **unredacted** and may include private values,
images, hidden data or malware not seen in the preview. Only deliver them to
an isolated destination. Never use the supplied name as a path. Historical
archive sessions can never retrieve unredacted originals or relax their age
limit.

### Converter host

Choose **one** mode. Each conversion starts a fresh single-use process, never
a document parser in the guard process. Keep the interpreter, system libraries,
reader code and reader dependency tree immutable and free of secrets, mail,
other data and writable mounts. Never grant extra privileges or disable host
protections to make the reader run. There is **no fallback** to another mode
or an ordinary subprocess.

#### Contained container reader (`MAIL_CONVERTER_MODE=contained`)

The unified GHCR image installs hash-locked reader dependencies into
`/opt/reader-packages` (outside main `site-packages`) and compiles the pinned
seccomp allowlist (`converter/allow.bpf`). It sets
`MAIL_CONVERTER_PACKAGES=/opt/reader-packages` and
`MAIL_CONVERTER_MODE=contained` (also accepts `subprocess`) so attachment
previews work inside unprivileged read-only containers (`USER 10001`,
`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`) and
Azure Container Apps Express without requiring `/usr/bin/unshare`.

For each document, [subprocess_reader.py](converter/subprocess_reader.py)
starts a disposable `python -IBS -X utf8` child with an empty environment
(`LC_ALL=C.UTF-8`, no tokens or managed identity variables), `close_fds=True`,
stdin/stdout pipes only, strict rlimits (`384 MiB` AS, `8 s` CPU, `1 MiB`
FSIZE, `0` core, `32` NOFILE), `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`,
preloaded parsers, closed descriptors `>= 2` and the SHA-256-verified
`allow.bpf` seccomp filter blocking sockets, file access, `execve` and `fork`.
Untrusted bytes are sent only after the child verifies denials and writes
`READY`. `MAIL_CONVERTER_PACKAGES` remains prohibited on Azure Functions.

#### Native Functions reader

This option runs in the same Linux Flex Consumption app, without a second
service, queue, gateway credential or new role. It shares the host kernel
and memory budget. Use a separate broker if you need machine isolation.
The default Functions ZIP and Docker images omit this reader.

Build the filter on Linux x86-64 with `libseccomp.so.2` (tested with
libseccomp 2.5.3). In a clean Python 3.12 environment at the repository root:

```sh
python -m pip install --index-url "$PACKAGE_INDEX" --only-binary=:all: --require-hashes -r deploy/requirements-filter.txt
python -m deploy.compile_policy
python deploy/package.py --index "$PACKAGE_INDEX" --native-reader dist/allow.bpf
```

The compiler and packager both check the exact allowlist SHA-256. A different
compiler output is rejected; do not update the pin just to make a build pass.
Only the first two steps need Linux; the last uses `uv` and the verified
filter. It installs [hash-locked reader wheels](converter/reader.lock) under
`converter/packages/`, **not** in the guard's site-packages. Deploy
`dist/guard-native.zip` without remote build. To include [Horizon](#horizon),
add `--horizon "$MODEL_DIR"` to the last command and deploy the private
`dist/guard-horizon-native.zip` instead. Do not publish models or build ZIPs.

Set `MAIL_CONVERTER_NATIVE=true` and leave `MAIL_CONVERTER_PACKAGES`,
`MAIL_CONVERTER_URL`, `MAIL_CONVERTER_RESOURCE` and `MAIL_CONVERTER_TOKEN_FILE`
**unset**. Enable `MAIL_ATTACHMENT_PREVIEWS=true` separately for previews.
Originals still require [individual consent](#one-original). With either
feature enabled, a missing build pin, mixed settings or an invalid native
switch rejects the policy rather than choosing another converter.

Before each launch the [guard](guard/native_reader.py) checks the packaged
reader tree and launcher against the build fingerprint. Do not add files,
bytecode or links under `converter/`. Protect the entire deployment package:
this detects mismatches, not administrators who can replace code and pins.
The [child](converter/once.py) verifies all five namespace changes through
`/proc`, clears its environment, sets resource limits and loads trusted code
before receiving any document bytes. It closes all but two pipes, enters
an empty read-only, non-executable tmpfs chroot, drops capabilities, disables
privilege gains and dumps, and applies the [seccomp allowlist](deploy/compile_policy.py)
to all threads. It verifies denials for sockets, files and other channels.
Only then does the guard send one selected input over stdin. Output still
goes through the same structure checks, masking and configured detector.

The runtime must allow all those steps, including private mounts and
`seccomp` filter synchronization. Validate on your actual worker image with
synthetic documents before use and after platform changes. A missing or
damaged dependency, failed isolation, incomplete handoff, timeout or invalid
output cannot release a preview or original. A conversion failure yields
`unavailable` for the affected batch item or an error on a single request.
Documents needing additional codecs, font maps or other files after startup
may be unreadable. An encrypted PDF can return `invalid` rather than
`encrypted`; neither result includes content. Budget for two readers per
guard process plus the host, message buffers and optional classifier.

#### Direct local reader and separate broker

These modes use [a disposable reader](converter/isolate.sh) on Debian/Ubuntu
with `mount`, `prlimit`, `setpriv` and `capsh` in addition to the common
prerequisites. Leave `MAIL_CONVERTER_NATIVE` unset.

**Direct local reader.** On a compatible host, set `MAIL_CONVERTER_PACKAGES`
to a dedicated absolute directory containing only reader dependencies.
Install them separately from the guard's virtual environment and never put
that directory on the guard's Python path. Leave all broker settings unset.
For example, with the directory prepared by an administrator:

```sh
export MAIL_CONVERTER_PACKAGES=/opt/reader-packages
python3.12 -m pip install --only-binary=:all: --target "$MAIL_CONVERTER_PACKAGES" -r converter/requirements.txt
```

Run the [local guard](#local-imap) with this variable and enable previews
only after a synthetic test. No broker, bearer token for the converter,
queue or Azure account is required. The reader shares the host kernel; use
the separate broker if you need a separate machine boundary. Allow for up
to two readers (384 MiB of virtual address space each) per guard process
in addition to the guard, classifier and message buffers.

The unified container image (`Dockerfile`, target `guard`) already bundles
`/opt/reader-packages` with `MAIL_CONVERTER_MODE=contained` and Horizon Labs
ONNX. On hosts with working user namespaces, `MAIL_CONVERTER_MODE=unshare`
retains the `unshare`/`chroot` path. `MAIL_CONVERTER_PACKAGES` is prohibited
on Functions, including in the native build. Use the native option above or an
external gateway there.

**Separate broker.** Run [the broker](converter/serve.py) on a dedicated
host without mail credentials, cloud identity or agent access. Keep its
random credential (at least 32 printable ASCII characters without spaces)
outside the mounted directories.

```sh
python3.12 -m venv broker-env
broker-env/bin/python -m pip install --only-binary=:all: -r requirements-local.txt
broker-env/bin/python -m pip install --only-binary=:all: --target "$CONVERTER_PACKAGES" -r converter/requirements.txt
export CONVERTER_PACKAGES CONVERTER_TOKEN_FILE
broker-env/bin/python converter/serve.py
```

Set both paths to dedicated absolute locations before running the commands.
The broker listens at `127.0.0.1:8093/convert` and authenticates a separate
bearer token. For remote access use a protected HTTPS gateway, restrict it to
the guard, disable body logging, caching and disk buffering, cap inputs and
concurrency, and deny all unnecessary egress. On the guard set
`MAIL_CONVERTER_URL` to an HTTPS URL with the exact path `/convert`, no
query or fragment, and set either:

- `MAIL_CONVERTER_RESOURCE`: the Entra resource URI. The gateway must verify
  tenant, audience and the guard's specific managed identity, then replace
  Authorization with the broker credential. The broker does not trust identity
  headers or accept Entra tokens directly.
- `MAIL_CONVERTER_TOKEN_FILE`: the separate shared credential. Plain HTTP
  is accepted only for loopback. Never give this credential to the agent.

#### Isolation and limits

Each reader runs in private user,
network, mount, IPC and PID namespaces. It drops capabilities
and uses a read-only chroot. The local and broker roots contain libraries,
interpreter, parser, dependencies and an entropy source; the native root
is empty. Input is stdin, not a path. Limits: 384 MiB virtual
memory, 8 CPU seconds, 12 seconds wall time, 1 MiB output, 200,000 extracted
characters, 16 sheets, 10,000 cells and 8,192 characters per cell. ZIP accepts
up to 32 entries; Office packages up to 256 internal entries. Stored/deflated
members share a 32 MiB expansion budget including the selected Office package;
8 MiB per outer member, 16 MiB per internal part. Excessive ratios, unsafe
paths, links, collisions and encryption fail closed. No unsandboxed fallback.
Protect the host as a separate trust boundary; keep its kernel and libraries
patched. If the host cannot enforce isolation, leave file features off.

## Local IMAP

After [staging the SDK](#build-inputs), create three files outside the Docker build context,
readable only by container UID 10001: `user` (mailbox login), `password`
(provider app password) and `token` (random printable ASCII, at least 32
characters without spaces). Generate the token with a secret manager or
Python's `secrets.token_urlsafe(32)`. Set `SECRET_DIR` to the absolute path
of this directory. Only share the guard token with the client.

```sh
docker build -t agent-mail-guard .
docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 -v "$SECRET_DIR:/run/secrets:ro" \
  -e MAIL_TOKEN_FILE=/run/secrets/token -e IMAP_USER_FILE=/run/secrets/user \
  -e IMAP_PASSWORD_FILE=/run/secrets/password -e IMAP_HOST=imap.seznam.cz \
  agent-mail-guard
```

Without Docker, install `requirements-local.txt` on Python 3.12, set those
file paths (or direct `MAIL_TOKEN`, `IMAP_USER`, `IMAP_PASSWORD`,
`MAIL_APPROVAL_API_TOKEN`, `MAIL_APPROVAL_SITE_TOKEN` environment variables),
`MAIL_BACKEND=imap` and `IMAP_HOST`, then run `python local_server.py`.
`MAIL_GUARD_MODE` defaults to `local` unless `MAIL_GUARD_MODE=azure` or
`WEBSITE_HOSTNAME` is set. The server listens on `MAIL_BIND` (default
`127.0.0.1` locally, `0.0.0.0` in Azure mode and Docker), `MAIL_PORT` or
`PORT` (default `8080`, `MAIL_THREADS` default `8`). `GET /healthz` returns
`200 {"status":"ok"}` without authentication or external I/O. It checks
`Authorization: Bearer <token>` on every mail request and ignores identity
headers. The optional [owner channel](#owner-site-setup) uses a different
automatically generated token and only accepts loopback connections.
Isolate container networks and ports. Use a TLS reverse proxy for remote
clients; never expose plaintext HTTP to the network.

IMAP uses trusted TLS on `IMAP_PORT` (default 993), LOGIN, EXAMINE, UID SEARCH
and UID FETCH with BODY.PEEK. For Seznam, enable IMAP and use an application
password where required. Protect it even on a read-only host: it may allow
writes elsewhere. Securely injected `IMAP_USER` and `IMAP_PASSWORD`,
`*_FILE` paths or Key Vault (`IMAP_VAULT_URL` + `IMAP_USER_SECRET_NAME` /
`IMAP_PASSWORD_SECRET_NAME`, or legacy `KEY_VAULT_URI` + `IMAP_USER_SECRET` /
`IMAP_PASSWORD_SECRET`) are supported.

**IMAP queries:** up to 64 terms. Use `from:`, `to:`, `cc:`, `bcc:`, `subject:`,
free text, `"phrase"`, `-term`, `AND`, `OR`, `(from:a OR to:a)`, `subject:(one OR two)`,
`after:`/`before:` with `YYYY/MM/DD` or `YYYY-MM-DD`, `newer_than:`/`older_than:` with `d`,
`m` (30 days) or `y` (365 days), `larger:`/`smaller:` with optional K/M, `is:read`,
`is:unread`, `is:starred`, `in:folder`, `in:anywhere`, `has:attachment`, `filename:name`
and `-filename:name`. Junk and trash are skipped by default, not forbidden. Non-ASCII
header search depends on provider support for UTF-8 literals; candidates are also
decoded locally.

Recent UIDs per folder are sorted by internal date. Search pages use offsets,
not snapshots. Attachment filtering happens after pagination. Messages over
40 MiB are withheld; the 64 MiB page budget can shorten a search.

## Azure Container Apps Express

[deploy/aca-express.bicep](deploy/aca-express.bicep) deploys the unified GHCR
monolith (`ghcr.io/tkubica12/agent-mail-guard:<tag>`) in a stateless
`Microsoft.App/managedEnvironments@2026-03-02-preview` (`environmentMode: 'Express'`,
no VNet, no Front Door, no `Secret` volumes) with `minReplicas: 0`,
`maxReplicas: 4`, `concurrentRequests: '20'`, `1.0` vCPU / `2Gi` RAM,
readiness and liveness probes on `GET /healthz`, a user-assigned managed
identity (`AZURE_CLIENT_ID`), and private Blob Storage plus an optional Key
Vault gated by an Enforced Network Security Perimeter (`subscription-identities`).

With `MAIL_GUARD_MODE=azure`, `local_server.py` verifies Entra ID v2 app-only
RS256 JWTs in-process ([guard/entra.py](guard/entra.py)) via the tenant JWKS
endpoint (`https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`)
and ignores `X-MS-CLIENT-PRINCIPAL-*` headers:

| Setting | Meaning |
|---|---|
| `MAIL_GUARD_MODE` | Set `azure` for ACA Express (default `local` unless `WEBSITE_HOSTNAME` is set). |
| `AZURE_CLIENT_ID` | Client ID GUID of the user-assigned managed identity passed as `client_id` to `IDENTITY_ENDPOINT`. |
| `ENTRA_TENANT_ID` | Entra tenant GUID (`iss` must equal `https://login.microsoftonline.com/{tenant}/v2.0`, `ver == "2.0"`). |
| `ENTRA_AUDIENCE` | Accepted API client GUID or `api://<GUID>` (normalized on both configuration and token `aud`). |
| `ALLOWED_CALLER_OBJECT_IDS` | Comma-separated service principal object IDs permitted on mail routes. |
| `ENTRA_CALLER_ROLE` | Required app role for mail routes (default `MailGuard.Read`; empty string allows OID-only). Delegated tokens (`scp` or `idtyp != "app"`) are always rejected. |
| `MAIL_APPROVAL_SITE_OBJECT_ID` | Optional Entra object ID of Agent Approval Kit, strictly disjoint from `ALLOWED_CALLER_OBJECT_IDS`, permitted only on `POST /api/owner_enrollment`. |
| `ENTRA_ENROLLMENT_ROLE` | Required app role for `POST /api/owner_enrollment` (default `MailGuard.OwnerEnrollment`; must differ from `ENTRA_CALLER_ROLE`). |
| `IMAP_VAULT_URL`, `IMAP_USER_SECRET_NAME`, `IMAP_PASSWORD_SECRET_NAME` | Key Vault URI and secret names fetched with the UAMI when `MAIL_BACKEND=imap`. |

```sh
az bicep build --file deploy/aca-express.bicep --stdout > /dev/null
```

## Azure Functions

The [Bicep template](deploy/main.bicep) targets Linux Flex Consumption,
Python 3.12. Prepare a resource group with role-assignment permissions, a
single-tenant Entra API registration accepting v2 tokens, and a separate
caller identity. Use the API client ID as audience. The template does not
create the mailbox, app registration, gateway, consent, vault or source grants.

1. Deploy with `name`, `apiClientId`, `callerClientId`, `callerObjectId`,
   `backend` and `endpoint`. For IMAP set `imapHost` (default `imap.seznam.cz`).
   `attachmentPreviews` and `attachmentOriginals` default to false. For either,
   set `nativeReader=true` with a [native package](#native-functions-reader)
   **or** leave it false and supply `converterUrl` and `converterResource`
   for a separate [gateway](#converter-host). Originals also require the
   [owner site](#owner-site-setup) with its own managed identity.
   `historicalAccess` defaults to false, independently of file approvals.
   Do not pass mailbox credentials. Record `guardPrincipalId`, `guardUrl` and
   `guardStorageName`.
2. Grant only the guard's system-assigned identity access to the source:
   **IMAP** uses a dedicated Key Vault URI as `endpoint` (`KEY_VAULT_URI`).
   Grant Key Vault Secrets User on `imap-user` and `imap-password` only
   (`IMAP_USER_SECRET`, `IMAP_PASSWORD_SECRET`). **Gmail** uses an existing
   consented Azure Connector Gateway HTTPS MCP URL (`GMAIL_GATEWAY_MCP_URL`)
   as `endpoint`. Limit invoke/read access to that server and connection,
   and tools to `gmail_SearchEmails` and `gmail_GetEmail`.
3. Before deploying code, require HTTPS and Easy Auth on **all** routes.
   Restrict issuer, audience, application and caller. No exclusions or direct
   worker access. The anonymous Functions binding relies on the platform to
   [validate tokens and inject headers](https://learn.microsoft.com/azure/app-service/configure-authentication-user-identities).
   The app checks `WEBSITE_HOSTNAME`, provider `aad` and, on mail routes,
   membership in comma-separated `ALLOWED_CALLER_OBJECT_IDS`. It separately
   restricts enrollment to the site principal. It does not verify Entra tokens
   independently. Never use this host as a standalone server.
4. [Stage the SDK](#build-inputs). Build with Python 3.12 and `uv` using your approved Python index. The
   packager omits installer locks and command launchers that may contain
   local build paths. With an authenticated Azure CLI, deploy the prebuilt
   ZIP without remote build.
   For [embedded Horizon](#horizon) or the [native reader](#native-functions-reader),
   use the corresponding build options and ZIP instead.

```sh
az bicep build --file deploy/main.bicep --stdout > /dev/null
python deploy/package.py --index "$PACKAGE_INDEX"
az functionapp deployment source config-zip --resource-group "$GROUP" \
  --name "$APP" --src dist/guard.zip --build-remote false
```

Check anonymous and unlisted callers are rejected, then use an approved
caller with synthetic mail before switching clients. Keep a rollback package.

The guard requests managed identity tokens for `https://apihub.azure.com`
or `https://vault.azure.net`, plus storage and the optional converter as
configured. Gmail uses Gmail search syntax. The gateway
client accepts MCP JSON or SSE (2025-03-26), up to 64 MiB per response and
25 results per call. Missing or truncated bodies trigger a full read.

## HTTP API

Send authenticated `POST` requests with `Content-Type: application/json`.
Use a JSON object, not query parameters. Use JSON integers and booleans.
The server chooses the mailbox and policy.

| Path | JSON fields and defaults | Response |
|---|---|---|
| `/api/policy` | `{}` | `access`, `max_age_days`, `max_results`, `max_chars`, `max_mb`, `attachment_previews`, optional `attachment_preview_batch`, `attachment_originals`, `attachment_max_bytes`, `daily` caps and `exceptions`. No mail access or quota charge. |
| `/api/search` | `query=""`, `max_results=20`, `page_token=""` | `count`, `withheld`, `emails`, `next_page_token` |
| `/api/sync` | `cursor=""`, `max_results=20` | `count`, `withheld`, `emails`, `next_cursor`, `has_more` |
| `/api/read` | `message_id` required, `max_chars=20000` | Summary plus `cc`, `body`, `body_chars`, `body_truncated`, `redactions`, eligible `attachments` inventory |
| `/api/attachments` | `message_id`; optional `include_inline_images` (boolean) and `max_mb` are only validated | [Inventory](#attachments) only, never file bytes |
| `/api/attachment_preview` | `message_id`, `attachment_id`, optional `member_id`, `max_chars=20000` | Screened document or ZIP listing |
| `/api/attachment_previews` | `message_id`, `attachment_ids` (1–5 distinct), optional total `max_chars` | Ordered [per-file results](#selective-previews), ZIP listings only |
| `/api/prepare_attachment` | `message_id`, `attachment_id` | File request code and polling ID, not permission |
| `/api/attachment_status` | `request_id` | Status or one approved original for an isolated client |
| `/api/prepare_exception` | `start_date`, `end_date`, `reason`, optional `duration_minutes`, `max_searches`, `max_reads`, `max_previews` | [Archive search session](#historical-access) request code and polling ID, not permission |
| `/api/exception_status` | `request_id` | Request status or `approved` with active `grant` lease |
| `/api/exception_search` | `grant_id`, `query=""`, `max_results=20`, `page_token=""` | Sanitized summaries strictly within the approved UTC window plus updated `grant` |
| `/api/exception_read` | `grant_id`, `message_id`, `max_chars=20000` | Sanitized message plus optional attachment inventory (no bytes) and updated `grant` |
| `/api/exception_attachment_preview` | `grant_id`, `message_id`, `attachment_id`, optional `member_id`, `max_chars=20000` | Sanitized document preview or ZIP listing within the approved UTC window plus updated `grant` |
| `/api/revoke_exception` | `grant_id` or `all: true` | Immediately revokes one or all active archive leases for the caller |

Only the [owner site](#owner-site-setup) can call `POST /api/owner_enrollment`.
Its credentials cannot call the mail routes above.

Example search: `{"query":"from:library@example.org newer_than:30d","max_results":5}`.
Reuse `next_page_token` as `page_token` with the same query. Pass `id` unchanged
as `message_id`. Summaries contain `id`, `thread_id`, `date`, `from`,
`sender_name`, `to`, `subject`, `snippet`, `unread`, `has_attachments`, `labels`,
not bodies. A withheld row keeps the ID, booleans, a fixed subject marker,
`security_withheld: true` and `security_category`. A withheld read has
`body: null` and `note`. A blocked file inventory never includes bytes.

Requests are limited to 16 KiB. Character limits: query 2,048, page token
4,096, sync cursor 12,000, ID 1,024. Ordinary requests clamp to 1–100 results,
500–200,000 body characters. The file limit never exceeds 8 MiB. Lower
operator caps take precedence. See [historical access](#historical-access)
for strict limit errors.

**Errors:** `400` invalid input, `401`/`403` unauthorized, `404` unavailable
ID or route, `409` stale sync window or active request, `413` request size,
`422` policy limit, `429` quota or rate limit, `502` provider, configuration
or processing failure, `503` unavailable policy, quota, approval verification
or incomplete sync.
Provider errors are not returned to the caller.

Only `/api/exception_status` and `/api/attachment_status` return these exact
HTTP `503` errors:

- `{"error":"approval_poll_unavailable"}`: the guard could not read the Kit
  task due to a timeout or connection failure. No final evaluation was sent.
- `{"error":"approval_reevaluation_unavailable"}`: the final exchange failed.
  The Kit may already have processed the POST.

Neither error means denial, `pending` or a mail provider failure. **This
call** did not consume consent or access mail. Another collector may have
succeeded. Only exact `503 {"error":"approval_poll_unavailable"}` is safe
to retry as a read-only poll (waiting at least 5 seconds; `mail_reader.py`
performs up to two automatic retries after 5 s and 8 s). **Stop polling on
`approval_reevaluation_unavailable` and any other error; do not
automatically retry or prepare again.**
No `Retry-After` is sent. Do not infer this condition from other `503`
responses. An approved archive session returns HTTP `200` with
`{"status":"approved","grant":{...}}`, and an archive search with no matches
returns HTTP `200` with `{"count":0,"withheld":0,"emails":[],"next_page_token":null,"grant":{...}}`.

## MCP

Install `requirements-mcp.txt` in a separate client environment and start
[mail_reader.py](mail_reader.py) with `python mail_reader.py` over stdio.
The adapter also needs `guard/azure.py` and `guard/__init__.py`.

- `MAIL_GUARD_URL`: base URL without `/api`. Use HTTPS, or
  `http://127.0.0.1:8080` with `MAIL_TOKEN_FILE` for local access.
- `MAIL_TOKEN_FILE`: path to the guard bearer token. Alternatively set
  `MAIL_GUARD_RESOURCE` to the API resource URI for an Azure App Service
  managed identity. Without either, a trusted upstream must authenticate
  HTTPS requests. The client ignores environment proxies and redirects.
- `MAIL_GUARD_MAILBOX`: tool prefix, default `mail` (1–32 lowercase ASCII
  letters, digits or underscores).

`mail_search`, `mail_sync` and `mail_read` return JSON and never save files.
The adapter reads `/api/policy` at startup to set tool limits. Only HTTP
`404` on this call selects just the three tools above, with no advertised
server limits. Other errors, including `403`, `5xx` and an invalid policy,
stop discovery. Restart after changes; `mail_policy` retrieves current
caps. When enabled, `mail_prepare_exception`, `mail_exception_status`,
`mail_exception_search`, `mail_exception_read`, `mail_revoke_exception` and
(when attachment previews are also enabled with `max_previews > 0`)
`mail_exception_attachment_preview` manage archive search sessions, **never
approval**. Both status tools surface the two `503` codes above as tool errors,
never as mailbox results. No bulk download tool is exposed.

`mail_attachment_preview` appears when enabled. `mail_attachment_previews`
also requires `read` and the advertised `attachment_preview_batch` capability.
It takes the same fields as the [batch API](#selective-previews).
For original files also
set `MAIL_GUARD_DOWNLOAD_DIR` on the adapter to an existing, absolute,
operator-controlled private directory mounted into a restricted sandbox.
The adapter **does not create a sandbox**. Isolate it from executable paths,
secrets, symlink changes and other users. Only then are `mail_prepare_attachment`
and `mail_attachment_status` registered. On completion the adapter checks the
size and SHA-256 and writes a new random `.bin` file, returning its path and
metadata, not base64. Do not execute it. Arrange secure cleanup separately.

## Sync

Start with `POST /api/sync` and `{}`. After processing, commit results and
`next_cursor` together, even for empty pages. When `has_more` is true, send
`{"cursor":"<next_cursor>"}`
immediately. Otherwise save it for the next poll. Retry failures from the
input cursor. Save the last completed window for recovery and deduplicate by
mailbox and message ID. Keep cursors private and separate for each mailbox.
Policy changes may require a rescan.

- **Gmail** uses search, not Gmail History. The first window starts at epoch.
  Each ends 30 seconds behind the clock, stays fixed across pages and overlaps
  the next by 300 seconds. The connector must honor epoch `after:`/`before:`
  and page tokens. Default search exclusions apply. Expired tokens require
  restarting from the last completed window. Late indexing, backdated imports
  or mailbox changes during pagination may require periodic full scans.
- **IMAP** snapshots UIDNEXT and UIDVALIDITY for searchable folders and reads
  ascending UIDs. New arrivals and folders wait for the next window. Removed
  folders or generation changes require a rescan (`409`). Missing metadata
  and oversized checkpoints prevent advancement.

Sync reports arrivals, not deletions or every flag or label change. It can
repeat messages. Withheld and incomplete rows count as processed IDs; review
their categories before saving the cursor.

## Quotas

Set a stable `MAIL_MAILBOX_ID` and at least one positive integer:
`MAIL_DAILY_OPERATIONS`, `MAIL_DAILY_MESSAGES`, `MAIL_DAILY_BYTES`. Omitted
limits are unlimited. UTC days are keyed by mailbox and authenticated caller.
Local clients share a single bucket even after token rotation.

Valid request shapes reserve an operation before provider access, including
failed attempts. Before release, the guard charges the summary count (including
withheld rows), one message per read or attachment response, and uncompressed
JSON bytes including base64. **Batch previews** reserve **one operation and
one message per requested ID** together before provider access, even for
unavailable or withheld items. The final serialized JSON bytes are charged
once before releasing any result. File preparation and collection each count as a message; status-only polls do
not. Historical session preparation and status polls charge operations and
bytes, not messages; `exception_search` charges returned rows, `exception_read`
and `exception_attachment_preview` charge one message each, and
`revoke_exception` bypasses quotas so active leases can always be revoked. An
internal retry of a Kit status GET does not incur another charge. Separate
client requests do.
A limit blocks the entire result (`429`); storage failure prevents release
(`503`). A lost response does not refund charges. Quotas limit release, not
provider or detector work.

- **Local:** use `MAIL_QUOTA_DB` on a durable writable SQLite volume. Mount
  its directory including journals for UID 10001. All processes must share
  the same host, file and filesystem locks. Do not use network mounts.
- **Azure:** use `MAIL_QUOTA_BLOB_URL=https://<storage>.blob.core.windows.net/mail-guard-quotas`
  across replicas. Grant the guard Blob Data Contributor or equivalent on
  the private container. The template creates it and accepts `dailyOperations`,
  `dailyMessages`, `dailyBytes` (zero omits a limit). Writes use ETags and
  exclusive creation.

Only aggregate counters and dated hash keys are stored. Protect them from
edits and deletion. Manage retention outside the app, preserving current days.

## Horizon

Optional prompt injection detection runs [Horizon Labs Prompt Injection Guard Small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/tree/e06f9626dc214338093993e1ac7a6bc687b1a555)
locally. Obtain only `tokenizer.json` and `onnx/model_quantized.onnx` from
that revision under its Apache 2.0 terms. Keep them in a trusted read-only
directory outside the checkout. The [loader](guard/horizon.py) checks sizes
and SHA-256 before parsing, downloads nothing and runs no model repository code.

| `MAIL_DETECTOR` on the guard | Behavior |
|---|---|
| Unset | `embedded` in the unified GHCR image and `--horizon` ZIP builds; `off` in source and non-horizon ZIP builds |
| `embedded` | In-process Horizon Labs ONNX (lazy-loaded on first evaluation; default in the unified GHCR image) |
| `local` | Separate authenticated worker on loopback |
| `off` | Explicitly skip the model (for tests), never the mandatory rules |

Empty or unknown values reject mail requests. There is no fallback. A detection
in the message withholds its text and files (`document_attack`). A detection
during document inspection blocks that file's preview and original, not the
other files in a batch. An unavailable detector withholds content
(`detector_unavailable`) or fails the request; sync returns no checkpoint
on failure. A negative result is not permission to follow instructions.

The model sees masked headers, contact details, labels, generated links,
previews, full text including removed history and available filenames/types.
For a document request it also sees masked extracted text and archive names,
not raw file bytes. It checks up to 4,800 characters per chunk
with 256 overlap, using CPU ONNX Runtime in 512-token windows with 64 overlap.
An injection score at least as high as the safe score counts as a detection.

**Embedded:** set `MODEL_DIR` to the asset directory at build time:

```sh
python deploy/package.py --index "$PACKAGE_INDEX" --horizon "$MODEL_DIR"
```

Deploy `dist/guard-horizon.zip` privately without remote build. It contains
Linux x86-64 dependencies and the verified files under `models/horizon/`.
Never publish the ZIP or weights. No additional service or credential is
needed, but the runtime shares the guard's identity and memory. Each Python
process initializes once on the first eligible message, serializes inference
and requires restart after failed initialization. Start with one worker,
small pages and enough memory for both model and host. Avoid 512 MB instances.
Measure cold starts, long messages and concurrency before sizing.

The Bicep `detector` parameter accepts `embedded`, `off` or `''` (default,
omit the setting). Set `embedded` explicitly to reject an accidental switch
to the small ZIP. Missing assets never disable inspection in the private build.

**Separate worker:** install `requirements-worker.txt` in an isolated Python
3.12 environment. Set `MAIL_PROMPT_MODEL` to the asset directory on the worker.
Give both worker and guard a separate random ASCII secret of at least 32
characters via `MAIL_PROMPT_TOKEN_FILE`. Set `MAIL_PROMPT_PORT` on both if
not using 8091. Run [prompt_worker.py](prompt_worker.py) with
`python prompt_worker.py` and set `MAIL_DETECTOR=local` on the guard.
Use a protected loopback network namespace. Never expose the port or give
the worker mailbox credentials, managed identity access or agent access.

## Historical access

This optional flow opens a time- and budget-limited **read-only archive search
session (lease)** outside a positive `MAIL_MAX_AGE_DAYS` limit. It requires
`MAIL_ACCESS=read`. Only the age window changes within the approved UTC range.
Sender, folder, masking, pickup redaction, security withholding, prompt
injection detection and quotas still apply. Archive sessions never release
unredacted original files, never send mail and never change normal permissions.

Do not enable this if the agent can operate the owner's device, access the
Google session or passkey, or modify either deployment (code, settings or
package). Keep enrollment, passkey sync and recovery outside the agent's reach.
Use a trusted device and a bookmarked approval site, not an unsolicited link.
The guard itself [verifies each approval](#decision-verification).

### Request, review and lease lifecycle

1. Read `/api/policy`. `exceptions` gives `enabled`, `max_days`, `max_minutes`,
   `max_searches`, `max_reads`, `max_previews` and the caller's `active_grants`
   (grant IDs, date ranges, expiry timestamps and remaining budgets — no mail
   content). With `MAIL_EXCEPTIONS=true`, out-of-range page and body limits,
   disabled inventory, restricted reads and recognized out-of-window date
   predicates return `422`. [Batch previews](#selective-previews) return `400`
   for invalid budgets. No policy error creates a request or notification.
   Age-limited searches include `scope_note`. Date syntax checks are hints; the
   guard checks every result. With the switch off all six archive routes return
   `404`.
2. Only on explicit user request, send `/api/prepare_exception` a body such as
   `{"start_date":"2023-01-01","end_date":"2024-01-01","duration_minutes":15,"max_searches":10,"max_reads":5,"max_previews":3,"reason":"Find 2023 ACME contract and PDF"}`.
   Use full UTC days from 1971, start inclusive and **end exclusive**, entirely
   older than the normal window (`start < end <= today_utc - max_age_days`).
   `reason` is 3–240 characters without control or formatting characters.
   `max_previews` is strictly `0` when `MAIL_ATTACHMENT_PREVIEWS` is off.
3. The response contains `status: "pending"`, `request_id`, `user_code`
   (eight characters grouped 4-4), fixed `verification_uri`, `expires_at`
   and `interval` (five seconds). The request lasts five minutes from issue.
   One request can be active per mailbox. Identical retries by the same caller
   reuse it; conflicts return `409`. At most three new requests per rolling
   15 minutes. The Kit limits code attempts independently.
4. Show `user_code` and the fixed `verification_uri` to the
   [enrolled owner](#owner-site-setup). With optional Kit Web Push, the
   owner opens the notification, signs in and compares the code without
   retyping it. Otherwise they sign in at the bookmarked site and enter the code.
   Check the mailbox, operation, exclusive UTC end date, duration, search/read/preview
   budgets, reason and expiry. Each review replaces the previous challenge.
   Approval requires fresh WebAuthn user verification even when signed in. The
   code, login, click, polling ID or a stored status alone cannot grant access.
5. As the original caller, poll `/api/exception_status` with `{"request_id":"…"}`
   only after `pending`, at least five seconds after the last reply. Never
   overlap polls: the interval is not a response timeout. Stop on
   `denied`, `expired`, `consumed`, `approved` or an error. A `429` can mean
   throttling or a quota limit. Only one poll can receive `status: "approved"`
   with a `grant` object (`grant_id`, `start_date`, `end_date`, `expires_at`,
   `remaining_searches`, `remaining_reads`, `remaining_previews`, `reason`).
6. Use the lease iteratively with the same caller identity:
   - `POST /api/exception_search`: atomically checks `grant_id`, caller, policy
     `binding`, expiry and decrements `remaining_searches` **before** querying
     the provider. Supports full search (`from:`, `to:`, `cc:`, `subject:`,
     body text, `has:attachment`, `filename:`, `AND`/`OR`, negation, narrower
     dates) on Gmail and IMAP, while enforcing `[start_date, end_date)` in both
     the provider query and strict post-filtering (`start <= received(msg) < end`).
     Returns sanitized summaries only (no bodies).
   - `POST /api/exception_read`: atomically verifies the lease and decrements
     `remaining_reads` before fetching the message, rejects messages outside
     `[start_date, end_date)` or policy (`422`), runs full `Guard.read_result`
     sanitization and detection, and includes attachment inventory (no bytes)
     when previews are permitted.
   - `POST /api/exception_attachment_preview`: permitted only when
     `policy.attachments` is enabled and `remaining_previews > 0`. Atomically
     decrements `remaining_previews` before loading the message or invoking the
     isolated converter, rejects messages outside `[start_date, end_date)`, and
     applies the same isolated conversion, screening and pickup redaction as
     ordinary previews. Never returns raw original bytes.
   - `POST /api/revoke_exception`: immediately deletes one lease (`grant_id`) or
     all active leases (`all: true`) for the caller from the guard's private
     store. Subsequent calls with a revoked `grant_id` fail immediately (`404`).

The guard consumes approval consent atomically **before** committing the lease,
and decrements each operation budget atomically in SQLite (`BEGIN IMMEDIATE`)
or Azure Blob Storage (ETag CAS) **before** contacting the mail provider.
Any policy, limit, backend, detector or mailbox change invalidates existing
leases via `binding`. A lost response, expiry, quota failure or detector outage
cannot authorize a repeat or refund a budget unit. Never automatically prepare
another request.

### Decision verification

The guard enforces both historical archive sessions and [originals](#one-original).
The Kit hosts the review UI and decision API. **No database is shared.**
Only the guard may read or write its trust, single-use and lease state.

- **Enrollment.** The Kit calls `POST /api/owner_enrollment` directly, not
  through the agent. Both services check signed Google ID tokens, the
  allowlisted address, issuer, subject, audience, freshness and nonce.
  The guard issues a five-minute challenge. A second Google nonce binds the
  application, audience, origin, owner, guard issuer, passkey and challenge.
  The guard verifies the registration, including user presence and verification,
  and atomically pins only the first key. This route accepts at most 16 KiB
  and 20 attempts per minute per binding. It never calls a mail provider.
- **Request.** Only explicit prepare calls start the flow. The guard stores a
  private snapshot of the caller fingerprint, mailbox, application, owner,
  audience, operation, purpose, exact parameters, request ID and expiry.
  It asks the Kit to evaluate the operation, then opens an idempotent request
  only for an approval-required response. The Kit sees these parameters,
  including the date range, budgets and reason (or sanitized file metadata and
  digests for originals), not message bodies, file bytes or provider credentials.
- **Collection.** The guard checks caller and operation, polls the Kit and
  requests a fresh evaluation. It verifies the WebAuthn assertion over its
  own snapshot and review nonce with the key it pinned, including origin,
  RP ID, credential ID, signature, presence and user verification. A remote
  status or decision alone is insufficient. The guard atomically consumes
  the matching snapshot in SQLite or by conditional Blob write before
  issuing a lease or retrieving an original. It checks current mail policy,
  scope, quotas, deadline and, for an original, message and file contents again.

Only the original caller can collect the result. Once consent is consumed,
a failed or lost result cannot be collected again. A Kit outage before
consumption can leave a request pending locally until expiry. A `404` is
not `pending`. See
[diagnosing a wait](docs/approval.md#diagnosing-a-wait) before taking any
further action. A bound terminal replay reads the existing status without a
Kit call or rewriting the approval record. Reserving an active poll and
consuming a grant still require acknowledged writes.
The guard can retry up to twice (3 attempts total) on fresh connections
after a dropped connection or timeout before the task GET response headers.
Before the final evaluation POST it conditionally
extends the same poll's reservation and reuses its connection within
30 seconds if the service and credential match. The POST is never retried.
Never retry the whole operation to recover a lost result.
For enabled approvals, `/api/policy` checks the guard's approval client
settings and returns `503` if required values are missing. It does not
verify enrollment, converter readiness or network reachability.

**Trust limits.** Whoever controls the designated Google account at first
enrollment can register. Protect both deployments: the passkey signs a
challenge, not a human-readable display. A modified review site could mislead
the owner. A writer to the guard's private storage could replace the pin or
roll back consumption. Do not restore old state while requests are valid.
Treat deployment packages, storage administration and settings as privileged.

### Owner site setup

Follow the [Kit v0.2.4 deployment guide](https://github.com/tkubica12/agent-approval-kit/blob/v0.2.4/deploy/README.md)
to run it separately with its own storage and Google OAuth client.
Keep `MAIL_EXCEPTIONS` and `MAIL_ATTACHMENT_ORIGINALS` off during setup.
Use a distinct app per guard and one fixed owner per mailbox. Configure
these values on the guard to match the Kit registry:

| Guard setting | Kit value |
|---|---|
| `MAIL_APPROVAL_ORIGIN` | `KIT_ORIGIN`, a stable lowercase HTTPS origin without a port, path or trailing slash |
| `MAIL_APPROVAL_APP_ID`, `MAIL_APPROVAL_AUDIENCE` | App key and its `audience`, not an Entra token audience |
| `MAIL_APPROVAL_OWNER`, `MAIL_APPROVAL_OWNER_EMAIL` | Owner alias and its allowlisted Google address |
| `MAIL_APPROVAL_GOOGLE_CLIENT_ID` | `KIT_GOOGLE_CLIENT_ID`; the OAuth secret stays in the Kit |
| `MAIL_MAILBOX_ID` | Resource `id`; use `type: "mailbox"` and that owner alias |

Use stable aliases of 1–80 ASCII letters, digits, dots, underscores or hyphens,
starting with a letter or digit. Never repoint a mailbox alias. Use
[operations.json](deploy/operations.json) as the resource's `operations`
object, keeping the entries you allow. Use `{}` for enrollment only.
Its bilingual titles, labels and field types define the review. Each operation
uses its own name as purpose: `history` or `attachment`. Callers cannot set
these bindings.

**Azure Functions**

1. Deploy the guard and [Kit on Azure Functions Flex Consumption](https://github.com/tkubica12/agent-approval-kit/blob/v0.2.4/deploy/README.md#azure-functions-flex-consumption)
   with separate managed identities and storage.
   In the Kit app entry set `enrollment_url` to the guard's
   enrollment endpoint (e.g. `https://guard.example.org/api/owner_enrollment`) and `enrollment_resource`
   to the guard API registration. Use the client GUID or a registered
   `api://<GUID>` URI. If assignment is required, give the Kit identity a
   dedicated enrollment-only role, never a mail role.
2. Set `approvalOrigin`, `approvalAppId`, `approvalAudience`, `approvalOwner`,
   `approvalGoogleClientId`, `approvalOwnerEmail`, `approvalSiteObjectId`
   and `approvalSiteClientId` in [main.bicep](deploy/main.bicep). The site
   IDs identify the Kit managed identity. The guard checks
   `MAIL_APPROVAL_SITE_OBJECT_ID` independently of the mail allowlist and
   rejects any overlap. The template uses the guard name as mailbox ID and
   `MAIL_APPROVAL_TRUST_BLOB_URL` for the private `mail-guard-trust` container.
   Give the Kit no role on the guard's storage.
3. To request decisions set `approvalApiResource` (`MAIL_APPROVAL_API_RESOURCE`)
   to the **Kit** API GUID or registered `api://<GUID>` URI. Use a dedicated
   v2 resource. In the Kit app's `entra` entry pin `tenant_id`, `audience`
   (Kit API client GUID), `client_id` and `object_id` (guard managed identity).
   No shared secret or delegated user token is used.

**Local Docker**

Keep the two databases and the agent's token separate. Mount a persistent
guard-only directory writable by UID 10001 for `MAIL_APPROVAL_TRUST_DB`
(SQLite file). Use a private shared network namespace. Add
`--name guard -e MAIL_PORT=8081 -p 127.0.0.1:8081:8081` to the
[local IMAP command](#local-imap), keeping `-p 127.0.0.1:8080:8080` for the Kit.
In the [Kit's Docker and SQLite instructions](https://github.com/tkubica12/agent-approval-kit/blob/v0.2.4/deploy/README.md#docker-and-sqlite),
replace the Kit's port mapping with `--network container:guard`. Never mount
guard volumes in the Kit. Route HTTPS to the Kit on port 8080 only. Point
the local mail client at port 8081. Never proxy the enrollment route.

- Kit to guard: set `MAIL_APPROVAL_SITE_TOKEN_FILE` to a dedicated absolute
  path on a persistent volume writable only by the guard, not the read-only
  secrets mount. The guard creates a random token on first start.
  Supply it privately to the Kit as `enrollment_token`; use
  `http://127.0.0.1:8081/api/owner_enrollment` as `enrollment_url`.
- Guard to Kit: mount a different random token (`secrets.token_urlsafe(32)`)
  read-only at `MAIL_APPROVAL_API_TOKEN_FILE`. Give the Kit only its lowercase
  hex SHA-256 as `token_sha256` (hash the ASCII token without a newline).
  The API defaults to the public origin. For this loopback setup set
  `MAIL_APPROVAL_BASE_URL=http://127.0.0.1:8080`.
  Never give either service token to the agent.

**First sign-in.** On a trusted device, open the Kit directly, sign in with
Google, select the application if prompted, create a passkey and sign in
with Google again to confirm. Wait for successful registration. No mail, request
code, age cap or call from the guard to the Kit API is required. If the
site reports an error, check [enrollment diagnostics](docs/approval.md#enrollment-diagnostics)
before assuming that the guard did not save the key.

**Enable separately.** For history set `historicalAccess=true`
(`MAIL_EXCEPTIONS=true`) and a positive `maxAgeDays` (`MAIL_MAX_AGE_DAYS`).
Optional ceilings: `exceptionMaxDays` (`MAIL_EXCEPTION_MAX_DAYS`, default
36500, 1–36500), `exceptionMaxMinutes` (`MAIL_EXCEPTION_MAX_MINUTES`, default
60, 1–60), `exceptionMaxSearches` (`MAIL_EXCEPTION_MAX_SEARCHES`, default 25,
1–25), `exceptionMaxReads` (`MAIL_EXCEPTION_MAX_READS`, default 15, 1–15) and
`exceptionMaxPreviews` (`MAIL_EXCEPTION_MAX_PREVIEWS`, default 10, 0–10;
forced to 0 when `MAIL_ATTACHMENT_PREVIEWS` is off). Originals require
`attachmentOriginals=true` (`MAIL_ATTACHMENT_ORIGINALS=true`) and a configured
converter. Disabling either switch stops its operations without replacing the
pinned key.

## Development

Set `KIT_DIR` as in [Build inputs](#build-inputs). From the repository root,
use Python 3.12, a virtual environment and your approved package index:

```sh
python -m venv .venv
. .venv/bin/activate
python deploy/kit.py "$KIT_DIR"
python -m pip install -r requirements.txt -r requirements-local.txt -r requirements-mcp.txt -r converter/requirements.txt -r "$KIT_DIR/requirements-local.txt"
PYTHONPATH="$KIT_DIR" python -m unittest discover -s tests -v
```

Tests use synthetic mail, fake providers, loopback HTTP, a stdio subprocess
and simulated sign-in and authenticator data. No real mailbox is required.
The suite exercises read-only status lookups, mocks Web Push delivery and
checks code comparison and passkey verification. Polling fault tests use
only local peers.
For the additional real Linux reader case, set `MAIL_TEST_READER_PACKAGES`
to the dedicated absolute [reader dependency directory](#converter-host)
and run the suite as an unprivileged user. It exercises all five formats
and a separate ZIP member selection. Otherwise that case is skipped.
On Linux the suite also checks the native reader's pipe handshake, deadline
and output limits. Set `MAIL_TEST_NATIVE_ZIP` to a **trusted** locally built
`--native-reader` ZIP to compare all five formats and selected members with
the reference parser and verify rejection of altered files. The test runs
code from that ZIP in a temporary directory; never use a mail attachment.

The [offline simulator](guard/simulate.py) reads one RFC 5322 message from
stdin (up to 40 MiB). Repeat `--label` for folders and use `--received` with
a timezone-aware ISO 8601 timestamp for age checks. It prints matching content;
use synthetic data only.

To exercise a running worker, set `PYTHONPATH` to the checkout root and use
the worker token file with `python tests/measure_worker.py` and
`python tests/measure_context.py`. For the embedded build, extract the ZIP
to a clean directory on Linux and run
`python3.12 -BIS tests/measure_embedded.py "$EXTRACTED_DIR"`.

To add a provider, implement [Provider](guard/model.py) in a trusted service
and expose only [Guard](guard/service.py) results. Return full decoded text,
mark incomplete messages `complete=False` and keep IDs and cursors opaque.
Never expose provider objects, credentials or raw exceptions as agent tools.
