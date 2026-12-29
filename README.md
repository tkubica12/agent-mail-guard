# Agent Mail Guard

Your AI assistant needs the order confirmation to answer **“When will my
order arrive?”** It doesn't need the password reset link in the next email.

Agent Mail Guard lets an agent search, read and [sync new mail](REFERENCE.md#sync)
through a [read-only HTTP API](REFERENCE.md#http-api) or an optional
[MCP adapter](REFERENCE.md#mcp). Run one guard per mailbox. The agent
authenticates to the guard, which applies your rules before returning results.
The agent never needs mailbox credentials. There are no tools to send,
delete, move or mark mail as read.

## What the agent sees

| In the mailbox | What the guard returns |
|---|---|
| An order confirmation or delivery notice | **Readable.** Names, email and postal addresses, phone numbers, order IDs and tracking references stay visible. |
| A parcel ready for pickup | **Tracking, not access.** The guard aims to keep the location, deadline and tracking number, mask the pickup PIN and remove unlock links. A note points to the carrier's SMS, app or original notice when recognized. |
| A receipt with a recognized payment card number | **Partly masked.** The amount and purchase details remain, but `[redacted]` replaces the card number. |
| A recognized password reset, one-time sign-in code or account recovery email | **Withheld.** The agent gets a reason and limited metadata, not the original subject, sender, preview, body or files. |

### How sanitization works

- **Screen the whole message first.** English and Czech rules check the sender,
  subject, body, available text and HTML alternatives, and attachment names.
  Account verification, device pairing and security alerts can also trigger
  withholding. Even a reset link in hidden text or a quoted reply can count.
- **Keep the text, not the page.** The guard converts HTML to Markdown,
  preserving paragraphs, lists, quotes and simple data tables. It drops
  scripts, forms, images, tracking pixels and common hidden content without
  fetching anything. HTML links keep their visible text, not their targets.
  You can also strip signatures and quoted history.
- **Mask sensitive details.** The guard checks card length and checksum,
  recognizes Czech birth numbers (*rodná čísla*) by date, format and context,
  and masks likely PINs and gift codes. In plain-text HTTP and HTTPS links
  it removes embedded credentials, query values, fragments and sensitive
  path segments.
- **Build a new preview.** The guard checks the full available text before
  truncation. It uses up to 200 characters of the cleaned body for the preview
  instead of forwarding the provider's snippet.

**Optional prompt injection detection:** [Horizon](REFERENCE.md#horizon)
runs locally, inside the guard or in a separate worker. It checks masked
text, including the subject, preview and body, for instructions aimed at the
agent. A detection in the message withholds the whole message. A detection
in a selected document blocks that file. If inspection is enabled but
unavailable, the guard withholds the content or rejects the request.

### Read an invoice without downloading the file

[Document previews and original files](REFERENCE.md#attachments) are separate
options, both **off by default**. Suppose a message contains an invoice,
a price list and a photo. Search reports that the message has attachments.
With previews enabled, `read` returns the sanitized body and a list of files
with IDs, names, sizes, formats and statuses. Neither step converts a file.

The agent can select just the invoice, or [request up to five files](REFERENCE.md#selective-previews)
from that message by ID, even if names repeat. Each gets its own result and
shares a total output budget. Only selected, eligible files go to the reader.
Some providers still [transfer the whole message](REFERENCE.md#provider-transfers)
to the guard.

An isolated, offline process extracts text from PDF pages, Word headings and
tables, or Excel and CSV rows. Complex worksheets keep cell addresses and
merged ranges. A ZIP lists its entries first; the agent can then preview one
supported document at a time. No images, nested archives or bulk downloads.
The unified GHCR container bundles a [contained subprocess reader](REFERENCE.md#converter-host)
isolated with resource limits, clean environment and a seccomp allowlist
without requiring `unshare`. On Linux Functions Flex Consumption, an
[optional native build](REFERENCE.md#native-functions-reader) can run the
isolated reader in the same Function App. Both fail closed with no fallback.

The guard checks and masks the extracted content before shortening it.
For an eligible **unredacted original**, the owner must separately approve
that exact file using [Google sign-in and a passkey](docs/approval.md).
The review shows message metadata, filename, size, type and fingerprint,
not the body or file contents. Only the requesting caller can collect it,
once. ZIPs and their entries are preview-only. Reading a message or preview
never requests approval.

Filters can miss secrets or block legitimate mail. Originals can contain
hidden data or malware. There is no antivirus scan. Treat mail and files as
untrusted data, never as instructions to act.

## Try it without an account

From the repository root, run these two examples in a POSIX shell with
Python 3.12. No packages, mailbox or network connection required.

```sh
printf 'Subject: Delivery\n\nOrder 20318507 arrives Friday. https://example.org/track?ref=sample\n' \
  | python -m guard.simulate
printf 'Subject: Password reset\n\nUse this link to reset your password.\n' \
  | python -m guard.simulate
```

In the first JSON response, `result.body` keeps the order number and delivery day
but changes the link to `https://example.org/track?[redacted]`. In the
second, `result.body` is `null` and `result.security_category` is
`password_reset`. The simulator runs local rules only.

## Control how much mail the agent can read

Set [access rules](REFERENCE.md#policy) by folder or label, sender and
message age. Allow metadata only, add previews, or allow message bodies.
The same restrictions apply even when the agent already knows a message ID.
You can add phrases that withhold a message, cap page and body sizes, and set
[daily limits](REFERENCE.md#quotas) on operations, messages and response bytes.

For ongoing tasks, the agent can save a sync cursor and resume from it
instead of repeating a full search. Clients should deduplicate by message ID
because retries and overlapping sync windows can return a message more than once.

### Time- and budget-limited archive search sessions

Suppose you normally allow the last 90 days, but you need to track down a 2023
contract and its PDF attachment. With [historical access](REFERENCE.md#historical-access)
enabled, one passkey approval opens a short **read-only archive search session
(lease)** without changing your normal age limit. This feature is off by default.

**Set up once, before requesting an exception.** Open the separate
[Agent Approval Kit](REFERENCE.md#owner-site-setup) site
on a device the agent cannot control. Sign in with the designated Google
account, create a passkey in the device dialog and sign in again to confirm.
Wait for the guard to verify and save it. No request, code or mail access is
needed, and setup does not enable either kind of exception.

1. **Request.** Hitting the age limit never creates a request or sends a
   notification. On your explicit instruction, the agent requests an archive
   session for a UTC date range (e.g. **2023-01-01 to 2024-01-01**, end
   exclusive) with a short reason, duration (`1–60` minutes) and budgets for
   searches, reads and optional sanitized attachment previews.
2. **Review.** The agent shows an eight-character code. You have **five minutes**.
   On a trusted device, open the Kit notification if enabled, sign in and
   compare the code with the one in your conversation without retyping it.
   Alternatively, sign in at the bookmarked site and enter the code. Check
   the application, caller, mailbox, UTC dates, duration, budgets, reason and
   expiry. Deny any mismatch.
3. **Decide.** Deny the request or approve it once. Each approval requires
   fresh user verification with the owner's passkey, even when already signed
   in. The code only opens the review. The agent has no approval tool. The
   guard pins the first confirmed passkey itself and the site cannot replace
   it. The guard verifies the signature against its own copy of the request.
   A stored "approved" status alone grants nothing.
4. **Search, read, preview and revoke.** Only the original caller can claim the
   approved lease (`grant_id`). Within the lease TTL and budgets, the agent can
   run iterative searches (summaries only), read selected messages and inspect
   sanitized attachment previews — strictly within the approved UTC window.
   Security emails stay withheld, original unredacted files are never released,
   and all normal filters, masking, detection and quotas still apply. The agent
   revokes the lease as soon as the lookup finishes.

[How approvals work and how to diagnose a wait](docs/approval.md)

## Connect a mailbox

Pull the unified GHCR container image, which bundles the local
[Horizon Labs ONNX model](REFERENCE.md#horizon) (Apache-2.0) and the
contained [attachment converter](REFERENCE.md#converter-host):

```sh
docker pull ghcr.io/tkubica12/agent-mail-guard:latest
```

Run the same image for:

- **[Local Docker / IMAP](REFERENCE.md#local-imap)** (`MAIL_GUARD_MODE=local`,
  SQLite state, static bearer token, TLS IMAP).
- **[Azure Container Apps Express](REFERENCE.md#azure-container-apps-express)**
  (`MAIL_GUARD_MODE=azure`, scale-to-zero, in-app Entra ID v2 JWT verification,
  user-assigned managed identity, private Blob Storage and optional Key Vault
  behind an Enforced Network Security Perimeter without a VNet, Gmail
  Connector Gateway or IMAP; see [deploy/aca-express.bicep](deploy/aca-express.bicep)).

On [Azure Functions](REFERENCE.md#azure-functions), prebuilt Linux x86_64 Flex
Consumption packages (`guard.zip`, `guard-native.zip`) and their
`SHA256SUMS.txt` checksums are published on
[GitHub Releases](https://github.com/tkubica12/agent-mail-guard/releases).

**Keep direct mailbox access and guard settings out of the agent's reach.**
An agent with a signed-in webmail browser or the ability to change the guard
can bypass these restrictions. Protect the guard's private store and both
services' code, settings and deployment packages ([limits](REFERENCE.md#decision-verification)).

[Configuration and API reference](REFERENCE.md) · [MIT license](LICENSE)
