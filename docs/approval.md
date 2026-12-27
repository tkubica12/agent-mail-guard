# How Mail Guard and Approval Kit work together

The **guard** controls the mailbox. **[Agent Approval Kit](https://github.com/tkubica12/agent-approval-kit)**
lets the owner review one request on a device the agent cannot control.
They have separate stores. The Kit's identity can only call the guard's
enrollment endpoint. The agent has no approval tool.

## Register once

Sign in to the Kit with the designated Google account. The Kit uses OpenID
Connect (authorization code, PKCE S256, state and nonce, `openid email`).
It calls the guard's authenticated `POST /api/owner_enrollment`. Both services
verify the signed ID token and owner independently. The guard returns a
registration challenge or the existing public credential.

For a new key, the owner creates a [WebAuthn passkey](https://www.w3.org/TR/webauthn-2/).
A second Google sign-in binds the public credential, challenge, guard issuer,
origin, application, audience and owner through the nonce. The guard verifies
the registration and atomically saves the first key. The site cannot replace it.
**Registration grants no access.** A screen asking for a request code means
the Kit is ready for a review, not that a request exists.

The administrator can enable [one historical search](../REFERENCE.md#historical-access)
and [one original file](#one-original-file) independently. Neither starts
automatically when the agent hits a policy limit.

## Diagnosing a wait

Only a validated Kit reply can return `pending`. Each active poll reserves
the next five-second interval in the guard's store **before** calling the Kit.
An early poll returns `429` without a Kit call. A delayed `pending` that
outlives the local deadline becomes `expired`. A `404` is **not** a wait or
an approval: stop polling and investigate. Do not repeat preparation or the
operation. A lost response may have followed consumption.

On either status route, `503 {"error":"approval_reevaluation_unavailable"}`
means the final evaluation exchange failed **before this call** consumed
consent or accessed mail. It is not an empty search, a provider error or a
grant. The Kit may already have processed the POST, and a different caller
instance may have collected the result. **Stop polling.** Do not retry
automatically or prepare another request. There is no `Retry-After` header.

The guard keeps at most one idle task connection per process for reuse
within 30 seconds, only for the same service and credential. Each GET sends
fresh authorization headers. A timeout or dropped connection before the
response headers complete permits **one** more GET of the same task on a
new connection. No retry on HTTP errors, invalid TLS, bad payloads or
after headers. No redirects. The guard requires a JSON object of at most
65,536 bytes and keeps the SDK's duplicate-key checks. A GET attempt gets
at most 1.75 s, with both attempts and Kit identity lookup bounded by 3.5 s
from dispatch or the earlier request expiry.

After an approved GET, the SDK requests a fresh evaluation. The guard
keeps that GET's socket private for this one POST. It checks the service
and credential again and opens one new connection only if the original
is unavailable (for example, `Connection: close`) or no longer matches.
The POST has the same response checks and a separate 3.5 s budget including
identity lookup, cut short at expiry or the next permitted poll, whichever
comes first. A timeout, broken connection or Kit `500`, `502`, `503` or
`504` during this exchange gives the specific `503` above. **Only the GET
can retry.** A stale socket never triggers a second POST. Storage, final
charging and authorized mail work have their own timeouts.

For `exception_status` and `attachment_status`, the guard emits one
`approval.status` warning per authenticated dispatch with the corresponding
feature switch on. For example, a recovered first GET timeout:

```json
{"event":"approval.status","component":"guard","stage":"total","outcome":"pending","http_status":200,"kit_http_status":200,"attempts":2,"reused":true,"first_phase":"headers","first_outcome":"timeout","first_ms":1750,"retry_phase":"done","retry_outcome":"ok","retry_ms":128,"reevaluate_phase":null,"reevaluate_reused":null,"recovered":true,"duration_ms":1935,"quota_ms":16,"store_ms":38,"identity_ms":0,"poll_ms":1878,"reevaluate_ms":null}
```

`http_status` is the guard's response. `kit_http_status` describes the
last exchange: a returned JSON object (`200`), an observed allowlisted
HTTP error or `null` if unknown.
It is not proof of consent. For example, an upstream `404` gives
`poll` / `http_error` with `kit_http_status:404`. The same public error can
come from a caller mismatch at `reserve`, with no Kit call.

`attempts` is 0, 1 or 2; `reused` describes the first GET.
`first_` and `retry_` fields record each
attempt's milliseconds, final phase (`queue`, `connect`, `send`, `headers`,
`body`, `json`, `done`) and outcome (`ok`, `timeout`, `disconnect`, `tls`,
`transport`, `http_error`, `rejected`). Unused fields are `null`. `ok` at
this level does not verify a task or signature. `recovered` requires both a
successful second GET and a valid result returned by the guard.

`reevaluate_reused` records whether the POST selected this claim's GET
connection. `reevaluate_phase` uses the same phase names as the GET. Both
are `null` if no POST exchange started. For example, `stage:reevaluate`,
`outcome:timeout`, `reevaluate_phase:headers` means the guard timed out
waiting for response headers. It does not establish where the delay was.

| Stage | What to check |
|---|---|
| `request`, `quota` | Input, configuration, policy or daily limits, including final charging. |
| `reserve`, `anchor`, `consume` | Caller and scope, durable poll reservation, pinned key or atomic single-use write. |
| `identity`, `poll`, `reevaluate` | Managed identity for the Kit, task GET or fresh evaluation POST. |
| `check`, `verify`, `release` | Task binding, decision and signature, or the guard's final scope and result checks. |
| `total` | Returned `pending`, `completed`, `denied`, `expired` or `consumed`. |

Failure outcomes are `invalid`, `limited`, `busy`, `rejected`, `timeout`,
`transport`, `http_error`, `storage_error` or `error`. A timeout needs a
typed exception, not just a long duration. Times are monotonic milliseconds,
rounded down; `null` means the step was not entered. `duration_ms` covers
dispatch, `quota_ms` includes configuration and both charges, `store_ms`
combines guard approval storage calls. Blob times include storage identity
lookup. `poll_ms` and `reevaluate_ms` include Kit token lookup (`identity_ms`
is its combined time, including cache hits). Do not sum overlapping times.

Check stderr or `FunctionAppLogs` with `Function.<route>.User` at `Warning`.
Compare timings in the same window with [Kit v0.2.1's `approval.poll` events](https://github.com/tkubica12/agent-approval-kit/blob/v0.2.1/deploy/README.md#diagnosing-task-polling).
These events have **no identifiers** for joining individual calls. They omit
URLs, credentials, codes, payloads and exception text. Keep request and
dependency tracing off. Neither a log entry nor its absence proves delivery.

## One original file

Suppose the owner asks for the original `invoice.csv`, not a sanitized preview.
Reading, previewing or hitting a policy limit **never** starts this flow.
Only an explicit request should trigger `prepare_attachment`, and the
administrator must have [enabled originals](../REFERENCE.md#one-original).

```mermaid
sequenceDiagram
    actor Owner
    participant Agent
    participant Guard as Mail Guard
    participant Kit as Approval Kit
    Owner->>Agent: Request the original invoice.csv
    Agent->>Guard: prepare_attachment(message_id, attachment_id)
    Guard->>Guard: Check policy, inspect file and save exact scope
    Guard->>Kit: Evaluate metadata and hashes
    Kit-->>Guard: Denied, approval required
    Guard->>Kit: Submit one request
    Kit-->>Guard: Pending task and code
    Guard-->>Agent: Request ID, code, site and deadline
    Agent-->>Owner: Show the comparison code
    alt Kit Web Push enabled
        Kit-->>Owner: Generic notification on a paired device
        Owner->>Kit: Open notification, sign in and compare codes
    else Manual review
        Owner->>Kit: Sign in at bookmarked site and enter code
    end
    Owner->>Kit: Check exact file and approve with passkey
    Agent->>Guard: attachment_status(request_id)
    Guard->>Kit: Poll and re-evaluate approved request
    Kit-->>Guard: Decision and signed proof
    Guard->>Guard: Verify, consume once, reload and recheck
    Guard-->>Agent: One original only if all checks pass
```

**What the Kit sees.** The [request](../deploy/operations.json) includes a
caller fingerprint, application, mailbox, owner alias, purpose, expiry, message
and attachment IDs, sanitized subject, sender, date, filename, position, type,
format, status, size, SHA-256 and a message/policy fingerprint. Metadata can
still be personal. The guard inspects the file with an isolated reader. It
does **not** send the Kit file bytes, extracted text, the body or mailbox credentials.

**What the owner checks.** With [optional Web Push](https://github.com/tkubica12/agent-approval-kit/blob/v0.2.0/deploy/README.md#optional-web-push)
the Kit can send a generic alert to a paired browser for a new request.
It contains neither the code nor file details. Installing the site and
enabling alerts are separate choices. Open the notification, sign in if
needed and confirm that all eight characters match the agent's code. If no
alert arrives, enter the same code at the bookmarked site instead. In either
case verify the caller, mailbox, file and operation. Deny unexpected requests
or mismatches. Neither opening a notification nor knowing the code approves
a request.

**What the guard checks.** The Kit uses a subset of the
[AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html)
for single evaluations and an experimental
[Access Request and Approval profile](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html)
for submission, polling and re-evaluation. This is not an OAuth device grant.
The Kit's `approved` status alone is insufficient. The guard also verifies
the WebAuthn signature with its pinned key, requiring user presence and
verification. The challenge binds the original request, origin, relying
party and review nonce. This binding is specific to the Kit. A compromised
site could misrepresent the operation: a passkey signs a challenge, not the screen.

Only the same caller can collect within five minutes, polling at most once
every five seconds. The guard consumes approval atomically **before** reloading
the file and checking its digest, message, current policy, quotas and expiry.
Denial, mismatch or expiry releases nothing. A lost result cannot be replayed.
HTTP returns base64; the [MCP adapter](../REFERENCE.md#mcp) saves a new
`.bin` and returns the path and metadata. The original is unredacted and
untrusted. [Historical access](../REFERENCE.md#historical-access) is a
separate opt-in for one filtered batch, never files. Both are off by default.

## Enrollment diagnostics

Only after authenticating the Kit does the guard emit a single warning per
handled enrollment call. This is the entire application log message:

```json
{"event":"approval.enrollment","component":"guard","diagnostic_id":"0123456789abcdef0123456789abcdef","stage":"register_sync","outcome":"confirmed","http_status":200,"duration_ms":23}
```

| Stage | HTTP / outcome | Meaning |
|---|---|---|
| `login_sync` | 200 `challenge` / `existing` | Registration needed / key already pinned. |
| `register_sync` | 200 `confirmed` | Private store acknowledged the key, including a repeat of the same registration. |
| Either sync | 403 `rejected` | Proof could not be verified. The SDK also maps some signing-key lookup failures here. |
| Either sync | 429 `limited` | Rate limit. |
| Either sync | 503 `dependency_error` / `error` | Recognized I/O, database or upstream failure / other failure. A write may have succeeded. |
| `request` | 400, 413, locally also 405 or 415 `invalid` | Invalid envelope, size, method or media type. |

Match the [Kit events](https://github.com/tkubica12/agent-approval-kit/blob/v0.2.0/deploy/README.md#diagnosing-sign-in)
by the random `X-Approval-Diagnostic-Id`, stage and time. Only
32 lowercase hex characters are accepted; missing or invalid values log as
`null` without changing authorization or the response. Do not correlate
on `null`. `duration_ms` measures guard processing, not the round trip.
Calls stopped before the handler or rejected at authentication have no
such event.

**Confirmed does not mean delivered.** For example, `register_sync` can
show `confirmed` (200) in the guard and `timeout` (0) in the Kit: the key
was saved but the Kit did not get a response in time. Sign in again with
the same account. `login_sync` / `existing` confirms the saved key.

Locally check stderr. On Azure keep `Function.owner_enrollment.User` at
`Warning` (the [host default](../host.json)). If diagnostic settings route
[FunctionAppLogs](https://learn.microsoft.com/azure/azure-functions/monitor-functions#analyze-monitoring-data)
to Log Analytics, filter `Message` for `approval.enrollment`. Do not enable
request, URL, body or dependency tracing. Keep logs away from the agent.
