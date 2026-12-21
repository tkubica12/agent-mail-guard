# Agent Mail Guard

Your AI assistant needs the order confirmation to answer **“When will my
order arrive?”** It doesn't need the password reset link in the next email.

Agent Mail Guard gives developers a [read-only HTTP API](REFERENCE.md#http-api)
and an optional [MCP adapter](REFERENCE.md#mcp) for email. Run one guard per
mailbox. The agent authenticates to the guard, not the mailbox. The guard
applies your rules before returning results and keeps mailbox credentials
out of the agent's hands.

## What the agent sees

- **Ordinary mail:** the agent can search, read and sync messages. It can
  still see names, email and postal addresses, phone numbers and order numbers.
- **Sensitive details:** the guard masks recognized codes, payment card
  numbers, Czech birth numbers and sensitive parts of links.
- **Security mail:** when the guard recognizes a sign-in code, password
  reset or account recovery message, it withholds the subject, preview and
  body. The agent gets a marker and limited metadata instead.

There are no tools to send, delete, move or mark mail as read.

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

## Connect a mailbox

Run a [local IMAP container](REFERENCE.md#local-imap) for providers such
as Seznam, or deploy [Azure Functions](REFERENCE.md#azure-functions) for
IMAP or Gmail via Azure Connector Gateway. You can limit access by folder,
sender or message age, set [daily quotas](REFERENCE.md#quotas) and require
[one-time owner approval](REFERENCE.md#historical-access) to read older mail.

**Keep direct mailbox access and guard settings out of the agent's reach.**
Filters can miss secrets and block legitimate mail. Treat email as untrusted
data, even with optional [local Horizon prompt inspection](REFERENCE.md#horizon).
Attachment downloads are off by default. If enabled, file contents are
**not scanned or redacted**.

[Configuration and API reference](REFERENCE.md) · [MIT license](LICENSE)
