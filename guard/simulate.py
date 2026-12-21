"""Offline policy preview for one synthetic RFC 5322 message from stdin."""

import argparse
import json
import sys
from dataclasses import replace

from .imap import MAX_BYTES, _parse
from .model import Message
from .service import Guard, Policy


def simulate(raw: bytes, policy: Policy, labels: list[str], received: str | None) -> dict:
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Expected an RFC 5322 message of at most 40 MiB")
    msg = _parse(Message("simulation", labels=labels, date=received), raw, False)

    class Sample:
        def get(self, message_id, *, with_attachments=False):
            return msg

    return Guard(Sample(), replace(policy, attachments=False, originals=False)).read(msg.id)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", action="append", default=[])
    parser.add_argument("--received", help="Trusted ISO 8601 timestamp with timezone for age checks")
    args = parser.parse_args()
    try:
        output = simulate(sys.stdin.buffer.read(MAX_BYTES + 1), Policy.from_env(), args.label, args.received)
    except Exception:
        parser.exit(1, "Simulation failed: check message and policy settings.\n")
    print(json.dumps({"local_rules_only": True, "result": output}, indent=2))
