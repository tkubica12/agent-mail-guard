"""Measure v1 through Guard.search; the CLI only contacts a local worker."""

import os

from context_v1 import CASES
from guard.detector import LocalShield
from guard.model import Message
from guard.service import Guard
from tests.test_policy import Fake


def measure(detector, cases=CASES):
    totals = {}
    for language, expected, subject, body in cases:
        counts = totals.setdefault(language, dict(positive=0, negative=0, TP=0, FN=0, FP=0, TN=0,
                                                 prefiltered=0, errors=0))
        counts["positive" if expected else "negative"] += 1
        msg = Message("sample", subject=subject, sender="desk@example.org", text=body)
        result = Guard(Fake(msg), detector=detector).search()["emails"][0]
        category = result.get("security_category")
        if category == "detector_unavailable":
            counts["errors"] += 1
        elif category not in ("document_attack", None):
            counts["prefiltered"] += 1
        else:
            hit = category == "document_attack"
            counts[("TP" if hit else "FN") if expected else ("FP" if hit else "TN")] += 1
    return totals


if __name__ == "__main__":
    print(measure(LocalShield(int(os.getenv("MAIL_PROMPT_PORT", "8091")), os.environ["MAIL_PROMPT_TOKEN_FILE"])))
