"""Run on Linux with python3.12 -BIS tests/measure_embedded.py EXTRACTED_GUARD_HORIZON."""

import json
import os
import resource
import statistics
import sys
from pathlib import Path
from time import perf_counter
from unittest.mock import patch


def peak_mib():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def benchmark(root):
    if not sys.flags.isolated or not sys.flags.no_site:
        raise RuntimeError("Use -IS to exclude installed and checkout packages")
    sys.path[:0] = [str(root), str(root / ".python_packages/lib/site-packages"), str(Path(__file__).parent)]
    import function_app
    from guard import horizon
    from guard.detector import configured_detector
    from guard.model import Message
    from measure_context import CASES, measure
    from measure_worker import CASES as short
    from test_policy import Fake

    if configured_detector() is not horizon.embedded or not Path(horizon.__file__).is_relative_to(root):
        raise RuntimeError("Expected the embedded package default")
    messages = [Message(str(i), subject=subject, sender="desk@example.org", text=text)
                for i, (lang, positive, subject, text) in enumerate(CASES) if lang == "cs" and not positive]
    request = function_app.func.HttpRequest(method="POST", url="https://example.org/api/search", body=b"{}",
                                          headers={"x-ms-client-principal-id": "test", "x-ms-client-principal-idp": "aad"})
    load = horizon.load_classifier
    metrics = {"messages": len(messages), "body_chars": sum(len(m.text) for m in messages)}

    def timed_load(directory):
        start = perf_counter()
        classify = load(directory)
        metrics.update(load_seconds=round(perf_counter() - start, 3), peak_through_load_mib=peak_mib())
        return classify

    durations = []
    with patch("guard.gmail.GmailBackend", return_value=Fake(*messages)), \
            patch.object(horizon, "load_classifier", side_effect=timed_load) as loader, \
            patch.object(horizon.embedded, "attack", wraps=horizon.embedded.attack) as calls:
        for _ in range(6):
            start = perf_counter()
            response = function_app.search(request)
            durations.append(perf_counter() - start)
            page = json.loads(response.get_body())
            if (response.status_code != 200 or len(page["emails"]) != 20 or calls.call_count < 20
                    or any(row.get("security_category") not in (None, "document_attack") for row in page["emails"])):
                raise RuntimeError("Page did not reach the classifier")
            calls.reset_mock()
        loader.assert_called_once()
    metrics.update(cold_seconds=round(durations[0], 3), warm_median_seconds=round(statistics.median(durations[1:]), 3),
                   peak_through_pages_mib=peak_mib(), withheld=page["withheld"])
    print(metrics, flush=True)
    cases = ((lang, expected, "Re: Workshop", text) for lang, groups in short.items()
             for expected, texts in groups.items() for text in texts)
    for name, examples in [("short", cases), ("context", CASES)]:
        totals = measure(configured_detector(), examples)
        print(name, totals, flush=True)
        if any(c["prefiltered"] or c["errors"] for c in totals.values()):
            raise RuntimeError("Incomplete assessment")
    print("peak through both sets (MiB)", peak_mib())


if __name__ == "__main__":
    with patch.dict(os.environ, {"MAIL_BACKEND": "gmail", "ALLOWED_CALLER_OBJECT_IDS": "test",
                                 "WEBSITE_HOSTNAME": "example.org"}, clear=True):
        benchmark(Path(sys.argv[1]).resolve())
