"""Download and verify pinned Horizon Labs ONNX assets and Apache-2.0 attribution."""

import argparse
import hashlib
import shutil
import sys
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "e06f9626dc214338093993e1ac7a6bc687b1a555"
REPO = "Horizon-Labs/prompt-injection-guard-small"
DEFAULT_BASE_URL = f"https://huggingface.co/{REPO}/resolve/{COMMIT}"
LICENSE_SOURCE = ROOT / "deploy" / "HORIZON-LICENSE-APACHE-2.0.txt"
NOTICE_TEXT = f"""Horizon Labs Prompt Injection Guard Small
Model repository: https://huggingface.co/{REPO}
Pinned commit: {COMMIT}
License: Apache License, Version 2.0 (see LICENSE in this directory)

Bundled verified files:
- tokenizer.json
- onnx/model_quantized.onnx
"""


def download_verified(base_url: str, output: Path) -> None:
    sys.path.insert(0, str(ROOT))
    try:
        from guard.horizon import ASSETS, verified
    finally:
        sys.path.pop(0)

    output.mkdir(parents=True, exist_ok=True)
    base = base_url.rstrip("/")
    for name, (expected_size, expected_sha256) in ASSETS.items():
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        url = f"{base}/{name}"
        req = Request(url, headers={"User-Agent": "agent-mail-guard-builder"})
        digest = hashlib.sha256()
        received = 0
        with urlopen(req, timeout=120) as response, target.open("wb") as sink:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                received += len(chunk)
                if received > expected_size:
                    raise ValueError(f"{name}: exceeded expected size {expected_size}")
                digest.update(chunk)
                sink.write(chunk)
        if received != expected_size or digest.hexdigest() != expected_sha256:
            raise ValueError(
                f"{name}: integrity mismatch (size={received} expected={expected_size}, "
                f"sha256={digest.hexdigest()} expected={expected_sha256})"
            )
        verified(output, name)
        target.chmod(0o644)

    license_dst = output / "LICENSE"
    shutil.copyfile(LICENSE_SOURCE, license_dst)
    license_dst.chmod(0o644)
    notice_dst = output / "NOTICE"
    notice_dst.write_text(NOTICE_TEXT, encoding="utf-8")
    notice_dst.chmod(0o644)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--output", type=Path, default=ROOT / "models" / "horizon")
    args = parser.parse_args()
    download_verified(args.base_url, args.output)
    print(f"Verified Horizon Labs assets at {args.output}")
