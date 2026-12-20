"""Optional, fail-closed analysis of masked document text only."""

import json
import os
from pathlib import Path
from typing import Protocol
from urllib.request import Request

from . import DEFAULT_DETECTOR
from .azure import open_request


class Detector(Protocol):
    def attack(self, text: str) -> bool: ...


def chunks(text: str):
    for start in range(0, len(text), 4544):
        yield text[start:start + 4800]
        if start + 4800 >= len(text):
            break


def _post(url: str, token: str, body: dict) -> dict:
    req = Request(url, data=json.dumps(body).encode(),
                  headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with open_request(req, timeout=20) as response:
        if response.status != 200:
            raise RuntimeError("Detector unavailable")
        return json.load(response)


class LocalShield:
    def __init__(self, port: int, token_path: str):
        self.url = f"http://127.0.0.1:{port}/classify"
        self.token_path = Path(token_path)

    def attack(self, text: str) -> bool:
        token = self.token_path.read_text("ascii").strip()
        if len(token) < 32:
            raise ValueError("Missing classifier credential")
        return _post(self.url, token, {"document": text})["attackDetected"]


def detector_mode() -> str:
    return os.getenv("MAIL_DETECTOR", DEFAULT_DETECTOR)


def configured_detector() -> Detector | None:
    kind = detector_mode()
    if kind == "off":
        return None
    if kind == "embedded":
        from .horizon import embedded
        return embedded
    if kind == "local":
        return LocalShield(int(os.getenv("MAIL_PROMPT_PORT", "8091")), os.environ["MAIL_PROMPT_TOKEN_FILE"])
    raise ValueError("Unsupported detector")
