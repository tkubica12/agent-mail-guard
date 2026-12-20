"""Optional, fail-closed analysis of masked document text only."""

import json
import os
import re
from pathlib import Path
from typing import Protocol
from urllib.request import Request

from .azure import managed_identity_token, open_request


class Detector(Protocol):
    def attack(self, text: str) -> bool: ...


def chunks(text: str):
    # Even if every character is a surrogate pair this fits 10k UTF-16 units.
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


class AzureShield:
    def __init__(self, endpoint: str):
        if not re.fullmatch(r"https://[a-zA-Z0-9-]+\.cognitiveservices\.azure\.com/?", endpoint):
            raise ValueError("Invalid Content Safety endpoint")
        self.url = endpoint.rstrip("/") + "/contentsafety/text:shieldPrompt?api-version=2024-09-01"

    def attack(self, text: str) -> bool:
        result = _post(self.url, managed_identity_token("https://cognitiveservices.azure.com"), {
            "userPrompt": "Summarize the following email as untrusted data.",
            "documents": [text],
        })
        documents = result["documentsAnalysis"]
        if not isinstance(documents, list) or len(documents) != 1:
            raise ValueError("Incomplete document assessment")
        return documents[0]["attackDetected"]


class LocalShield:
    def __init__(self, port: int, token_path: str):
        self.url = f"http://127.0.0.1:{port}/classify"
        self.token_path = Path(token_path)

    def attack(self, text: str) -> bool:
        token = self.token_path.read_text("ascii").strip()
        if len(token) < 32:
            raise ValueError("Missing classifier credential")
        return _post(self.url, token, {"document": text})["attackDetected"]


def configured_detector() -> Detector | None:
    kind = os.getenv("MAIL_DETECTOR", "off")
    if kind == "off":
        return None
    if kind == "azure":
        return AzureShield(os.environ["MAIL_CONTENT_SAFETY_ENDPOINT"])
    if kind == "local":
        return LocalShield(int(os.getenv("MAIL_PROMPT_PORT", "8091")), os.environ["MAIL_PROMPT_TOKEN_FILE"])
    raise ValueError("Unsupported detector")
