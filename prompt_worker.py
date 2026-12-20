"""Optional offline Horizon Labs worker, run separately from the guard."""

import hashlib
import hmac
import json
import os
from pathlib import Path


def _verified(path: Path, expected: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Model integrity mismatch")
    return data


def load_classifier(directory: Path):
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    # Horizon-Labs/prompt-injection-guard-small, e06f9626dc214338093993e1ac7a6bc687b1a555
    tokenizer = Tokenizer.from_str(_verified(
        directory / "tokenizer.json", "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1",
    ).decode())
    tokenizer.no_padding()
    tokenizer.enable_truncation(max_length=512, stride=64)
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    model = ort.InferenceSession(_verified(
        directory / "onnx" / "model_quantized.onnx", "5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7",
    ), sess_options=options, providers=["CPUExecutionProvider"])

    def classify(text):
        encoded = tokenizer.encode(text)
        for window in [encoded, *encoded.overflowing]:
            inputs = {"input_ids": np.array([window.ids], dtype=np.int64),
                      "attention_mask": np.array([window.attention_mask], dtype=np.int64)}
            logits = model.run(["logits"], inputs)[0]
            if logits.shape != (1, 2) or not np.isfinite(logits).all():
                raise ValueError("Invalid classification")
            if logits[0, 1] >= logits[0, 0]:
                return True
        return False
    return classify


def application(token: bytes, classify):
    if len(token) < 32 or not token.isascii():
        raise ValueError("Invalid worker token")

    def serve(env, start_response):
        status, body = "403 Forbidden", {}
        if (env["REQUEST_METHOD"] == "POST" and env["PATH_INFO"] == "/classify"
                and hmac.compare_digest(env.get("HTTP_AUTHORIZATION", "").encode(), b"Bearer " + token)):
            try:
                size = int(env["CONTENT_LENGTH"])
                if not 0 < size <= 65536:
                    raise ValueError()
                text = json.loads(env["wsgi.input"].read(size))["document"]
                if not isinstance(text, str) or not 0 < len(text) <= 4800:
                    raise ValueError()
                body = {"attackDetected": classify(text)}
                status = "200 OK"
            except Exception:
                status = "503 Service Unavailable"
        start_response(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(body).encode()]
    return serve


if __name__ == "__main__":
    from waitress import serve

    token = Path(os.environ["MAIL_PROMPT_TOKEN_FILE"]).read_bytes().strip()
    classifier = load_classifier(Path(os.environ["MAIL_PROMPT_MODEL"]))
    serve(application(token, classifier), host="127.0.0.1", port=int(os.getenv("MAIL_PROMPT_PORT", "8091")),
          threads=1, max_request_body_size=65536, expose_tracebacks=False, log_socket_errors=False)
