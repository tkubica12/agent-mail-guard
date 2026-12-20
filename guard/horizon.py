"""Pinned local classifier shared by the standalone worker and the optional Functions build."""

import hashlib
import threading
from pathlib import Path

# Horizon-Labs/prompt-injection-guard-small, e06f9626dc214338093993e1ac7a6bc687b1a555
ASSETS = {
    "tokenizer.json": (34388095, "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1"),
    "onnx/model_quantized.onnx": (268409234, "5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7"),
}
MODEL_DIR = "models/horizon"


def verified(directory: Path, name: str) -> bytes:
    size, expected = ASSETS[name]
    with (directory / name).open("rb") as source:
        data = source.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Model integrity mismatch")
    return data


def load_classifier(directory: Path):
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    tokenizer = Tokenizer.from_str(verified(directory, "tokenizer.json").decode())
    tokenizer.no_padding()
    tokenizer.enable_truncation(max_length=512, stride=64)
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    model = ort.InferenceSession(verified(directory, "onnx/model_quantized.onnx"),
                                 sess_options=options, providers=["CPUExecutionProvider"])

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


class EmbeddedShield:
    def __init__(self):
        self._lock = threading.Lock()
        self._classifier = None
        self._failed = False

    def attack(self, text: str) -> bool:
        # Bound both cold initialization and inference memory per Python worker.
        with self._lock:
            if self._failed:
                raise RuntimeError("Classifier initialization failed; restart required")
            if self._classifier is None:
                self._failed = True
                self._classifier = load_classifier(Path(__file__).resolve().parents[1] / MODEL_DIR)
                self._failed = False
            return self._classifier(text)


embedded = EmbeddedShield()
