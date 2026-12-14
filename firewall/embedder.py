"""Turn text into vectors (lists of numbers) so that similar MEANING gives similar vectors.

FastEmbedder  : a real small model (ONNX, runs on CPU, no PyTorch). Default BAAI/bge-small-en-v1.5, 384 numbers.
HashingEmbedder: no model at all; counts character fragments. Used by tests and as an offline demo.
Every vector is scaled to length 1, so "cosine similarity" is just a dot product.
"""
import hashlib
import os
from typing import Protocol

import numpy as np

DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"  # 384 numbers per text; check: TextEmbedding.list_supported_models()


class Embedder(Protocol):
    dim: int

    def embed(self, texts: list[str]) -> np.ndarray: ...


def _unit(m: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(m, axis=1, keepdims=True)
    return m / np.where(norms == 0, 1, norms)


class FastEmbedder:
    def __init__(self, model: str | None = None):
        from fastembed import TextEmbedding  # imported here so the rest of the app works without it

        self.model_name = model or os.environ.get("EMBED_MODEL", DEFAULT_MODEL)
        self._model = TextEmbedding(self.model_name)
        self.dim = len(next(iter(self._model.embed(["probe"]))))

    def embed(self, texts: list[str]) -> np.ndarray:
        return _unit(np.array(list(self._model.embed(texts)), dtype=np.float32))


class HashingEmbedder:
    """Counts 2-4 character fragments into a fixed number of buckets. Crude, but deterministic and instant."""

    def __init__(self, dim: int = 256):
        self.dim = dim

    def embed(self, texts: list[str]) -> np.ndarray:
        out = np.zeros((len(texts), self.dim), dtype=np.float32)
        for row, text in enumerate(texts):
            t = f" {text.lower()} "
            for n in (2, 3, 4):
                for i in range(len(t) - n + 1):
                    h = int.from_bytes(hashlib.md5(t[i:i + n].encode()).digest()[:4], "little")
                    out[row, h % self.dim] += 1.0
        return _unit(out)
