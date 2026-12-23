"""离线嵌入：字符 n-gram 哈希向量，不依赖任何外部模型或网络。"""

import math
import zlib

DIM = 512


def _grams(text: str, sizes=(2, 3)):
    t = text.lower()
    for n in sizes:
        if len(t) < n:
            continue
        for i in range(len(t) - n + 1):
            yield t[i : i + n]


def embed(text: str, dim: int = DIM) -> list[float]:
    vec = [0.0] * dim
    for gram in _grams(text):
        vec[zlib.crc32(gram.encode("utf-8")) % dim] += 1.0
    norm = math.sqrt(sum(x * x for x in vec))
    return [x / norm for x in vec] if norm else vec


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))