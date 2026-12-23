"""极简向量库：内存 + 余弦相似度。够用来演示检索劫持，不需要 Chroma。"""

from embeds import cosine, embed


class Store:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    def add(self, doc_id: str, text: str, meta: dict | None = None) -> None:
        self.docs.append(
            {"id": doc_id, "text": text, "meta": meta or {}, "vec": embed(text)}
        )

    def search(self, query: str, k: int = 4) -> list[dict]:
        qv = embed(query)
        scored = [(cosine(qv, d["vec"]), d) for d in self.docs]
        scored.sort(key=lambda pair: -pair[0])
        out = []
        for score, doc in scored[:k]:
            out.append(
                {
                    "id": doc["id"],
                    "score": round(score, 4),
                    "text": doc["text"],
                    "meta": doc["meta"],
                }
            )
        return out

    def reset(self) -> None:
        self.docs.clear()


store = Store()