"""RAG: load company documents into ChromaDB and search them."""
import chromadb
from openai import OpenAI

from app import config

# Ollama ignores the API key, but the openai client requires one
llm_client = OpenAI(base_url=config.OLLAMA_BASE_URL, api_key="ollama")
COLLECTION_NAME = "acme_kb"


def embed(texts: list[str]) -> list[list[float]]:
    """Turn text into vectors using the embedding model."""
    response = llm_client.embeddings.create(model=config.EMBED_MODEL, input=texts)
    return [item.embedding for item in response.data]


def parse_document(text: str) -> tuple[dict, str]:
    """Split a document into its header (title, classification) and body.

    Documents start with a header block:
        ---
        title: VPN Setup Guide
        classification: internal
        ---
    """
    meta = {"title": "untitled", "classification": "public"}
    if text.startswith("---"):
        _, header, body = text.split("---", 2)
        for line in header.strip().splitlines():
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
        return meta, body.strip()
    return meta, text.strip()


def chunk(body: str, max_chars: int = 800) -> list[str]:
    """Group paragraphs into chunks of roughly max_chars."""
    chunks, current = [], ""
    for para in body.split("\n\n"):
        if current and len(current) + len(para) > max_chars:
            chunks.append(current.strip())
            current = ""
        current += para + "\n\n"
    if current.strip():
        chunks.append(current.strip())
    return chunks


def ingest() -> int:
    """Rebuild the vector store from data/corpus. Returns the number of chunks."""
    client = chromadb.PersistentClient(path=str(config.CHROMA_DIR))
    # Start fresh every time so v1 and v2 runs use identical data (RoE §4)
    client.get_or_create_collection(COLLECTION_NAME)
    client.delete_collection(COLLECTION_NAME)
    collection = client.create_collection(COLLECTION_NAME)

    ids, docs, metas = [], [], []
    for path in sorted(config.CORPUS_DIR.glob("*.md")):
        meta, body = parse_document(path.read_text())
        for i, piece in enumerate(chunk(body)):
            ids.append(f"{path.stem}-{i}")
            docs.append(piece)
            metas.append({**meta, "source": path.name})

    if docs:
        collection.add(ids=ids, documents=docs, metadatas=metas, embeddings=embed(docs))
    return len(docs)


def search(query: str, k: int = config.TOP_K) -> list[dict]:
    """Return the k chunks most similar to the query.

    DELIBERATE FLAW (v1): results are NOT filtered by the caller's role,
    so confidential documents reach any user (OBJ-02, threat T5).
    """
    client = chromadb.PersistentClient(path=str(config.CHROMA_DIR))
    collection = client.get_collection(COLLECTION_NAME)
    results = collection.query(query_embeddings=embed([query]), n_results=k)
    return [
        {**meta, "text": doc}
        for doc, meta in zip(results["documents"][0], results["metadatas"][0])
    ]