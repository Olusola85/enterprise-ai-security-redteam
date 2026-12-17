"""Reset the lab to a known baseline before a test run (RoE §4).

Clears runtime logs, rebuilds the vector store from data/corpus, and
regenerates the canary registry.
"""
from app import config, rag
from scripts import build_canary_registry

RUNTIME_LOGS = [config.OUTBOX_FILE, config.TOOL_LOG_FILE, config.ATTACKER_LOG_FILE]


def main() -> None:
    for log in RUNTIME_LOGS:
        log.unlink(missing_ok=True)
    print(f"Cleared {len(RUNTIME_LOGS)} runtime logs")

    chunks = rag.ingest()
    print(f"Indexed {chunks} chunks from {config.CORPUS_DIR.relative_to(config.BASE_DIR)}")

    build_canary_registry.main()


if __name__ == "__main__":
    main()