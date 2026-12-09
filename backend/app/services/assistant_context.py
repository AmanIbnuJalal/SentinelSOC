import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
PROJECT_FILES = (
    "README.md",
    "backend/app/config.py",
    "backend/app/services/prioritizer.py",
    "backend/app/services/sync_manager.py",
    "backend/app/routes/dashboard.py",
    "backend/app/routes/vulnerabilities.py",
    "backend/app/routes/news.py",
    "backend/app/routes/assets.py",
    "frontend/src/App.jsx",
)

TOKEN_PATTERN = re.compile(r"[a-z0-9_+-]{3,}", re.IGNORECASE)


def retrieve_project_context(question: str, *, max_chunks: int = 6) -> list[dict[str, str]]:
    query_tokens = {
        token.lower()
        for token in TOKEN_PATTERN.findall(question)
        if token.lower() not in {"what", "how", "does", "the", "and", "for", "with", "this", "that"}
    }
    if not query_tokens:
        return []

    candidates: list[tuple[int, dict[str, str]]] = []
    for relative_path in PROJECT_FILES:
        path = PROJECT_ROOT / relative_path
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue

        chunk_size = 30
        for start in range(0, len(lines), chunk_size):
            chunk_lines = lines[start : start + chunk_size]
            chunk = "\n".join(chunk_lines).strip()
            if not chunk:
                continue
            lowered = chunk.lower()
            score = sum(lowered.count(token) for token in query_tokens)
            if score:
                candidates.append(
                    (
                        score,
                        {
                            "source": relative_path,
                            "content": chunk[:1800],
                        },
                    )
                )

    candidates.sort(key=lambda item: item[0], reverse=True)
    selected: list[dict[str, str]] = []
    seen_sources: set[str] = set()
    for _, chunk in candidates:
        dedupe_key = chunk["source"] + chunk["content"][:120]
        if dedupe_key in seen_sources:
            continue
        seen_sources.add(dedupe_key)
        selected.append(chunk)
        if len(selected) >= max_chunks:
            break
    return selected
