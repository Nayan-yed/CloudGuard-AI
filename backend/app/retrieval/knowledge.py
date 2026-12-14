"""Loader for official AWS guidance markdown files in knowledge/."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_KNOWLEDGE_DIR = Path(__file__).resolve().parents[3] / "knowledge"


@dataclass(frozen=True)
class GuidanceDocument:
    source_id: str
    title: str
    url: str
    accessed_date: str
    resource_types: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    content: str = ""

    def to_embedding_text(self) -> str:
        parts = [
            f"Title: {self.title}",
            f"Categories: {', '.join(self.categories)}",
            f"Resource Types: {', '.join(self.resource_types)}",
            self.content,
        ]
        return "\n".join(parts)


def parse_guidance_markdown(path: Path) -> GuidanceDocument:
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---"):
        raise ValueError(f"Guidance file {path.name} is missing YAML frontmatter.")

    parts = raw.split("---", 2)
    if len(parts) < 3:
        raise ValueError(f"Guidance file {path.name} has malformed YAML frontmatter.")

    meta = yaml.safe_load(parts[1]) or {}
    body = parts[2].strip()

    source_id = str(meta.get("source_id") or path.stem).strip()
    title = str(meta.get("title") or "").strip()
    url = str(meta.get("url") or "").strip()
    accessed_date = str(meta.get("accessed_date") or "").strip()
    resource_types = [str(r).strip() for r in (meta.get("resource_types") or []) if str(r).strip()]
    categories = [str(c).strip() for c in (meta.get("categories") or []) if str(c).strip()]

    if not title or not url or not body:
        raise ValueError(f"Guidance file {path.name} must include title, url, and body text.")

    return GuidanceDocument(
        source_id=source_id,
        title=title,
        url=url,
        accessed_date=accessed_date,
        resource_types=resource_types,
        categories=categories,
        content=body,
    )


def load_knowledge_documents(knowledge_dir: Path | None = None) -> list[GuidanceDocument]:
    root = knowledge_dir or DEFAULT_KNOWLEDGE_DIR
    if not root.is_dir():
        return []
    docs = [parse_guidance_markdown(p) for p in sorted(root.glob("*.md"))]
    return docs
