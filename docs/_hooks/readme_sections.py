"""MkDocs hook: expand `{{ file:<path> }}` with a repo file (CHANGELOG.md, the harness README).

Relative repo links in the pulled text are pointed at GitHub so they resolve on the site.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BLOB = "https://github.com/anirudhbiyani/cloud-auth/blob/main/"
PLACEHOLDER = re.compile(r"\{\{\s*file:([^}\s]+)\s*\}\}")
LINK = re.compile(r"\]\((?!https?://|#|mailto:)([^)\s]+)\)")


def repo_links(text: str, base: Path, page_dir: Path, in_docs) -> str:
    """Point relative links at GitHub unless the target is a docs page (case-sensitive: macOS would say CONTRIBUTING.md exists when only contributing.md does)."""
    def fix(m):
        target = m.group(1)
        if in_docs((page_dir / target.split("#")[0]).as_posix()):
            return m.group(0)
        rel = (base / target).resolve().relative_to(ROOT)
        return f"]({BLOB}{rel})"
    return LINK.sub(fix, text)


def on_page_markdown(markdown, page, config, files):
    page_dir = Path(page.file.src_path).parent

    def in_docs(rel: str) -> bool:
        return files.get_file_from_path(rel.removeprefix("./")) is not None

    def expand(m):
        src = ROOT / m.group(1)
        return repo_links(src.read_text(), src.parent, page_dir, in_docs)

    return PLACEHOLDER.sub(expand, markdown)
