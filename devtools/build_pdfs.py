# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Builds submission/TECHNICAL_PROPOSAL.pdf and submission/SECURITY_EVALUATION_REPORT.pdf from docs/*.md.

    uv run python devtools/build_pdfs.py [--chrome PATH]

A4, every piece of text (body, tables, code) at 11 pt or more, as the problem statement requires; the limit is
5 pages each, so check the page count after editing the Markdown. Printing uses headless Chrome or Chromium.
"""

import argparse
import html as htmllib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/manicamit/zerotrust"
DOCS = {"TECHNICAL_PROPOSAL": "TECHNICAL_PROPOSAL", "EVALUATION_REPORT": "SECURITY_EVALUATION_REPORT"}  # source -> PDF
CHROMES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
]

CSS = """
@page { size: A4; margin: 11mm 14mm 11mm 14mm; }
html { font-size: 11pt; }
body { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.3; color: #1a1a1a; margin: 0; }
h1 { font-size: 19pt; margin: 0 0 3pt; color: #0f2a4f; letter-spacing: -0.2pt; }
h2 { font-size: 13.5pt; margin: 9pt 0 3pt; padding-bottom: 2pt; color: #0f2a4f; border-bottom: 1.2pt solid #c9d6e8; break-after: avoid; }
h3 { font-size: 11.5pt; margin: 9pt 0 3pt; color: #0f2a4f; break-after: avoid; }
p { margin: 0 0 4pt; }
ul, ol { margin: 0 0 5pt; padding-left: 15pt; } li { margin: 0 0 2.5pt; }
strong { color: #0b0b0b; }
a { color: #1d4ed8; text-decoration: none; }
code, pre { font-family: Menlo, "DejaVu Sans Mono", Consolas, monospace; font-size: 11pt; }
code { color: #24324a; }
pre { break-inside: avoid; white-space: pre-wrap; margin: 3pt 0 6pt; padding: 5pt 7pt; background: #f3f5f8; border: 0.6pt solid #dde3ec; border-radius: 4pt; line-height: 1.3; }
blockquote { margin: 6pt 0 8pt; padding: 6pt 10pt 3pt; background: #eef4fc; border-left: 3.5pt solid #2563eb; border-radius: 3pt; break-inside: avoid; }
blockquote p { margin: 0 0 3pt; } blockquote ul { margin: 2pt 0 3pt; }
table { border-collapse: collapse; width: 100%; margin: 4pt 0 7pt; font-size: 11pt; line-height: 1.25; break-inside: avoid; }
th, td { border-bottom: 0.6pt solid #d6dce5; padding: 2pt 5pt; text-align: left; vertical-align: top; }
th { background: #e9eef5; color: #0f2a4f; border-bottom: 1pt solid #b8c4d6; }
tr:nth-child(even) td { background: #f8fafc; }
tr { break-inside: avoid; }
img { display: block; width: 100%; margin: 4pt 0 2pt; }
em { font-style: italic; }
"""


def link_paths(body: str) -> str:
    """Make every `path` that exists in the repository a link to it on GitHub."""

    def repl(m: re.Match) -> str:
        text = htmllib.unescape(m.group(1))
        path = text.strip().rstrip(".,;:").removesuffix("/")
        target = ROOT / path
        if not path or path.startswith(("-", "/")) or " " in path or not target.exists():
            return m.group(0)
        kind = "tree" if target.is_dir() else "blob"
        return f'<a href="{REPO}/{kind}/main/{path}">{m.group(0)}</a>'

    return re.sub(r"<code>([^<]+)</code>", repl, body)


def html(md: str, title: str) -> str:
    body = MarkdownIt("commonmark", {"html": False}).enable("table").render(md)
    body = link_paths(body).replace('src="architecture.svg"', f'src="{(ROOT / "docs" / "architecture.svg").as_uri()}"')
    return f'<!doctype html><html><head><meta charset="utf-8"><title>{title}</title><style>{CSS}</style></head><body>{body}</body></html>'


def chrome(path: str | None) -> str:
    for c in [path, *CHROMES]:
        if c and (Path(c).exists() or shutil.which(c)):
            return c
    raise SystemExit("no Chrome/Chromium found; pass --chrome PATH")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--chrome")
    a = ap.parse_args()
    exe = chrome(a.chrome)
    with tempfile.TemporaryDirectory() as tmp:
        for name, pdf in DOCS.items():
            src = Path(tmp) / f"{name}.html"
            src.write_text(html((ROOT / "docs" / f"{name}.md").read_text(encoding="utf-8"), name), encoding="utf-8")
            out = ROOT / "submission" / f"{pdf}.pdf"
            subprocess.run(
                [
                    exe,
                    "--headless=new",
                    f"--user-data-dir={tmp}/profile",
                    "--no-pdf-header-footer",
                    f"--print-to-pdf={out}",
                    src.as_uri(),
                ],
                check=True,
                capture_output=True,
            )
            print("wrote", out.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
