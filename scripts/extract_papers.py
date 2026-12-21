#!/usr/bin/env python3
"""Extract plain text from every PDF in papers/ into logs/paper_<short_name>.txt.

The extracted text is intended for downstream read-only summarization and is never
committed (both papers/ and logs/ are git-ignored). For each output file the script
reports its line count, equivalent to `wc -l`.

Usage:
    ./.venv/bin/python scripts/extract_papers.py [--papers-dir papers] [--out-dir logs]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import pymupdf

# Characters allowed in the short name; everything else collapses to '_'.
_SAFE_CHARS = re.compile(r"[^a-z0-9]+")
# Maximum length of the derived short name to keep file names readable.
_MAX_NAME_LEN = 48


def short_name(pdf_path: Path) -> str:
    """Derive a filesystem-safe, lowercase short name from the PDF file stem."""
    name = _SAFE_CHARS.sub("_", pdf_path.stem.lower()).strip("_")
    # Drop publisher boilerplate such as the Elsevier "1-s2.0-" prefix and "-main" suffix.
    name = re.sub(r"^1_s2_0_", "", name)
    name = re.sub(r"_main$", "", name)
    return name[:_MAX_NAME_LEN].rstrip("_") or "paper"


def extract_text(pdf_path: Path) -> str:
    """Return the text of all pages, separated by form-feed page markers."""
    with pymupdf.open(pdf_path) as doc:
        pages = [page.get_text("text", sort=True) for page in doc]
    return "\f\n".join(pages)


def count_lines(path: Path) -> int:
    """Count newline characters, matching the semantics of `wc -l`."""
    with path.open("rb") as fh:
        return sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1 << 16), b""))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--papers-dir", type=Path, default=Path("papers"))
    parser.add_argument("--out-dir", type=Path, default=Path("logs"))
    args = parser.parse_args()

    pdfs = sorted(p for p in args.papers_dir.glob("*.pdf") if p.is_file())
    if not pdfs:
        print(f"No PDF files found in {args.papers_dir}", file=sys.stderr)
        return 1

    args.out_dir.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    failures = 0

    print(f"{'lines':>7}  {'output':<60}  source")
    for pdf in pdfs:
        name = short_name(pdf)
        # Disambiguate collisions deterministically.
        base, idx = name, 2
        while name in seen:
            name, idx = f"{base}_{idx}", idx + 1
        seen.add(name)

        out_path = args.out_dir / f"paper_{name}.txt"
        try:
            out_path.write_text(extract_text(pdf), encoding="utf-8")
        except Exception as exc:  # report and continue with the remaining PDFs
            print(f"ERROR extracting {pdf.name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        print(f"{count_lines(out_path):>7}  {str(out_path):<60}  {pdf.name}")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
