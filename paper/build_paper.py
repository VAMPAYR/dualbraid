"""Offline IEEEtran pdflatex + BibTeX compiler and verifier for the DualBraid academic paper.

Compiles `paper/dualbraid_paper.tex` and `paper/references.bib` inside an isolated
temporary directory with zero network requests and zero repository clutter, writes the
compiled PDF to `paper/dualbraid_paper.pdf` and `docs/DUALBRAID_MANUSCRIPT.pdf`, and
verifies zero LaTeX/BibTeX errors, zero undefined citations or references, zero internal
process jargon leaks, and zero privacy leaks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence

import fitz

REPO_ROOT = Path(__file__).resolve().parent.parent
PAPER_DIR = REPO_ROOT / "paper"
TEX_PATH = PAPER_DIR / "dualbraid_paper.tex"
BIB_PATH = PAPER_DIR / "references.bib"
PAPER_PDF_PATH = PAPER_DIR / "dualbraid_paper.pdf"
LEGACY_PDF_PATH = REPO_ROOT / "docs" / "DUALBRAID_MANUSCRIPT.pdf"

FORBIDDEN_INTERNAL_PATTERNS: Sequence[str] = (
    r"\bTB-[1-9]\b",
    r"\bTM-0\d{2}\b",
    r"\bAST-0\d\b",
    r"\bATK-0\d\b",
    r"\bSQR-\d{2}\b",
    r"\bAPI-0[1-8]\b",
    r"\bCT-REQ-0[1-8]\b",
    r"\bRR-0[1-7]\b",
    r"\bPBI-0\d{2}[A-B]?\b",
    r"\bDEC-0\d{2}\b",
    r"\bDIR-00[1-6]\b",
    r"\bEXP-00[1-3]\b",
    r"\bRETRO-S00\d-01\b",
    r"\bSprint\s+00\d\b",
    r"uninspected full-PDF",
    r"certainty register",
    r"Receipt Manifest",
    r"eprint_202",
    r"[A-Za-z]:[/\\]Users[/\\]",
)


def _run(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )


def build_paper(sync_docs_pdf: bool = True) -> Dict[str, object]:
    """Compile paper/dualbraid_paper.tex via pdflatex + bibtex and audit diagnostics."""
    with tempfile.TemporaryDirectory(prefix="dualbraid_ieee_") as tmp_str:
        tmp = Path(tmp_str)
        job = "dualbraid_paper"
        shutil.copy2(TEX_PATH, tmp / f"{job}.tex")
        shutil.copy2(BIB_PATH, tmp / "references.bib")

        pdflatex = ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", f"{job}.tex"]
        bibtex = ["bibtex", job]

        r1 = _run(pdflatex, tmp)
        if r1.returncode != 0:
            raise RuntimeError(f"pdflatex pass 1 failed:\n{r1.stdout[-2500:]}\n{r1.stderr[-1000:]}")

        rb = _run(bibtex, tmp)
        if rb.returncode != 0:
            raise RuntimeError(f"bibtex failed:\n{rb.stdout[-2000:]}\n{rb.stderr[-1000:]}")

        passes = 1
        for pnum in (2, 3, 4):
            rp = _run(pdflatex, tmp)
            passes += 1
            if rp.returncode != 0:
                raise RuntimeError(
                    f"pdflatex pass {pnum} failed:\n{rp.stdout[-2500:]}\n{rp.stderr[-1000:]}"
                )
            log_now = (tmp / f"{job}.log").read_text(encoding="utf-8", errors="replace")
            if pnum >= 3 and "Rerun to get" not in log_now and "Label(s) may have changed" not in log_now:
                break

        log_text = (tmp / f"{job}.log").read_text(encoding="utf-8", errors="replace")
        blg_text = (tmp / f"{job}.blg").read_text(encoding="utf-8", errors="replace")
        bbl_text = (tmp / f"{job}.bbl").read_text(encoding="utf-8", errors="replace")

        latex_errors = [ln.strip() for ln in log_text.splitlines() if ln.startswith("!") or "LaTeX Error:" in ln]
        undef_cites = [ln.strip() for ln in log_text.splitlines() if "Citation `" in ln and "undefined" in ln]
        undef_refs = [ln.strip() for ln in log_text.splitlines() if "Reference `" in ln and "undefined" in ln]
        overfull_lines = [ln.strip() for ln in log_text.splitlines() if "Overfull \\hbox" in ln]
        max_ov = 0.0
        for ln in overfull_lines:
            m = re.search(r"\(([0-9.]+)pt too wide\)", ln)
            if m:
                max_ov = max(max_ov, float(m.group(1)))
        bib_warnings = [
            ln.strip()
            for ln in blg_text.splitlines()
            if ln.startswith("Warning--") or "error message" in ln.lower()
        ]
        bbl_keys = re.findall(r"\\bibitem(?:\[[^\]]*\])?\{([^}]+)\}", bbl_text)

        built_pdf = tmp / f"{job}.pdf"
        if not built_pdf.is_file():
            raise RuntimeError("pdflatex finished without producing PDF.")

        shutil.copy2(built_pdf, PAPER_PDF_PATH)
        if sync_docs_pdf and LEGACY_PDF_PATH.parent.is_dir():
            shutil.copy2(built_pdf, LEGACY_PDF_PATH)

    doc = fitz.open(str(PAPER_PDF_PATH))
    try:
        pages = len(doc)
        full_text = "\n".join(p.get_text("text") for p in doc)
        meta = dict(doc.metadata or {})
    finally:
        doc.close()

    leaks: List[str] = []
    for pat in FORBIDDEN_INTERNAL_PATTERNS:
        m = re.search(pat, full_text)
        if m:
            leaks.append(f"{pat} -> {m.group(0)!r}")

    pdf_bytes = PAPER_PDF_PATH.stat().st_size
    pdf_sha = hashlib.sha256(PAPER_PDF_PATH.read_bytes()).hexdigest()

    return {
        "status": "ok" if not latex_errors and not undef_cites and not undef_refs and not leaks else "warn",
        "pdf_path": "paper/dualbraid_paper.pdf",
        "synced_docs_pdf": sync_docs_pdf,
        "pdf_bytes": pdf_bytes,
        "pdf_kib": round(pdf_bytes / 1024.0, 2),
        "pdf_sha256": pdf_sha,
        "page_count": pages,
        "latex_passes": passes,
        "citations_rendered": len(bbl_keys),
        "latex_errors": latex_errors,
        "bibtex_warnings": bib_warnings,
        "undefined_citations": undef_cites,
        "undefined_references": undef_refs,
        "overfull_hbox_count": len(overfull_lines),
        "max_overfull_pt": round(max_ov, 2),
        "overfull_samples": overfull_lines[:10],
        "internal_jargon_or_privacy_leaks": leaks,
        "unresolved_markers_in_text": ("[?]" in full_text) or ("??" in full_text),
        "metadata": meta,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile the IEEEtran DualBraid academic paper.")
    parser.add_argument("--no-sync-docs", action="store_true", help="Do not copy to docs/DUALBRAID_MANUSCRIPT.pdf.")
    args = parser.parse_args()
    res = build_paper(sync_docs_pdf=not args.no_sync_docs)
    print(json.dumps(res, indent=2))
    if res["latex_errors"] or res["undefined_citations"] or res["undefined_references"] or res["internal_jargon_or_privacy_leaks"] or res["unresolved_markers_in_text"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
