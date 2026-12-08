"""Deterministic SPDX fingerprinter, compound expression parser, REUSE reader, and ScanCode importer."""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

KNOWN_SPDX_LICENSES: dict[str, dict[str, Any]] = {
    "MIT": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "Apache-2.0": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "BSD-3-Clause": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "BSD-2-Clause": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "ISC": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "CC0-1.0": {"category": "permissive", "needs_notice": False, "nc": False, "copyleft": "none"},
    "Unlicense": {"category": "permissive", "needs_notice": False, "nc": False, "copyleft": "none"},
    "0BSD": {"category": "permissive", "needs_notice": False, "nc": False, "copyleft": "none"},
    "Zlib": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "PSF-2.0": {"category": "permissive", "needs_notice": True, "nc": False, "copyleft": "none"},
    "MPL-2.0": {"category": "weak-copyleft", "needs_notice": True, "nc": False, "copyleft": "weak"},
    "LGPL-3.0-only": {"category": "weak-copyleft", "needs_notice": True, "nc": False, "copyleft": "weak"},
    "LGPL-2.1-only": {"category": "weak-copyleft", "needs_notice": True, "nc": False, "copyleft": "weak"},
    "EPL-2.0": {"category": "weak-copyleft", "needs_notice": True, "nc": False, "copyleft": "weak"},
    "GPL-3.0-only": {"category": "strong-copyleft", "needs_notice": True, "nc": False, "copyleft": "strong"},
    "GPL-2.0-only": {"category": "strong-copyleft", "needs_notice": True, "nc": False, "copyleft": "strong"},
    "AGPL-3.0-only": {"category": "strong-copyleft", "needs_notice": True, "nc": False, "copyleft": "network-strong"},
    "OFL-1.1": {"category": "font-copyleft", "needs_notice": True, "nc": False, "copyleft": "font"},
    "CC-BY-4.0": {"category": "content-attribution", "needs_notice": True, "nc": False, "copyleft": "none"},
    "CC-BY-SA-4.0": {"category": "content-share-alike", "needs_notice": True, "nc": False, "copyleft": "weak"},
    "CC-BY-NC-4.0": {"category": "non-commercial", "needs_notice": True, "nc": True, "copyleft": "none"},
    "CC-BY-NC-SA-4.0": {"category": "non-commercial", "needs_notice": True, "nc": True, "copyleft": "weak"},
    "CC-BY-NC-ND-4.0": {"category": "non-commercial", "needs_notice": True, "nc": True, "copyleft": "nd"},
    "OpenRAIL-M": {"category": "responsible-ai", "needs_notice": True, "nc": False, "copyleft": "ai-rail"},
    "Llama-Community": {"category": "custom-ai", "needs_notice": True, "nc": False, "copyleft": "ai-custom"},
}

CANONICAL_ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "isc": "ISC",
    "cc0-1.0": "CC0-1.0",
    "unlicense": "Unlicense",
    "0bsd": "0BSD",
    "zlib": "Zlib",
    "psf-2.0": "PSF-2.0",
    "mpl-2.0": "MPL-2.0",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgplv3": "LGPL-3.0-only",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "epl-2.0": "EPL-2.0",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-2.0-only": "GPL-2.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "ofl-1.1": "OFL-1.1",
    "sil open font license 1.1": "OFL-1.1",
    "cc-by-4.0": "CC-BY-4.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
    "cc-by-nc-4.0": "CC-BY-NC-4.0",
    "cc-by-nc-sa-4.0": "CC-BY-NC-SA-4.0",
    "cc-by-nc-nd-4.0": "CC-BY-NC-ND-4.0",
    "openrail": "OpenRAIL-M",
    "openrail-m": "OpenRAIL-M",
    "bigscience-openrail-m": "OpenRAIL-M",
    "llama-community": "Llama-Community",
    "llama2": "Llama-Community",
    "llama3": "Llama-Community",
    "unknown": "UNKNOWN",
    "noassertion": "UNKNOWN",
    "proprietary": "UNKNOWN",
    "other": "UNKNOWN",
    "custom": "UNKNOWN",
}

_COPYRIGHT_RE = re.compile(
    r"(?:SPDX-FileCopyrightText:\s*(.+)|^\s*(Copyright\s+(?:\(c\)|©)?\s*\d{4}[^\r\n]*))",
    re.IGNORECASE | re.MULTILINE,
)
_REUSE_ID_RE = re.compile(r"SPDX-License-Identifier:\s*([^\r\n#*]+)", re.IGNORECASE)


# --- SPDX Expression AST ---


@dataclass(frozen=True)
class LicenseNode:
    license_id: str
    exception_id: str | None = None


@dataclass(frozen=True)
class OrNode:
    left: ExprNode
    right: ExprNode


@dataclass(frozen=True)
class AndNode:
    left: ExprNode
    right: ExprNode


ExprNode = LicenseNode | OrNode | AndNode


def canonicalize_license_id(token: str) -> str:
    cleaned = token.strip()
    if cleaned in KNOWN_SPDX_LICENSES:
        return cleaned
    low = cleaned.lower()
    if low in CANONICAL_ALIASES:
        return CANONICAL_ALIASES[low]
    return "UNKNOWN"


def _tokenize_spdx(expr: str) -> list[str]:
    spaced = expr.replace("(", " ( ").replace(")", " ) ")
    raw_tokens = spaced.split()
    out: list[str] = []
    for tok in raw_tokens:
        if tok in ("(", ")"):
            out.append(tok)
        elif tok.upper() in ("OR", "AND", "WITH"):
            out.append(tok.upper())
        else:
            out.append(tok)
    return out


def normalize_spdx_expression(expr: str | None) -> str:
    """Normalize known tokens inside an SPDX expression while preserving OR/AND/WITH structure."""
    if not expr or not expr.strip():
        return "UNKNOWN"
    raw = expr.strip()
    # Handle single known phrase aliases before tokenizing (e.g. "Apache License 2.0")
    low = raw.lower()
    if low in CANONICAL_ALIASES:
        return CANONICAL_ALIASES[low]

    # Support slash dual notation like "MIT / Apache-2.0" only if explicitly written as slash-separated known ids
    if "/" in raw and " OR " not in raw.upper() and " AND " not in raw.upper():
        parts = [p.strip() for p in raw.split("/") if p.strip()]
        mapped = [canonicalize_license_id(p) for p in parts]
        if mapped and all(m != "UNKNOWN" for m in mapped):
            return " OR ".join(mapped)

    tokens = _tokenize_spdx(raw)
    if not tokens:
        return "UNKNOWN"

    normalized: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("(", ")", "OR", "AND"):
            normalized.append(tok)
        elif tok == "WITH" and i + 1 < len(tokens):
            normalized.append("WITH")
            normalized.append(tokens[i + 1])
            i += 1
        else:
            canon = canonicalize_license_id(tok)
            if canon == "UNKNOWN":
                return "UNKNOWN"
            normalized.append(canon)
        i += 1

    text = " ".join(normalized).replace("( ", "(").replace(" )", ")")
    return text or "UNKNOWN"


def parse_spdx_expression(expr: str) -> ExprNode:
    """Parse a normalized or raw SPDX expression into an AST."""
    norm = normalize_spdx_expression(expr)
    if norm == "UNKNOWN":
        return LicenseNode("UNKNOWN")
    tokens = _tokenize_spdx(norm)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> ExprNode:
        node = parse_and()
        while peek() == "OR":
            consume()
            right = parse_and()
            node = OrNode(node, right)
        return node

    def parse_and() -> ExprNode:
        node = parse_atom()
        while peek() == "AND":
            consume()
            right = parse_atom()
            node = AndNode(node, right)
        return node

    def parse_atom() -> ExprNode:
        tok = peek()
        if tok == "(":
            consume()
            inner = parse_or()
            if peek() == ")":
                consume()
            return inner
        if tok is None or tok in ("OR", "AND", ")", "WITH"):
            return LicenseNode("UNKNOWN")
        lic = canonicalize_license_id(consume())
        exc: str | None = None
        if peek() == "WITH":
            consume()
            if peek() is not None and peek() not in ("(", ")", "OR", "AND"):
                exc = consume()
        return LicenseNode(lic, exc)

    return parse_or()


def extract_copyright_lines(text: str) -> list[str]:
    seen: list[str] = []
    for m in _COPYRIGHT_RE.finditer(text):
        line = (m.group(1) or m.group(2) or "").strip()
        # Strip trailing comment closers
        line = line.rstrip("*/ ").strip()
        if line and line not in seen:
            seen.append(line)
    return seen[:10]


def extract_reuse_headers(text: str) -> dict[str, Any]:
    """Extract REUSE SPDX-License-Identifier and SPDX-FileCopyrightText headers."""
    ids: list[str] = []
    for m in _REUSE_ID_RE.finditer(text):
        raw_expr = m.group(1).strip().rstrip("*/").strip()
        norm = normalize_spdx_expression(raw_expr)
        if norm != "UNKNOWN" and norm not in ids:
            ids.append(norm)
    copyrights = extract_copyright_lines(text)
    if not ids:
        return {"spdx_expression": "UNKNOWN", "copyright_lines": copyrights, "found": False}
    expr = ids[0] if len(ids) == 1 else " AND ".join(ids)
    return {"spdx_expression": expr, "copyright_lines": copyrights, "found": True}


def detect_license_from_text(text: str) -> tuple[str, str, str]:
    """Deterministically fingerprint license text.

    Returns (spdx_expression, detection_method, confidence).
    Never guesses: returns ('UNKNOWN', 'none', 'none') when no known fingerprint matches.
    """
    if not text or not text.strip():
        return ("UNKNOWN", "none", "none")

    # 1. Explicit REUSE SPDX-License-Identifier takes precedence
    reuse = extract_reuse_headers(text)
    if reuse["found"]:
        return (reuse["spdx_expression"], "reuse_header", "high")

    low = " ".join(text.lower().split())

    # 2. Explicit dual-licensing statements (must preserve OR expression intact!)
    dual_mit_apache = (
        ("either of apache license, version 2.0" in low or "apache-2.0" in low or "apache license 2.0" in low)
        and ("mit license" in low or "or mit" in low)
        and ("either of" in low or "at your option" in low or "mit or apache-2.0" in low or "apache-2.0 or mit" in low)
    )
    if dual_mit_apache:
        return ("MIT OR Apache-2.0", "license_text", "high")

    # 3. Single canonical fingerprints (ordered most specific -> general)
    fingerprints: list[tuple[str, tuple[str, ...]]] = [
        ("AGPL-3.0-only", ("gnu affero general public license", "version 3, 19 november 2007")),
        ("GPL-3.0-only", ("gnu general public license", "version 3, 29 june 2007")),
        ("GPL-2.0-only", ("gnu general public license", "version 2, june 1991")),
        ("LGPL-3.0-only", ("gnu lesser general public license", "version 3, 29 june 2007")),
        ("LGPL-2.1-only", ("gnu lesser general public license", "version 2.1, february 1999")),
        ("MPL-2.0", ("mozilla public license version 2.0", "https://mozilla.org/mpl/2.0/")),
        ("OFL-1.1", ("sil open font license", "version 1.1")),
        ("Apache-2.0", ("apache license", "version 2.0, january 2004")),
        ("CC-BY-NC-SA-4.0", ("attribution-noncommercial-sharealike 4.0", "creativecommons.org/licenses/by-nc-sa/4.0")),
        ("CC-BY-NC-ND-4.0", ("attribution-noncommercial-noderivatives 4.0", "creativecommons.org/licenses/by-nc-nd/4.0")),
        ("CC-BY-NC-4.0", ("attribution-noncommercial 4.0", "creativecommons.org/licenses/by-nc/4.0")),
        ("CC-BY-SA-4.0", ("attribution-sharealike 4.0", "creativecommons.org/licenses/by-sa/4.0")),
        ("CC-BY-4.0", ("creative commons attribution 4.0", "creativecommons.org/licenses/by/4.0")),
        ("OpenRAIL-M", ("responsible ai license", "use-based restrictions")),
        ("Llama-Community", ("llama community license agreement",)),
        ("CC0-1.0", ("cc0 1.0 universal", "creative commons")),
        ("Unlicense", ("this is free and unencumbered software released into the public domain", "unlicense.org")),
        ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted",)),
        ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name of")),
        ("BSD-2-Clause", ("redistribution and use in source and binary forms", "this list of conditions and the following disclaimer")),
        (
            "MIT",
            (
                "permission is hereby granted, free of charge, to any person obtaining a copy",
                "the software is provided \"as is\", without warranty of any kind",
            ),
        ),
    ]

    for spdx_id, needles in fingerprints:
        # Check strong multi-phrase match (for MPL/CC allow either URL or full title)
        if spdx_id in ("MPL-2.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "CC-BY-SA-4.0", "CC-BY-4.0"):
            if any(n in low for n in needles):
                return (spdx_id, "license_text", "high")
        elif all(n in low for n in needles):
            return (spdx_id, "license_text", "high")

    # 4. Fallback for exact single-line declarations inside LICENSE files
    if len(low) < 160:
        for alias, canon in CANONICAL_ALIASES.items():
            if canon != "UNKNOWN" and (low == alias or f"{alias} license" == low):
                return (canon, "license_text", "medium")

    return ("UNKNOWN", "none", "none")


def detect_scancode() -> dict[str, Any]:
    """Check whether external scancode CLI is installed (optional adapter)."""
    exe = shutil.which("scancode")
    return {"installed": bool(exe), "path": exe or ""}


def import_scancode_json(json_path: Path) -> list[dict[str, Any]]:
    """Parse ScanCode Toolkit JSON output into normalized component dicts."""
    if not json_path.is_file():
        raise FileNotFoundError(f"ScanCode JSON not found: {json_path}")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    files = data.get("files", [])
    if not isinstance(files, list):
        raise ValueError("ScanCode JSON must contain a 'files' array.")

    imported: list[dict[str, Any]] = []
    for entry in files:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") == "directory":
            continue
        rel_path = str(entry.get("path", "")).strip() or "unknown-path"
        expr = str(entry.get("detected_license_expression_spdx") or entry.get("license_expression") or "").strip()
        if not expr and isinstance(entry.get("license_detections"), list):
            for det in entry["license_detections"]:
                if isinstance(det, dict) and det.get("license_expression_spdx"):
                    expr = str(det["license_expression_spdx"]).strip()
                    break
        norm_expr = normalize_spdx_expression(expr) if expr else "UNKNOWN"
        copyrights: list[str] = []
        for cp in entry.get("copyrights", []) or []:
            if isinstance(cp, dict) and cp.get("copyright"):
                copyrights.append(str(cp["copyright"]).strip())
            elif isinstance(cp, str):
                copyrights.append(cp.strip())
        if norm_expr != "UNKNOWN" or copyrights:
            imported.append(
                {
                    "name": Path(rel_path).name,
                    "source_path": rel_path,
                    "spdx_expression": norm_expr,
                    "copyright_lines": copyrights,
                }
            )
    return imported
