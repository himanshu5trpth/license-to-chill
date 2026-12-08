"""Repository inventory scanner for manifests, lockfiles, vendored code, asset sidecars, and AI cards."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import ComponentAsset
from .spdx_detector import (
    detect_license_from_text,
    extract_copyright_lines,
    extract_reuse_headers,
    import_scancode_json,
    normalize_spdx_expression,
)

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

try:
    import yaml as _pyyaml  # Optional adapter
except ImportError:
    _pyyaml = None  # type: ignore[assignment]

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    ".licheck",
}

REUSE_SOURCE_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".rs", ".go", ".c", ".h", ".sh"}


def detect_pyyaml() -> dict[str, Any]:
    """Report optional PyYAML availability."""
    if _pyyaml is None:
        return {"installed": False, "version": ""}
    return {"installed": True, "version": str(getattr(_pyyaml, "__version__", "unknown"))}


def _strip_toml_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
            continue
        if ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.startswith("{") and val.endswith("}"):
        out: dict[str, Any] = {}
        inner = val[1:-1].strip()
        if inner:
            for part in _split_top_level(inner, ","):
                if "=" in part:
                    k, v = part.split("=", 1)
                    out[k.strip().strip('"').strip("'")] = _parse_toml_value(v)
        return out
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_value(p) for p in _split_top_level(inner, ",") if p.strip()]
    try:
        return int(val)
    except ValueError:
        return val


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_quote: str | None = None
    for ch in text:
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif in_quote is None:
            if ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
            elif ch == sep and depth == 0:
                parts.append("".join(cur))
                cur = []
                continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def parse_toml_text(text: str) -> dict[str, Any]:
    """Parse TOML using stdlib tomllib (3.11+) or built-in subset parser (3.10)."""
    if tomllib is not None:
        return tomllib.loads(text)

    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = _strip_toml_comment(lines[idx]).strip()
        idx += 1
        if not line:
            continue
        if line.startswith("[[") and line.endswith("]]"):
            table_name = line[2:-2].strip()
            parts = [p.strip().strip('"').strip("'") for p in table_name.split(".")]
            target = root
            for p in parts[:-1]:
                target = target.setdefault(p, {})
            arr = target.setdefault(parts[-1], [])
            new_obj: dict[str, Any] = {}
            arr.append(new_obj)
            current = new_obj
            continue
        if line.startswith("[") and line.endswith("]"):
            table_name = line[1:-1].strip()
            parts = [p.strip().strip('"').strip("'") for p in table_name.split(".")]
            target = root
            for p in parts:
                target = target.setdefault(p, {})
            current = target
            continue
        if "=" in line:
            key, val_raw = line.split("=", 1)
            key = key.strip().strip('"').strip("'")
            val_raw = val_raw.strip()
            # Handle multi-line array
            while val_raw.startswith("[") and val_raw.count("[") > val_raw.count("]") and idx < len(lines):
                next_line = _strip_toml_comment(lines[idx]).strip()
                idx += 1
                val_raw += " " + next_line
            current[key] = _parse_toml_value(val_raw)
    return root


def parse_yaml_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Extract YAML frontmatter from Markdown using PyYAML if available, else built-in subset parser."""
    stripped = text.lstrip("\ufeff")
    if not stripped.startswith("---"):
        return ({}, text)
    lines = stripped.splitlines()
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break
    if end_idx is None:
        return ({}, text)

    fm_text = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1 :])

    if _pyyaml is not None:
        try:
            loaded = _pyyaml.safe_load(fm_text)
            if isinstance(loaded, dict):
                return (loaded, body)
        except Exception:
            pass

    # Built-in YAML subset parser (scalars, inline lists, indented lists, nested dicts)
    data: dict[str, Any] = {}
    current_list_key: str | None = None
    current_dict_key: str | None = None
    for raw_line in lines[1:end_idx]:
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        s = raw_line.strip()
        if s.startswith("- "):
            item = s[2:].strip().strip('"').strip("'")
            if current_list_key and isinstance(data.get(current_list_key), list):
                data[current_list_key].append(item)
            continue
        if ":" in s:
            k, v = s.split(":", 1)
            k = k.strip().strip('"').strip("'")
            v = v.strip()
            if indent > 0 and current_dict_key and isinstance(data.get(current_dict_key), dict):
                data[current_dict_key][k] = _coerce_yaml_scalar(v)
                continue
            current_list_key = None
            current_dict_key = None
            if v == "":
                # Peek pattern: treat empty value as list or nested dict on subsequent lines
                data[k] = []
                current_list_key = k
            elif v.startswith("[") and v.endswith("]"):
                inner = v[1:-1].strip()
                data[k] = [p.strip().strip('"').strip("'") for p in inner.split(",") if p.strip()]
            else:
                data[k] = _coerce_yaml_scalar(v)
    return (data, body)


def _coerce_yaml_scalar(val: str) -> Any:
    cleaned = val.strip().strip('"').strip("'")
    low = cleaned.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return cleaned


def _rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _dep_name_from_req(line: str) -> tuple[str, str]:
    cleaned = line.strip()
    m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([<>=!~]=?[^;\s]+)?", cleaned)
    if not m:
        return (cleaned, "")
    return (m.group(1), (m.group(2) or "").strip())


def _extract_pyproject_license(data: dict[str, Any]) -> str:
    proj = data.get("project", {})
    if not isinstance(proj, dict):
        return "UNKNOWN"
    lic = proj.get("license")
    if isinstance(lic, str):
        return normalize_spdx_expression(lic)
    if isinstance(lic, dict):
        if lic.get("text"):
            norm = normalize_spdx_expression(str(lic["text"]))
            if norm != "UNKNOWN":
                return norm
            det, _, _ = detect_license_from_text(str(lic["text"]))
            return det
        if lic.get("file"):
            return "FROM_FILE:" + str(lic["file"])
    # Check classifiers
    for clf in proj.get("classifiers", []) or []:
        if isinstance(clf, str) and "License :: OSI Approved ::" in clf:
            tail = clf.split("::")[-1].strip()
            norm = normalize_spdx_expression(tail)
            if norm != "UNKNOWN":
                return norm
    return "UNKNOWN"


def _scan_pyproject(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    data = parse_toml_text(text)
    proj = data.get("project", {})
    if not isinstance(proj, dict):
        return out
    name = str(proj.get("name") or path.parent.name or "python-project")
    version = str(proj.get("version") or "0.0.0")
    expr = _extract_pyproject_license(data)
    rel = _rel(root, path)
    if expr.startswith("FROM_FILE:"):
        lic_file = path.parent / expr.split(":", 1)[1]
        if lic_file.is_file():
            det, _, _ = detect_license_from_text(lic_file.read_text(encoding="utf-8", errors="replace"))
            expr = det
        else:
            expr = "UNKNOWN"
    counter[0] += 1
    out.append(
        ComponentAsset(
            component_id=f"comp-{counter[0]:04d}",
            name=name,
            version=version,
            ecosystem="python",
            source_path=rel,
            spdx_expression=expr,
            detection_method="manifest" if expr != "UNKNOWN" else "none",
            confidence="high" if expr != "UNKNOWN" else "none",
            notes=["Root/package metadata from pyproject.toml"],
        )
    )
    # Check if a uv.lock sits next to pyproject.toml so we don't duplicate lockfile packages as unknown
    has_uv_lock = (path.parent / "uv.lock").is_file()
    if not has_uv_lock:
        for dep in proj.get("dependencies", []) or []:
            if not isinstance(dep, str) or not dep.strip():
                continue
            dep_name, dep_ver = _dep_name_from_req(dep)
            counter[0] += 1
            out.append(
                ComponentAsset(
                    component_id=f"comp-{counter[0]:04d}",
                    name=dep_name,
                    version=dep_ver or "unpinned",
                    ecosystem="python",
                    source_path=rel,
                    spdx_expression="UNKNOWN",
                    detection_method="none",
                    confidence="none",
                    notes=["Declared in pyproject.toml without lockfile license metadata; manual verification required."],
                )
            )
    return out


def _scan_requirements_txt(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    rel = _rel(root, path)
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        comment = ""
        if "#" in line:
            line_part, comment = line.split("#", 1)
        else:
            line_part = line
        dep_name, dep_ver = _dep_name_from_req(line_part)
        if not dep_name:
            continue
        expr = "UNKNOWN"
        method = "none"
        conf = "none"
        m = re.search(r"(?:license|spdx)\s*[:=]\s*([A-Za-z0-9_.\-+ ()/]+)", comment, re.IGNORECASE)
        if m:
            norm = normalize_spdx_expression(m.group(1).strip())
            if norm != "UNKNOWN":
                expr = norm
                method = "manifest"
                conf = "medium"
        counter[0] += 1
        out.append(
            ComponentAsset(
                component_id=f"comp-{counter[0]:04d}",
                name=dep_name,
                version=dep_ver or "unpinned",
                ecosystem="python",
                source_path=rel,
                spdx_expression=expr,
                detection_method=method,
                confidence=conf,
                notes=[
                    "Parsed from requirements.txt"
                    + (" with inline SPDX annotation." if expr != "UNKNOWN" else " (no license metadata in requirements.txt).")
                ],
            )
        )
    return out


def _scan_uv_lock(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    rel = _rel(root, path)
    data = parse_toml_text(path.read_text(encoding="utf-8", errors="replace"))
    pkgs = data.get("package", [])
    if not isinstance(pkgs, list):
        return out
    for pkg in pkgs:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        version = str(pkg.get("version") or "unknown")
        raw_lic = pkg.get("license")
        expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
        counter[0] += 1
        out.append(
            ComponentAsset(
                component_id=f"comp-{counter[0]:04d}",
                name=name,
                version=version,
                ecosystem="python",
                source_path=rel,
                spdx_expression=expr,
                detection_method="lockfile" if expr != "UNKNOWN" else "none",
                confidence="high" if expr != "UNKNOWN" else "none",
                notes=["Resolved from uv.lock"],
            )
        )
    return out


def _scan_pipfile_lock(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    rel = _rel(root, path)
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    for section in ("default", "develop"):
        block = data.get(section, {})
        if not isinstance(block, dict):
            continue
        for name, meta in block.items():
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "unknown").lstrip("=")
            raw_lic = meta.get("license")
            expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
            counter[0] += 1
            out.append(
                ComponentAsset(
                    component_id=f"comp-{counter[0]:04d}",
                    name=str(name),
                    version=ver,
                    ecosystem="python",
                    source_path=rel,
                    spdx_expression=expr,
                    detection_method="lockfile" if expr != "UNKNOWN" else "none",
                    confidence="high" if expr != "UNKNOWN" else "none",
                    notes=[f"Resolved from Pipfile.lock [{section}]"],
                )
            )
    return out


def _scan_package_json(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    rel = _rel(root, path)
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    name = str(data.get("name") or path.parent.name or "node-package")
    version = str(data.get("version") or "0.0.0")
    raw_lic = data.get("license")
    if isinstance(raw_lic, dict):
        raw_lic = raw_lic.get("type")
    expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
    counter[0] += 1
    out.append(
        ComponentAsset(
            component_id=f"comp-{counter[0]:04d}",
            name=name,
            version=version,
            ecosystem="node",
            source_path=rel,
            spdx_expression=expr,
            detection_method="manifest" if expr != "UNKNOWN" else "none",
            confidence="high" if expr != "UNKNOWN" else "none",
            notes=["Node package manifest (package.json)"],
        )
    )
    has_lock = (path.parent / "package-lock.json").is_file()
    if not has_lock:
        for dep_key in ("dependencies", "optionalDependencies"):
            deps = data.get(dep_key, {})
            if isinstance(deps, dict):
                for d_name, d_ver in deps.items():
                    counter[0] += 1
                    out.append(
                        ComponentAsset(
                            component_id=f"comp-{counter[0]:04d}",
                            name=str(d_name),
                            version=str(d_ver),
                            ecosystem="node",
                            source_path=rel,
                            spdx_expression="UNKNOWN",
                            detection_method="none",
                            confidence="none",
                            notes=["Declared in package.json without package-lock.json license metadata."],
                        )
                    )
    return out


def _scan_package_lock(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    rel = _rel(root, path)
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    packages = data.get("packages", {})
    if isinstance(packages, dict) and packages:
        for pkg_key, meta in packages.items():
            if not pkg_key or not isinstance(meta, dict):
                continue
            pkg_name = str(meta.get("name") or pkg_key.split("node_modules/")[-1])
            ver = str(meta.get("version") or "unknown")
            raw_lic = meta.get("license")
            expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
            counter[0] += 1
            out.append(
                ComponentAsset(
                    component_id=f"comp-{counter[0]:04d}",
                    name=pkg_name,
                    version=ver,
                    ecosystem="node",
                    source_path=rel,
                    spdx_expression=expr,
                    detection_method="lockfile" if expr != "UNKNOWN" else "none",
                    confidence="high" if expr != "UNKNOWN" else "none",
                    notes=["Resolved from package-lock.json"],
                )
            )
    else:
        deps = data.get("dependencies", {})
        if isinstance(deps, dict):
            for pkg_name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version") or "unknown")
                raw_lic = meta.get("license")
                expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
                counter[0] += 1
                out.append(
                    ComponentAsset(
                        component_id=f"comp-{counter[0]:04d}",
                        name=str(pkg_name),
                        version=ver,
                        ecosystem="node",
                        source_path=rel,
                        spdx_expression=expr,
                        detection_method="lockfile" if expr != "UNKNOWN" else "none",
                        confidence="high" if expr != "UNKNOWN" else "none",
                        notes=["Resolved from package-lock.json (v1)"],
                    )
                )
    return out


def _scan_cargo_toml(root: Path, path: Path, counter: list[int]) -> list[ComponentAsset]:
    out: list[ComponentAsset] = []
    rel = _rel(root, path)
    data = parse_toml_text(path.read_text(encoding="utf-8", errors="replace"))
    pkg = data.get("package", {})
    if isinstance(pkg, dict) and pkg:
        name = str(pkg.get("name") or path.parent.name or "rust-crate")
        version = str(pkg.get("version") or "0.0.0")
        raw_lic = pkg.get("license")
        expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
        counter[0] += 1
        out.append(
            ComponentAsset(
                component_id=f"comp-{counter[0]:04d}",
                name=name,
                version=version,
                ecosystem="rust",
                source_path=rel,
                spdx_expression=expr,
                detection_method="manifest" if expr != "UNKNOWN" else "none",
                confidence="high" if expr != "UNKNOWN" else "none",
                notes=["Rust crate manifest (Cargo.toml)"],
            )
        )
    deps = data.get("dependencies", {})
    if isinstance(deps, dict):
        for crate_name, spec in deps.items():
            ver = spec if isinstance(spec, str) else str(spec.get("version", "unknown")) if isinstance(spec, dict) else "unknown"
            lic = spec.get("license") if isinstance(spec, dict) else None
            expr = normalize_spdx_expression(str(lic)) if lic else "UNKNOWN"
            counter[0] += 1
            out.append(
                ComponentAsset(
                    component_id=f"comp-{counter[0]:04d}",
                    name=str(crate_name),
                    version=str(ver),
                    ecosystem="rust",
                    source_path=rel,
                    spdx_expression=expr,
                    detection_method="manifest" if expr != "UNKNOWN" else "none",
                    confidence="medium" if expr != "UNKNOWN" else "none",
                    notes=["Declared dependency in Cargo.toml"],
                )
            )
    return out


def _scan_ai_card(root: Path, path: Path, counter: list[int]) -> ComponentAsset:
    rel = _rel(root, path)
    text = path.read_text(encoding="utf-8", errors="replace")
    fm, body = parse_yaml_frontmatter(text)
    is_dataset = "dataset" in path.name.lower()
    eco = "ai-dataset" if is_dataset else "ai-model"

    raw_lic = fm.get("license") or fm.get("license_name") or ""
    if isinstance(raw_lic, list):
        raw_lic = " OR ".join(str(x) for x in raw_lic)
    expr = normalize_spdx_expression(str(raw_lic)) if raw_lic else "UNKNOWN"
    if expr == "UNKNOWN" and fm.get("license_name"):
        expr = normalize_spdx_expression(str(fm["license_name"]))

    restrictions: list[str] = []
    fm_rest = fm.get("restrictions")
    if isinstance(fm_rest, list):
        restrictions.extend(str(r) for r in fm_rest)
    elif isinstance(fm_rest, str) and fm_rest:
        restrictions.append(fm_rest)

    low_all = text.lower()
    if fm.get("non_commercial") is True or "non-commercial" in low_all or "noncommercial" in low_all:
        if "non-commercial" not in restrictions:
            restrictions.append("non-commercial")
    if fm.get("weights_redistribution") is False or "do not redistribute weights" in low_all or "no redistribution" in low_all:
        if "no-weights-redistribution" not in restrictions:
            restrictions.append("no-weights-redistribution")
    if "research only" in low_all or "research-only" in low_all:
        if "research-only" not in restrictions:
            restrictions.append("research-only")

    name = str(fm.get("model_name") or fm.get("dataset_name") or fm.get("name") or path.stem)
    version = str(fm.get("version") or "card")
    copyrights = extract_copyright_lines(text)
    method = "yaml_frontmatter" if raw_lic else "none"
    conf = "high" if expr != "UNKNOWN" else ("medium" if restrictions else "none")
    notes = [f"Parsed AI {'dataset' if is_dataset else 'model'} card YAML frontmatter."]
    if raw_lic and expr == "UNKNOWN":
        notes.append(f"Raw card license '{raw_lic}' is custom/non-standard; kept UNKNOWN for manual review.")

    counter[0] += 1
    return ComponentAsset(
        component_id=f"comp-{counter[0]:04d}",
        name=name,
        version=version,
        ecosystem=eco,
        source_path=rel,
        spdx_expression=expr,
        detection_method=method,
        confidence=conf,
        copyright_lines=copyrights,
        notice_snippet=(body.strip()[:220] if body.strip() else ""),
        restrictions=restrictions,
        notes=notes,
    )


def _scan_vendor_subdir(root: Path, vendor_dir: Path, counter: list[int]) -> ComponentAsset:
    lic_candidates = [
        p
        for p in sorted(vendor_dir.iterdir())
        if p.is_file() and p.name.upper().startswith(("LICENSE", "COPYING", "LICENCE"))
    ]
    if lic_candidates:
        target_file = lic_candidates[0]
        text = target_file.read_text(encoding="utf-8", errors="replace")
        expr, method, conf = detect_license_from_text(text)
        copyrights = extract_copyright_lines(text)
        snippet = "\n".join(text.splitlines()[:8]).strip()
        rel = _rel(root, target_file)
        notes = [f"Detected from vendored license file {target_file.name}."]
    else:
        # Inspect README or source files inside vendor_dir without guessing
        readme_candidates = [
            p for p in sorted(vendor_dir.iterdir()) if p.is_file() and p.name.upper().startswith("README")
        ]
        target_file = readme_candidates[0] if readme_candidates else vendor_dir
        rel = _rel(root, target_file)
        expr, method, conf = ("UNKNOWN", "none", "none")
        copyrights = []
        snippet = ""
        if readme_candidates:
            rtext = readme_candidates[0].read_text(encoding="utf-8", errors="replace")
            reuse = extract_reuse_headers(rtext)
            if reuse["found"]:
                expr, method, conf = (reuse["spdx_expression"], "reuse_header", "high")
            copyrights = extract_copyright_lines(rtext)
        notes = ["No LICENSE file found inside vendored directory." if expr == "UNKNOWN" else "Detected REUSE header."]

    counter[0] += 1
    return ComponentAsset(
        component_id=f"comp-{counter[0]:04d}",
        name=vendor_dir.name,
        version="vendored",
        ecosystem="vendor",
        source_path=rel,
        spdx_expression=expr,
        detection_method=method,
        confidence=conf,
        copyright_lines=copyrights,
        notice_snippet=snippet,
        notes=notes,
    )


def _scan_license_or_font_file(root: Path, path: Path, counter: list[int]) -> ComponentAsset:
    rel = _rel(root, path)
    text = path.read_text(encoding="utf-8", errors="replace")
    expr, method, conf = detect_license_from_text(text)
    copyrights = extract_copyright_lines(text)
    is_font = "ofl" in path.name.lower() or "font" in rel.lower()
    eco = "font" if is_font else "asset"
    name = f"{path.parent.name}/{path.name}" if path.parent != root else path.name
    counter[0] += 1
    return ComponentAsset(
        component_id=f"comp-{counter[0]:04d}",
        name=name,
        version="bundled",
        ecosystem=eco,
        source_path=rel,
        spdx_expression=expr,
        detection_method=method,
        confidence=conf,
        copyright_lines=copyrights,
        notice_snippet="\n".join(text.splitlines()[:8]).strip(),
        notes=["Bundled license/asset sidecar file."],
    )


def scan_repository(
    root_path: Path,
    *,
    scancode_json: Path | None = None,
) -> list[ComponentAsset]:
    """Scan a repository path for packages, lockfiles, vendored code, font sidecars, and AI cards."""
    root = root_path.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    components: list[ComponentAsset] = []
    counter = [0]
    handled_paths: set[Path] = set()

    if root.is_file():
        files = [root]
        root = root.parent
    else:
        files = []
        for p in sorted(root.rglob("*")):
            if any(part in IGNORE_DIRS for part in p.relative_to(root).parts):
                continue
            if p.is_file():
                files.append(p)

    # 1. Handle vendored subdirectories cleanly first
    vendor_roots = [d for d in sorted(root.rglob("vendor")) if d.is_dir() and not any(part in IGNORE_DIRS for part in d.relative_to(root).parts)]
    for vroot in vendor_roots:
        for sub in sorted(vroot.iterdir()):
            if sub.is_dir() and sub.name not in IGNORE_DIRS:
                comp = _scan_vendor_subdir(root, sub, counter)
                components.append(comp)
                for inner in sub.rglob("*"):
                    if inner.is_file():
                        handled_paths.add(inner.resolve())

    # 2. Scan manifests, lockfiles, AI cards, and standalone license/font sidecars
    for fpath in files:
        if fpath.resolve() in handled_paths:
            continue
        fname = fpath.name
        low_name = fname.lower()

        if fname == "pyproject.toml":
            components.extend(_scan_pyproject(root, fpath, counter))
        elif fname == "requirements.txt":
            components.extend(_scan_requirements_txt(root, fpath, counter))
        elif fname == "uv.lock":
            components.extend(_scan_uv_lock(root, fpath, counter))
        elif fname == "Pipfile.lock":
            components.extend(_scan_pipfile_lock(root, fpath, counter))
        elif fname == "package.json":
            components.extend(_scan_package_json(root, fpath, counter))
        elif fname == "package-lock.json":
            components.extend(_scan_package_lock(root, fpath, counter))
        elif fname == "Cargo.toml":
            components.extend(_scan_cargo_toml(root, fpath, counter))
        elif low_name in ("model_card.md", "dataset_card.md"):
            components.append(_scan_ai_card(root, fpath, counter))
        elif low_name == "ofl.txt" or low_name.startswith(("license", "licence", "copying")):
            # Avoid duplicating root LICENSE if pyproject.toml / package.json already sits in the same directory
            # unless root LICENSE carries distinct copyright or dual-license text
            same_dir_has_manifest = any((fpath.parent / m).is_file() for m in ("pyproject.toml", "package.json", "Cargo.toml"))
            if same_dir_has_manifest and fpath.parent == root:
                # Enrich existing root manifest with copyright lines & snippet from root LICENSE
                lic_text = fpath.read_text(encoding="utf-8", errors="replace")
                det_expr, _, _ = detect_license_from_text(lic_text)
                cps = extract_copyright_lines(lic_text)
                snip = "\n".join(lic_text.splitlines()[:8]).strip()
                enriched = False
                for comp in components:
                    if comp.source_path in ("pyproject.toml", "package.json", "Cargo.toml"):
                        if comp.spdx_expression == "UNKNOWN" and det_expr != "UNKNOWN":
                            comp.spdx_expression = det_expr
                            comp.detection_method = "license_text"
                            comp.confidence = "high"
                        for cp in cps:
                            if cp not in comp.copyright_lines:
                                comp.copyright_lines.append(cp)
                        if not comp.notice_snippet:
                            comp.notice_snippet = snip
                        enriched = True
                if not enriched:
                    components.append(_scan_license_or_font_file(root, fpath, counter))
            else:
                components.append(_scan_license_or_font_file(root, fpath, counter))

    # 3. Scan REUSE headers in source files only if no components found or to enrich root
    reuse_found_assets: list[ComponentAsset] = []
    for fpath in files:
        if fpath.resolve() in handled_paths:
            continue
        if fpath.suffix.lower() not in REUSE_SOURCE_EXTS:
            continue
        head = "\n".join(fpath.read_text(encoding="utf-8", errors="replace").splitlines()[:20])
        reuse = extract_reuse_headers(head)
        if reuse["found"]:
            counter[0] += 1
            reuse_found_assets.append(
                ComponentAsset(
                    component_id=f"comp-{counter[0]:04d}",
                    name=_rel(root, fpath),
                    version="source",
                    ecosystem="source",
                    source_path=_rel(root, fpath),
                    spdx_expression=reuse["spdx_expression"],
                    detection_method="reuse_header",
                    confidence="high",
                    copyright_lines=reuse["copyright_lines"],
                    notes=["REUSE SPDX-License-Identifier header in source file."],
                )
            )
    components.extend(reuse_found_assets)

    # 4. Optional ScanCode JSON import
    if scancode_json is not None:
        for sc in import_scancode_json(scancode_json):
            counter[0] += 1
            components.append(
                ComponentAsset(
                    component_id=f"comp-{counter[0]:04d}",
                    name=sc["name"],
                    version="scancode",
                    ecosystem="source",
                    source_path=sc["source_path"],
                    spdx_expression=sc["spdx_expression"],
                    detection_method="scancode",
                    confidence="high" if sc["spdx_expression"] != "UNKNOWN" else "none",
                    copyright_lines=sc["copyright_lines"],
                    notes=["Imported from ScanCode Toolkit JSON."],
                )
            )

    return components
