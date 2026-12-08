#!/usr/bin/env python3
"""License to Chill (`licheck`) — Deterministic SPDX, provenance, and distribution clearance CLI."""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

# Ensure sibling `engine` package is importable whether invoked directly or via launcher
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from engine.inventory_scanner import detect_pyyaml, scan_repository
from engine.models import (
    ALIAS,
    DISTRIBUTION_TARGETS,
    LicheckReport,
    NON_LEGAL_ADVICE_NOTICE,
    PARALEGAL_QUIPS,
    PROJECT_NAME,
    VERSION,
)
from engine.notices_builder import (
    build_third_party_notices,
    render_html,
    render_json,
    render_markdown,
    render_terminal,
)
from engine.policy_engine import evaluate_policy
from engine.spdx_detector import detect_scancode


def _find_examples_root() -> Path | None:
    candidates = [
        SCRIPT_DIR.parent / "examples",
        SCRIPT_DIR.parent.parent / "examples",
        SCRIPT_DIR.parent.parent.parent / "examples",
    ]
    for cand in candidates:
        if (cand / "mixed-ai-release").is_dir():
            return cand
    return None


def _find_skill_source_dir() -> Path:
    candidates = [
        SCRIPT_DIR.parent / "skill",
        SCRIPT_DIR.parent,
    ]
    for cand in candidates:
        if (cand / "SKILL.md").is_file():
            return cand
    return SCRIPT_DIR.parent


def _load_config(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {}
    p = Path(config_path)
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {p}")
    return data


def _write_or_print(text: str, output_path: str | None, *, dry_run: bool = False) -> None:
    if output_path:
        if dry_run:
            sys.stdout.write(f"[dry-run] Would write {len(text)} bytes to {output_path}\n")
            return
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        sys.stdout.write(f"Wrote report to {out}\n")
    else:
        sys.stdout.write(text)


def _format_report(report: LicheckReport, fmt: str, *, verbose: bool = False, quiet: bool = False) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    return render_terminal(report, verbose=verbose, quiet=quiet)


def _add_common_flags(p: argparse.ArgumentParser, *, is_subparser: bool = False) -> None:
    def d(val: Any) -> Any:
        return argparse.SUPPRESS if is_subparser else val

    p.add_argument(
        "--target",
        choices=list(DISTRIBUTION_TARGETS),
        default=d(None),
        help="Distribution target policy profile (default: commercial-closed).",
    )
    p.add_argument(
        "--fail-on-conflict",
        action="store_true",
        default=d(False),
        help="Exit with code 1 when any policy FAIL or UNKNOWN license is detected.",
    )
    p.add_argument(
        "--notices-out",
        metavar="FILE",
        default=d(None),
        help="Write generated draft THIRD_PARTY_NOTICES.md to FILE (never modifies existing LICENSE).",
    )
    p.add_argument(
        "--scancode-json",
        metavar="FILE",
        default=d(None),
        help="Optional ScanCode Toolkit JSON export to merge into component inventory.",
    )
    p.add_argument("--config", metavar="FILE", default=d(None), help="Load default options from a JSON config file.")
    p.add_argument("--output", "-o", metavar="FILE", default=d(None), help="Write report output to FILE instead of stdout.")
    p.add_argument(
        "--format",
        "-f",
        choices=["terminal", "json", "markdown", "html"],
        default=d(None),
        help="Report output format (default: terminal).",
    )
    p.add_argument("--verbose", "-v", action="store_true", default=d(False), help="Show detailed remediations and notes.")
    p.add_argument("--quiet", "-q", action="store_true", default=d(False), help="Print single-line status summary.")
    p.add_argument("--dry-run", action="store_true", default=d(False), help="Preview output and notices without writing disk files.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=ALIAS,
        description=(
            f"{PROJECT_NAME} ({ALIAS}) v{VERSION} - Unbothered IP paralegal in sunglasses: "
            "deterministic SPDX, lockfile, AI card, and provenance triage before you ship."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROJECT_NAME} ({ALIAS}) {VERSION}")
    _add_common_flags(parser, is_subparser=False)

    sub_common = argparse.ArgumentParser(add_help=False)
    _add_common_flags(sub_common, is_subparser=True)

    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_txt in (
        ("inventory", "Discover packages, lockfiles, vendored folders, font sidecars, and AI cards."),
        ("scan", "Inventory components and fingerprint SPDX expressions (keeps dual OR and UNKNOWN intact)."),
        ("policy", "Evaluate discovered licenses against the chosen --target distribution policy."),
        ("unknown", "List only UNKNOWN or unverified components requiring human review."),
        ("notices", "Build an evidence-linked draft THIRD_PARTY_NOTICES.md without touching LICENSE."),
        ("report", "Run full audit + policy evaluation + notices draft and export report."),
    ):
        sp = sub.add_parser(cmd_name, parents=[sub_common], help=help_txt)
        sp.add_argument("path", nargs="?", default=".", help="Target repository or fixture directory (default: .).")

    sub.add_parser("demo", parents=[sub_common], help="Audit the bundled mixed-ai-release fixture offline.")

    p_inst = sub.add_parser("install-host", parents=[sub_common], help="Install portable /licheck skill into a host workspace.")
    p_inst.add_argument("host", choices=["claude", "antigravity", "codex", "cursor"], help="Target host platform.")
    p_inst.add_argument("--workspace", default=".", help="Workspace directory where the skill folder is installed (default: .).")

    sub.add_parser("doctor", parents=[sub_common], help="Check Python runtime, demo fixtures, and optional PyYAML/scancode adapters.")

    return parser


def _write_notices_safely(notices_text: str, notices_out: Path, *, dry_run: bool) -> tuple[str, str]:
    resolved_name = notices_out.name.upper()
    if resolved_name == "LICENSE" or resolved_name.startswith("LICENSE."):
        raise ValueError(
            f"Refusing to overwrite project LICENSE file '{notices_out}'. "
            "Write third-party attributions to THIRD_PARTY_NOTICES.md instead."
        )
    if dry_run:
        return (str(notices_out) + " (dry-run, not written)", f"[dry-run] Would write {len(notices_text)} bytes to {notices_out}.")
    notices_out.parent.mkdir(parents=True, exist_ok=True)
    notices_out.write_text(notices_text, encoding="utf-8", newline="\n")
    return (str(notices_out), f"Wrote draft third-party notices to {notices_out}.")


def _build_audit_report(
    command: str,
    target_dir: Path,
    *,
    target_policy: str,
    scancode_json: Path | None,
    notices_out: str | None,
    dry_run: bool,
    only_unknown: bool = False,
    generate_notices: bool = False,
) -> LicheckReport:
    components = scan_repository(target_dir, scancode_json=scancode_json)
    findings, checks, overall, verdict, unknown_items = evaluate_policy(
        components,
        target_policy,
        scancode_imported=scancode_json is not None,
        notices_generated=generate_notices or bool(notices_out),
    )

    if only_unknown:
        components = [c for c in components if c.spdx_expression == "UNKNOWN"]
        findings = [f for f in findings if f.spdx_expression == "UNKNOWN"]

    pass_c = sum(1 for c in components if c.status == "PASS")
    warn_c = sum(1 for c in components if c.status == "WARNING")
    fail_c = sum(1 for c in components if c.status == "FAIL")
    unk_c = sum(1 for c in components if c.status == "UNKNOWN")

    if only_unknown:
        if not components:
            overall = "PASS"
            verdict = "Zero UNKNOWN licenses requiring manual review."
        else:
            overall = "FAIL"
            verdict = f"{len(components)} UNKNOWN component(s) queued for manual provenance review."

    notes = [NON_LEGAL_ADVICE_NOTICE]
    report = LicheckReport(
        command=command,
        root_path=str(target_dir),
        target=target_policy,
        status=overall,
        verdict=verdict,
        quip=PARALEGAL_QUIPS.get(overall, PARALEGAL_QUIPS["UNKNOWN"]),
        total_components=len(components),
        pass_count=pass_c,
        warning_count=warn_c,
        fail_count=fail_c,
        unknown_count=unk_c,
        checks=checks,
        components=components,
        findings=findings,
        unknown_items=unknown_items,
        notes=notes,
    )

    if generate_notices or notices_out:
        notices_md = build_third_party_notices(report)
        report.notices_markdown = notices_md
        if notices_out:
            out_label, out_note = _write_notices_safely(notices_md, Path(notices_out), dry_run=dry_run)
            report.notices_output_path = out_label
            report.notes.append(out_note)

    return report


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = _load_config(args.config)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as err:
        sys.stderr.write(f"Configuration error: {err}\n")
        return 2

    target_policy = args.target or cfg.get("target") or "commercial-closed"
    if target_policy not in DISTRIBUTION_TARGETS:
        sys.stderr.write(f"Invalid target '{target_policy}'. Choose one of: {', '.join(DISTRIBUTION_TARGETS)}\n")
        return 2

    fail_on_conflict = bool(args.fail_on_conflict) or bool(cfg.get("fail_on_conflict", False))
    notices_out = args.notices_out or cfg.get("notices_out")
    scancode_path = Path(args.scancode_json) if args.scancode_json else None
    fmt = args.format or cfg.get("format", "terminal")
    verbose = bool(args.verbose)
    quiet = bool(args.quiet)
    dry_run = bool(args.dry_run)

    if args.command == "doctor":
        ex_root = _find_examples_root()
        pyyaml_info = detect_pyyaml()
        scancode_info = detect_scancode()
        info = {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "stdlib_core": "ready (zero third-party runtime dependencies)",
            "optional_pyyaml": f"installed ({pyyaml_info['version']})" if pyyaml_info["installed"] else "not installed (built-in YAML frontmatter parser active)",
            "optional_scancode": f"installed ({scancode_info['path']})" if scancode_info["installed"] else "not installed (built-in SPDX fingerprinter + --scancode-json importer active)",
            "examples_dir": str(ex_root) if ex_root else "missing",
            "disclaimer": NON_LEGAL_ADVICE_NOTICE,
        }
        if fmt == "json":
            _write_or_print(json.dumps(info, indent=2) + "\n", args.output, dry_run=dry_run)
        else:
            lines = [f"{PROJECT_NAME} ({ALIAS}) doctor:"] + [f"  {k}: {v}" for k, v in info.items()]
            _write_or_print("\n".join(lines) + "\n", args.output, dry_run=dry_run)
        return 0 if ex_root else 1

    if args.command == "install-host":
        host_dirs = {
            "claude": Path(args.workspace) / ".claude" / "skills" / "licheck",
            "antigravity": Path(args.workspace) / ".agents" / "skills" / "licheck",
            "codex": Path(args.workspace) / ".codex" / "skills" / "licheck",
            "cursor": Path(args.workspace) / ".cursor" / "skills" / "licheck",
        }
        dest = host_dirs[args.host]
        src_skill = _find_skill_source_dir()
        if dry_run:
            sys.stdout.write(f"[dry-run] Would install /licheck skill from '{src_skill}' into '{dest}'\n")
            return 0
        dest.mkdir(parents=True, exist_ok=True)
        if (src_skill / "SKILL.md").is_file():
            shutil.copy2(src_skill / "SKILL.md", dest / "SKILL.md")
        for sub_name in ("references", "assets"):
            s_dir = src_skill / sub_name
            if s_dir.is_dir():
                t_dir = dest / sub_name
                if t_dir.exists():
                    shutil.rmtree(t_dir)
                shutil.copytree(s_dir, t_dir)
        t_scripts = dest / "scripts"
        if t_scripts.exists():
            shutil.rmtree(t_scripts)
        shutil.copytree(SCRIPT_DIR, t_scripts, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        sys.stdout.write(f"Installed /licheck skill for {args.host} into {dest}\n")
        return 0

    if args.command == "demo":
        ex_root = _find_examples_root()
        if not ex_root:
            sys.stderr.write("Bundled demo fixture 'examples/mixed-ai-release' not found.\n")
            return 2
        demo_dir = ex_root / "mixed-ai-release"
        report = _build_audit_report(
            "demo",
            demo_dir,
            target_policy=target_policy,
            scancode_json=scancode_path,
            notices_out=notices_out,
            dry_run=dry_run,
            generate_notices=True,
        )
        _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
        if fail_on_conflict and report.status == "FAIL":
            return 1
        return 0

    target_path = Path(args.path)
    try:
        if args.command == "notices" and not notices_out and not args.output:
            # In `notices` command, print generated markdown directly when no file target is specified
            report = _build_audit_report(
                "notices",
                target_path,
                target_policy=target_policy,
                scancode_json=scancode_path,
                notices_out=None,
                dry_run=dry_run,
                generate_notices=True,
            )
            if fmt == "terminal":
                _write_or_print(report.notices_markdown, None, dry_run=dry_run)
            else:
                _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
            return 1 if (fail_on_conflict and report.status == "FAIL") else 0

        report = _build_audit_report(
            args.command,
            target_path,
            target_policy=target_policy,
            scancode_json=scancode_path,
            notices_out=notices_out,
            dry_run=dry_run,
            only_unknown=(args.command == "unknown"),
            generate_notices=(args.command in ("notices", "report")),
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as err:
        sys.stderr.write(f"Audit error: {err}\n")
        return 2

    _write_or_print(_format_report(report, fmt, verbose=verbose, quiet=quiet), args.output, dry_run=dry_run)
    if fail_on_conflict and report.status == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
