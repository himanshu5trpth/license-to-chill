"""Policy evaluation engine for distribution targets and compound SPDX expressions."""

from __future__ import annotations

from typing import Any

from .models import ComponentAsset, DISTRIBUTION_TARGETS, PolicyFinding
from .spdx_detector import (
    AndNode,
    ExprNode,
    KNOWN_SPDX_LICENSES,
    LicenseNode,
    OrNode,
    parse_spdx_expression,
)


def _evaluate_leaf(
    license_id: str,
    exception_id: str | None,
    target: str,
) -> tuple[str, str, str, str]:
    """Evaluate a single SPDX license leaf against a distribution target.

    Returns (severity, rule_id, message, remediation).
    """
    if license_id == "UNKNOWN" or license_id not in KNOWN_SPDX_LICENSES:
        return (
            "FAIL",
            "POL-003",
            f"License '{license_id}' is unknown or unverified; automatic clearance blocked.",
            "Inspect upstream repository or vendor files, add an explicit SPDX tag/LICENSE file, or exclude the component.",
        )

    meta = KNOWN_SPDX_LICENSES[license_id]
    cat = meta["category"]
    is_nc = bool(meta["nc"])

    # Non-commercial prohibition
    if is_nc:
        if target == "academic-noncommercial":
            return (
                "PASS",
                "POL-006",
                f"{license_id} permits academic and non-commercial research use with attribution.",
                "Preserve attribution and non-commercial notice in THIRD_PARTY_NOTICES.md.",
            )
        return (
            "FAIL",
            "POL-002",
            f"{license_id} forbids commercial use and conflicts with target '{target}'.",
            "Replace this dataset/asset with a commercially licensed alternative or restrict distribution to academic-noncommercial.",
        )

    # Strong copyleft reciprocity
    if cat == "strong-copyleft":
        # Check Classpath-exception-2.0 style carve-outs
        if exception_id and "classpath" in exception_id.lower():
            return (
                "WARNING",
                "POL-005",
                f"{license_id} WITH {exception_id} carries linking exception conditions for '{target}'.",
                "Verify dynamic/library linking boundaries and preserve license notice.",
            )
        if target == "copyleft-app":
            return (
                "PASS",
                "POL-006",
                f"{license_id} aligns with copyleft distribution target '{target}'.",
                "Include full source offer and verbatim copyleft license text.",
            )
        return (
            "FAIL",
            "POL-001",
            f"Strong copyleft license {license_id} imposes reciprocity obligations incompatible with '{target}'.",
            "Isolate behind a network/process boundary (except AGPL), replace dependency, or switch target to 'copyleft-app'.",
        )

    # Responsible AI / Custom AI model terms
    if cat in ("responsible-ai", "custom-ai"):
        if target in ("weights-redistribution", "commercial-closed", "open-source-permissive"):
            return (
                "WARNING",
                "POL-004",
                f"AI model/weights license {license_id} enforces use-based or redistribution clauses under '{target}'.",
                "Verify acceptable-use and downstream flow-down clauses before redistributing weights or bundling.",
            )
        return (
            "PASS",
            "POL-006",
            f"{license_id} cleared for '{target}' subject to use-based notice.",
            "Include model license terms in THIRD_PARTY_NOTICES.md.",
        )

    # Weak copyleft & font bundling
    if cat in ("weak-copyleft", "content-share-alike"):
        if target in ("commercial-closed", "open-source-permissive"):
            return (
                "WARNING",
                "POL-005",
                f"Weak-copyleft / share-alike license {license_id} requires file-level source/modification notice under '{target}'.",
                "Keep modifications in separate files/libraries and retain original license notices.",
            )
        return (
            "PASS",
            "POL-006",
            f"{license_id} compatible with '{target}'.",
            "Include license notice in THIRD_PARTY_NOTICES.md.",
        )

    if cat == "font-copyleft":
        return (
            "PASS",
            "POL-006",
            f"Font license {license_id} permits bundling when fonts are not sold standalone and reserved names are respected.",
            "Include OFL.txt in THIRD_PARTY_NOTICES.md and keep font files intact.",
        )

    # Permissive & CC-BY
    return (
        "PASS",
        "POL-006",
        f"Permissive/attribution license {license_id} clears target '{target}'.",
        "Retain copyright and license text in THIRD_PARTY_NOTICES.md.",
    )


def _eval_node(node: ExprNode, target: str) -> tuple[str, str, str, str]:
    """Evaluate compound AST node preserving OR/AND semantics."""
    if isinstance(node, LicenseNode):
        return _evaluate_leaf(node.license_id, node.exception_id, target)

    if isinstance(node, OrNode):
        left_res = _eval_node(node.left, target)
        right_res = _eval_node(node.right, target)
        rank = {"PASS": 0, "WARNING": 1, "FAIL": 2}
        # Under OR dual-licensing, the licensee can choose the more permissive branch!
        best = left_res if rank[left_res[0]] <= rank[right_res[0]] else right_res
        if best[0] in ("PASS", "WARNING"):
            return (
                best[0],
                best[1],
                f"Dual-license OR expression satisfied for '{target}': {best[2]}",
                best[3],
            )
        return best

    if isinstance(node, AndNode):
        left_res = _eval_node(node.left, target)
        right_res = _eval_node(node.right, target)
        rank = {"PASS": 0, "WARNING": 1, "FAIL": 2}
        # Under AND conjunction, both licenses apply simultaneously -> worst severity wins
        worst = left_res if rank[left_res[0]] >= rank[right_res[0]] else right_res
        return (
            worst[0],
            worst[1],
            f"Compound AND expression requires all terms for '{target}': {worst[2]}",
            worst[3],
        )

    return ("FAIL", "POL-003", "Unparseable SPDX expression.", "Verify license expression manually.")


def evaluate_policy(
    components: list[ComponentAsset],
    target: str,
    *,
    scancode_imported: bool = False,
    notices_generated: bool = False,
) -> tuple[list[PolicyFinding], dict[str, str], str, str, list[dict[str, Any]]]:
    """Evaluate all discovered components against the distribution target.

    Returns (findings, checks, overall_status, verdict, unknown_items).
    """
    if target not in DISTRIBUTION_TARGETS:
        raise ValueError(f"Unsupported distribution target '{target}'. Choose one of: {', '.join(DISTRIBUTION_TARGETS)}")

    findings: list[PolicyFinding] = []
    unknown_items: list[dict[str, Any]] = []
    finding_idx = 0

    for comp in components:
        ast = parse_spdx_expression(comp.spdx_expression)
        sev, rule_id, msg, rem = _eval_node(ast, target)

        # AI Model/Dataset restriction overrides from YAML frontmatter / card text
        effective_restrictions = [
            r for r in comp.restrictions if not (r == "non-commercial" and target == "academic-noncommercial")
        ]
        if "non-commercial" in comp.restrictions and target != "academic-noncommercial":
            sev = "FAIL"
            rule_id = "POL-002"
            msg = f"Card restriction 'non-commercial' prohibits distribution under '{target}'."
            rem = "Obtain a commercial license from the model/dataset author or restrict target to 'academic-noncommercial'."
        elif "no-weights-redistribution" in comp.restrictions and target == "weights-redistribution":
            sev = "FAIL"
            rule_id = "POL-004"
            msg = "Card restriction 'no-weights-redistribution' blocks weights redistribution."
            rem = "Reference upstream weights by hash/download script instead of bundling model weights."
        elif comp.ecosystem in ("ai-model", "ai-dataset") and effective_restrictions and sev == "PASS":
            sev = "WARNING"
            rule_id = "POL-004"
            msg = f"AI card declares usage restrictions ({', '.join(effective_restrictions)}); verify terms for '{target}'."
            rem = "Document model/dataset usage boundaries in deployment and THIRD_PARTY_NOTICES.md."

        # Missing notice text check for declared dependencies with notice obligation
        if sev == "PASS" and comp.spdx_expression != "UNKNOWN" and comp.detection_method in ("manifest", "lockfile"):
            # Declared in manifest/lockfile: still passes, attribution notice reminder stays informational
            pass

        if comp.spdx_expression == "UNKNOWN":
            comp.status = "UNKNOWN"
            unknown_items.append(
                {
                    "component_id": comp.component_id,
                    "name": comp.name,
                    "ecosystem": comp.ecosystem,
                    "source_path": comp.source_path,
                    "restrictions": list(comp.restrictions),
                    "reason": "; ".join(comp.notes) if comp.notes else "No deterministic SPDX fingerprint matched.",
                }
            )
        else:
            comp.status = sev

        # Emit PolicyFinding for FAIL, WARNING, and dual/AI PASS items (or all if needed for auditability)
        finding_idx += 1
        findings.append(
            PolicyFinding(
                finding_id=f"F-{finding_idx:04d}",
                rule_id=rule_id,
                severity=sev,
                component_id=comp.component_id,
                component_name=comp.name,
                spdx_expression=comp.spdx_expression,
                target=target,
                source_path=comp.source_path,
                message=msg,
                remediation=rem,
            )
        )

    fail_count = sum(1 for c in components if c.status == "FAIL")
    unknown_count = sum(1 for c in components if c.status == "UNKNOWN")
    warn_count = sum(1 for c in components if c.status == "WARNING")

    if not components:
        overall = "NOT_RUN"
        verdict = "No Components Discovered"
    elif fail_count > 0 or unknown_count > 0:
        overall = "FAIL"
        verdict = f"Release Blocked ({fail_count} policy conflict(s), {unknown_count} UNKNOWN)"
    elif warn_count > 0:
        overall = "WARNING"
        verdict = f"Conditional Clearance ({warn_count} notice/restriction warning(s))"
    else:
        overall = "PASS"
        verdict = f"Cleared for '{target}' ({len(components)} component(s) verified)"

    checks = {
        "inventory_scan": "PASS" if components else "NOT_RUN",
        "spdx_detection": "UNKNOWN" if unknown_count > 0 and unknown_count == len(components) else ("WARNING" if unknown_count > 0 else ("PASS" if components else "NOT_RUN")),
        "policy_evaluation": overall if components else "NOT_RUN",
        "unknown_gate": "FAIL" if unknown_count > 0 else ("PASS" if components else "NOT_RUN"),
        "notices_draft": "PASS" if notices_generated else "NOT_RUN",
        "scancode_import": "PASS" if scancode_imported else "NOT_RUN",
    }

    return (findings, checks, overall, verdict, unknown_items)
