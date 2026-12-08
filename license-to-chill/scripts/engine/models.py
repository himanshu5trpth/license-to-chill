"""Core data models, 5-state taxonomy, and constants for License to Chill (`licheck`)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

PROJECT_NAME = "License to Chill"
ALIAS = "licheck"
VERSION = "0.1.0"
TAGLINE = "Know what you can ship before you ship it."

NON_LEGAL_ADVICE_NOTICE = (
    "Deterministic SPDX and provenance triage only (NOT formal legal advice). "
    "Consult qualified legal counsel before making binding distribution decisions."
)

TAXONOMY_STATES = ("PASS", "FAIL", "WARNING", "NOT_RUN", "UNKNOWN")

DISTRIBUTION_TARGETS = (
    "open-source-permissive",
    "copyleft-app",
    "commercial-closed",
    "academic-noncommercial",
    "weights-redistribution",
)

PARALEGAL_QUIPS = {
    "PASS": "Sunglasses stay on. Every discovered license clears the target without drama.",
    "FAIL": "Put the release tag down. At least one component failed target policy or stayed UNKNOWN.",
    "WARNING": "Shippable with paperwork. Attribution notices or weak-copyleft conditions need review.",
    "NOT_RUN": "Nothing audited yet. Point licheck at a repo or run `licheck demo`.",
    "UNKNOWN": "Mystery terms detected. Until a human verifies provenance, this stays parked.",
}


@dataclass
class ComponentAsset:
    """Single discovered dependency, vendored directory, asset sidecar, or AI card."""

    component_id: str
    name: str
    version: str
    ecosystem: str  # python | node | rust | vendor | font | ai-model | ai-dataset | source
    source_path: str
    spdx_expression: str
    detection_method: str  # manifest | lockfile | license_text | reuse_header | yaml_frontmatter | scancode | none
    confidence: str  # high | medium | low | none
    copyright_lines: list[str] = field(default_factory=list)
    notice_snippet: str = ""
    restrictions: list[str] = field(default_factory=list)
    status: str = "UNKNOWN"  # PASS | FAIL | WARNING | NOT_RUN | UNKNOWN
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyFinding:
    """Policy rule evaluation result linked to a specific discovered component."""

    finding_id: str
    rule_id: str
    severity: str  # FAIL | WARNING | PASS
    component_id: str
    component_name: str
    spdx_expression: str
    target: str
    source_path: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LicheckReport:
    """Complete structured report emitted by licheck commands."""

    command: str
    root_path: str
    target: str
    status: str
    verdict: str
    quip: str
    disclaimer: str = NON_LEGAL_ADVICE_NOTICE
    total_components: int = 0
    pass_count: int = 0
    warning_count: int = 0
    fail_count: int = 0
    unknown_count: int = 0
    checks: dict[str, str] = field(default_factory=dict)
    components: list[ComponentAsset] = field(default_factory=list)
    findings: list[PolicyFinding] = field(default_factory=list)
    unknown_items: list[dict[str, Any]] = field(default_factory=list)
    notices_markdown: str = ""
    notices_output_path: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "command": self.command,
            "root_path": self.root_path,
            "target": self.target,
            "status": self.status,
            "verdict": self.verdict,
            "quip": self.quip,
            "disclaimer": self.disclaimer,
            "summary": {
                "total_components": self.total_components,
                "pass_count": self.pass_count,
                "warning_count": self.warning_count,
                "fail_count": self.fail_count,
                "unknown_count": self.unknown_count,
            },
            "checks": dict(self.checks),
            "components": [c.to_dict() for c in self.components],
            "findings": [f.to_dict() for f in self.findings],
            "unknown_items": list(self.unknown_items),
            "notices_output_path": self.notices_output_path,
            "notices_preview_lines": len(self.notices_markdown.splitlines()) if self.notices_markdown else 0,
            "notes": list(self.notes),
        }
