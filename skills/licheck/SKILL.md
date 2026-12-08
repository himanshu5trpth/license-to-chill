---
name: licheck
description: "Audit repositories for SPDX license expressions, lockfiles, vendored dependencies, font sidecars, and AI model/dataset cards before shipping. Use when the user asks to check open-source license compliance, find UNKNOWN or non-commercial licenses, evaluate copyleft conflicts, draft THIRD_PARTY_NOTICES.md, or run /licheck."
---

# License to Chill (`/licheck`)

*Know what you can ship before you ship it.*

License to Chill (`licheck`) is an unbothered IP paralegal in sunglasses: it inventories package manifests, lockfiles, vendored code, font sidecars, REUSE headers, and AI model/dataset cards, evaluates compound SPDX expressions against your distribution target, keeps `UNKNOWN` licenses strictly `UNKNOWN` without guessing, and generates an evidence-linked draft `THIRD_PARTY_NOTICES.md`. This tool performs deterministic SPDX and provenance triage only and is NOT formal legal advice.

## Short Command and Host Syntax

- **Terminal CLI**: `licheck --help` (or `python <skill-dir>/scripts/licheck.py --help`)
- **Antigravity**: `/licheck`
- **Claude**: `/license-to-chill:licheck`
- **ChatGPT / Codex**: Mention `License to Chill` or `$licheck` with the repository path and `--target`

## Four-Stage Clearance Workflow

### 1. Inventory and SPDX Fingerprinting (`inventory`, `scan`)
Discover Python (`pyproject.toml`, `requirements.txt`, `uv.lock`, `Pipfile.lock`), Node (`package.json`, `package-lock.json`), Rust (`Cargo.toml`), vendored directories (`vendor/`), font/media sidecars (`OFL.txt`, `LICENSE*`), REUSE headers, and AI `MODEL_CARD.md` / `DATASET_CARD.md` YAML frontmatter:

```shell
python <skill-dir>/scripts/licheck.py scan . --verbose
```

Dual-license expressions such as `MIT OR Apache-2.0` stay intact. Any missing or custom unverified text stays `UNKNOWN` for human review.

### 2. Policy Target Evaluation (`policy`, `unknown`)
Evaluate discovered components against an explicit distribution target (`open-source-permissive`, `copyleft-app`, `commercial-closed`, `academic-noncommercial`, or `weights-redistribution`):

```shell
python <skill-dir>/scripts/licheck.py policy . --target commercial-closed --fail-on-conflict
python <skill-dir>/scripts/licheck.py unknown .
```

See `references/spdx-policy-matrix.md` for the full rule matrix and five-state status taxonomy (`PASS`, `FAIL`, `WARNING`, `NOT_RUN`, `UNKNOWN`).

### 3. Draft Third-Party Notices (`notices`)
Generate an evidence-linked draft `THIRD_PARTY_NOTICES.md` preserving exact file paths, copyright lines, and SPDX tags. Never modifies existing `LICENSE` files and respects `--dry-run`:

```shell
python <skill-dir>/scripts/licheck.py notices . --notices-out THIRD_PARTY_NOTICES.md --dry-run
python <skill-dir>/scripts/licheck.py notices . --notices-out THIRD_PARTY_NOTICES.md
```

### 4. Clearance Vault Report and Diagnostics (`report`, `demo`, `doctor`)
Export machine JSON, Markdown, or an offline dark-mode HTML **Distribution Clearance Vault**:

```shell
python <skill-dir>/scripts/licheck.py doctor
python <skill-dir>/scripts/licheck.py demo --verbose
python <skill-dir>/scripts/licheck.py report . --target commercial-closed --format html --output clearance-vault.html
```

Consult `references/worked-example.md` for sample outputs and `assets/licheck.config.example.json` for default configuration fields.
