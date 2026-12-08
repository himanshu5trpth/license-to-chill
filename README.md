<p align="center"><img src="assets/logo.png" width="220" alt="License to Chill logo"></p>

<h1 align="center">License to Chill</h1>

<p align="center"><i>Know what you can ship before you ship it.</i></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-287c65" alt="MIT License"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-0.1.0-4268b2" alt="Version 0.1.0"></a>
  <a href="#install"><img src="https://img.shields.io/badge/platforms-Claude%20%7C%20Antigravity%20%7C%20ChatGPT%20%2F%20Codex-0ea5a4" alt="Supported Platforms"></a>
  <a href="https://github.com/himanshu5trpth/license-to-chill/actions/workflows/ci.yml"><img src="https://github.com/himanshu5trpth/license-to-chill/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
</p>

License to Chill (`/licheck`) scans software repositories and AI release bundles for package manifests, lockfiles, vendored code, font sidecars, REUSE headers, and `MODEL_CARD.md` / `DATASET_CARD.md` terms. It evaluates compound SPDX expressions against your distribution target, keeps unverified licenses strictly `UNKNOWN`, and drafts an evidence-linked `THIRD_PARTY_NOTICES.md` without modifying any existing `LICENSE` file. Every report carries an explicit notice that `licheck` performs deterministic SPDX and provenance triage only and is NOT formal legal advice.

## Why it matters and who benefits

AI applications and open-source releases mix Python packages, Node dependencies, vendored helpers, bundled fonts, model weights, and evaluation datasets in one folder. Shipping a `CC-BY-NC-4.0` dataset or an undocumented `vendor/` snippet inside a commercial build creates avoidable release rework. License to Chill catches copyleft conflicts, non-commercial clauses, and missing license provenance before release tags ship.

- **Developers and release engineers** audit `pyproject.toml`, `requirements.txt`, `uv.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, and `Cargo.toml` in CI with `--fail-on-conflict`, preserving dual-license `MIT OR Apache-2.0` expressions intact.
- **ML engineers and researchers** parse `MODEL_CARD.md` and `DATASET_CARD.md` YAML frontmatter alongside code dependencies, flagging `CC-BY-NC-4.0`, `OpenRAIL-M`, `Llama-Community`, and custom `non-commercial` restrictions under `weights-redistribution` or `commercial-closed`.
- **Students and open-source maintainers** draft `THIRD_PARTY_NOTICES.md` tied to exact file paths and copyright lines, preview changes safely with `--dry-run`, and inspect results inside an offline dark-mode HTML **Distribution Clearance Vault**.

## How it works

![Quick overview of the License to Chill workflow](assets/overview.png)

## See it run

![License to Chill terminal and Distribution Clearance Vault walkthrough](assets/demo.gif)

[Read the full recorded command transcript](assets/demo-transcript.txt)

## Platform packages

| Platform | Skill location | Invocation |
| --- | --- | --- |
| Claude | `skills/licheck/SKILL.md` with `.claude-plugin/plugin.json` | `/license-to-chill:licheck` where plugin skills are supported |
| Antigravity | `skills/licheck/SKILL.md` with `plugin.json` | `/licheck` where skill slash commands are supported |
| ChatGPT / Codex | `skills/license-to-chill/SKILL.md` with `plugin.json` | Mention `License to Chill` or `$licheck` with the target path |
| GitHub / CLI | `license-to-chill/SKILL.md` with runtime, launchers, and tests | Run `licheck --help` locally or load the skill in a compatible host |

All scripts, reference matrices, bundled `examples/mixed-ai-release/` and `examples/clean-permissive-pkg/` fixtures, and logo assets ship inside this repository. The core runtime requires Python 3.10 or newer and zero third-party packages, with optional `PyYAML` and `--scancode-json` support.

## Install

### Terminal CLI

```shell
git clone https://github.com/himanshu5trpth/license-to-chill.git
cd license-to-chill
python -m pip install .
licheck --help
```

### Claude

Install as a Claude Code plugin from GitHub:

```text
/plugin marketplace add himanshu5trpth/license-to-chill
/plugin install license-to-chill@license-to-chill-marketplace
/license-to-chill:licheck
```

Or copy the portable skill into a local workspace (uses `/licheck`):

```shell
python license-to-chill/scripts/licheck.py install-host claude --workspace /path/to/your/project
```

### Antigravity

Clone directly as a plugin or install the portable skill into a project workspace (uses `/licheck`):

```shell
# Windows PowerShell plugin install
git clone https://github.com/himanshu5trpth/license-to-chill.git "$HOME\.gemini\config\plugins\license-to-chill"

# macOS / Linux plugin install
git clone https://github.com/himanshu5trpth/license-to-chill.git ~/.gemini/config/plugins/license-to-chill

# Or copy portable skill into a project workspace
python license-to-chill/scripts/licheck.py install-host antigravity --workspace /path/to/your/project
```

### ChatGPT / Codex

Install the portable skill into a Codex workspace (uses `$licheck`):

```shell
python license-to-chill/scripts/licheck.py install-host codex --workspace /path/to/your/project
```

For environments that load plugin manifests directly, point to the repository root (`plugin.json`).

### Direct ZIP download

[Download the source ZIP](https://github.com/himanshu5trpth/license-to-chill/archive/refs/heads/main.zip), extract it, and run `python license-to-chill/scripts/licheck.py --help` or call `licheck.cmd` (Windows) and `sh ./licheck` (macOS or Linux).

## Quick start

Run the bundled fixtures first, then check your own repository:

```shell
licheck --version
licheck doctor
licheck demo --verbose
licheck demo --format html --output clearance-vault.html
licheck policy examples/clean-permissive-pkg --target commercial-closed --fail-on-conflict
licheck scan . --target commercial-closed
licheck unknown .
licheck notices . --notices-out THIRD_PARTY_NOTICES.md --dry-run
```

## Detailed workflow

![Full component architecture showing repository scanners, SPDX AST detector, policy evaluation engine, UNKNOWN guards, draft notices builder, and Distribution Clearance Vault](assets/architecture.png)

1. **Multi-ecosystem inventory (`inventory_scanner.py`)**: Walks Python (`pyproject.toml`, `requirements.txt`, `uv.lock`, `Pipfile.lock`), Node (`package.json`, `package-lock.json`), Rust (`Cargo.toml`), `vendor/` subdirectories, font/media sidecars (`OFL.txt`, `LICENSE*`), REUSE headers, and AI `MODEL_CARD.md` / `DATASET_CARD.md` YAML frontmatter. Built-in TOML (for Python 3.10) and YAML frontmatter subset parsers eliminate mandatory third-party installs while supporting `PyYAML` when present.
2. **Deterministic SPDX detection (`spdx_detector.py`)**: Fingerprints license texts, parses REUSE `SPDX-License-Identifier:` and `SPDX-FileCopyrightText:` headers, and builds an expression AST for `OR`, `AND`, and `WITH` clauses. Dual licenses such as `MIT OR Apache-2.0` stay intact. Missing or custom terms stay `UNKNOWN` without guessing, and optional ScanCode Toolkit exports load via `--scancode-json`.
3. **Target policy evaluation (`policy_engine.py`)**: Evaluates each component AST against one of five targets (`open-source-permissive`, `copyleft-app`, `commercial-closed`, `academic-noncommercial`, `weights-redistribution`). Detects strong copyleft reciprocity conflicts (`POL-001`), non-commercial prohibitions (`POL-002`), unverified `UNKNOWN` blocks (`POL-003`), AI weight/dataset flow-down rules (`POL-004`), weak copyleft warnings (`POL-005`), and attribution obligations (`POL-006`).
4. **Evidence-linked notices and Clearance Vault (`notices_builder.py`)**: Generates a draft `THIRD_PARTY_NOTICES.md` preserving exact file paths, copyright lines, and SPDX tags. Enforces `--dry-run` safety, refuses to overwrite `LICENSE`, and exports terminal, JSON, Markdown, and offline dark-mode HTML **Distribution Clearance Vault** reports with an inline SVG compliance bar.

## Clearance taxonomy

| Status | Meaning |
| --- | --- |
| `PASS` | Every discovered component clears the chosen `--target` without blocking conflicts |
| `FAIL` | Strong copyleft conflict, non-commercial clause, card restriction, or `UNKNOWN` license under policy review |
| `WARNING` | Weak copyleft, share-alike, or AI model terms (`OpenRAIL-M`, `Llama-Community`) requiring notice review |
| `NOT_RUN` | Optional stage (such as `scancode_import` or `notices_draft`) was not requested |
| `UNKNOWN` | License file missing, unreadable, or custom/unrecognized; never guessed automatically |

## Commands and options

| Command | Purpose |
| --- | --- |
| `licheck inventory [PATH]` | Discover manifests, lockfiles, vendored folders, fonts, and AI cards |
| `licheck scan [PATH]` | Fingerprint SPDX expressions and copyright lines across discovered assets |
| `licheck policy [PATH]` | Evaluate discovered components against `--target` policy rules |
| `licheck unknown [PATH]` | Show only `UNKNOWN` components queued for human provenance review |
| `licheck notices [PATH]` | Draft `THIRD_PARTY_NOTICES.md` preserving paths, copyrights, and SPDX tags |
| `licheck report [PATH]` | Run full audit, policy evaluation, and notices preview into terminal/JSON/MD/HTML |
| `licheck demo` | Audit the bundled `examples/mixed-ai-release` fixture offline |
| `licheck install-host HOST` | Install portable `/licheck` skill into `claude`, `antigravity`, `codex`, or `cursor` |
| `licheck doctor` | Check Python runtime, bundled fixtures, and optional `PyYAML` / `scancode` |

Supported flags: `--target`, `--fail-on-conflict`, `--notices-out`, `--scancode-json`, `--config`, `--output`, `--format {terminal,json,markdown,html}`, `--verbose`, `--quiet`, `--dry-run`, `--help`, and `--version`.

## Testing

Run the standard-library test suite from the repository root:

```shell
python -m unittest discover -s tests -v
```

## License

MIT. Copyright (c) 2026 Himanshu Tripathi.
