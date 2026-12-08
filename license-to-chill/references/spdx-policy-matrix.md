# SPDX Policy Matrix & Five-State Taxonomy

> **Disclaimer**: Deterministic SPDX and provenance triage only (NOT formal legal advice). Consult qualified legal counsel before binding distribution decisions.

## Five-State Taxonomy

| State | Meaning |
| --- | --- |
| `PASS` | Every discovered component clears the selected `--target` without blocking obligations |
| `FAIL` | Strong copyleft conflict, non-commercial prohibition, card restriction conflict, or `UNKNOWN` license under policy gate |
| `WARNING` | Weak copyleft (`MPL-2.0`, `LGPL-3.0-only`), share-alike (`CC-BY-SA-4.0`), or AI model flow-down terms (`OpenRAIL-M`, `Llama-Community`) requiring review |
| `NOT_RUN` | Optional check (such as `scancode_import` or `notices_draft`) was not requested |
| `UNKNOWN` | License text missing, custom, or non-standard; never guessed automatically |

## Distribution Targets vs. License Categories

| License / Category | `open-source-permissive` | `copyleft-app` | `commercial-closed` | `academic-noncommercial` | `weights-redistribution` |
| --- | --- | --- | --- | --- | --- |
| Permissive (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `ISC`) | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| Dual `MIT OR Apache-2.0` | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| Font (`OFL-1.1`) | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| Weak copyleft (`MPL-2.0`, `LGPL-3.0-only`, `CC-BY-SA-4.0`) | `WARNING` | `PASS` | `WARNING` | `PASS` | `PASS` |
| Strong copyleft (`GPL-3.0-only`, `AGPL-3.0-only`) | `FAIL` | `PASS` | `FAIL` | `PASS` | `FAIL` |
| Non-commercial (`CC-BY-NC-4.0`, `non-commercial` card) | `FAIL` | `FAIL` | `FAIL` | `PASS` | `FAIL` |
| AI terms (`OpenRAIL-M`, `Llama-Community`) | `WARNING` | `PASS` | `WARNING` | `PASS` | `WARNING` |
| `UNKNOWN` / `other` / missing `LICENSE` | `FAIL` (`POL-003`) | `FAIL` (`POL-003`) | `FAIL` (`POL-003`) | `FAIL` (`POL-003`) | `FAIL` (`POL-003`) |

## Compound Expression Semantics

- **`A OR B`** (dual licensing, such as `MIT OR Apache-2.0`): Clears if at least one branch clears `--target`, while preserving the full `MIT OR Apache-2.0` expression in reports and notices.
- **`A AND B`** (conjunction): Requires every branch to clear `--target`; the strictest branch determines severity.
- **`A WITH Exception`**: Evaluates the base license while recognizing linking exceptions such as `Classpath-exception-2.0`.
