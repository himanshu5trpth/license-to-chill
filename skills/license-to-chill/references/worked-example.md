# Worked Example: Auditing `mixed-ai-release`

## Input Fixture

`examples/mixed-ai-release/` mixes seven artifacts:
1. `pyproject.toml` (`Apache-2.0`)
2. `package.json` (`MIT`)
3. `MODEL_CARD.md` (`license: other`, `non-commercial`, `no-weights-redistribution`)
4. `DATASET_CARD.md` (`CC-BY-NC-4.0`)
5. `vendor/fast_tokenizer/LICENSE` (`MIT OR Apache-2.0`)
6. `vendor/mystery_helper/README.md` (no license -> `UNKNOWN`)
7. `assets/fonts/OFL.txt` (`OFL-1.1`)

## Step 1: Run `licheck demo --verbose`

```text
$ licheck demo --verbose
=== License to Chill (licheck) v0.1.0 - Distribution Clearance Triage ===
Command:    demo
Target:     commercial-closed
Status:     [FAIL] Release Blocked (2 policy conflict(s), 2 UNKNOWN)
Counsel:    Put the release tag down. At least one component failed target policy or stayed UNKNOWN.
Disclaimer: Deterministic SPDX and provenance triage only (NOT formal legal advice). Consult qualified legal counsel before making binding distribution decisions.
```

Notice how:
- `fast_tokenizer` retains its exact dual expression `MIT OR Apache-2.0` and evaluates as `PASS`.
- `chill-eval-corpus` (`CC-BY-NC-4.0`) fails `POL-002` under `commercial-closed`.
- `mystery_helper` stays strictly `UNKNOWN` and fails `POL-003` manual-review gate instead of guessing `MIT`.

## Step 2: Inspect Only `UNKNOWN` Components

```shell
python <skill-dir>/scripts/licheck.py unknown examples/mixed-ai-release --format json
```

## Step 3: Draft `THIRD_PARTY_NOTICES.md` Safely

```shell
python <skill-dir>/scripts/licheck.py notices examples/mixed-ai-release --notices-out THIRD_PARTY_NOTICES.md --dry-run
```
