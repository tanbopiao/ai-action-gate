# Contributing

Thanks for your interest in improving AI Action Gate!

## How to help

1. **Run the red-team script** (`python3 -m redteam.redteam_v1`) and report new
   attack vectors that succeed — findings are more valuable than features.
2. **Improve the roadmap items** in README (re-classification flow after
   modify, queue-governance bypass, suspension timeout semantics).
3. **Docs and translations** are welcome.

## Ground rules

- Zero external dependencies: standard library only.
- Every test case should reference the acceptance criterion it covers.
- Fail-closed is non-negotiable: ambiguous paths must lean conservative.
- New code needs Chinese comments consistent with the existing style.

## Workflow

Fork → branch → `python3 -m unittest discover -s tests` green → open a pull
request with a short description of the change and its motivation.
