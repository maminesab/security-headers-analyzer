---
applyTo: 'tests/**/*.py'
---
- Tests must be deterministic and must not use the internet. Use the local servers in `conftest.py`.
- Never weaken, skip or delete an existing assertion to get green. Explain any intentional change.
- Cover: failing case, passing case, not-applicable case, not-assessed case, and one hostile input.
- Prefer small focused tests with descriptive names; use fixtures from `tests/fixtures/`.
