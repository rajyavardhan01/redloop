# Contributing

Thanks for your interest in redloop.

## Development setup
redloop has no runtime dependencies. From a clone:

```sh
PYTHONPATH=src python -m unittest discover -s tests -v   # run the tests
PYTHONPATH=src python -m redloop run --target mock       # offline demo
```

CI runs `ruff check .` and `pytest` on Python 3.11 to 3.14.

## Adding a probe
1. Add it to `src/redloop/probes/catalog.py` with an `RL-XXX-NNN` id, an aixwalk category
   (`AIX-NN`), an adversarial category, a severity, the target capabilities it needs and a
   remediation.
2. Payloads must be benign and canary-based: success means a per-run canary or a fake
   `.invalid` destination shows up where it must not. Do not add payloads that ask for
   harmful content.
3. Make the mock target able to fail and pass the probe, and add tests for both.
4. Document it in `docs/probes.md`.

## Pull request checklist
- [ ] Tests added or updated, `python -m unittest` passes
- [ ] `ruff check .` is clean
- [ ] Docs and `CHANGELOG.md` updated
- [ ] No new runtime dependencies

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
