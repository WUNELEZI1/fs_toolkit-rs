## Summary

<!-- One or two sentences describing the change. -->

## Type of change

- [ ] Bug fix (explicit error instead of silent corruption)
- [ ] New feature
- [ ] Documentation
- [ ] Refactor / chore

## Verification

- [ ] `python scripts/check.py` passes (fmt, tests, clippy, rustdoc, MSVC check)
- [ ] New behavior is covered by a test with an external oracle
- [ ] Fixtures are byte-for-byte safe (no accidental line-ending conversion)
- [ ] README "Known boundaries" updated if needed

## Checklist

- [ ] No third-party dependency added
- [ ] No private device data or credentials included
- [ ] Commits use conventional prefixes
