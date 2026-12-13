---
name: Bug report
about: Report incorrect parsing, a panic, or a silent data mismatch
title: "[bug] "
labels: bug
assignees: ''
---

### What happened

<!-- Describe the issue and the command or API call that triggered it. -->

### Expected behavior

<!-- What should have happened instead? -->

### Reproduction

- fs-toolkit version / commit:
- Platform and Rust toolchain:
- Image or input (attach a minimal fixture if possible; redact private data):

```text
command or minimal Rust snippet
```

### Actual output

```text
paste error message or wrong bytes here
```

### Checklist

- [ ] Ran `python scripts/check.py` and the issue still reproduces
- [ ] Reduced to a minimal input where possible
- [ ] No private device data included
