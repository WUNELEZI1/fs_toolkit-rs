# Contributing

Thanks for your interest in fs-toolkit-rs.

## Ground rules

- **Zero third-party dependencies** in `[dependencies]`. New code must be implementable with `std` alone.
- **Explicit errors over silent corruption.** If a format or operation is not supported, return a clear error; never emit a plausible-looking but wrong image.
- **Byte-for-byte fidelity.** Parsers must preserve raw bytes (notably fscrypt filenames) and preserve untouched nodes on rewrite.

## Before opening a PR

Run the full verification suite:

```bash
./scripts/check.sh              # Unix
python scripts/check.py         # cross-platform (--only/--skip/--report/--cli-smoke)
.\scripts\check.ps1            # Windows PowerShell
```

This checks formatting, tests, clippy (`-D warnings`), rustdoc (`-D warnings`) and the Windows target build.

## Adding a decoder or writer

1. Put authoritative test vectors in `tests/fixtures/`. Fixture bytes are protected by `.gitattributes` (`-text binary`) — never let line-ending conversion touch them.
2. Cross-verify against an external reference implementation (Python `zlib`/`bz2`/`lzma`/`zstandard`, `openssl`, GNU cpio, `erofs-utils`, AOSP-proto payloads). Add a `tests/*_external.rs` case.
3. Document known limitations in the README "Known boundaries" section.

## Commit style

Use conventional prefixes: `feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`. Keep the subject line under 72 characters.

## License

By contributing, you agree that your contribution is licensed under the MIT License.
