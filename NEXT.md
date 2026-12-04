# Next version changes
## This file contains changes that will be included in the next version that is released
v0.1.37

New:
  - `Tsk.generate(creation_time)` introduced for generating TSKs with arbitrary creation time [#94]
  - `sign`, `sign_file`, `encrypt` and `encrypt_file` accept an optional `hash_algorithm` argument to choose the digest of the signature they create. Without it the default digest is used as before.

Fixed:
  - Keep GnuPG keys usable for signing after adding a User ID. [#92] [#98]
  - Verify signatures when decrypting messages that are compressed inside the encryption layer, e.g. the ones produced by `gpg --sign --encrypt`. [#100]
  - Encrypt to certificates without a Features subpacket using v3 PKESK and v1 SEIPD, instead of v6 PKESK and v2 SEIPD, which they do not state support for. [#105]

Changed:
  - Update `sequoia-openpgp` to 2.5, which fixes RUSTSEC-2026-0609 to RUSTSEC-2026-0615 (and pulls in `curve25519-dalek` 5.1, fixing RUSTSEC-2026-0620).
  - Password-based decryption now applies the decryption policy to Argon2 parameters, so a message cannot make `decrypt` and `decrypt_file` spend unbounded time and memory.

Removed:
  -

[#92]: https://github.com/wiktor-k/pysequoia/issues/92
[#94]: https://github.com/wiktor-k/pysequoia/pull/94
[#98]: https://github.com/wiktor-k/pysequoia/pull/98
[#100]: https://github.com/wiktor-k/pysequoia/issues/100
[#105]: https://github.com/wiktor-k/pysequoia/issues/105

### Release checklist:
###  [ ] Update dependencies via `cargo upgrade --incompatible && cargo update`
###  [ ] Regenerate stubs with `just update-stubs`
###  [ ] Change version in `Cargo.toml` and `pyproject.toml` and `NEXT.md`
###  [ ] Commit and push, wait for CI, merge
###  [ ] `git pull`, tag locally with `git tag --edit -s -F NEXT.md v...` and `git push`
