---
name: aescrypt-rs-publish-prep
description: This repo's release facts for the global publish-prep skill — the two crates (aescrypt-rs library, aescrypt-cli), their tags, which files carry each version, the CLI's caret requirement on the library and when it must move, the CI-equivalent checks, release order, and Windows traps. Use when bumping either crate's version, cutting or tagging a release, publishing, or when cargo fails to resolve `aescrypt-rs` after a bump.
---

# Releasing aescrypt-rs and aescrypt-cli

The order, tag mechanics and dry-run rules are in the global `publish-prep` skill, and what a
changelog may claim is in `changelog-protocol`. **This file records only what is true of this
repo.**

## Two crates, two version lines

| Crate | Manifest | Changelog | Tag |
| --- | --- | --- | --- |
| `aescrypt-rs` (library) | `Cargo.toml` | `CHANGELOG.md` | `v<version>`, e.g. `v0.2.0` |
| `aescrypt-cli` | `aescrypt-cli/Cargo.toml` | `aescrypt-cli/CHANGELOG.md` | `aescrypt-cli-v<version>`, e.g. `aescrypt-cli-v0.1.0` |

They are versioned independently; the CLI does **not** mirror the library's version (it did
until 0.1.0-rc.1). `aescrypt-cli --version` prints both, as
`aescrypt-cli <cli version> (aescrypt-rs <library version>)`. The library's comes from
`aescrypt_rs::VERSION`, so it names the library actually linked and needs no edit on a bump
(until 0.1.0-rc.4 a hand-kept `lib_version!` macro in the CLI's `lib.rs` carried it).

## The CLI takes the library by caret — a patch or minor bump needs no CLI edit

`aescrypt-cli/Cargo.toml` has `aescrypt-rs = { path = "..", version = "0.2" }`: the path is
for the workspace, and crates.io sees only the caret. A library patch therefore reaches CLI
users through plain `cargo install aescrypt-cli` without a CLI release, and `--version`
shows which library a user actually linked. Don't drop the `path`: the CLI's tests and CI
would stop exercising the library in the repo, and every library change is tested against
the current CLI only because of it.

The requirement changes only when:
- **the library's line moves** (0.2 → 0.3, a breaking change): set `"0.3"`, or
  `"0.3.0-rc"` while that line is in release candidates, since a caret matches a
  pre-release only when it carries one for the same version;
- **the CLI starts using something added in a later 0.2.x**: raise the floor, e.g.
  `"0.2.3"`, so a user can't resolve an older library that lacks it.

`tests::lib_req_is_caret_on_linked_line` fails on an `=`/`~`/range requirement, on a
different line from the linked library, or on a floor above it.

Until CLI 0.1.1 (2026-11-30) this was an exact `=<library version>` pin moved in the same
commit as every library bump, with a no-`path` exception for CLI releases on an unchanged
library (0.1.0-rc.5). The caret makes both unnecessary.

**Library bump touches:**
1. `Cargo.toml`: `version`.
2. `CHANGELOG.md`: open `## [<version>] - Unreleased`.
3. Both lockfiles: run `cargo check --workspace` at the root, and `cargo metadata` (or any
   build) in `fuzz/`. `fuzz/` is outside the workspace and has its own lockfile.
4. Only for a new line (0.3), or a CLI that needs the new version: the requirement in
   `aescrypt-cli/Cargo.toml`, as above.

Nothing else names the version. The README dependency snippet is `aescrypt-rs = "0.2"`, a
caret on the line, so it moves only when the line does (to `"0.3"`, or to `"0.3.0-rc"` while
a 0.3 line is in release candidates). Stable since 0.2.0 (2026-11-14).

**CLI bump touches:**
1. `aescrypt-cli/Cargo.toml`: `version`.
2. `aescrypt-cli/CHANGELOG.md`: open `## [<version>] - Unreleased`.
3. `Cargo.lock`: run `cargo check --workspace`.

The install lines in `README.md` and `aescrypt-cli/README.md` are a plain
`cargo install aescrypt-cli`, since 0.1.0 (2026-11-14). They name a version again only if
the CLI ever ships release candidates of a new line, which plain `cargo install` skips.

## Release order

**Library before CLI** when both are released. Packaging the CLI drops the `path` and
resolves `aescrypt-rs` from crates.io, so `--locked` fails while the lockfile names a library
version that is not published yet. A CLI-only release needs no library release, as long as
the library version in the lockfile is already on crates.io.

If the library has already been bumped on `main` while a CLI release is still unpublished,
publish the CLI from its tag, not from `main`:

```text
git worktree add --detach O:\Projects\Worktrees\aescrypt-rs-publish aescrypt-cli-v<version>
cd O:\Projects\Worktrees\aescrypt-rs-publish
cargo publish -p aescrypt-cli --locked
```

## Checks before a dry run (what CI runs)

Rust 1.87 is pinned in `rust-toolchain.toml`, and the lint and docs jobs use it too.

- `cargo +1.87 fmt --all --check`
- `cargo +1.87 clippy --workspace --all-targets --all-features -- -D warnings`. Then, for
  `--target x86_64-unknown-linux-gnu` and `--target aarch64-apple-darwin`, run
  `clippy -p aescrypt-cli --all-targets --all-features` and `clippy -p aescrypt-rs --lib`.
  The Windows host never compiles the `cfg(unix)` code, and CI's macOS job only runs tests.
  The cross runs are split by crate because criterion 0.8 (the library's dev-dependency)
  pulls in `alloca`, a C build script that cannot cross-compile from Windows. The library
  has no `cfg(unix)` code, so its `--lib` run covers it. The targets must be installed:
  `rustup target add --toolchain 1.87 x86_64-unknown-linux-gnu aarch64-apple-darwin`.
- `cargo +1.87 test --workspace --all-features` (README examples run as doctests)
- `RUSTDOCFLAGS=-D warnings cargo +1.87 doc --workspace --no-deps --all-features`, then again
  with `--document-private-items`
- `cargo +1.87 bench --no-run`
- `cargo +stable semver-checks -p aescrypt-rs`, against the latest crates.io release. CI's
  `semver` job runs it on stable, because the tool needs a newer compiler than the 1.87 pin
  (install with `cargo +stable install cargo-semver-checks --locked`). A breaking change
  passes only once `Cargo.toml` names the new line (0.3.0, not 0.2.x).
- `cargo publish -p <crate> --locked --dry-run`
- For the CLI, also test the **packaged** crate: `cargo package -p aescrypt-cli --no-verify`,
  unpack the `.crate` outside the repo, run `cargo test` there. It sees the rewritten
  `[dependencies.aescrypt-rs]` table, which `lib_req_is_caret_on_linked_line` must still read.

## Registry index

- Library: `https://index.crates.io/ae/sc/aescrypt-rs`
- CLI: `https://index.crates.io/ae/sc/aescrypt-cli`

A 404 means the crate has never been published.

## Windows traps that have cost time here

- **PowerShell `[IO.File]` and child processes ignore `Set-Location`.** Relative paths resolve
  against the process directory, which is the shared checkout. Use absolute paths and set
  `WorkingDirectory`, or scratch files land in the repo.
- **PowerShell 5.1 mangles `"` inside native arguments**, so `git commit -m` with quotes
  breaks. Write the message to a file and use `git commit -F`.
- **`ctrl_c_at_prompt_exits_at_once` fails under Git Bash**, because of how Git Bash's console is
  inherited. Run the CLI suite from PowerShell; CI is unaffected.
- **Restoring a file with `Copy-Item` keeps its old timestamp**, so cargo may not rebuild it.
  Touch the file afterwards.
