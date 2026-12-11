---
name: ladybird-dev
description: Build, test and run Ladybird in this fork. Every build, test and run goes through the `lbdev` wrapper, which runs commands inside the rootless podman container "ladybird-dev"; never install host packages or ask for sudo. Use before configuring, building, testing, running or debugging anything in this repository.
---

# Ladybird dev environment

The host does not have Ladybird's build dependencies, and sudo is not available. All building, testing and running
happens in a rootless podman container. `lbdev <command>` runs `<command>` inside it, in the current directory:

- Paths are identical inside and out: `$HOME`, `/tmp` and `/run/user/$UID` are bind-mounted at the same paths. Any
  worktree under `~/.t3` works, and `Build/` directories are plain host directories.
- It runs as your host user, so files it creates are yours.
- Shared caches: Rust from host `~/.cargo` (toolchain 1.98, pinned by `rust-toolchain.toml`), vcpkg binary cache
  in `~/.cache/vcpkg`, ccache in `~/.cache/ccache` with `CCACHE_BASEDIR=~/.t3`, so a fresh worktree gets cache hits
  from every other one.
- Files: `Containerfile` and `lbdev` live next to this file. `~/.local/bin/lbdev` is a copy of `lbdev`.

## Setup (once per machine; skip if `command -v lbdev` succeeds)

```sh
install -m755 .claude/skills/ladybird-dev/lbdev ~/.local/bin/lbdev
lbdev true          # builds the image from the Containerfile and starts the container on first use
```

- If the Containerfile changes, run `lbdev --rebuild-image`.
- If Rust is missing (`~/.cargo/bin/cargo` absent), install it without sudo:
  `curl -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --default-toolchain 1.98.0 --component rustfmt,clippy`.
- A missing system package belongs in the Containerfile, followed by `lbdev --rebuild-image`. Never install packages
  on the host.

## Build

```sh
lbdev Meta/ladybird.py build                       # Release preset -> Build/release (everything, incl. tests)
lbdev ninja -C Build/release TestLibFetch          # one target, once Build/release is configured
```

- Each checkout or worktree has its own `Build/`. A Release `Build/` grows to about 20 GB (cargo and vcpkg trees
  included), and two of them filled the disk once. **Keep at most one `Build/` around: reuse a built worktree for
  follow-up work, and delete a `Build/release` that nothing will build in again.** Check `df -h ~` before a cold
  build.
- `cargo test` writes debug builds under `Build/release/cargo/build/x86_64-unknown-linux-gnu/debug`. Its
  `incremental/` directory alone grew to 8.6 GB, so the per-crate command below turns it off with
  `CARGO_INCREMENTAL=0`. Deleting that `incremental/` directory is always safe.
- **Never delete the main checkout's `Build/vcpkg-release` or `Build/caches`.** `ladybird.py` keeps vcpkg itself and
  its binary package cache in the *main* checkout's `Build/` (`~/.t3/projects/ladybird/Build`), and every worktree's
  build uses them through absolute paths. Deleting them breaks every worktree's build, and T3 then can't reuse a
  worktree ("Build/vcpkg-release holds a separate checkout"), and all 75 vcpkg packages rebuild. Only `Build/release`
  directories are disposable. Don't symlink these paths either: vcpkg's root-mismatch warning gets parsed as data by
  `Meta/Utils/vcpkg_deps.py`.
- The first build of a fresh worktree compiles all ~3500 steps (vcpkg packages come from the binary cache in
  `~/.cache/vcpkg`; ccache hits help for unchanged files). Plan for the better part of an hour. Incremental builds are
  quick.
- Run long builds in the background with output sent to a log, e.g.
  `lbdev Meta/ladybird.py build > ~/.local/share/ladybird-dev/logs/<branch>-build.log 2>&1`, and watch the log for
  `error:`, `error[`, `FAILED` and `ninja: build stopped`.
- The machine has 16 cores and 31 GB of RAM, so don't run two full builds at once.

### Keep builds short

Measured on this machine: a cold `master` build takes ~46 min (including the one-time vcpkg packages). A full build
that stops on a compile error still costs 15–20 min, and a touched widely-included header recompiles ~1,500 LibWeb
files. So:

- **Compile the smallest target first.** While iterating, build only the target that contains your change, so a
  compile error shows up within a minute or two, e.g. `lbdev ninja -C Build/release TestLibFetch`, `LibFetch`,
  `LibWeb`, `LibWebView` or `WebContent` (`lbdev ninja -C Build/release -t targets all | grep -i <name>` lists
  them). Run the full `lbdev Meta/ladybird.py build` only once that compiles, and before running tests that need
  the whole browser (`test-web`, WebDriver tests).
- **Rust:** iterate with the per-crate `cargo test -p <crate>` command below. Run the full `RustWorkspace` CTest
  (~10 min, mostly compiling) once, at the end.
- **Keep new APIs out of widely-included headers.** Don't add includes, types or members to headers that half of
  LibWeb includes (e.g. `DOM/Document.h`, `DOM/Element.h`, `HTML/Window.h`, `Page/Page.h`, `Forward.h`) when a forward
  declaration, a small dedicated header, or a free function in a `.cpp` will do. Before touching such a header, check
  its reach: `grep -rl '#include <LibWeb/DOM/Document.h>' Libraries Services | wc -l`.
- **Reuse a built worktree.** For follow-up work, create the new branch from the updated `origin/master` inside an
  existing worktree that already has `Build/release`, rather than a fresh worktree, so the build is incremental and
  no second 13 GB `Build/` is needed.

## Test

All of these were run against a clean `master` build and pass there.

```sh
# C++ unit tests (LibTest binaries; --list, --suite, globs)
lbdev Build/release/bin/TestLibFetch --suite TestContentBlocker

# LibWeb text/layout/ref tests via test-web (headless; -f is a glob, --rebaseline rewrites expectations).
# `run` rebuilds first; add --no-build after `run` to skip that.
lbdev Meta/ladybird.py run test-web -f 'Text/input/content-blocker-*'

# CTest: the registered suites (TestLibFetch, TestLibWeb, RustWorkspace, ...); `ctest -N` lists them
lbdev ctest --test-dir Build/release -R 'TestLibFetch' --output-on-failure

# Rust unit tests of one crate (fast); the full RustWorkspace CTest takes ~10 min
lbdev env CARGO_TARGET_DIR=Build/release/cargo/build CARGO_INCREMENTAL=0 \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Dwarnings -Ctarget-cpu=native -Cforce-frame-pointers=yes" \
    cargo test -p libweb_content_blocker_rust --target x86_64-unknown-linux-gnu
```

- Text tests live in `Tests/LibWeb/Text/input/*.html`, with expectations in `Tests/LibWeb/Text/expected/`. Write a new
  test, generate its expectation with `--rebaseline -f <its path>`, then **read the expected file** and confirm it
  says what the test should prove before committing it.
- The content blocker test hook is `internals.setContentBlockers(rules)`; see the existing
  `Tests/LibWeb/Text/input/content-blocker-*.html`.
- test-web writes results to `test-dumps/` (ignored by git). Summarize a run with
  `python3 Meta/test-results.py <results dir printed at the end> --details -f <name>`.
- Content blocker code: C++ in `Libraries/LibFetch/Loader/ContentBlocker.*`, Rust (adblock-rust) in
  `Libraries/LibFetch/ContentBlocker/Rust/`, unit tests in `Tests/LibFetch/TestContentBlocker.cpp`.

## Run the browser

```sh
lbdev Meta/ladybird.py run ladybird                                  # Qt UI on the host's Wayland/X display
lbdev Build/release/bin/ladybird --headless=text --temporary-profile https://example.com   # prints page text
lbdev Build/release/bin/ladybird --help                              # --headless modes, --content-blocker-list, ...
```

- The container gets the host's display sockets, so the Qt window shows up on the desktop. Headless runs need no
  display and reach the real network, which makes them good for smoke tests against live sites.
- The `Fontconfig warning: .../48-guessfamily.conf` lines on stderr are harmless noise from the container's fonts.
- **GPU:** this machine has an NVIDIA GPU. `lbdev` gives the container the host driver's libraries through the NVIDIA
  Container Toolkit (`--device nvidia.com/gpu=all`), and it recreates the container when the host driver's version
  changes. Without them, Vulkan only finds llvmpipe, and painting silently runs on the CPU. To check:
  `lbdev vulkaninfo --summary` should list the GeForce, and `nvidia-smi` on the host should list `ladybird-gpu`
  while the browser runs. `--force-cpu-painting` turns GPU painting off.

## Rules

- Verify with the real artifact: build the target and run the test; don't stop at "it compiles".
- Don't commit `Build/` or anything else outside the change (`git status` before committing).
- Follow `CONTRIBUTING.md` and `Documentation/CodingStyle.md` for code and commit message style
  (`Category: Imperative summary`).
