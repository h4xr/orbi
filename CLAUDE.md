# CLAUDE.md

This file provides context and guardrails for Claude Code and other AI assistants working on **Orbital**.

## Project Summary

**Orbital** (`orbital` / `orbi`) is a kernel-less, Rosetta-free multi-architecture container and GPU runtime for Apple Silicon macOS. It runs unmodified **Linux (`arm64`, `amd64`, `386`)** and **Windows (`arm64`, `amd64`, `386`)** binaries and OCI images directly on macOS using Apple's `Hypervisor.framework` (`EL0` user-space process ring for `arm64`), a 16 KB hardware-skewed linear MMU + Blink `MAP_JIT` + LLVM AOT engine (`amd64`/`386`), zero-clone APFS copy-on-write overlays, XNU Seatbelt sandboxing, and zero-copy Metal/`MPSGraph` GPU acceleration (`libcuda.so.1`).

## Build & Verification Workflow

Always build and validate after code changes:

```bash
# Compile all runtime binaries + native `bin/orbital` and `bin/orbi` CLI launchers
python3 build.py

# Run the 7-suite end-to-end validation suite (must pass 7/7)
python3 tests/validate_sota.py
```

When modifying `src/hvf_arm64_runtime.c`, `build.py` automatically runs `codesign -s - --entitlements src/hvf.entitlements --force` on `bin/orbi-linux-arm64` and `bin/orbi-win-arm64`. Never run unsigned HVF binaries directly.

## Key Files to Know

- `AGENTS.md` — **Read first before modifying memory management, page tables, signals, or VFS/overlay code.** Contains all non-obvious hardware and OS invariants.
- `src/orbi_cli.c` & `bin/orbi-py` — Native Mach-O `<1 ms` fast-path launcher (`orbital` / `orbi`) and Python management CLI.
- `src/hvf_arm64_runtime.c` — Linux `arm64` HVF runtime, 4 KB Stage-1 MMU, demand-paged `LazyVma`, Linux AArch64 signal frames, `kqueue` `epoll`, and overlay VFS.
- `vendor/blink/blink/` — Linux `amd64` runtime (`memorymalloc.c`, `syscall.c`, `uop.c`, `signal.c`, `vfs.c`, `hostfs.c`, `orbi_sandbox.c`).
- `src/orbi_rr.c` / `src/orbi_rr.h` — Deterministic record/replay (`OrbiRr` + `OrbiVsock`), idle-gated `--time-warp`, and `--chaos` preemption.
- `src/orbi_metal_bridge.m` & `src/guest_libcuda.c` — Zero-copy Unified Memory CUDA-to-Metal/MPSGraph bridge.
- `Formula/orbital.rb` & `scripts/package_release.py` — Homebrew formula and release bundler.

## Coding Standards & Guardrails

- **Preserve `orbital` and `orbi` CLI compatibility:** Both binary names must be produced by `build.py` and accept identical flags.
- **Respect `STATE_DIR`:** Immutable runtime assets live under `ROOT`; mutable user state (`images/`, `containers/`, `aot-cache/`, `run/`) lives under `STATE_DIR` (`$ORBITAL_HOME` -> `ROOT` if `ROOT/vendor` exists -> `~/.orbital` for Homebrew installs).
- **Multi-thread safety on Apple Silicon:** Use explicit `memory_order_acquire` / `memory_order_release` atomics when sharing page tables, TLB invalidation flags, or thread slots across M-series cores (ARMv8 weak memory ordering).
- **Documentation tone & accuracy:** Keep `README.md` crisp and compelling, while keeping benchmark claims and feature boundaries strictly accurate (no "Ring-0" wording, no unconditional "secret exfiltration impossible" claims, no unimplemented `lldb` reverse-step claims).
