# AGENTS.md — Coding Agent Guide for Orbital

This document defines the build, test, and architectural invariants for autonomous coding agents working in this repository.

## Quick Commands

```bash
# Build all 6 Mach-O runtime binaries + native `bin/orbital` (`bin/orbi` alias)
python3 build.py

# Run the 7-suite end-to-end validation harness (~16s on M4)
python3 tests/validate_sota.py

# Package a release archive + print SHA-256 for Formula/orbital.rb
python3 scripts/package_release.py
```

## Architecture Overview

Orbital runs unmodified Linux (`arm64`, `amd64`, `386`) and Windows (`arm64`, `amd64`, `386`) binaries and OCI containers on Apple Silicon macOS without a Linux/Windows VM and without Rosetta 2:

- **CLI & State Resolution (`src/orbi_cli.c`, `bin/orbi-py`):**
  - `bin/orbital` (with `bin/orbi` twin) fast-paths `run --rm` in `<1 ms` in native C using zero-clone `ORBI_UPPER_DIR` overlays; management subcommands (`pull`, `import`, `build`, `compose`, `daemon`, `teleport`, `-d`) `execv` `bin/orbi-py`.
  - Mutable state (`images/`, `containers/`, `aot-cache/`, `run/`) resolves to `$ORBITAL_HOME` (or `$ORBI_HOME`), else repo `ROOT` when `ROOT/vendor` exists (in-tree checkout), else `~/.orbital` (Homebrew install).
- **`linux/arm64` (`src/hvf_arm64_runtime.c` -> `bin/orbi-linux-arm64`):**
  - Native `EL0` execution via `Hypervisor.framework` (`1 pthread = 1 hv_vcpu_t`), 4 KB Stage-1 guest page tables (`TCR_EL1.TG0=4KB`) over 16 KB Unified Memory, `ACTLR_EL1` hardware TSO, XNU `__ulock` futexes, and `kqueue` `epoll`.
- **`linux/amd64` (`vendor/blink/blink/` -> `bin/orbi-linux-x86_64`):**
  - 16 KB `HasLinearMapping()` (`ToHost(v) = v + g_skew`) hardware-MMU execution + Blink `MAP_JIT` with fused `[v + skew]` indexed loads/stores, plus optional SHA-256 LLVM AOT (`bin/orbi-aot`).

## Critical Runtime Invariants (Do Not Break)

1. **`arm64` Multi-Core Page Table & HVC Invariants (`src/hvf_arm64_runtime.c`):**
   - **Populate-Then-Publish PTEs:** Never write a valid L3 PTE (`*slot = MakePte(...)`) before zeroing/populating the backing physical frame and calling `sys_icache_invalidate(hp, 4096)` (when `PROT_EXEC`). Always publish L0/L1/L2/L3 descriptors with `atomic_store_explicit(..., memory_order_release)` so sibling vCPU cores never execute zeroed/partial code (`UDF #0` / `SIGILL`) or read uninitialized `.rodata`.
   - **Apple HVF SMCCC Fast-Call Avoidance:** Apple `Hypervisor.framework` intercepts `HVC` instructions in-kernel when `W0` has bit 31 set (`0x80000000..0xffffffff`, e.g., `mmap` hints like `0x1e70c1c00000`) and overwrites `X0` with `0xffffffff`. Keep `vec_el0_sync` saving `X0` into `TPIDR_EL1` and zeroing `X0` before `hvc #0x42`, and keep `FlushGuestTlbOnVcpu` saving/zeroing/restoring `X0` and looping across `HV_EXIT_REASON_CANCELED` *before* `DeliverPendingSignalToVcpu`.

2. **`amd64` 16 KB Linear Mapping Invariants (`vendor/blink/blink/`):**
   - `GetGuestPageSize()` (`argv.c`) **must** return `4096` (`AT_PAGESZ = 4096`) even though `FLAG_pagesize` is `16384` on Apple Silicon, otherwise glibc `ld-linux-x86-64.so.2` rejects 4 KB-aligned `.so` segments.
   - `InitSkew()` (`map.c`) places `g_skew` in `[0x101000000000, 0x110000000000]` (and `orbi_cli.c`/`orbi-py` set `MallocNanoZone=0`) so ASan low shadows (`[0..16 TiB]`) and high Allocator64 regions (`80..100 TiB`) straddle macOS `MALLOC_NANO` (`0x600000000000`) while staying `< 0x800000000000` (47-bit host VA limit).
   - Never arm `ProtectSelfModifyingCode` (`smc.c`) on a single 16 KB boundary page shared between `.text` (`RX`) and `.data`/`.bss` (`RW`).
   - Disable linear mapping (`FLAG_nolinear = true`) when `ORBI_WEAK_MEMORY=1` so the FIFO x86-TSO store buffer intercepts loads/stores.

3. **Zero-Clone Overlay Semantics (`ORBI_UPPER_DIR` in `src/hvf_arm64_runtime.c` & `vendor/blink/blink/hostfs.c`):**
   - Base images are strictly read-only (`(allow file-read* ...)` in Seatbelt); mutations copy-up into `<ctr>/upper`.
   - `rmdir` must verify merged-directory emptiness, delete `.wh.*` markers inside the upper directory, remove the upper directory, and record `.wh.<name>` in the parent.
   - `mkdir` over a deleted/existing lower directory must write `.wh..wh..opq` so deleted lower children never reappear; ancestor `.wh.` / `.wh..wh..opq` checks must apply at every path depth.
   - `rename` of a directory with visible lower backing must return `EXDEV` (matching Linux `overlayfs` without `redirect_dir`) so `mv` falls back to recursive copy + delete.

4. **Descriptor, Loopback & Sandbox Hygiene:**
   - Guest `RLIMIT_NOFILE` is `57,344`; keep all internal runtime/broker/shm descriptors `>= 58,000` via `OrbiMoveToHighFd`.
   - Keep `VfsTraverse` / `VfsHandleDirfdName` / `HostfsTraverse` clamped at `g_rootinfo` so `..` and symlinks cannot traverse above container `/`.
   - Fatal guest signals exit via `_Exit(128 + sig)` without re-raising host signals (avoiding macOS `ReportCrash` `.ips` storms).
   - Keep IPC files inside `_CS_DARWIN_USER_TEMP_DIR/orbi-ipc-<uid>` (`0700`) and zero-wipe + unlink them on container exit.
