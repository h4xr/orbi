# Contributing to Orbital

Thank you for helping build **Orbital**! Our goal is simple: make Apple Silicon Macs the fastest, lightest, most capable environment in the world for running multi-architecture Linux and Windows containers—without VMs and without Rosetta.

---

## Prerequisites

- **Hardware:** Apple Silicon Mac (`M1`, `M2`, `M3`, or `M4`).
- **OS:** macOS 14 Sonoma or newer (`macOS 15` recommended).
- **Toolchain:**
  - Xcode Command Line Tools: `xcode-select --install` (provides `clang`, `codesign`, `Hypervisor.framework`, `Metal.framework`, `MetalPerformanceShaders.framework`).
  - Python `3.9+` (ships with Xcode CLT; used only for `build.py` and non-hotpath CLI management commands).
  - *Optional:* [Zig](https://ziglang.org/) (`brew install zig`) if modifying `src/guest_libcuda.c` to cross-compile the freestanding guest `aarch64`/`x86_64` `libcuda.so.1` drivers.

---

## Building & Testing Locally

```bash
# 1. Compile all 6 runtime engines + native Mach-O `bin/orbital` launcher (~8s cold, ~1.5s incremental)
python3 build.py

# 2. Check the built CLI
./bin/orbital --version
./bin/orbital images

# 3. Run the 7-suite end-to-end validation harness (Forkiverse, Time-Warp/Replay, Metal GPU,
#    Linux<->Windows Shared-Memory Pods, Cross-ISA Teleportation, Secret Broker, Build/Compose)
python3 tests/validate_sota.py
```

Note: `bin/orbi-linux-arm64` and `bin/orbi-win-arm64` are automatically ad-hoc signed with `src/hvf.entitlements` (`com.apple.security.hypervisor`) by `build.py`.

---

## Repository Map

| Path | Responsibility |
| :--- | :--- |
| `src/orbi_cli.c` | Sub-millisecond native Mach-O CLI (`bin/orbital` / `bin/orbi`) for `run --rm` zero-clone overlay execution; delegates management subcommands to `bin/orbi-py`. |
| `bin/orbi-py` | OCI registry image puller, container lifecycle manager, detached supervisor, and CLI router. |
| `src/hvf_arm64_runtime.c` | `linux/arm64` engine: `Hypervisor.framework` `EL0` vCPUs, 4 KB Stage-1 MMU over 16 KB Unified Memory, `ACTLR_EL1` hardware TSO, `__ulock` futexes, `kqueue` `epoll`, demand-paged ELF/`.so` `LazyVma`, `ORBI_UPPER_DIR` overlay, and Seatbelt confinement. |
| `vendor/blink/blink/` | Extended `x86_64` (`bin/orbi-linux-x86_64`) engine: 16 KB `HasLinearMapping()` hardware-skewed MMU, `MAP_JIT` micro-ops, `OrbiVsock` network replay, `hostfs.c` CoW overlay, and Darwin `kqueue` `epoll`. |
| `src/linux_i386_runtime.c` | `linux/386` `<4 GB` ELF32 container runtime. |
| `src/win64_runtime.c`, `src/win_arm64_runtime.c`, `src/win32_runtime.c` | Windows `PE32+` (`amd64`, `arm64`) and `PE32` (`386`) console/server runtimes (`Win32`, `UCRT`, `WS2_32.dll`). |
| `src/orbi_metal_bridge.m` & `src/guest_libcuda.c` | Zero-copy `MTLBuffer(bytesNoCopy:)` + `MPSMatrixMultiplication` host bridge and freestanding guest Linux `libcuda.so.1`. |
| `src/orbi_rr.c` / `src/orbi_rr.h` | Shared deterministic record/replay (`OrbiRr`, `OrbiVsock`), idle-gated `--time-warp`, and `--chaos` scheduler preemption engine. |
| `src/orbi_ops.py` & `src/docker_sock_daemon.py` | `orbital build`, `orbital compose`, `orbital teleport`, `--secret-inject` broker, and Docker REST API socket daemon. |
| `Formula/orbital.rb` | Homebrew tap formula (`brew install h4xr/orbital/orbital`). |

---

## Engineering & Pull Request Guidelines

1. **Correctness Before Benchmarks:** Orbital is used to validate real production bugs, sanitizers (ASan/LSan), and concurrency races. Never trade away architectural fidelity (e.g., x86-TSO ordering, ARM64 release-ordered PTE publication, signal-frame DWARF unwinding, or overlay POSIX semantics) for a synthetic speedup.
2. **Honest Technical Claims:** Keep documentation and benchmark comparisons reproducible and transparent about workload caveats and security boundaries.
3. **Sandbox Hygiene:**
   - Never weaken default-deny XNU Seatbelt rules (`orbi_sandbox.c` and `EnterSeatbeltIfConfigured` in `hvf_arm64_runtime.c`).
   - Base images under `images/` must remain strictly read-only (`(allow file-read* ...)` when `ORBI_UPPER_DIR` is active) and bit-for-bit unmodified across runs.
   - Per-container IPC files belong in `_CS_DARWIN_USER_TEMP_DIR/orbi-ipc-<uid>` (`0700`) and must be zero-wiped and unlinked on exit, including under `SIGTERM`.
4. **Focused Changes & Validation:**
   - Keep pull requests surgical and focused on one logical improvement or bug fix.
   - Run `python3 build.py` and `python3 tests/validate_sota.py` before opening a PR, and include before/after timings for any performance change.
5. **Licensing:**
   - Contributions to Orbital are licensed under the [MIT License](LICENSE).
   - Changes inside `vendor/blink/` must preserve existing ISC copyright headers and `THIRD_PARTY_NOTICES.md` attribution (`build.py` ships `LICENSE.blink` alongside compiled binaries).

---

## Reporting Bugs

When filing an issue, please include:
- macOS version (`sw_vers`) and Apple Silicon chip (`sysctl -n machdep.cpu.brand_string`).
- Target guest image/ISA (`linux/arm64`, `linux/amd64`, `windows/amd64`, etc.).
- Minimal `orbital run --rm ...` reproduction command and exit code.
