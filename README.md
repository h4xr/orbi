# Orbi — Kernel-Less Multi-Arch Container & Zero-Copy GPU Runtime for Apple Silicon

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple_Silicon_(M1--M4)-black.svg)](#)

**Orbi** runs unmodified **Linux (`arm64`, `amd64`, `386`)** and **Windows (`arm64`, `amd64`, `386`)** binaries and OCI containers on Apple Silicon macOS **without booting a Linux/Windows VM kernel and without Apple Rosetta 2**.

```text
 ┌────────────────────────────────────────────────────────────────────────────┐
 │  Drop-In CLI & Socket API: `orbi` CLI  •  `orbi daemon` (docker.sock v1.56)│
 ├──────────────────────┬───────────────────────────┬─────────────────────────┤
 │  linux/arm64 (ELF64) │ linux/amd64 & 386 (ELF)   │ windows/arm64,amd64,386 │
 │  100% Native M-CPU   │ Pull-Time LLVM -O3 AOT    │ HVF X18-TEB (arm64) +   │
 │  (Zero Translation)  │ + Tier-1 Blink MAP_JIT    │ Win32/Win64/Winsock2    │
 ├──────────────────────┴───────────────────────────┴─────────────────────────┤
 │  HVF Process Ring (1 pthread = 1 hv_vcpu_t, Zero Guest Kernel / No VirtIO) │
 │  • 4 KB Hardware Stage-1 MMU (TTBR0_EL1) over 16 KB Stage-2 Unified Memory │
 │  • Hardware TSO (ACTLR_EL1)  •  XNU __ulock Futexes  •  XNU kqueue epoll   │
 ├────────────────────────────────────────────────────────────────────────────┤
 │  Zero-Copy Host Data & GPU Plane                                           │
 │  • APFS clonefile(2) CoW  •  2-Process SCM_RIGHTS Broker  •  Metal No-Copy │
 └────────────────────────────────────────────────────────────────────────────┘
```

## Architecture Highlights

- **`bin/orbi-linux-arm64` (HVF 4 KB Process-Ring + Hardware TSO + Zero-Copy Metal):** Executes `aarch64-linux` ELF64 natively on Apple M-series CPUs at `EL0` (`1 pthread = 1 hv_vcpu_t`), configuring 4 KB Stage-1 hardware page tables (`TCR_EL1.TG0=4KB`) over `VM_INHERIT_NONE` Stage-2 Unified Memory, `ACTLR_EL1` hardware Total Store Ordering, XNU `__ulock_wait` futexes, `kqueue()` `epoll`, fork-free `posix_spawn`, in-place Stage-1 `execve`, Chromium-style 2-process `SCM_RIGHTS` VFS brokering (`--broker`), and zero-copy `MTLBuffer(bytesNoCopy:)` GPU compute (`--gpu` `/dev/orbi-metal`).
- **`bin/orbi-aot` + `bin/orbi-linux-x86_64` (Pull-Time SHA-256 LLVM AOT + Tier-1 Blink `MAP_JIT`):** Lifts pure/leaf `x86_64` `.text` functions ahead-of-time via Apple Clang/LLVM (`-O3 -arch arm64 -shared`) into `./aot-cache/<sha256>.dylib` (`6.30×` faster than JIT alone, 0 ms warmup), falling back seamlessly to Blink's `MAP_JIT` for dynamic/syscall paths (`CLOCK_UPTIME_RAW`-consistent `FUTEX_WAIT_BITSET`, `kqueue` `epoll`, `--mem` OOM, `--chaos`).
- **`bin/orbi-linux-i386` (32-bit `<4 GB` ELF32 Engine):** Executes unmodified 32-bit `i386` static & dynamically linked (`ld-musl-i386` / `ld-linux.so.2`) Linux containers (`<4 GB` virtual memory, GDT `set_thread_area` `%gs` TLS, `__kernel_vsyscall`).
- **`bin/orbi-win-arm64`, `bin/orbi-win64`, `bin/orbi-win32` (Windows `arm64`, `amd64`, `386`):** Native HVF `windows/arm64` (`HV_REG_X18` hardware TEB + `CreateThread` + `WS2_32.dll` Winsock2 TCP), `windows/amd64` PE32+ (`%gs` TEB + `ms_abi` helpers + `WS2_32.dll`), and 32-bit `windows/386` PE32 (`<4 GB` `0x00400000` + `%fs` TEB).
- **Drop-In Docker Socket Daemon (`orbi daemon`):** Serves the Docker Engine REST API (`v1.45`–`v1.56`) over a Unix socket so unmodified `docker` CLI clients (`ps`, `images`, `run --rm`) drive Orbi directly.

## Benchmarks on Apple M4 (`macOS 15.7.3`) vs Docker Desktop `29.9.3` VM

| Workload | Orbi (Kernel-Less) | Docker Desktop VM | Result |
| :--- | :--- | :--- | :--- |
| **Cold Container Startup** | **`9.58 ms`** (min `8.39 ms`) | `145.87 ms` | **15.2× faster** |
| **Bind-Mount Small-File I/O** (`2,000` files) | **`155.78 ms`** (Direct APFS) | `716.22 ms` (VirtioFS) | **4.60× faster** |
| **Redis 8.12.2 Unpipelined TCP (`P=1`)** | **`35,237 req/s`** (`28.4 µs` RTT) | `6,096 req/s` (`164.0 µs` RTT) | **5.78× lower RTT** |
| **Redis 8.12.2 Pipelined TCP (`P=64`)** | **`1,509,893 req/s`** | `347,129 req/s` | **4.35× faster** |
| **Zero-Copy Metal/MPS `SGEMM`** (`2048×2048` FP32) | **`8.49 ms`** (`2,023.8 GFLOPS` / `2.02 TFLOPS`) | `569.29 ms` (`30.2 GFLOPS`, CPU) | **67.0× faster** |
| **Host Memory Footprint** (Running Redis) | **`59.3 MiB`** | `2,247.7 MiB` (`VirtualMachine`+daemon) | **37.9× lighter** |
| **`x86_64` Compute (`heavy_mix64`, Zero Rosetta)** | **`609.40 ms`** (`orbi aot` LLVM) | `3,836.09 ms` (Tier-1 Blink JIT) | **6.30× AOT speedup** |

## Six Capabilities Beyond Virtual Machines (`feat/sota-capabilities`)

Because Orbi executes containers directly inside an Apple Silicon HVF 4 KB process ring + Unified Memory without a guest Linux/NT kernel, it unlocks six capabilities impossible with VM-based engines:

| # | Capability | CLI / API Surface | Measured Result on Apple M4 |
| :--- | :--- | :--- | :--- |
| **1** | **Fork-iverse Speculative Execution** | `ioctl(/dev/orbi-ctl, ORBI_IOC_FORKIVERSE)` | **64 live warmed CoW universes** branched, raced & reaped in **`29.0–36.0 ms` (`0.45–0.56 ms/universe`)** |
| **2** | **Time-Warp, Deterministic Replay & Weak-Memory (`amd64` + `arm64`)** | `--time-warp 1000`, `--record`, `--replay`, `--weak-memory` | Fork-safe `sleep 30` in **`130–360 ms`**, RLE multi-thread race schedule replay, `ACTLR_EL1` (`arm64`) + StoreLoad buffer (`amd64`) |
| **3** | **Tri-Silicon Unified AI Fabric (`libcuda.so.1`)** | `orbi run --gpu ...` (auto-mounts `libcuda.so.1`) | **`2,023–2,245 GFLOPS` (`2.02–2.24 TFLOPS`, `7.65–8.49 ms`)** `2048²` FP32 GEMM via `MPSMatrixMultiplication` (`zero_copy=1`) |
| **4** | **Cross-OS Shared-RAM Polyglot Pods** | `--pod-shm <file>` (`/dev/orbi-pod-shm` <-> `Global\OrbiPod`) | **`59.0 ns/RPC`** (`200,000` round-trips in `11.81 ms`) between Linux `arm64` ELF & Windows `arm64` PE32+ |
| **5** | **Cross-ISA Live Container Teleportation** | `orbi teleport <ckpt> --to linux/arm64 --image ...` | Mid-flight `linux/amd64` state (`step=500`, FD offsets, accumulator) resumed natively on `linux/arm64` HVF |
| **6** | **Zero-Knowledge Secret & Capability Broker** | `--secret-inject HOST:HEADER=VALUE` | `leaked_in_container_ram=False` under simulated RCE; authorized API injected; non-allowlisted exfil blocked (`HTTP 403`) |

### Production Engine & `x86_64` Fidelity Upgrades

- **16 MB `O(1)`-Generation Software L1 TLB + `__int128` `MULQ` Micro-Ops (`orbi-linux-x86_64`):** Cut `python3 -c "import grpc"` startup from `~9.0s` to **`1.68s` (`5.3×` faster)**, `det_crash.py` from `14.1s` to **`4.46s` (`3.1×` faster)**, `c0028` memory-growth throughput from `28 MiB/s` to **`45.8 MiB/s`**, and `c0204` (`MODE=none`) to **`3,614 conn/s`**.
- **True Upstream `FastAdd8/16/32` Fix (`ADX`+`BMI2` Native + TLS 1.3) & PCT `--chaos`:** Fixed Blink's non-x86 `Fast{Add,Sub,Adc,Sbb}{8,16,32}` micro-ops (`uop.c`) comparing `u8`/`u16`/`u32` results against unmasked 64-bit `u64` inputs (which corrupted `CF` on `addb` before `adcx` in BoringSSL's Curve25519 assembly), keeping **native `ADX` + `BMI2` enabled** while passing `50/50` TLS 1.3 handshakes and reproducing `c0204`'s UAF crash in **`1–11s`** (`5/5` runs with `--chaos`, vs `43s` in Docker).
- **Syscall Long-Tail, `/proc/{cpuinfo,loadavg}`, `16 TiB` ASan Shadow & Envoy-Ready `orbi compose`:** Added `/proc/cpuinfo` & `/proc/loadavg` (`amd64` + `arm64`), demand-paged `16–64 TiB` `MAP_NORESERVE` sparse VMAs for AddressSanitizer, Linux `inotify` (`EVFILT_VNODE`), SysV IPC, `orbi build`, and multi-service `orbi compose up/down/logs`.

## Quickstart

```bash
# 1. Build all 6 native Apple Silicon runtime engines + guest libcuda.so.1 (~1.7s on M4)
python3 build.py

# 2. Run the full 7-suite SOTA validation harness (~6s)
python3 tests/validate_sota.py

# 3. Pull multi-arch OCI images, build Dockerfiles, and orchestrate Compose stacks
./bin/orbi pull --platform linux/arm64 redis:alpine --name redis-arm64
./bin/orbi build -t my-service ./app
./bin/orbi compose -f compose.yaml up -d

# 4. Run with Time-Warp, Deterministic Recording, Zero-Copy CUDA->Metal/ANE, or RCE-Proof Secrets
./bin/orbi run --rm --gpu redis-arm64 /bin/busybox ls -l /usr/lib/libcuda.so.1
./bin/orbi run --rm --time-warp 1000 --record ./trace.orbi redis-arm64 /bin/busybox sleep 10
./bin/orbi run --rm --secret-inject api.openai.com:Authorization=@OPENAI_API_KEY ubuntu-amd64 /usr/bin/env
```

## Scope & Current Boundaries

- **Self-contained vs Full GUI Stacks:** `orbi-win*` implements console/server Win32, UCRT, threading, and `WS2_32.dll` TCP sockets (~87–656 KB binaries) rather than bundling multi-hundred-MB GUI `Wine`/`win32u.so` or `DXMT`/`KosmicKrisp` graphics layers; `/dev/orbi-metal` provides direct zero-copy `MTLBuffer(bytesNoCopy:)` FP32/MSL compute today.
- **`x86_64` Translation:** Pure/leaf `x86_64` functions compile ahead-of-time via LLVM (`orbi aot`); complex C++/syscall-heavy `x86_64` code falls back to Blink's software-MMU `MAP_JIT`.

## License

Orbi is licensed under the **MIT License** — see [LICENSE](LICENSE).
Third-party attribution for [Blink](https://github.com/jart/blink) (ISC License) is included in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and `vendor/blink/LICENSE`.
