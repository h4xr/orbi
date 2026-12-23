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

## Six Kernel-Less Runtime Capabilities (`feat/sota-capabilities`)

Executing containers inside an Apple Silicon HVF 4 KB process ring + Unified Memory without booting a guest OS kernel enables six integrated capabilities:

| # | Capability | Supported ISAs | Measured Result on Apple M4 |
| :--- | :--- | :--- | :--- |
| **1** | **Fork-iverse CoW Speculative Execution** | **`linux/amd64` + `linux/arm64`** | **64 warmed CoW branches** (incl. sibling pthreads, fds & sockets) in **`~28–37 ms` (`4–256 MiB`)** and **`~54 ms` (`1 GiB`)**; **`125 ms`** for 64 warmed `x86-64` Python+gRPC branches |
| **2** | **Idle-Gated Time-Warp, Socket/Network & Atomic Replay, TSO Store Buffer** | **`linux/amd64` + `linux/arm64`** | Offline TCP/UDP/HTTP/TLS 1.3 & `epoll`/`poll`/`select` replay (`OrbiVsock`), RLE `LOCK`-RMW replay with fast divergence abort (`exit 75`), `ACTLR_EL1` (`arm64`) + strict-FIFO x86-TSO store buffer (`amd64`) |
| **3** | **Unified-Memory AI Fabric (`libcuda.so.1`)** | **`linux/amd64` + `linux/arm64`** | **`1,850–2,245 GFLOPS` (`1.85–2.24 TFLOPS`, `7.65–9.27 ms`)** `2048²` FP32 GEMM via `MPSMatrixMultiplication` (`zero_copy=1`, freestanding `x86_64` & `aarch64` `libcuda.so.1`) |
| **4** | **Cross-OS Shared-RAM Polyglot Pods** | **`{linux,windows}/{amd64,arm64}`** | **`~58 ns/RPC`** (`arm64`) / **`~140 ns/RPC`** (`amd64` JIT) shared-RAM ring between Linux ELF & Windows PE32+ (`--pod-shm`) |
| **5** | **Cross-ISA Live Container Teleportation** | **`linux/amd64` <-> `linux/arm64`** | Mid-flight `linux/amd64` state (`step=500`, FD offsets, accumulator) resumed natively on `linux/arm64` HVF |
| **6** | **Host-Side Credential Injection Broker** | **`linux/amd64` + `linux/arm64`** | Raw secret bytes stay in host broker outside container RAM (`leaked_in_container_ram=False`); non-allowlisted hosts receive `HTTP 403` |

### Production Engine & `x86_64` Fidelity Upgrades

- **64 MB XOR-Folded `O(1)`-Generation Software L1 TLB + `__int128` `MULQ` Micro-Ops (`orbi-linux-x86_64`):** Cut `python3 -c "import grpc"` startup from `~9.0s` to **`1.68s` (`5.3×` faster)**, multi-stream gRPC retry workloads from `14.1s` to **`4.45s` (`3.2×` faster)**, HTTP/2 stream throughput from `28 MiB/s` to **`~42–46 MiB/s`**, and TLS connection-flood throughput to **`3,614 conn/s`**. Note: under `x86_64` software-TLB JIT, ASan's per-access shadow check carries a **`~6–7×`** ratio over uninstrumented `orbi-linux-x86_64` (vs **`~2–3×`** on native HVF `orbi-linux-arm64`, where hardware Stage-1 page tables handle shadow checks at native speed).
- **Upstream `FastAdd8/16/32` Carry Fix (`ADX`+`BMI2` Native + TLS 1.3), Linearized `epoll_ctl`/`close` (`57,344` FDs) & PCT `--chaos` / `--chaos-stats`:** Fixed Blink's non-x86 `Fast{Add,Sub,Adc,Sbb}{8,16,32}` micro-ops (`uop.c`) comparing `u8`/`u16`/`u32` results against unmasked 64-bit `u64` inputs (which corrupted `CF` on sign-extended `addb` immediates before `adcx` in BoringSSL's `fiat_curve25519_adx` assembly), enforced `memory_order_acquire` TLB invalidation reloads on Apple Silicon, raised guest `RLIMIT_NOFILE` to `57,344` with disjoint internal descriptors (`>=58,000`), linearized `epoll_ctl` + `close` (`fds.lock -> g_epoll_mu`) without blocking on `VfsClose`, and exposed preemption-site & delay coverage via `OrbiChaosSites`, `OrbiChaosDelays`, `OrbiChaosHits` in `/proc/self/status` and `--chaos-stats`.
- **Full `linux/arm64` + `linux/amd64` Signals, Shells (`bash`/`dash`/`busybox`), ASan + LSan (`StopTheWorld`), Per-PID `/proc` & `orbi compose`:** Full AArch64 guest POSIX synchronous & asynchronous signal delivery (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGTRAP` hardware fault frames with `SA_SIGINFO` `si_addr`, `ITIMER_REAL`/`ITIMER_PROF`/`ITIMER_VIRTUAL`, thread-directed `tgkill`, `SIGPIPE` + `WIFSIGNALED` child status, `rt_sigframe` + `[vdso]` `rt_sigreturn`, `rt_sigsuspend`, `rt_sigtimedwait`, `SA_ONSTACK`/`SA_RESTART`, `SIGCHLD`/job control), Linux 48-bit (`VA_BITS=48`) user VA layout + `TTBR1_EL1` vectors, `/proc/<pid>/{fd,task,cmdline,environ,exe,maps,smaps,status,stat}` (`open("/proc/self/exe")` enabling GCC `libbacktrace` + LLVM symbolization on both ISAs), owner-only `0700` `run/ipc/` process/time-warp shared memory (`O_NOFOLLOW`, zero-wiped & unlinked on exit), container-scoped `getgroups()`, in-process `CLONE_VM` + `ptrace` `StopTheWorld` LeakSanitizer support, post-`fork()` `kqueue` `epoll` rebuild, `inotify`, SysV IPC, `SIGTERM`-safe `--rm`, `orbi build`, and `orbi compose`.

## Quickstart

```bash
# 1. Build all 6 native Apple Silicon runtime engines + guest libcuda.so.1 (~1.7s on M4)
python3 build.py

# 2. Run the full 7-suite SOTA validation harness (~9s)
python3 tests/validate_sota.py

# 3. Pull multi-arch OCI images, build Dockerfiles, and orchestrate Compose stacks
./bin/orbi pull --platform linux/arm64 redis:alpine --name redis-arm64
./bin/orbi build -t my-service ./app
./bin/orbi compose -f compose.yaml up -d

# 4. Run with Idle-Gated Time-Warp, Atomic Replay, Zero-Copy CUDA->Metal/ANE, or Host-Brokered Secrets
./bin/orbi run --rm --gpu redis-arm64 /bin/busybox ls -l /usr/lib/libcuda.so.1
./bin/orbi run --rm --time-warp 1000 --record ./trace.orbi redis-arm64 /bin/busybox sleep 10
./bin/orbi run --rm --secret-inject api.openai.com:Authorization=@OPENAI_API_KEY ubuntu-amd64 /usr/bin/env
```

## Behavioral Notes, Coverage Limits & Boundaries

- **PID-1 Signal Semantics & Zero Host Crash Reports:** Unlike Docker without `--init` (where Linux ignores unhandled `SIGABRT`/`SIGTERM` sent to PID 1, causing `abort()` in PID 1 to hang), Orbi delivers fatal signals to the container root process and exits with standard `128 + sig` status (`134` for `SIGABRT`, `139` for `SIGSEGV`). Fatal guest signals exit cleanly via `_Exit(128 + sig)` (preserving `WIFSIGNALED` status for in-guest `wait4()`) without re-raising signals on the host Mach-O process, so macOS `ReportCrash` `.ips` files are never generated during fuzzing or crash testing.
- **Record / Replay Coverage Limits (`--record` / `--replay`):**
  - **CPU & Synchronization (`OrbiRr`):** Captures RLE turn order of state-mutating `LOCK` atomic RMWs (`cmpxchg`, `xadd`, `inc`/`dec`, `add`/`sub`/`or`/`and`/`xor`), per-`(process, thread)` `CLOCK_REALTIME` & `CLOCK_MONOTONIC` streams, `RDTSC`/`CNTVCT_EL0`, and `getrandom()`.
  - **Socket, Network & Multiplexed I/O (`OrbiVsock`, `linux/amd64` + `linux/arm64`):** Virtualizes external and cross-process sockets (`socket`, `socketpair`, `bind`, `listen`, `accept4`, `connect`, `sendto`/`recvfrom`, `sendmsg`/`recvmsg`, `read`/`write`, `readv`/`writev`, `getsockopt`/`setsockopt`, `getsockname`/`getpeername`, `shutdown`, `ioctl`) per virtual socket stream with synthesized `epoll_pwait` / `poll` / `select` readiness, command-keyed multi-process `fork`/`execve` identity, and preserved `--chaos` concurrency replay—allowing HTTP, gRPC, and TLS 1.3 clients and multi-threaded `epoll` servers to replay completely offline after peer servers or load generators are shut down, while keeping intra-process `127.0.0.1` self-loopback causal.
  - **Boundaries:** Does **not** record plain unsynchronized memory loads/stores (e.g. non-`LOCK` C++ release stores) or provide reverse-step (`lldb`) time-travel debugging. When an unrecorded plain-memory race or exhausted crash trace diverges, `--replay` aborts cleanly with `[orbi-replay] diverged at event #N ...; aborting replay` (`exit 75`) instead of hanging.
- **Discrete-Event Idle-Gated Time-Warp (`--time-warp`):** Advances virtual monotonic/realtime clocks only when **every** live guest thread across all processes in the container is blocked (`nanosleep`, `futex`, `epoll_pwait`, `poll`, `select`, `wait4`, blocking reads), so background servers can boot and complete real TCP/TLS handshakes without premature client timeout scaling before idle deadlines warp.
- **Fork-iverse Scope (`linux/amd64` + `linux/arm64`):** On `linux/amd64`, uses native XNU `fork()` hardware page-table CoW (`~28–30 ms` at `4–256 MiB`, `~54 ms` at `1 GiB` for 64 branches; `~125 ms` for 64 warmed `Python + grpcio` universes). On `linux/arm64`, uses an unlinked sparse backing store + `MAP_PRIVATE` CoW (2 GiB default arena, `~29–54 ms` across `4 MiB–1 GiB`; VM snapshot-and-fork engines exist on Linux KVM, whereas Fork-iverse provides lightweight user-space CoW branching directly on macOS). Both paths snapshot the calling thread plus active sibling guest pthreads (lazily waking carried-over background threads only if a branch blocks, or omitting them via `ORBI_IOC_FORKIVERSE_CALLER_ONLY = 0x4F5203`). Note that standard OS `fork()` descriptor sharing applies: open TCP/HTTP/2 sockets point to the same underlying host stream across branches unless branches open per-branch connections or serialize shared-channel RPCs. `ORBI_IOC_FORKIVERSE` returns the lowest-index branch exiting `0`, while `ORBI_IOC_FORKIVERSE_EX` returns all branch exit codes (`int32_t exit_codes[128]`).
- **Host Credential Broker Scope (`--secret-inject`):** Keeps raw API key strings out of container environment variables and guest RAM, preventing raw secret scraping, **but** a compromised container can still make authorized requests to allow-listed hosts through the broker—so security relies on scoping the host allow-list policy tightly.
- **Self-Contained Console Win32 vs Full GUI & `x86_64` Translation:** `orbi-win*` implements console/server Win32, UCRT, threading, and `WS2_32.dll` TCP sockets rather than GUI `Wine`/`win32u.so` stacks; pure/leaf `x86_64` functions compile ahead-of-time via LLVM (`orbi aot`), while complex C++/syscall-heavy `x86_64` code executes on Blink's 64 MB XOR-folded L1-TLB `MAP_JIT`.

## License

Orbi is licensed under the **MIT License** — see [LICENSE](LICENSE).
Third-party attribution for [Blink](https://github.com/jart/blink) (ISC License) is included in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and `vendor/blink/LICENSE`.
