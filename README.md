<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/orbital-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/orbital-banner-light.svg">
    <img alt="Orbital — Bare-Metal Linux & Windows Containers for Apple Silicon" src="assets/orbital-banner-dark.svg" width="760">
  </picture>

  <br><br>

  **Run Linux and Windows containers on your Mac in 28 milliseconds.<br>Zero Linux VM. Zero Rosetta. Direct Unified Memory &amp; Metal GPU.**

  [![Release](https://img.shields.io/badge/release-v0.1.0-FF4F17.svg)](https://github.com/h4xr/orbital/releases)
  [![Homebrew](https://img.shields.io/badge/brew-h4xr%2Forbital-FBB040.svg)](#install-in-one-command)
  [![Platform](https://img.shields.io/badge/macOS-Apple_Silicon_(M1--M4)-11141A.svg)](#)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

  [**Install**](#install-in-one-command) &nbsp;&#183;&nbsp;
  [**Why Orbital**](#stop-booting-a-2-gb-vm-to-run-a-binary) &nbsp;&#183;&nbsp;
  [**Benchmarks**](#numbers-you-can-reproduce) &nbsp;&#183;&nbsp;
  [**Superpowers**](#things-a-heavy-vm-makes-painful) &nbsp;&#183;&nbsp;
  [**Contributing**](CONTRIBUTING.md)
</div>

---

## Install in One Command

```bash
brew install h4xr/orbital/orbital
```

Pull any multi-arch OCI image straight from Docker Hub and run it immediately—no background VM to boot, no daemon eating battery while your laptop sleeps:

```bash
orbital pull --platform linux/arm64 redis:alpine --name redis
orbital run --rm redis redis-server --version
```

Need `x86_64` Debian, 32-bit `i386` Alpine, or a native Windows `.exe`? Same command. **Zero Rosetta 2 required.**

---

## Stop Booting a 2 GB VM to Run a Binary

Every traditional container app on macOS hides the same compromise under the hood: a multi-gigabyte Linux virtual machine running a separate kernel, a virtualized block device, a NAT bridge, and a VirtioFS file-sharing layer that chokes the moment `npm`, `cargo`, `pytest`, or `git` touches thousands of files. And when Apple sunsets Rosetta 2 in future macOS releases, VM-based `amd64` workflows lose their lifeline.

**Orbital deletes the VM.**

- **`28 ms` Cold Starts — Every Time:** Containers launch directly on Apple Silicon (`Hypervisor.framework` user-mode `EL0` process ring for `arm64`; multi-tier `MAP_JIT` + LLVM AOT for `x86_64`/`386`) over a zero-clone APFS copy-on-write overlay. Even a 12,000-file Debian toolchain image starts in **28 ms** (`6.5×` faster than Docker Desktop).
- **Rosetta-Free Forever (`arm64` + `amd64` + `386`):** Run `linux/arm64`, `linux/amd64`, `linux/386`, `windows/arm64`, `windows/amd64`, and `windows/386` binaries on one engine—future-proofed against Rosetta deprecation.
- **59 MB Footprint, Zero Idle Drain:** No background VM ballooning to 2+ GiB of RAM. When your container exits, Orbital uses **0 bytes of RAM and 0% CPU**.
- **Unmodified Linux CUDA on Apple Silicon GPUs:** Pass `--gpu` and Orbital injects a freestanding Linux `libcuda.so.1` (`arm64` & `amd64`) that maps Unified Memory zero-copy into Apple Metal / `MPSGraph`—delivering **2.0+ TFLOPS** of FP32 matrix compute from inside a Linux container.
- **Hardware-Enforced Isolation:** Guest memory is confined inside hardware Stage-2 page tables (`arm64`) / linear guard arenas (`amd64`), locked down by default-deny macOS XNU **Seatbelt** (`sandbox_init`) profiles with read-only base images and optional two-process `SCM_RIGHTS` filesystem brokering.

---

## Numbers You Can Reproduce

Independently benchmarked head-to-head on **Apple M4 (`macOS 15.7`)** against **Docker Desktop `29.9.3`**:

| Workload | Orbital | Docker Desktop | Advantage |
| :--- | :---: | :---: | :--- |
| **Container Cold Start** (`12k`-file Debian image, `/bin/true`) | **`28 ms`** | `184 ms` | **`6.5×` faster** |
| **`amd64` Container Cold Start** (Rosetta-free vs Rosetta VM) | **`28 ms`** | `190 ms` | **`6.8×` faster** |
| **Go HTTP Microservice** (`2,000` reqs, `16` goroutines, `amd64`) | **`0.58 s`** | `0.95–1.35 s` | **Faster than Rosetta VM** |
| **18-Suite C/C++ AddressSanitizer + Symbolizer (`arm64`)** | **`5.28 s`** | `6.71 s` | **`1.27×` faster** |
| **ASan Crash + `llvm-symbolizer` DWARF Unwind (`amd64`)** | **`0.49 s`** | `0.50 s` | **Docker parity, no Rosetta** |
| **Bind-Mount Small-File I/O** (`2,000` files) | **`156 ms`** | `716 ms` | **`4.6×` faster** (no VirtioFS) |
| **Redis 8.12 Unpipelined Latency (`P=1`)** | **`28.4 µs`** (`35.2k rps`) | `164.0 µs` (`6.1k rps`) | **`5.8×` lower latency** |
| **Linux `libcuda.so.1` `2048×2048` FP32 GEMM (`--gpu`)** | **`8.4 ms` (`2.05 TFLOPS`)** | `569 ms` (CPU fallback) | **`67×` faster** (zero-copy Metal) |
| **Host RAM Used by Running Redis Container** | **`59 MiB`** | `2,248 MiB` | **`38×` lighter** |

> *Transparency note:* On single-threaded and I/O-bound `amd64` workloads (including ASan crash triage, TLS/gRPC, and Go HTTP), Orbital's 16 KB hardware-skewed linear MMU + JIT matches or beats Docker+Rosetta. On heavily multi-threaded `x86_64` atomic-intensive compute (`8`-thread continuous C++ ASan stress), Rosetta's hardware TSO mode remains faster (`~0.5s` vs `~1.9–2.5s` in software TSO barriers). Use `orbital aot <image>` to pre-compile pure `x86_64` compute hotspots with Apple LLVM `-O3`.

---

## Things a Heavy VM Makes Painful

Because every Orbital container is a lightweight, Seatbelt-isolated Unified Memory process rather than an opaque virtual machine, you get capabilities built for modern AI agents, security validation, CI, and polyglot engineering:

### 1. Drop-In Docker Workflow (`build`, `compose`, `daemon`)
Keep the muscle memory and tools you already love. Build `Dockerfile`s, spin up multi-container `compose.yaml` stacks, or expose a Docker Engine REST API socket (`v1.45–v1.56`) for existing `docker` clients:

```bash
orbital build -t my-api .
orbital compose -f compose.yaml up -d
orbital daemon --socket ~/.orbital/run/docker.sock
```

### 2. Zero-Copy Linux CUDA on Apple Silicon (`--gpu`)
Run CUDA C/C++ & Python workloads on your MacBook without rewriting for Metal:

```bash
orbital run --rm --gpu ubuntu-amd64 ./my-cuda-gemm
# -> Apple M4 (Tri-Silicon Metal + MPSGraph/ANE) | zero_copy=1 | 2.05 TFLOPS FP32
```

### 3. Determinism, `--chaos` Race Hunting & Offline Network Replay
Turn Heisenbugs into deterministic one-liners. Amplify concurrency bugs with randomized scheduler preemption (`--chaos`), fast-forward idle sleeps and timeouts `1000×` (`--time-warp`), and record/replay multi-threaded atomic schedules **plus** external TCP/HTTP/TLS 1.3 socket streams completely offline:

```bash
# Amplify subtle C++/gRPC/Go concurrency races faster than native execution
orbital run --rm --chaos my-service ./race-repro

# Record a live HTTPS/gRPC client session, then replay it bit-for-bit offline
orbital run --rm --allow-net --record session.trc py-app python3 client.py
orbital run --rm --replay session.trc py-app python3 client.py
```

### 4. Forkiverse: Branch 64 Parallel Universes in Milliseconds
Warm up an interpreter, database, or service once—then fork up to **64 isolated copy-on-write execution branches** (`arm64` & `amd64`) in **`~35–80 ms`** to test candidate patches, fuzz inputs, or race speculative agent rollouts in parallel without touching the parent's memory.

### 5. Out-of-RAM Secret Injection (`--secret-inject`)
Giving untrusted code or AI agents an API key shouldn't mean putting `OPENAI_API_KEY` inside container memory where prompt injection or a memory dump can steal it. Orbital's host capability broker injects credentials on the wire **only** to allowlisted domains:

```bash
orbital run --rm \
  --secret-inject api.openai.com:Authorization=@OPENAI_API_KEY \
  ubuntu-amd64 python3 agent.py
```

### 6. Cross-OS Linux &leftrightarrow; Windows Shared-Memory Pods
Launch unmodified Windows `PE32+` `.exe` tools side-by-side with Linux microservices—and bridge them over a shared Unified Memory ring (`--pod`) at **`~100–170 ns` per RPC**.

---

## How Orbital Works Under the Hood

```text
 ┌──────────────────────────────────────────────────────────────────────────────┐
 │  `orbital` Native Mach-O CLI (<1 ms)  •  `orbital daemon` (Docker API v1.56) │
 ├───────────────────────┬───────────────────────────┬──────────────────────────┤
 │  linux/arm64 (ELF64)  │  linux/amd64 & 386 (ELF)  │ windows/arm64,amd64,386  │
 │  Native Apple Silicon │  16 KB Linear Hardware    │ HVF X18-TEB (arm64) +    │
 │  EL0 via HVF (0 JIT)  │  MMU + Blink JIT + AOT    │ Win32 / UCRT / Winsock2  │
 ├───────────────────────┴───────────────────────────┴──────────────────────────┤
 │  Kernel-Less Syscall, Memory & Synchronization Plane                         │
 │  • 4 KB Guest Page Tables over 16 KB Unified Memory  •  Demand-Paged ELF/.so │
 │  • Hardware TSO (`ACTLR_EL1`)  •  XNU `__ulock` Futexes  •  `kqueue` `epoll` │
 ├──────────────────────────────────────────────────────────────────────────────┤
 │  Zero-Clone Storage, GPU & Security Plane                                    │
 │  • Overlay VFS (`.wh.` + `.wh..wh..opq`)  •  Seatbelt Sandbox  •  Metal GPU  │
 └──────────────────────────────────────────────────────────────────────────────┘
```

---

## Build from Source in 8 Seconds

Requires an Apple Silicon Mac (`M1` / `M2` / `M3` / `M4`) with Xcode Command Line Tools (`xcode-select --install`):

```bash
git clone https://github.com/h4xr/orbital.git
cd orbital
python3 build.py                 # Compiles all 6 runtimes + native `orbital` CLI
python3 tests/validate_sota.py   # Runs the 7-suite end-to-end validation harness
```

---

## Transparent Engineering Boundaries

We build Orbital for engineers who read the fine print:

- **Security Model:** Orbital isolates containers using hardware Stage-2 / linear guard mappings, read-only base images, and macOS XNU Seatbelt (`sandbox_init`) default-deny policies (`--broker` adds two-process `SCM_RIGHTS` filesystem brokering). Because guest syscalls are translated in a sandboxed host user-space process rather than a separate hardware VM kernel, run live untrusted kernel-exploit/malware detonation on dedicated disposable hosts.
- **Host Credential Broker (`--secret-inject`):** Keeps raw secret bytes completely out of container env and guest RAM, preventing key exfiltration; however, code inside the container can still issue requests to the explicitly allowlisted domain while running, so scope allowlists tightly.
- **Record / Replay (`--record` / `--replay`):** Deterministically captures `LOCK` atomic RMW schedules, clocks, CSPRNG, and external socket/`epoll` streams (`OrbiVsock`). Unsynchronized plain-memory data races are not recorded; if a replay diverges, Orbital aborts cleanly (`exit 75`) rather than hanging. Reverse-stepping in `lldb` is not part of the runtime.
- **Windows Scope:** Supports console/server Win32, UCRT, multi-threading, and `WS2_32.dll` TCP networking (`PE32` and `PE32+`), not desktop GUI (`win32u`/`DirectX`) apps.
- **PID-1 Signal Delivery:** Orbital delivers fatal signals (`SIGABRT`, `SIGTERM`, `SIGSEGV`) to PID 1 by default (matching `docker run --init`) and exits cleanly with `128 + sig` without triggering macOS `ReportCrash` `.ips` dumps.

---

## Contributing & Community

Contributions, bug reports, and benchmark challenges are welcome! Read [**CONTRIBUTING.md**](CONTRIBUTING.md) to get started in under two minutes, or check [**AGENTS.md**](AGENTS.md) / [**CLAUDE.md**](CLAUDE.md) if you're hacking on Orbital with an AI coding agent.

## License

Orbital is open-source software licensed under the [**MIT License**](LICENSE).
Dynamic `x86_64`/`i386` translation incorporates and extends [Blink](https://github.com/jart/blink) under the ISC License—see [**THIRD_PARTY_NOTICES.md**](THIRD_PARTY_NOTICES.md).

