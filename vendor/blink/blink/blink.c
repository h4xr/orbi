/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2022 Justin Alexander Roberts Tunney                               │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include <dlfcn.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <unistd.h>
#include "assert.h"
#include "builtin.h"
#include "bus.h"
#include "case.h"
#include "cpuid.h"
#include "debug.h"
#include "dll.h"
#include "endian.h"
#include "flag.h"
#include "jit.h"
#include "loader.h"
#include "log.h"
#include "orbi_sandbox.h"
#include "machine.h"
#include "macros.h"
#include "map.h"
#include "overlays.h"
#include "pml4t.h"
#include "signal.h"
#include "sigwinch.h"
#include "stats.h"
#include "syscall.h"
#include "thread.h"
#include "tunables.h"
#include "util.h"
#include "vfs.h"
#include "web.h"
#include "x86.h"
#include "xlat.h"

#ifndef BUILD_TIMESTAMP
#define BUILD_TIMESTAMP __TIMESTAMP__
#endif
#ifndef BUILD_MODE
#define BUILD_MODE "BUILD_MODE_UNKNOWN"
#warning "-DBUILD_MODE=... should be passed to blink/blink.c"
#endif
#ifndef BUILD_TOOLCHAIN
#define BUILD_TOOLCHAIN "BUILD_TOOLCHAIN_UNKNOWN"
#warning "-DBUILD_TOOLCHAIN=... should be passed to blink/blink.c"
#endif
#ifndef BLINK_VERSION
#define BLINK_VERSION "BLINK_VERSION_UNKNOWN"
#warning "-DBLINK_VERSION=... should be passed to blink/blink.c"
#endif
#ifndef BLINK_COMMITS
#define BLINK_COMMITS "BLINK_COMMITS_UNKNOWN"
#warning "-DBLINK_COMMITS=... should be passed to blink/blink.c"
#endif
#ifndef BLINK_GITSHA
#define BLINK_GITSHA "BLINK_GITSHA_UNKNOWN"
#warning "-DBLINK_GITSHA=... should be passed to blink/blink.c"
#endif
#ifndef CONFIG_ARGUMENTS
#define CONFIG_ARGUMENTS "CONFIG_ARGUMENTS_UNKNOWN"
#warning "-DCONFIG_ARGUMENTS=... should be passed to blink/blink.c"
#endif

#define VERSION \
  "Blink Virtual Machine " BLINK_VERSION " (" BUILD_TIMESTAMP ")\n\
Copyright (c) 2023 Justin Alexander Roberts Tunney\n\
Blink comes with absolutely NO WARRANTY of any kind.\n\
You may redistribute copies of Blink under the ISC License.\n\
For more information, see the file named LICENSE.\n\
Toolchain: " BUILD_TOOLCHAIN "\n\
Revision: #" BLINK_COMMITS " " BLINK_GITSHA "\n\
Config: ./configure MODE=" BUILD_MODE " " CONFIG_ARGUMENTS "\n"

#define OPTS "hvjemZs0d:L:C:"

_Alignas(1) static const char USAGE[] =
    " [-" OPTS "] PROG [ARGS...]\n"
    "Options:\n"
    "  -h                   help\n"
#ifdef HAVE_JIT
    "  -j                   disable jit\n"
#endif
    "  -v                   show version\n"
#ifndef NDEBUG
    "  -e                   also log to stderr\n"
#endif
    "  -0                   to specify argv[0]\n"
    "  -m                   enable memory safety\n"
    "  -d ISA               disable instruction set\n"
#if !defined(DISABLE_STRACE) && !defined(TINY)
    "  -s                   enable system call logging\n"
#endif
#ifndef NDEBUG
    "  -Z                   print internal statistics on exit\n"
    "  -L PATH              log filename (default is blink.log)\n"
#endif
#if !defined(DISABLE_OVERLAYS) || !defined(DISABLE_VFS)
    "  -C PATH              sets chroot dir or overlay spec [default \":o\"]\n"
#endif
#if !defined(DISABLE_OVERLAYS) || !defined(NDEBUG)
    "Environment:\n"
#endif
#ifndef DISABLE_OVERLAYS
    "  $BLINK_OVERLAYS      file system roots [default \":o\"]\n"
#endif
#ifndef DISABLE_VFS
    "  $BLINK_PREFIX        file system root [default \"/\"]\n"
#endif
#ifndef NDEBUG

    "  $BLINK_LOG_FILENAME  log filename (same as -L flag)\n"
#endif
    ;

extern char **environ;
static bool FLAG_nojit;
static char g_pathbuf[PATH_MAX];

static void OnSigSys(int sig) {
  // do nothing
}

static void PrintDiagnostics(struct Machine *m) {
  ERRF("additional information\n"
       "\t%s\n"
       "%s\n"
       "%s",
       GetBacktrace(m), FormatPml4t(m), GetBlinkBacktrace());
}

void TerminateSignal(struct Machine *m, int sig, int code) {
  unassert(!IsSignalIgnoredByDefault(sig));
  int s7 = sig & 127;
  bool is_crash = (s7 == 4 || s7 == 5 || s7 == 6 || s7 == 7 || s7 == 8 || s7 == 11 || s7 == 31);
  OrbiRrRecordExit(is_crash ? -s7 : (-1000 - s7));
  OrbiRrFlush();
  ReapProcessFutexes(m->system->pid);
  if (s7 == SIGSEGV_LINUX || s7 == SIGBUS_LINUX || s7 == SIGILL_LINUX || s7 == SIGFPE_LINUX) {
    fprintf(stderr, "[orbi] guest %s rip=0x%" PRIx64 " addr=0x%" PRIx64 " code=%d\n",
            DescribeSignal(sig), m->ip, m->faultaddr, code);
  }
  if (IsSignalSerious(sig)) {
    ERRF("terminating due to %s ("
         "rip=%#" PRIx64 " "
         "code=%d "
         "faultaddr=%#" PRIx64 ")%s",
         DescribeSignal(sig), m->ip, code, m->faultaddr,
         m->insyscall ? " while blink was running a system call" : "");
    PrintDiagnostics(m);
  }
  if (g_bus && m->system->pid > 0) {
    long cur_p = atomic_load_explicit(&m->system->rss, memory_order_relaxed);
    long hwm_p = atomic_load_explicit(&g_orbi_rss_hwm_pages, memory_order_relaxed);
    if (hwm_p < cur_p) hwm_p = cur_p;
    struct ChildRssSlot *slot = &g_bus->child_rss[m->system->pid & (kChildRssSlots - 1)];
    atomic_store_explicit(&slot->pid, m->system->pid, memory_order_relaxed);
    atomic_store_explicit(&slot->hwm_pages, hwm_p, memory_order_relaxed);
    atomic_store_explicit(&slot->termsig, sig & 127, memory_order_release);
  }
  /* Exit directly with 128 + Linux signal number so macOS ReportCrash never writes .ips reports! */
  _Exit(128 + (sig & 127));
}

static void OnFatalSystemSignal(int sig, siginfo_t *si, void *ptr) {
  struct Machine *m = g_machine;
#ifdef __APPLE__
  sig = FixXnuSignal(m, sig, si);
#elif defined(__powerpc__) && CAN_64BIT
  sig = FixPpcSignal(m, sig, si);
#endif
  SIG_LOGF("OnFatalSystemSignal(%s, %p)", DescribeSignal(UnXlatSignal(sig)),
           si->si_addr);
#ifdef HAVE_JIT
  if (IsSelfModifyingCodeSegfault(m, si))
    return;
#endif
  g_siginfo = *si;
  unassert(m);
  unassert(m->canhalt);
  siglongjmp(m->onhalt, kMachineFatalSystemSignal);
}

static void ProgramLimit(struct System *s, int hresource, int gresource) {
  struct rlimit rlim;
  if (!getrlimit(hresource, &rlim)) {
#ifdef __APPLE__
    // xnu lets rlimit_nofile be raised to 1048576 or even infinity, but
    // it won't actually let a process have more than kern.maxfilesperproc
    // files open. telling the guest the truth matters, since programs do
    // things like close() every fd below the limit on startup.
    if (hresource == RLIMIT_NOFILE) {
      /* Give guest up to 57,344 FDs (host has 61,440 via kern.maxfilesperproc)
         while keeping Orbi internal descriptors (>=58000) disjoint! */
      if (rlim.rlim_cur > 57344)
        rlim.rlim_cur = 57344;
      if (rlim.rlim_max > 57344)
        rlim.rlim_max = 57344;
    }
#endif
    XlatRlimitToLinux(s->rlim + gresource, &rlim);
  }
}

static int Exec(char *execfn, char *prog, char **argv, char **envp) {
  int i;
  sigset_t oldmask;
  struct Machine *m, *old;
  if ((old = g_machine)) {
    KillOtherThreads(old->system);
    OrbiRrOnExecArgs(prog, argv);
  }
  unassert((g_machine = m = NewMachine(NewSystem(XED_MACHINE_MODE_LONG), 0)));
  OrbiRrBindTidSeq(m->orbi_tid_seq);
#ifdef HAVE_JIT
  if (FLAG_nojit)
    DisableJit(&m->system->jit);
#endif
  m->system->exec = Exec;
  if (!old) {
    // this is the first time a program is being loaded
    LoadProgram(m, execfn, prog, argv, envp, NULL);
    SetupCod(m);
    for (i = 0; i < 10; ++i) {
      AddStdFd(&m->system->fds, i);
    }
    ProgramLimit(m->system, RLIMIT_NOFILE, RLIMIT_NOFILE_LINUX);
  } else {
#ifdef HAVE_JIT
    DisableJit(&old->system->jit);  // unmapping exec pages is slow
#endif
    unassert(!m->sysdepth);
    unassert(!m->pagelocks.i);
    OrbiClearLazyVmasOnExec();
    unassert(!FreeVirtual(old->system, -0x800000000000, 0x1000000000000));
    for (i = 1; i <= 64; ++i) {
      if (Read64(old->system->hands[i - 1].handler) == SIG_IGN_LINUX) {
        Write64(m->system->hands[i - 1].handler, SIG_IGN_LINUX);
      }
    }
    memcpy(m->system->rlim, old->system->rlim, sizeof(old->system->rlim));
    // posix says the signal mask and pending signals survive execve()
    m->sigmask = old->sigmask;
    m->signals = old->signals;
    atomic_store_explicit(&g_orbi_rss_hwm_pages, 0, memory_order_relaxed);
    LoadProgram(m, execfn, prog, argv, envp, NULL);
    m->system->fds.list = old->system->fds.list;
    old->system->fds.list = 0;
    // releasing the execve() lock must come after unlocking fds
    memcpy(&oldmask, &old->system->exec_sigmask, sizeof(oldmask));
    UNLOCK(&old->system->exec_lock);
    // freeing the last machine in a system will free its system too
    FreeMachine(old);
    // restore the signal mask we had before execve() was called
    unassert(!pthread_sigmask(SIG_SETMASK, &oldmask, 0));
  }
  Blink(m);
}

static void Print(int fd, const char *s) {
  (void)!write(fd, s, strlen(s));
}

_Noreturn static void PrintUsage(int argc, char *argv[], int rc, int fd) {
  Print(fd, "Usage: ");
  Print(fd, argc > 0 && argv[0] ? argv[0] : "blink");
  Print(fd, USAGE);
  exit(rc);
}

_Noreturn static void PrintVersion(void) {
  Print(1, VERSION);
  exit(EXIT_SUCCESS);
}

static void GetOpts(int argc, char *argv[]) {
  int opt;
  const char *wm_early = getenv("ORBI_WEAK_MEMORY");
  const char *nl_early = getenv("ORBI_NOLINEAR");
  FLAG_nolinear = !CanHaveLinearMemory() ||
                  (wm_early && strcmp(wm_early, "1") == 0) ||
                  (nl_early && strcmp(nl_early, "1") == 0);
#ifndef DISABLE_OVERLAYS
  FLAG_overlays = getenv("BLINK_OVERLAYS");
  if (!FLAG_overlays)
    FLAG_overlays = DEFAULT_OVERLAYS;
#endif
#ifndef DISABLE_VFS
  FLAG_prefix = getenv("BLINK_PREFIX");
#endif
#if LOG_ENABLED
  FLAG_logpath = getenv("BLINK_LOG_FILENAME");
#endif
  while ((opt = GetOpt(argc, argv, OPTS)) != -1) {
    switch (opt) {
      case '0':
        FLAG_zero = true;
        break;
      case 'j':
        FLAG_nojit = true;
        break;
      case 's':
        ++FLAG_strace;
        break;
      case 'm':
        FLAG_nolinear = true;
        break;
      case 'Z':
        FLAG_statistics = true;
        break;
      case 'e':
        FLAG_alsologtostderr = true;
        break;
      case 'L':
        FLAG_logpath = optarg_;
        break;
      case 'd':
        DisableFeature(optarg_);
        break;
      case 'C':
#if !defined(DISABLE_OVERLAYS)
        FLAG_overlays = optarg_;
#elif !defined(DISABLE_VFS)
        FLAG_prefix = optarg_;
#else
        WriteErrorString(
            "error: overlays and vfs support were both disabled\n");
#endif
        break;
      case 'v':
        PrintVersion();
      case 'h':
        PrintUsage(argc, argv, 0, 1);
      default:
        PrintUsage(argc, argv, 48, 2);
    }
  }
#if LOG_ENABLED
  LogInit(FLAG_logpath);
#endif
}

static void HandleSigs(void) {
  struct sigaction sa;
  signal(SIGPIPE, SIG_IGN);
  sigfillset(&sa.sa_mask);
  sa.sa_flags = 0;
#ifdef HAVE_THREADS
  sa.sa_handler = OnSigSys;
  unassert(!sigaction(SIGSYS, &sa, 0));
#endif
  // signals whose default action is termination have to be caught,
  // since otherwise the host would kill us when they are delivered,
  // even if the guest has them blocked in its signal mask
  SetHostSignalDefault(SIGINT_LINUX);
  SetHostSignalDefault(SIGQUIT_LINUX);
  SetHostSignalDefault(SIGHUP_LINUX);
  SetHostSignalDefault(SIGTERM_LINUX);
  SetHostSignalDefault(SIGXCPU_LINUX);
  SetHostSignalDefault(SIGXFSZ_LINUX);
  SetHostSignalDefault(SIGUSR1_LINUX);
  SetHostSignalDefault(SIGUSR2_LINUX);
  SetHostSignalDefault(SIGALRM_LINUX);
  SetHostSignalDefault(SIGVTALRM_LINUX);
  SetHostSignalDefault(SIGPROF_LINUX);
#if !defined(__SANITIZE_THREAD__) && !defined(__SANITIZE_ADDRESS__) && \
    !defined(__FILC__)
  sa.sa_sigaction = OnFatalSystemSignal;
  sa.sa_flags = SA_SIGINFO;
  unassert(!sigaction(SIGBUS, &sa, 0));
  unassert(!sigaction(SIGILL, &sa, 0));
  unassert(!sigaction(SIGTRAP, &sa, 0));
  unassert(!sigaction(SIGSEGV, &sa, 0));
#endif
}

#if defined(__EMSCRIPTEN__)
void exit(int status) {
  // main is called multiple times - don't perform cleanup
  _exit(status);
}
#endif

extern bool (*g_orbi_aot_hook)(struct Machine *m);

struct OrbiAotCtx {
  uint64_t rdi, rsi, rdx, rcx, r8, r9;
  uint64_t rax, rbx, rbp, rsp, r12, r13, r14, r15;
  void *opaque_m;
  int (*read_mem)(void *opaque_m, uint64_t guest_va, void *dst, size_t len);
  int (*write_mem)(void *opaque_m, uint64_t guest_va, const void *src, size_t len);
};

typedef int (*OrbiAotFn)(struct OrbiAotCtx *ctx);

struct OrbiAotSym {
  uint64_t sym_offset; /* offset from codestart (if is_pie) or absolute vaddr */
  uint32_t is_pie;
  uint32_t _pad;
  OrbiAotFn fn;
};

static const struct OrbiAotSym *g_aot_table = NULL;
static size_t g_aot_count = 0;

static int AotReadMemCb(void *op, uint64_t va, void *dst, size_t len) {
  return CopyFromUser((struct Machine *)op, dst, (i64)va, len);
}

static int AotWriteMemCb(void *op, uint64_t va, const void *src, size_t len) {
  return CopyToUser((struct Machine *)op, (i64)va, (void *)src, len);
}

static bool OrbiTryRunAot(struct Machine *m) {
  if (!g_aot_table || !g_aot_count) return false;
  uint64_t ip = (uint64_t)m->ip;
  uint64_t cstart = (uint64_t)m->system->codestart;
  if (ip < cstart || ip >= cstart + (uint64_t)m->system->codesize) return false;

  for (size_t i = 0; i < g_aot_count; ++i) {
    uint64_t target = g_aot_table[i].is_pie
                          ? (cstart + g_aot_table[i].sym_offset)
                          : g_aot_table[i].sym_offset;
    if (ip == target) {
      struct OrbiAotCtx ctx;
      ctx.rdi = Get64(m->di);
      ctx.rsi = Get64(m->si);
      ctx.rdx = Get64(m->dx);
      ctx.rcx = Get64(m->cx);
      ctx.r8  = Get64(m->r8);
      ctx.r9  = Get64(m->r9);
      ctx.rax = Get64(m->ax);
      ctx.rbx = Get64(m->bx);
      ctx.rbp = Get64(m->bp);
      ctx.rsp = Get64(m->sp);
      ctx.r12 = Get64(m->r12);
      ctx.r13 = Get64(m->r13);
      ctx.r14 = Get64(m->r14);
      ctx.r15 = Get64(m->r15);
      ctx.opaque_m = m;
      ctx.read_mem = AotReadMemCb;
      ctx.write_mem = AotWriteMemCb;

      if (g_aot_table[i].fn(&ctx) == 0) {
        /* Pop x86_64 return address from [RSP] and update architectural registers */
        uint64_t ret_rip = 0;
        if (CopyFromUser(m, &ret_rip, (i64)ctx.rsp, 8) == 0) {
          Put64(m->ax, ctx.rax);
          Put64(m->bx, ctx.rbx);
          Put64(m->bp, ctx.rbp);
          Put64(m->r12, ctx.r12);
          Put64(m->r13, ctx.r13);
          Put64(m->r14, ctx.r14);
          Put64(m->r15, ctx.r15);
          Put64(m->sp, ctx.rsp + 8);
          m->ip = (i64)ret_rip;
          return true;
        }
      }
      return false;
    }
  }
  return false;
}

static void OrbiLoadAotIfConfigured(void) {
  const char *dylib = getenv("ORBI_AOT_DYLIB");
  if (!dylib || !dylib[0]) return;
  void *h = dlopen(dylib, RTLD_NOW | RTLD_LOCAL);
  unsetenv("ORBI_AOT_DYLIB");
  if (!h) return;
  const struct OrbiAotSym *tbl =
      (const struct OrbiAotSym *)dlsym(h, "kOrbiAotSymbols");
  const size_t *cnt = (const size_t *)dlsym(h, "kOrbiAotCount");
  if (tbl && cnt && *cnt > 0) {
    g_aot_table = tbl;
    g_aot_count = *cnt;
    g_orbi_aot_hook = OrbiTryRunAot;
  }
}

int main(int argc, char *argv[]) {
  SetupWeb();
  GetStartDir();
#ifndef NDEBUG
  AtAbort(PrintStats);
#endif
#ifndef DISABLE_STRACE
  setlocale(LC_ALL, "");
#endif
  // Ensure utf-8 is printed correctly on windows, this method
  // has issues(http://stackoverflow.com/a/10884364/4279) but
  // should work for at least windows 7 and newer.
#if defined(_WIN32) && !defined(__CYGWIN__)
  SetConsoleOutputCP(CP_UTF8);
#endif
  g_blink_path = argc > 0 ? argv[0] : 0;
  WriteErrorInit();
  InitMap();
  GetOpts(argc, argv);
  if (optind_ == argc) {
    PrintUsage(argc, argv, 48, 2);
  }
#ifndef DISABLE_OVERLAYS
  if (SetOverlays(FLAG_overlays, true)) {
    WriteErrorString("bad blink overlays spec; see log for details\n");
    exit(EXIT_FAILURE);
  }
#endif
#ifndef DISABLE_VFS
  if (VfsInit(FLAG_prefix)) {
    WriteErrorString("error: vfs initialization failed\n");
    exit(EXIT_FAILURE);
  }
#endif
  HandleSigs();
  InitBus();
  if (!Commandv(argv[optind_], g_pathbuf, sizeof(g_pathbuf))) {
    WriteErrorString(argv[0]);
    WriteErrorString(": command not found: ");
    WriteErrorString(argv[optind_]);
    WriteErrorString("\n");
    exit(EXIT_FAILURE_EXEC_FAILED);
  }
  OrbiLoadAotIfConfigured();
  OrbiEnterSandboxIfConfigured(FLAG_prefix);
  argv[optind_] = g_pathbuf;
  char **guest_envp = environ;
  if (environ) {
    size_t env_n = 0;
    while (environ[env_n]) ++env_n;
    guest_envp = (char **)calloc(env_n + 1, sizeof(char *));
    if (guest_envp) {
      size_t gi = 0;
      for (size_t ei = 0; ei < env_n; ++ei) {
        const char *kv = environ[ei];
        if (strncmp(kv, "ORBI_SANDBOX=", 13) == 0 ||
            strncmp(kv, "ORBI_PORT=", 10) == 0 ||
            strncmp(kv, "ORBI_MEM_MB=", 12) == 0 ||
            strncmp(kv, "ORBI_ALLOW_NET=", 15) == 0 ||
            strncmp(kv, "ORBI_VOLUMES=", 13) == 0 ||
            strncmp(kv, "ORBI_WORKDIR=", 13) == 0 ||
            strncmp(kv, "ORBI_CHAOS=", 11) == 0 ||
            strncmp(kv, "ORBI_CHAOS_STATS=", 17) == 0 ||
            strncmp(kv, "ORBI_GPU=", 9) == 0 ||
            strncmp(kv, "ORBI_BROKER=", 12) == 0 ||
            strncmp(kv, "ORBI_AOT_DYLIB=", 15) == 0 ||
            strncmp(kv, "ORBI_TIME_WARP=", 15) == 0 ||
            strncmp(kv, "ORBI_RECORD=", 12) == 0 ||
            strncmp(kv, "ORBI_REPLAY=", 12) == 0 ||
            strncmp(kv, "ORBI_WEAK_MEMORY=", 17) == 0 ||
            strncmp(kv, "ORBI_WARP_SHM=", 14) == 0 ||
            strncmp(kv, "ORBI_PROC_SHM=", 14) == 0 ||
            strncmp(kv, "ORBI_POD_SHM=", 13) == 0) {
          continue;
        }
        guest_envp[gi++] = environ[ei];
      }
    } else {
      guest_envp = environ;
    }
  }
  return Exec(g_pathbuf, g_pathbuf, argv + optind_ + FLAG_zero, guest_envp);
}
