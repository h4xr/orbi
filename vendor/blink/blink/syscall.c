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
#include "syscall.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "ancillary.h"
#include "assert.h"
#include "atomic.h"
#include "bitscan.h"
#include "bus.h"
#include "case.h"
#include "checked.h"
#include "debug.h"
#include "endian.h"
#include "errno.h"
#include "flag.h"
#include "iovs.h"
#include "limits.h"
#include "linux.h"
#include "loader.h"
#include "log.h"
#include "machine.h"
#include "macros.h"
#include "map.h"
#include "ndelay.h"
#include "overlays.h"
#include "pml4t.h"
#include "preadv.h"
#include "random.h"
#include "signal.h"
#include "stats.h"
#include "strace.h"
#include "swap.h"
#include "thread.h"
#include "timespec.h"
#include "util.h"
#include "vfs.h"
#include "xlat.h"

#ifdef __linux
#include <sys/prctl.h>
#endif

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#endif

#ifdef __HAIKU__
#include <OS.h>
#include <sys/sockio.h>
#endif

#ifdef HAVE_SCHED_H
#include <sched.h>
#endif

#ifdef HAVE_EPOLL_PWAIT1
#include <sys/epoll.h>
#else
#include "darwin_epoll.h"
#endif
#include "orbi_sandbox.h"
#include "procfs.h"

#ifdef HAVE_SYS_MOUNT_H
#include <sys/mount.h>
#endif

#ifdef SO_LINGER_SEC
#define SO_LINGER_ SO_LINGER_SEC
#else
#define SO_LINGER_ SO_LINGER
#endif

#define SYSARGS0
#define SYSARGS1 , di
#define SYSARGS2 , di, si
#define SYSARGS3 , di, si, dx
#define SYSARGS4 , di, si, dx, r0
#define SYSARGS5 , di, si, dx, r0, r8
#define SYSARGS6 , di, si, dx, r0, r8, r9

#define SYSCALL(arity, ordinal, name, func, signature)            \
  case ordinal:                                                   \
    if (STRACE && FLAG_strace >= (signature)[0]) {                \
      Strace(m, name, true, &(signature)[1] SYSARGS##arity);      \
    }                                                             \
    ax = func(m SYSARGS##arity);                                  \
    if (STRACE && FLAG_strace) {                                  \
      Strace(m, name, false, &(signature)[1], ax SYSARGS##arity); \
    }                                                             \
    break

char *g_blink_path;
bool FLAG_statistics;

// delegate to work around function pointer errors, b/c
// old musl toolchains using `int ioctl(int, int, ...)`
static int SystemIoctl(int fd, unsigned long request, ...) {
  va_list va;
  uintptr_t arg;
  va_start(va, request);
  arg = va_arg(va, uintptr_t);
  va_end(va);
  return VfsIoctl(fd, request, (void *)arg);
}

#ifdef __EMSCRIPTEN__
// If this runs on the main thread, the browser is blocked until we return
// back to the main loop. Yield regularly when the process waits for some
// user input.

int em_poll(struct pollfd *fds, nfds_t nfds, int timeout) {
  int ret = VfsPoll(fds, nfds, timeout);
  if (ret == 0)
    emscripten_sleep(50);
  return ret;
}

ssize_t em_readv(int fd, const struct iovec *iov, int iovcnt) {
  // Handle blocking reads by waiting for POLLIN
  if ((VfsFcntl(fd, F_GETFL, 0) & O_NONBLOCK) == 0) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    while (em_poll(&pfd, 1, 50) == 0) {
    }
  }
  size_t ret = VfsReadv(fd, iov, iovcnt);
  if (ret == -1 && errno == EAGAIN)
    emscripten_sleep(50);
  return ret;
}
#endif

static int my_tcgetwinsize(int fd, struct winsize *ws) {
  return VfsIoctl(fd, TIOCGWINSZ, (void *)ws);
}

static int my_tcsetwinsize(int fd, const struct winsize *ws) {
  return VfsIoctl(fd, TIOCSWINSZ, (void *)ws);
}

const struct FdCb kFdCbHost = {
    .close = VfsClose,
#ifdef __EMSCRIPTEN__
    .readv = em_readv,
#else
    .readv = VfsReadv,
#endif
    .writev = VfsWritev,
#ifdef __EMSCRIPTEN__
    .poll = em_poll,
#else
    .poll = VfsPoll,
#endif
    .tcgetattr = VfsTcgetattr,
    .tcsetattr = VfsTcsetattr,
    .tcgetwinsize = my_tcgetwinsize,
    .tcsetwinsize = my_tcsetwinsize,
};

struct Fd *GetAndLockFd(struct Machine *m, int fildes) {
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes)))
    LockFd(fd);
  UNLOCK(&m->system->fds.lock);
  return fd;
}

int GetDirFildes(int fildes) {
  if (fildes == AT_FDCWD_LINUX)
    return AT_FDCWD;
  return fildes;
}

const char *GetDirFildesPath(struct System *s, int fildes) {
  struct Fd *fd;
  if (fildes == AT_FDCWD_LINUX)
    return ".";
  if ((fd = GetFd(&s->fds, fildes)))
    return fd->path;
  return 0;
}

void SignalActor(struct Machine *m) {
  for (;;) {
    STATISTIC(++interps);
    JitlessDispatch(DISPATCH_NOTHING);
    if (atomic_load_explicit(&m->attention, memory_order_acquire)) {
      if (m->restored)
        break;
      CheckForSignals(m);
    }
  }
}

bool DeliverSignalRecursively(struct Machine *m, int sig) {
  bool issigsuspend;
  sigset_t unblock, oldmask;
  SYS_LOGF("recursing %s", DescribeSignal(sig));
  if (m->sigdepth >= kMaxSigDepth) {
    LOGF("exceeded max signal depth");
    return false;
  }
  // we're officially calling a signal handler
  // run the signal handler code inside the i/o routine
  // it's very important that no locks are currently held
  // garbage may exist on the freelist for calls like sendmsg
  ++m->sigdepth;
  if ((issigsuspend = m->issigsuspend)) {
    m->issigsuspend = false;
    unassert(!sigemptyset(&unblock));
    unassert(!pthread_sigmask(SIG_BLOCK, &unblock, &oldmask));
  }
  m->restored = false;
  m->insyscall = false;
  SignalActor(m);
  m->insyscall = true;
  m->restored = false;
  if (issigsuspend) {
    unassert(!pthread_sigmask(SIG_SETMASK, &oldmask, 0));
    m->issigsuspend = true;
  }
  --m->sigdepth;
  return true;
}

bool CheckInterrupt(struct Machine *m, bool restartable) {
  bool res, restart;
  int sig, delivered;
  if (atomic_load_explicit(&m->killed, memory_order_acquire)) {
    SysExit(m, 0);
  }
  // an actual i/o call just received EINTR from the kernel
HandleSomeMoreInterrupts:
  // determine if there's any signals pending for our guest
  Put64(m->ax, -EINTR_LINUX);
  if ((sig = ConsumeSignal(m, &delivered, &restart))) {
    TerminateSignal(m, sig, 0);
  }
  if (delivered) {
    if (DeliverSignalRecursively(m, delivered)) {
      if (restart && restartable) {
        // try to consume some more signals while we're here
        goto HandleSomeMoreInterrupts;
      } else {
        // let the i/o routine return eintr
        errno = EINTR;
        res = true;
      }
    } else {
      errno = EINTR;
      res = true;
    }
  } else {
    // no signal is being delivered
    res = false;
  }
  m->interrupted = res;
  return res;
}

static struct Futex *FindFutex(i64 addr, int owner_pid) {
  struct Dll *e;
  for (e = dll_first(g_bus->futexes.active); e;
       e = dll_next(g_bus->futexes.active, e)) {
    struct Futex *f = FUTEX_CONTAINER(e);
    if (f->addr == addr &&
        (owner_pid == 0 || f->owner_pid == 0 || f->owner_pid == owner_pid)) {
      return f;
    }
  }
  return 0;
}

static void FreeFutex(struct Futex *f);

void ReleaseMachineFutex(struct Machine *m) {
  if (!m || !g_bus) return;
  struct Futex *f = atomic_exchange_explicit(&m->waiting_futex, NULL, memory_order_acq_rel);
  if (!f) return;
  LOCK(&g_bus->futexes.lock);
  LOCK(&f->lock);
  if (f->waiters > 0 && --f->waiters == 0) {
    dll_remove(&g_bus->futexes.active, &f->elem);
    UNLOCK(&f->lock);
    FreeFutex(f);
  } else {
    UNLOCK(&f->lock);
  }
  UNLOCK(&g_bus->futexes.lock);
}

void WakeMachineFutex(struct Machine *m) {
  if (!m || !g_bus) return;
  struct Futex *f = atomic_load_explicit(&m->waiting_futex, memory_order_acquire);
  if (!f) return;
  LOCK(&g_bus->futexes.lock);
  f = atomic_load_explicit(&m->waiting_futex, memory_order_acquire);
  if (f) {
    LOCK(&f->lock);
    (void)pthread_cond_broadcast(&f->cond);
    UNLOCK(&f->lock);
  }
  UNLOCK(&g_bus->futexes.lock);
}

void ReapProcessFutexes(int pid) {
  if (pid <= 0 || !g_bus) return;
  LOCK(&g_bus->futexes.lock);
  struct Dll *e, *next;
  for (e = dll_first(g_bus->futexes.active); e; e = next) {
    next = dll_next(g_bus->futexes.active, e);
    struct Futex *f = FUTEX_CONTAINER(e);
    if (f->owner_pid == pid) {
      dll_remove(&g_bus->futexes.active, &f->elem);
      f->waiters = 0;
      FreeFutex(f);
    }
  }
  UNLOCK(&g_bus->futexes.lock);
}

static int SysFutexWakePid(struct Machine *m, i64 uaddr, u32 count, int owner_pid) {
  int rc = 0;
  struct Dll *e;
  if (!count)
    return 0;
  LOCK(&g_bus->futexes.lock);
  for (e = dll_first(g_bus->futexes.active); e;
       e = dll_next(g_bus->futexes.active, e)) {
    struct Futex *f = FUTEX_CONTAINER(e);
    if (f->addr == uaddr &&
        (owner_pid == 0 || f->owner_pid == 0 || f->owner_pid == owner_pid)) {
      LOCK(&f->lock);
      if (f->waiters > 0) {
        if (count == 1 && rc == 0) {
          unassert(!pthread_cond_signal(&f->cond));
          rc += 1;
        } else {
          unassert(!pthread_cond_broadcast(&f->cond));
          rc += f->waiters;
        }
      }
      UNLOCK(&f->lock);
      if ((u32)rc >= count) break;
    }
  }
  UNLOCK(&g_bus->futexes.lock);
  return rc;
}

static int SysFutexWake(struct Machine *m, i64 uaddr, u32 count) {
  return SysFutexWakePid(m, uaddr, count, m->system->pid);
}

static void ClearChildTid(struct Machine *m) {
#if defined(HAVE_FORK) || defined(HAVE_THREADS)
  u8 *ctid;
  if (m->ctid) {
    THR_LOGF("ClearChildTid(%#" PRIx64 ")", m->ctid);
    LOCK(&g_bus->futexes.lock);
    if ((ctid = LookupAddress(m, m->ctid))) {
      Store32(ctid, 0);
    }
    UNLOCK(&g_bus->futexes.lock);
    SysFutexWakePid(m, m->ctid, INT_MAX, 0);
  }
#endif
}

static atomic_int g_orbi_vm_tracer_tid = 0;
static atomic_uint g_orbi_vm_tracer_done = 0;
static int g_orbi_vm_tracer_status = 0;
static atomic_int g_orbi_fv_release_siblings = 1;

#ifdef HAVE_THREADS
_Noreturn static void OrbiExitVmTracer(struct Machine *m, int rc) {
  LOCK(&m->system->machines_lock);
  for (struct Dll *e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    struct Machine *om = MACHINE_CONTAINER(e);
    atomic_store_explicit(&om->orbi_ptrace_stop_req, false, memory_order_release);
    atomic_store_explicit(&om->orbi_ptrace_stopped, false, memory_order_release);
  }
  UNLOCK(&m->system->machines_lock);
  g_orbi_vm_tracer_status = (rc & 0xff) << 8;
  atomic_store_explicit(&g_orbi_vm_tracer_done, 1U, memory_order_release);
  OrbiRrUnregisterThread();
  ClearChildTid(m);
  FreeMachine(m);
  pthread_exit(EXIT_SUCCESS);
}
#endif

_Noreturn void SysExitGroup(struct Machine *m, int rc) {
  THR_LOGF("pid=%d tid=%d SysExitGroup", m->system->pid, m->tid);
#ifdef HAVE_THREADS
  if (m->is_vm_tracer) {
    OrbiExitVmTracer(m, rc);
  }
#endif
  OrbiRrRecordExit(rc);
  OrbiRrFlush();
  if (g_bus && m->system->pid > 0) {
    long cur_p = atomic_load_explicit(&m->system->rss, memory_order_relaxed);
    long hwm_p = atomic_load_explicit(&g_orbi_rss_hwm_pages, memory_order_relaxed);
    if (hwm_p < cur_p) hwm_p = cur_p;
    struct ChildRssSlot *slot = &g_bus->child_rss[m->system->pid & (kChildRssSlots - 1)];
    atomic_store_explicit(&slot->pid, m->system->pid, memory_order_relaxed);
    atomic_store_explicit(&slot->hwm_pages, hwm_p, memory_order_release);
    if (m->system->isfork) {
      long cmax = atomic_load_explicit(&g_bus->max_children_hwm_pages, memory_order_relaxed);
      while (hwm_p > cmax &&
             !atomic_compare_exchange_weak_explicit(&g_bus->max_children_hwm_pages, &cmax,
                                                    hwm_p, memory_order_relaxed,
                                                    memory_order_relaxed)) {
      }
    }
  }
  ClearChildTid(m);
  if (m->system->isfork || !m->system->trapexit) {
    /*
     * Linux exit_group(2) terminates all threads in the thread group
     * immediately at the kernel boundary without running userland atexit
     * handlers (glibc's exit() already ran guest atexit handlers before
     * invoking exit_group). Exiting via _Exit() avoids hanging on background
     * C-core threads blocked in epoll/poll/futex/socket syscalls.
     */
    ReleaseMachineFutex(m);
    ReapProcessFutexes(m->system->pid);
#ifndef NDEBUG
    if (FLAG_statistics) {
      PrintStats();
    }
#endif
    THR_LOGF("calling _Exit(%d)", rc);
    _Exit(rc);
  } else {
    THR_LOGF("calling exit(%d)", rc);
    KillOtherThreads(m->system);
    ReleaseMachineFutex(m);
    ReapProcessFutexes(m->system->pid);
#ifdef HAVE_JIT
    DisableJit(&m->system->jit);  // unmapping exec pages is slow
#endif
    if (m->system->trapexit && !m->system->exited) {
      m->system->exited = true;
      m->system->exitcode = rc;
      HaltMachine(m, kMachineExitTrap);
    }
    FreeMachine(m);
#ifdef HAVE_JIT
    ShutdownJit();
#endif
#ifndef NDEBUG
    if (FLAG_statistics) {
      PrintStats();
    }
#endif
    exit(rc);
  }
}

_Noreturn void SysExit(struct Machine *m, int rc) {
#ifdef HAVE_THREADS
  THR_LOGF("pid=%d tid=%d SysExit", m->system->pid, m->tid);
  if (__builtin_expect(g_orbi_weak_memory, 0)) OrbiWeakFlushIfPending();
  if (m->is_vm_tracer) {
    OrbiExitVmTracer(m, rc);
  }
  if (IsOrphan(m)) {
    SysExitGroup(m, rc);
  } else {
    OrbiRrUnregisterThread();
    ClearChildTid(m);
    FreeMachine(m);
    pthread_exit(EXIT_SUCCESS);
  }
#else
  SysExitGroup(m, rc);
#endif
}

static int Fork(struct Machine *m, u64 flags, u64 stack, u64 ctid) {
  int pid, newpid = 0;
  _Atomic(int) *ctid_ptr;
  unassert(!m->path.jb);
  // NOTES ON THE LOCKING TOPOLOGY
  // exec_lock must come before sig_lock (see dup3)
  // exec_lock must come before fds.lock (see dup3)
  // exec_lock must come before fds.lock (see execve)
  // mmap_lock must come before fds.lock (see GetOflags)
  // mmap_lock must come before pagelocks_lock (see FreePage)
  if (m->threaded) {
    LOCK(&m->system->exec_lock);
    LOCK(&m->system->sig_lock);
    LOCK(&m->system->mmap_lock);
    LOCK(&m->system->pagelocks_lock);
    LOCK(&m->system->fds.lock);
    LOCK(&m->system->machines_lock);
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    LOCK(&g_bus->futexes.lock);
#endif
#ifdef HAVE_JIT
    LOCK(&m->system->jit.lock);
#endif
    // leaf locks
#ifdef HAVE_JIT
    LockJitGlobals();
#endif
    LockHostPages();
    LockRdrand();
    LockPte32();
  }
  pid = fork();
#ifdef __HAIKU__
  // haiku wipes tls after fork() in child
  // https://dev.haiku-os.org/ticket/17896
  if (!pid)
    g_machine = m;
#endif
  if (m->threaded) {
    UnlockPte32();
    UnlockRdrand();
    UnlockHostPages();
#ifdef HAVE_JIT
    UnlockJitGlobals();
    UNLOCK(&m->system->jit.lock);
#endif
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    UNLOCK(&g_bus->futexes.lock);
#endif
    UNLOCK(&m->system->machines_lock);
    UNLOCK(&m->system->fds.lock);
    UNLOCK(&m->system->pagelocks_lock);
    UNLOCK(&m->system->mmap_lock);
    UNLOCK(&m->system->sig_lock);
    UNLOCK(&m->system->exec_lock);
  }
  if (!pid) {
    newpid = getpid();
    if (stack) {
      Put64(m->sp, stack);
    }
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    InitBus();
#endif
    THR_LOGF("pid=%d tid=%d SysFork -> pid=%d tid=%d",  //
             m->system->pid, m->tid, newpid, newpid);
    m->tid = m->system->pid = newpid;
    m->system->isfork = true;
    {
      long init_rss = atomic_load_explicit(&m->system->rss, memory_order_relaxed);
      atomic_store_explicit(&g_orbi_rss_hwm_pages, init_rss, memory_order_relaxed);
      if (g_bus && newpid > 0) {
        struct ChildRssSlot *slot = &g_bus->child_rss[newpid & (kChildRssSlots - 1)];
        atomic_store_explicit(&slot->pid, newpid, memory_order_relaxed);
        atomic_store_explicit(&slot->hwm_pages, init_rss, memory_order_release);
      }
    }
    RemoveOtherThreads(m->system);
#ifndef DISABLE_VFS
    ProcfsRefreshSelfInProcTable();
#endif
#ifdef HAVE_JIT
    FixJitWriteProtection();
#endif
#ifdef __CYGWIN__
    // Cygwin doesn't seem to properly set the PROT_EXEC
    // protection for JIT blocks after forking.
    FixJitProtection(&m->system->jit);
#endif
    if ((flags & (CLONE_CHILD_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX)) &&
        !(ctid & (sizeof(i32) - 1)) &&
        (ctid_ptr = (_Atomic(i32) *)LookupAddress(m, ctid))) {
      if (flags & CLONE_CHILD_SETTID_LINUX) {
        atomic_store_explicit(ctid_ptr, Little32(newpid), memory_order_release);
      }
      if (flags & CLONE_CHILD_CLEARTID_LINUX) {
        m->ctid = ctid;
      }
    }
  }
  return pid;
}

static void *OnSpawn(void *arg);

#define ORBI_IOC_FORKIVERSE_U64             0x4F5201ULL
#define ORBI_IOC_FORKIVERSE_EX_U64          0x4F5202ULL
#define ORBI_IOC_FORKIVERSE_CALLER_ONLY_U64 0x4F5203ULL

struct OrbiFvReqAmd64 {
  u32 num_branches;
  i32 winning_branch;
  u64 out_branch_id;
  u64 out_elapsed_ns;
};

static int OrbiForkBranchUniverse(struct Machine *m, int num_extra) {
  int pid;
  if (IsMakingPath(m)) AbandonPath(m);
  if (m->threaded) {
    LOCK(&m->system->exec_lock);
    LOCK(&m->system->sig_lock);
    LOCK(&m->system->mmap_lock);
    LOCK(&m->system->pagelocks_lock);
    LOCK(&m->system->fds.lock);
    LOCK(&m->system->machines_lock);
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    LOCK(&g_bus->futexes.lock);
#endif
#ifdef HAVE_JIT
    LOCK(&m->system->jit.lock);
    LockJitGlobals();
#endif
    LockHostPages();
    LockRdrand();
    LockPte32();
  }
  pid = fork();
  if (m->threaded) {
    UnlockPte32();
    UnlockRdrand();
    UnlockHostPages();
#ifdef HAVE_JIT
    UnlockJitGlobals();
    UNLOCK(&m->system->jit.lock);
#endif
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    UNLOCK(&g_bus->futexes.lock);
#endif
    UNLOCK(&m->system->machines_lock);
    UNLOCK(&m->system->fds.lock);
    UNLOCK(&m->system->pagelocks_lock);
    UNLOCK(&m->system->mmap_lock);
    UNLOCK(&m->system->sig_lock);
    UNLOCK(&m->system->exec_lock);
  }
  if (pid == 0) {
    int newpid = getpid();
    atomic_store_explicit(&g_orbi_fv_quiesce, 0, memory_order_relaxed);
#ifndef HAVE_PTHREAD_PROCESS_SHARED
    InitBus();
#endif
    m->system->pid = newpid;
    if (!num_extra) m->tid = newpid;
    m->system->isfork = true;
    {
      long init_rss = atomic_load_explicit(&m->system->rss, memory_order_relaxed);
      atomic_store_explicit(&g_orbi_rss_hwm_pages, init_rss, memory_order_relaxed);
      if (g_bus && newpid > 0) {
        struct ChildRssSlot *slot = &g_bus->child_rss[newpid & (kChildRssSlots - 1)];
        atomic_store_explicit(&slot->pid, newpid, memory_order_relaxed);
        atomic_store_explicit(&slot->termsig, 0, memory_order_relaxed);
        atomic_store_explicit(&slot->hwm_pages, init_rss, memory_order_release);
      }
    }
#ifdef HAVE_JIT
    FixJitWriteProtection();
#endif
#ifdef HAVE_THREADS
    if (num_extra > 0) {
      struct Dll *e;
      atomic_store_explicit(&g_orbi_fv_release_siblings, 0, memory_order_relaxed);
      m->orbi_lazy_fv_wait = false;
      LOCK(&m->system->machines_lock);
      for (e = dll_first(m->system->machines); e; e = dll_next(m->system->machines, e)) {
        struct Machine *om = MACHINE_CONTAINER(e);
        if (om == m) continue;
        if (om->is_vm_tracer) continue;
        if (om->insyscall && !om->orbi_syscall_done) {
          Put64(om->ax, 0);
        }
        om->insyscall = false;
        om->orbi_syscall_done = false;
        om->orbi_lazy_fv_wait = true;
        om->sysdepth = 0;
        om->sigdepth = 0;
        om->canhalt = false;
        om->nofault = false;
        om->reserving = false;
        om->pagelocks.i = 0;
        om->freelist.n = 0;
        if (IsMakingPath(om)) AbandonPath(om);
        atomic_store_explicit(&om->orbi_fv_paused, false, memory_order_relaxed);
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&om->thread, &attr, OnSpawn, om) == 0) {
          om->hasthread = true;
        }
        pthread_attr_destroy(&attr);
      }
      UNLOCK(&m->system->machines_lock);
    }
#endif
    atomic_store_explicit(&m->invalidated, true, memory_order_relaxed);
  }
  return pid;
}

int OrbiForkiverseAmd64(struct Machine *m, u64 request, i64 addr) {
  if (request != ORBI_IOC_FORKIVERSE_U64 &&
      request != ORBI_IOC_FORKIVERSE_EX_U64 &&
      request != ORBI_IOC_FORKIVERSE_CALLER_ONLY_U64) {
    return einval();
  }
  bool caller_only = (request == ORBI_IOC_FORKIVERSE_CALLER_ONLY_U64);
  struct OrbiFvReqAmd64 freq;
  if (CopyFromUserRead(m, &freq, addr, sizeof(freq)) == -1) return -1;
  u32 nb = freq.num_branches;
  if (nb == 0 || nb > 128) return einval();

  u64 t_start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  int num_extra = 0;
#ifdef HAVE_THREADS
  if (m->threaded) {
    atomic_store_explicit(&g_orbi_fv_quiesce, 1, memory_order_release);
    LOCK(&m->system->machines_lock);
    for (struct Dll *e = dll_first(m->system->machines); e;
         e = dll_next(m->system->machines, e)) {
      struct Machine *om = MACHINE_CONTAINER(e);
      if (om != m && !om->is_vm_tracer) {
        if (!caller_only) num_extra++;
        atomic_store_explicit(&om->attention, true, memory_order_release);
      }
    }
    UNLOCK(&m->system->machines_lock);
    for (int w = 0; w < 500 && num_extra > 0; ++w) {
      bool all_quiet = true;
      LOCK(&m->system->machines_lock);
      for (struct Dll *e = dll_first(m->system->machines); e;
           e = dll_next(m->system->machines, e)) {
        struct Machine *om = MACHINE_CONTAINER(e);
        if (om != m && !om->insyscall &&
            !atomic_load_explicit(&om->orbi_fv_paused, memory_order_acquire)) {
          all_quiet = false;
          break;
        }
      }
      UNLOCK(&m->system->machines_lock);
      if (all_quiet) break;
      usleep(10);
    }
  }
#endif

  bool has_threaded_stream = false;
  if (num_extra > 0) {
    int stream_cnt = 0;
    LOCK(&m->system->fds.lock);
    for (struct Dll *fe = dll_first(m->system->fds.list); fe;
         fe = dll_next(m->system->fds.list, fe)) {
      if (FD_CONTAINER(fe)->socktype == SOCK_STREAM) stream_cnt++;
    }
    UNLOCK(&m->system->fds.lock);
    /* If >=2 stream sockets exist alongside background threads (e.g. connected loopback RPC channel),
       serialize branches so shared host kernel TCP sockets are not concurrently read by sibling branches */
    if (stream_cnt >= 2) has_threaded_stream = true;
  }
  const u32 kMaxInflight = has_threaded_stream ? 1U : 64U;
  pid_t pids[128] = {0};
  i32 exit_codes[128];
  for (int i = 0; i < 128; ++i) exit_codes[i] = -1;
  u32 next_b = 0, inflight = 0;
  int winner = -1;

  while (next_b < nb || inflight > 0) {
    while (next_b < nb && inflight < kMaxInflight) {
      int pid = OrbiForkBranchUniverse(m, num_extra);
      if (pid == 0) {
        /* Inside hardware-CoW x86-64 speculative branch universe! */
        freq.out_branch_id = (u64)next_b;
        freq.winning_branch = -1;
        CopyToUserWrite(m, addr, &freq, sizeof(freq));
        return 0;
      }
      if (pid > 0) {
        pids[next_b] = pid;
        inflight++;
      }
      next_b++;
    }
    if (inflight > 0) {
      int st = 0;
      pid_t done = waitpid(-1, &st, 0);
      if (done > 0) {
        for (u32 k = 0; k < next_b; ++k) {
          if (pids[k] == done) {
            pids[k] = 0;
            inflight--;
            int tsig = 0;
            if (g_bus && done > 0) {
              struct ChildRssSlot *cslot = &g_bus->child_rss[done & (kChildRssSlots - 1)];
              if (atomic_load_explicit(&cslot->pid, memory_order_acquire) == done) {
                tsig = (int)atomic_exchange_explicit(&cslot->termsig, 0, memory_order_relaxed);
              }
            }
            if (tsig > 0) {
              exit_codes[k] = 128 + tsig;
            } else if (WIFEXITED(st)) {
              exit_codes[k] = WEXITSTATUS(st);
              if (exit_codes[k] == 0 && (winner < 0 || (int)k < winner)) winner = (int)k;
            } else if (WIFSIGNALED(st)) {
              exit_codes[k] = 128 + WTERMSIG(st);
            }
            break;
          }
        }
      } else if (errno != EINTR) {
        break;
      }
    }
  }

  if (num_extra > 0) {
    atomic_store_explicit(&g_orbi_fv_quiesce, 0, memory_order_release);
    usleep(300);
  }
  freq.winning_branch = winner;
  freq.out_branch_id = UINT64_MAX;
  freq.out_elapsed_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t_start;
  if (CopyToUserWrite(m, addr, &freq, sizeof(freq)) == -1) return -1;
  if (request == ORBI_IOC_FORKIVERSE_EX_U64) {
    if (CopyToUserWrite(m, addr + (i64)sizeof(freq), exit_codes, sizeof(exit_codes)) == -1) return -1;
  }
  return 0;
}

#include "../../../src/orbi_metal_bridge.h"
__attribute__((weak)) int OrbiMetalGetInfo(struct OrbiMetalInfo *out_info);
__attribute__((weak)) int OrbiMetalExecuteSlab(
    void *slab_base, size_t slab_size, size_t off_a, size_t len_a, size_t off_b,
    size_t len_b, size_t off_c, size_t len_c, uint32_t op, uint32_t M,
    uint32_t N, uint32_t K, float alpha, const char *msl_src,
    const char *entry_name, uint64_t *out_gpu_ns, uint32_t *out_zero_copy);

int OrbiMetalIoctlAmd64(struct Machine *m, u64 request, i64 addr) {
  if (!g_orbi_gpu_enabled || !OrbiMetalGetInfo || !OrbiMetalExecuteSlab) return eacces();
  if (request == ORBI_METAL_IOC_INFO) {
    struct OrbiMetalInfo info;
    if (OrbiMetalGetInfo(&info) != 0) { errno = EIO; return -1; }
    return CopyToUserWrite(m, addr, &info, sizeof(info));
  }
  if (request == ORBI_METAL_IOC_DISPATCH) {
    struct OrbiMetalDispatchReq req;
    if (CopyFromUserRead(m, &req, addr, sizeof(req)) == -1) return -1;
    size_t len_a = 0, len_b = 0, len_c = 0;
    if (req.op == ORBI_METAL_OP_SGEMM_FP32 || req.op == ORBI_METAL_OP_TRISILICON_GEMM) {
      len_a = (size_t)req.M * req.K * sizeof(float);
      len_b = (size_t)req.K * req.N * sizeof(float);
      len_c = (size_t)req.M * req.N * sizeof(float);
    } else {
      len_a = (size_t)req.M * sizeof(float);
      len_b = (size_t)req.M * sizeof(float);
      len_c = (size_t)req.M * sizeof(float);
    }
    size_t off_a = 0;
    size_t off_b = (off_a + len_a + 16383ULL) & ~16383ULL;
    size_t off_c = (off_b + len_b + 16383ULL) & ~16383ULL;
    size_t slab_sz = (off_c + len_c + 16383ULL) & ~16383ULL;
    if (slab_sz == 0) return einval();
    uint8_t *slab = (uint8_t *)mmap(NULL, slab_sz, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANON, -1, 0);
    if (slab == MAP_FAILED) return enomem();
    if (len_a && req.va_a && CopyFromUserRead(m, slab + off_a, (i64)req.va_a, len_a) == -1) {
      munmap(slab, slab_sz);
      return -1;
    }
    if (len_b && req.va_b && CopyFromUserRead(m, slab + off_b, (i64)req.va_b, len_b) == -1) {
      munmap(slab, slab_sz);
      return -1;
    }
    char msl_buf[8192] = {0}, entry_buf[128] = {0};
    if (req.op == ORBI_METAL_OP_CUSTOM_MSL && req.va_msl_src && req.va_entry_name) {
      const char *ms = LoadStr(m, (i64)req.va_msl_src);
      const char *es = LoadStr(m, (i64)req.va_entry_name);
      if (ms) snprintf(msl_buf, sizeof(msl_buf), "%s", ms);
      if (es) snprintf(entry_buf, sizeof(entry_buf), "%s", es);
    }
    req.out_status = OrbiMetalExecuteSlab(
        slab, slab_sz, off_a, len_a, off_b, len_b, off_c, len_c,
        req.op, req.M, req.N, req.K, req.alpha,
        msl_buf[0] ? msl_buf : NULL, entry_buf[0] ? entry_buf : NULL,
        &req.out_gpu_ns, &req.out_zero_copy);
    int rc = 0;
    if (req.out_status == 0 && len_c && req.va_c) {
      rc = CopyToUserWrite(m, (i64)req.va_c, slab + off_c, len_c);
    }
    munmap(slab, slab_sz);
    if (rc == -1) return -1;
    if (CopyToUserWrite(m, addr, &req, sizeof(req)) == -1) return -1;
    if (req.out_status != 0) { errno = EIO; return -1; }
    return 0;
  }
  return einval();
}

static int SysFork(struct Machine *m) {
  return Fork(m, 0, 0, 0);
}

static int SysVfork(struct Machine *m) {
  // TODO: Parent should be stopped while child is running.
  return SysFork(m);
}

static void *OnSpawn(void *arg) {
  int rc;
  struct Machine *m = (struct Machine *)arg;
  if (m->orbi_lazy_fv_wait) {
    while (!atomic_load_explicit(&g_orbi_fv_release_siblings, memory_order_acquire)) {
      usleep(250);
    }
  }
  THR_LOGF("pid=%d tid=%d OnSpawn", m->system->pid, m->tid);
  SetMxcsr(m, m->mxcsr);  // host rounding mode is per-thread
#ifdef HAVE_JIT
  FixJitWriteProtection();
#endif
  if (!(rc = sigsetjmp(m->onhalt, 1))) {
    m->canhalt = true;
    unassert(!pthread_sigmask(SIG_SETMASK, &m->spawn_sigmask, 0));
  } else if (rc == kMachineFatalSystemSignal) {
    HandleFatalSystemSignal(m, &g_siginfo);
  }
  Blink(m);
}

#ifdef HAVE_THREADS
static int SysSpawn(struct Machine *m, u64 flags, u64 stack, u64 ptid, u64 ctid,
                    u64 tls, u64 func) {
  int tid;
  int err;
  int ignored;
  unsigned supported;
  unsigned mandatory;
  sigset_t ss, oldss;
  pthread_attr_t attr;
  _Atomic(int) *ptid_ptr;
  _Atomic(int) *ctid_ptr;
  struct Machine *m2 = 0;
  THR_LOGF("pid=%d tid=%d SysSpawn", m->system->pid, m->tid);
  if ((flags & 255) != 0 && (flags & 255) != SIGCHLD_LINUX) {
    LOGF("unsupported clone() signal: %" PRId64, flags & 255);
    return einval();
  }
  flags &= ~255;
  bool is_tracer_task = ((flags & CLONE_VM_LINUX) &&
                         !(flags & CLONE_THREAD_LINUX) &&
                         !(flags & CLONE_VFORK_LINUX));
  supported = CLONE_THREAD_LINUX | CLONE_VM_LINUX | CLONE_FS_LINUX |
              CLONE_FILES_LINUX | CLONE_SIGHAND_LINUX | CLONE_SETTLS_LINUX |
              CLONE_PARENT_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX |
              CLONE_CHILD_SETTID_LINUX | CLONE_SYSVSEM_LINUX |
              0x00800000U /* CLONE_UNTRACED */;
  mandatory = is_tracer_task
                  ? (CLONE_VM_LINUX)
                  : (CLONE_THREAD_LINUX | CLONE_VM_LINUX | CLONE_FS_LINUX |
                     CLONE_FILES_LINUX | CLONE_SIGHAND_LINUX);
  ignored = CLONE_DETACHED_LINUX | CLONE_IO_LINUX;
  flags &= ~ignored;
  if (flags & ~supported) {
    LOGF("unsupported clone() flags: %#" PRIx64, flags & ~supported);
    return einval();
  }
  if ((flags & mandatory) != mandatory) {
    LOGF("missing mandatory clone() thread flags: %#" PRIx64
         " out of %#" PRIx64,
         (flags & mandatory) ^ mandatory, flags);
    return einval();
  }
  if (((flags & CLONE_PARENT_SETTID_LINUX) &&
       ((ptid & (sizeof(int) - 1)) ||
        !IsValidMemory(m, ptid, 4, PROT_READ | PROT_WRITE) ||
        !(ptid_ptr = (_Atomic(int) *)LookupAddress(m, ptid)))) ||
      ((flags & CLONE_CHILD_SETTID_LINUX) &&
       ((ctid & (sizeof(int) - 1)) ||
        !IsValidMemory(m, ctid, 4, PROT_READ | PROT_WRITE) ||
        !(ctid_ptr = (_Atomic(int) *)LookupAddress(m, ctid))))) {
    LOGF("bad clone() ptid / ctid pointers: %#" PRIx64, flags);
    return efault();
  }
  m->threaded = true;
  m->system->jit.threaded = true;
  if (!(m2 = NewMachine(m->system, m))) {
    return eagain();
  }
  m2->is_vm_tracer = is_tracer_task;
  sigfillset(&ss);
  unassert(!pthread_sigmask(SIG_SETMASK, &ss, &oldss));
  tid = m2->tid;
  if (is_tracer_task) {
    atomic_store_explicit(&g_orbi_vm_tracer_done, 0U, memory_order_relaxed);
    g_orbi_vm_tracer_status = 0;
    atomic_store_explicit(&g_orbi_vm_tracer_tid, tid, memory_order_release);
  }
  if (flags & CLONE_SETTLS_LINUX) {
    m2->fs.base = tls;
  }
  if (flags & CLONE_CHILD_CLEARTID_LINUX) {
    m2->ctid = ctid;
  }
  if (flags & CLONE_CHILD_SETTID_LINUX) {
    atomic_store_explicit(ctid_ptr, Little32(tid), memory_order_release);
  }
  Put64(m2->ax, 0);
  Put64(m2->sp, stack);
  m2->spawn_sigmask = oldss;
  unassert(!pthread_attr_init(&attr));
  unassert(!pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED));
  // m2 is already in the machines list, where other threads may look up
  // its pthread_t to signal it. so we hold the lock while it's created.
  LOCK(&m->system->machines_lock);
  err = pthread_create(&m2->thread, &attr, OnSpawn, m2);
  m2->hasthread = !err;
  UNLOCK(&m->system->machines_lock);
  unassert(!pthread_attr_destroy(&attr));
  if (err) {
    FreeMachine(m2);
    unassert(!pthread_sigmask(SIG_SETMASK, &oldss, 0));
    return eagain();
  }
  if (flags & CLONE_PARENT_SETTID_LINUX) {
    atomic_store_explicit(ptid_ptr, Little32(tid), memory_order_release);
  }
  unassert(!pthread_sigmask(SIG_SETMASK, &oldss, 0));
  if (__builtin_expect(g_orbi_rr_enabled, 0)) {
    OrbiRrWaitTidStarted(m2->orbi_tid_seq);
  }
  return tid;
}
#endif

static bool IsForkOrVfork(u64 flags) {
  u64 supported = CLONE_CHILD_SETTID_LINUX | CLONE_CHILD_CLEARTID_LINUX;
  return (flags & ~supported) == SIGCHLD_LINUX ||
         (flags & ~supported) ==
             (CLONE_VM_LINUX | CLONE_VFORK_LINUX | SIGCHLD_LINUX);
}

static int SysClone(struct Machine *m, u64 flags, u64 stack, u64 ptid, u64 ctid,
                    u64 tls, u64 func) {
  if (IsForkOrVfork(flags)) {
#ifdef HAVE_FORK
    return Fork(m, flags, stack, ctid);
#else
    LOGF("forking support disabled");
    return enosys();
#endif
  }
#ifdef HAVE_THREADS
  return SysSpawn(m, flags, stack, ptid, ctid, tls, func);
#else
  LOGF("threading support disabled");
  return enosys();
#endif
}

static bool GrowFutexPoolLocked(void) {
  const int kBatch = 256;
  int shared_flag = 0;
#ifdef HAVE_PTHREAD_PROCESS_SHARED
  shared_flag = MAP_SHARED;
#else
  shared_flag = MAP_PRIVATE;
#endif
  struct Futex *batch = (struct Futex *)AllocateBig(
      kBatch * sizeof(struct Futex), PROT_READ | PROT_WRITE,
      shared_flag | MAP_ANONYMOUS_, -1, 0);
  if (!batch) return false;
  pthread_condattr_t_ cattr;
  pthread_mutexattr_t_ mattr;
  unassert(!pthread_condattr_init(&cattr));
  unassert(!pthread_mutexattr_init(&mattr));
#ifdef HAVE_PTHREAD_PROCESS_SHARED
  unassert(!pthread_condattr_setpshared(&cattr, PTHREAD_PROCESS_SHARED));
  unassert(!pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED));
#endif
  for (int i = 0; i < kBatch; ++i) {
    dll_init(&batch[i].elem);
    unassert(!pthread_cond_init(&batch[i].cond, &cattr));
    unassert(!pthread_mutex_init(&batch[i].lock, &mattr));
    dll_make_first(&g_bus->futexes.free, &batch[i].elem);
  }
  unassert(!pthread_condattr_destroy(&cattr));
  unassert(!pthread_mutexattr_destroy(&mattr));
  return true;
}

static struct Futex *NewFutex(i64 addr, int owner_pid) {
  struct Dll *e;
  struct Futex *f;
  if (!(e = dll_first(g_bus->futexes.free))) {
    if (!GrowFutexPoolLocked() || !(e = dll_first(g_bus->futexes.free))) {
      enomem();
      return 0;
    }
  }
  dll_remove(&g_bus->futexes.free, e);
  f = FUTEX_CONTAINER(e);
  f->waiters = 1;
  f->addr = addr;
  f->owner_pid = owner_pid;
  return f;
}

static void FreeFutex(struct Futex *f) {
  f->owner_pid = 0;
  f->addr = 0;
  dll_make_first(&g_bus->futexes.free, &f->elem);
}

static int LoadTimespec(struct Machine *m, i64 addr, struct timespec *ts,
                        u64 mask, u64 need) {
  const struct timespec_linux *gt;
  if ((gt = (const struct timespec_linux *)Schlep(m, addr, sizeof(*gt), mask,
                                                  need))) {
    ts->tv_sec = Read64(gt->sec);
    ts->tv_nsec = Read64(gt->nsec);
    if (0 <= ts->tv_sec && (0 <= ts->tv_nsec && ts->tv_nsec < 1000000000)) {
      return 0;
    } else {
      return einval();
    }
  } else {
    return -1;
  }
}

static int LoadTimespecR(struct Machine *m, i64 addr, struct timespec *ts) {
  return LoadTimespec(m, addr, ts, PAGE_U, PAGE_U);
}

static int LoadTimespecRW(struct Machine *m, i64 addr, struct timespec *ts) {
  return LoadTimespec(m, addr, ts, PAGE_U | PAGE_RW, PAGE_U | PAGE_RW);
}

static int SysFutexWait(struct Machine *m,  //
                        i64 uaddr,          //
                        i32 op,             //
                        u32 expect,         //
                        i64 timeout_addr,   //
                        int owner_pid) {
  int rc = 0;
  u8 *mem;
  struct Futex *f;
  bool has_timeout = (timeout_addr != 0);
  bool check_intr = false;
  const struct timespec_linux *gtimeout;
  struct timespec now, timeout, deadline;
  int64_t warp_target_virt = 0;
  if (__builtin_expect(g_orbi_weak_memory, 0)) OrbiWeakFlushIfPending();
  now = GetTime();
  if (has_timeout) {
    if (!(gtimeout = (const struct timespec_linux *)SchlepR(
              m, timeout_addr, sizeof(*gtimeout)))) {
      return -1;
    }
    timeout.tv_sec = Read64(gtimeout->sec);
    timeout.tv_nsec = Read64(gtimeout->nsec);
    if (!(0 <= timeout.tv_nsec && timeout.tv_nsec < 1000000000)) {
      return einval();
    }
    int64_t rel_ns = 0;
    if ((op & 0x7f) == FUTEX_WAIT_BITSET_LINUX) {
      if (op & FUTEX_CLOCK_REALTIME_LINUX) {
        struct timespec rt_now;
        OrbiRrPeekClockGettime(ORBI_CLK_REALTIME, CLOCK_REALTIME, &rt_now);
        if (CompareTime(timeout, rt_now) > 0) {
          struct timespec rel = SubtractTime(timeout, rt_now);
          rel_ns = (int64_t)rel.tv_sec * 1000000000LL + rel.tv_nsec;
          deadline = AddTime(now, rel);
        } else {
          deadline = now;
        }
      } else {
        clockid_t gclk;
        struct timespec mono_now;
        XlatClock(CLOCK_MONOTONIC_LINUX, &gclk);
        OrbiRrPeekClockGettime(ORBI_CLK_MONOTONIC, gclk, &mono_now);
        if (CompareTime(timeout, mono_now) > 0) {
          struct timespec rel = SubtractTime(timeout, mono_now);
          rel_ns = (int64_t)rel.tv_sec * 1000000000LL + rel.tv_nsec;
          deadline = AddTime(now, rel);
        } else {
          deadline = now;
        }
      }
    } else {
      rel_ns = (int64_t)timeout.tv_sec * 1000000000LL + timeout.tv_nsec;
      deadline = AddTime(now, timeout);
    }
    if (__builtin_expect(g_orbi_warp_enabled, 0) && rel_ns > 0) {
      warp_target_virt = OrbiRrNowVirtMonoNs() + rel_ns;
    }
  } else {
    deadline = GetMaxTime();
  }
  if (!(mem = LookupAddress(m, uaddr)))
    return -1;
  LOCK(&g_bus->futexes.lock);
  if (Load32(mem) != expect) {
    UNLOCK(&g_bus->futexes.lock);
    return eagain();
  }
  if ((f = FindFutex(uaddr, owner_pid))) {
    LOCK(&f->lock);
    ++f->waiters;
    UNLOCK(&f->lock);
  } else {
    if ((f = NewFutex(uaddr, owner_pid))) {
      dll_make_first(&g_bus->futexes.active, &f->elem);
    } else {
      UNLOCK(&g_bus->futexes.lock);
      return -1;
    }
  }
  atomic_store_explicit(&m->waiting_futex, f, memory_order_release);
  UNLOCK(&g_bus->futexes.lock);

  bool track_blk = __builtin_expect(g_orbi_warp_enabled || g_orbi_sched_rr_enabled, 0);
  if (track_blk) {
    OrbiRrEnterBlocking(warp_target_virt);
  }
  for (;;) {
    if (atomic_load_explicit(&m->killed, memory_order_acquire)) {
      rc = EAGAIN;
      break;
    }
    if (m->signals & ~m->sigmask) {
      check_intr = true;
      rc = EINTR;
      break;
    }
    if (!(mem = LookupAddress(m, uaddr))) {
      rc = errno;
      break;
    }
    LOCK(&f->lock);
    if (Load32(mem) != expect) {
      UNLOCK(&f->lock);
      rc = 0;
      break;
    }
    if (atomic_load_explicit(&m->killed, memory_order_acquire) ||
        (m->signals & ~m->sigmask)) {
      UNLOCK(&f->lock);
      continue;
    }
    if (!has_timeout) {
      rc = pthread_cond_wait(&f->cond, &f->lock);
      UNLOCK(&f->lock);
    } else if (__builtin_expect(g_orbi_warp_enabled, 0) && warp_target_virt > 0) {
      int64_t rem_v = warp_target_virt - OrbiRrNowVirtMonoNs();
      if (rem_v <= 0) {
        UNLOCK(&f->lock);
        rc = ETIMEDOUT;
        break;
      }
      int64_t sl_ns = rem_v < 1500000LL ? rem_v : 1500000LL;
      struct timespec sl_dl = AddTime(GetTime(), FromNanoseconds(sl_ns));
      rc = pthread_cond_timedwait(&f->cond, &f->lock, &sl_dl);
      UNLOCK(&f->lock);
      if (rc == ETIMEDOUT) {
        if (OrbiRrIdleTick(warp_target_virt)) {
          break;
        }
        continue;
      }
    } else {
      rc = pthread_cond_timedwait(&f->cond, &f->lock, &deadline);
      UNLOCK(&f->lock);
    }
    if (rc == ETIMEDOUT) {
      break;
    }
    /* Spurious or signal/wake wakeup: re-check condition/signals */
    if (rc == 0) {
      if (!(mem = LookupAddress(m, uaddr)) || Load32(mem) != expect) {
        rc = mem ? 0 : errno;
        break;
      }
      /* Woken directly by SysFutexWake even if guest word wasn't mutated yet */
      break;
    }
  }
  if (track_blk) {
    OrbiRrLeaveBlocking();
  }
  if (__builtin_expect(g_orbi_weak_memory, 0)) OrbiWeakFlushIfPending();

  /* Release futex BEFORE running any guest signal handler that might pthread_exit/longjmp! */
  ReleaseMachineFutex(m);

  if (check_intr && CheckInterrupt(m, true)) {
    return -1;
  }
  if (rc) {
    errno = rc;
    return -1;
  }
  return 0;
}

static int SysFutexRequeue(struct Machine *m, i64 uaddr, u32 nr_wake,
                           u32 nr_requeue, i64 uaddr2, bool check_val3,
                           u32 val3, int owner_pid) {
  u8 *mem;
  int rc = 0;
  struct Futex *f;
  (void)uaddr2;
  if (!(mem = LookupAddress(m, uaddr))) return -1;
  LOCK(&g_bus->futexes.lock);
  if (check_val3 && Load32(mem) != val3) {
    UNLOCK(&g_bus->futexes.lock);
    return eagain();
  }
  if ((f = FindFutex(uaddr, owner_pid))) {
    LOCK(&f->lock);
  }
  UNLOCK(&g_bus->futexes.lock);
  if (f && f->waiters) {
    u64 limit = (u64)nr_wake + (u64)nr_requeue;
    rc = (int)((u64)f->waiters < limit ? (u64)f->waiters : limit);
    if (limit <= 1) {
      unassert(!pthread_cond_signal(&f->cond));
    } else {
      unassert(!pthread_cond_broadcast(&f->cond));
    }
    UNLOCK(&f->lock);
  } else if (f) {
    UNLOCK(&f->lock);
  }
  return rc;
}

static int SysFutexWakeOp(struct Machine *m, i64 uaddr, u32 val, u32 val2,
                          i64 uaddr2, u32 val3, int owner_pid) {
  if (uaddr2 & 3) return efault();
  _Atomic(u32) *mem2 = (_Atomic(u32) *)Schlep(m, uaddr2, 4, PAGE_U | PAGE_RW, PAGE_U | PAGE_RW);
  if (!mem2) return -1;

  int enc_op = (val3 >> 28) & 0xf;
  int cmp = (val3 >> 24) & 0xf;
  int oparg = (val3 >> 12) & 0xfff;
  int cmparg = val3 & 0xfff;
  if (enc_op & 8) {
    oparg = 1 << (oparg & 31);
    enc_op &= 7;
  } else if (oparg & 0x800) {
    oparg |= ~0xfff;
  }
  if (cmparg & 0x800) cmparg |= ~0xfff;

  u32 oldval = atomic_load_explicit(mem2, memory_order_acquire);
  u32 newval;
  do {
    switch (enc_op) {
      case 0: newval = (u32)oparg; break;
      case 1: newval = oldval + (u32)oparg; break;
      case 2: newval = oldval | (u32)oparg; break;
      case 3: newval = oldval & ~(u32)oparg; break;
      case 4: newval = oldval ^ (u32)oparg; break;
      default: return enosys();
    }
  } while (!atomic_compare_exchange_weak_explicit(
      mem2, &oldval, newval, memory_order_acq_rel, memory_order_acquire));

  int woken = SysFutexWakePid(m, uaddr, val, owner_pid);
  if (woken == -1) return -1;

  bool cond = false;
  int s_old = (int)oldval;
  switch (cmp) {
    case 0: cond = (s_old == cmparg); break;
    case 1: cond = (s_old != cmparg); break;
    case 2: cond = (s_old < cmparg); break;
    case 3: cond = (s_old <= cmparg); break;
    case 4: cond = (s_old > cmparg); break;
    case 5: cond = (s_old >= cmparg); break;
    default: return einval();
  }
  if (cond) {
    int w2 = SysFutexWakePid(m, uaddr2, val2, owner_pid);
    if (w2 > 0) woken += w2;
  }
  return woken;
}

static int SysFutex(struct Machine *m,  //
                    i64 uaddr,          //
                    i32 op,             //
                    u32 val,            //
                    i64 timeout_addr,   //
                    i64 uaddr2,         //
                    u32 val3) {
  if (uaddr & 3)
    return efault();
  if (__builtin_expect(g_orbi_weak_memory, 0)) OrbiWeakFlushIfPending();
  if (__builtin_expect(g_orbi_rr_enabled, 0)) OrbiRrMarkFutexAddr((uintptr_t)uaddr);
  int owner_pid = (op & FUTEX_PRIVATE_FLAG_LINUX) ? m->system->pid : 0;
  op &= ~FUTEX_PRIVATE_FLAG_LINUX;
  switch (op) {
    case FUTEX_WAIT_LINUX:
    case FUTEX_WAIT_LINUX | FUTEX_CLOCK_REALTIME_LINUX:
      return SysFutexWait(m, uaddr, op, val, timeout_addr, owner_pid);
    case FUTEX_WAKE_LINUX:
      return SysFutexWakePid(m, uaddr, val, owner_pid);
    case 3:  // FUTEX_REQUEUE_LINUX
      return SysFutexRequeue(m, uaddr, val, (u32)timeout_addr, uaddr2, false, 0, owner_pid);
    case 4:  // FUTEX_CMP_REQUEUE_LINUX
      return SysFutexRequeue(m, uaddr, val, (u32)timeout_addr, uaddr2, true, val3, owner_pid);
    case 5:  // FUTEX_WAKE_OP_LINUX
      return SysFutexWakeOp(m, uaddr, val, (u32)timeout_addr, uaddr2, val3, owner_pid);
    case FUTEX_WAIT_BITSET_LINUX:
    case FUTEX_WAIT_BITSET_LINUX | FUTEX_CLOCK_REALTIME_LINUX:
      if (val3 == 0)
        return einval();
      return SysFutexWait(m, uaddr, op, val, timeout_addr, owner_pid);
    case 10:  // FUTEX_WAKE_BITSET_LINUX
      if (val3 == 0)
        return einval();
      return SysFutexWakePid(m, uaddr, val, owner_pid);
    default:
    DefaultCase:
      LOGF("unsupported %s op %#x", "futex", op);
      return einval();
  }
}

static void UnlockRobustFutex(struct Machine *m, u64 futex_addr,
                              bool ispending) {
  int owner;
  u32 value, replace;
  _Atomic(u32) *futex;
  if (futex_addr & 3) {
    LOGF("robust futex isn't aligned");
    return;
  }
  if (!(futex = (_Atomic(u32) *)SchlepR(m, futex_addr, 4))) {
    LOGF("encountered efault in robust futex list");
    return;
  }
  for (value = atomic_load_explicit(futex, memory_order_acquire);;) {
    owner = value & FUTEX_TID_MASK_LINUX;
    if (ispending && !owner) {
      THR_LOGF("unlocking pending ownerless futex");
      SysFutexWake(m, futex_addr, 1);
      return;
    }
    if (owner && owner != m->tid) {
      THR_LOGF("robust futex 0x%08" PRIx32
               " was owned by %d but we're tid=%d pid=%d",
               value, owner, m->tid, m->system->pid);
      return;
    }
    replace = FUTEX_OWNER_DIED_LINUX | (value & FUTEX_WAITERS_LINUX);
    if (atomic_compare_exchange_weak_explicit(futex, &value, replace,
                                              memory_order_release,
                                              memory_order_acquire)) {
      THR_LOGF("successfully unlocked robust futex");
      if (value & FUTEX_WAITERS_LINUX) {
        THR_LOGF("waking robust futex waiters");
        SysFutexWake(m, futex_addr, 1);
      }
      return;
    } else {
      THR_LOGF("robust futex cas failed");
    }
  }
}

void UnlockRobustFutexes(struct Machine *m) {
  if (1)
    return;  // TODO: Figure out how these work.
  int limit = 1000;
  bool once = false;
  u64 list, item, pending;
  struct robust_list_linux *data;
  if (!(item = list = m->robust_list))
    return;
  m->robust_list = 0;
  pending = 0;
  do {
    if (!(data = (struct robust_list_linux *)SchlepR(m, item, sizeof(*data)))) {
      LOGF("encountered efault in robust futex list");
      break;
    }
    THR_LOGF("unlocking robust futex %#" PRIx64 " {.next=%#" PRIx64
             " .offset=%" PRId64 " .pending=%#" PRIx64 "}",
             item, Read64(data->next), Read64(data->offset),
             Read64(data->pending));
    if (!once) {
      pending = Read64(data->pending);
      once = true;
    }
    if (!--limit) {
      LOGF("encountered cycle or limit in robust futex list");
      break;
    }
    if (item != pending) {
      UnlockRobustFutex(m, item + Read64(data->offset), false);
    }
    item = Read64(data->next);
  } while (item != list);
  if (!pending)
    return;
  if (!(data =
            (struct robust_list_linux *)SchlepR(m, pending, sizeof(*data)))) {
    LOGF("encountered efault in robust futex list");
    return;
  }
  THR_LOGF("unlocking pending robust futex %#" PRIx64 " {.next=%#" PRIx64
           " .offset=%" PRId64 " .pending=%#" PRIx64 "}",
           item, Read64(data->next), Read64(data->offset),
           Read64(data->pending));
  UnlockRobustFutex(m, pending + Read64(data->offset), true);
}

static i32 ReturnRobustList(struct Machine *m, i64 head_ptr_addr,
                            i64 len_ptr_addr) {
  u8 buf[8];
  Write64(buf, m->robust_list);
  CopyToUserWrite(m, head_ptr_addr, buf, sizeof(buf));
  Write64(buf, sizeof(struct robust_list_linux));
  CopyToUserWrite(m, len_ptr_addr, buf, sizeof(buf));
  return 0;
}

static i32 SysGetRobustList(struct Machine *m, int pid, i64 head_ptr_addr,
                            i64 len_ptr_addr) {
  int rc;
  struct Dll *e;
  struct Machine *m2;
  if (!pid || pid == m->tid) {
    rc = ReturnRobustList(m, head_ptr_addr, len_ptr_addr);
  } else {
    rc = -1;
    errno = ESRCH;
    LOCK(&m->system->machines_lock);
    for (e = dll_first(m->system->machines); e;
         e = dll_next(m->system->machines, e)) {
      m2 = MACHINE_CONTAINER(e);
      if (m2->tid == pid) {
        rc = ReturnRobustList(m2, head_ptr_addr, len_ptr_addr);
        break;
      }
    }
    UNLOCK(&m->system->machines_lock);
  }
  return rc;
}

static i32 SysSetRobustList(struct Machine *m, i64 head_addr, u64 len) {
  if (len != sizeof(struct robust_list_linux))
    return einval();
  if (!IsValidMemory(m, head_addr, len, PROT_READ | PROT_WRITE))
    return -1;
  m->robust_list = head_addr;
  return 0;
}

static int ValidateAffinityPid(struct Machine *m, int pid) {
  if (pid < 0)
    return esrch();
  if (pid && pid != m->tid && pid != m->system->pid)
    return eperm();
  return 0;
}

static int SysSchedSetaffinity(struct Machine *m,  //
                               i32 pid,            //
                               u64 cpusetsize,     //
                               i64 maskaddr) {
  if (ValidateAffinityPid(m, pid) == -1)
    return -1;
#ifdef HAVE_SCHED_GETAFFINITY
  u8 *mask;
  size_t i, n;
  cpu_set_t sysmask;
  GetCpuCount();  // call for effect
  n = MIN(cpusetsize, CPU_SETSIZE / 8) * 8;
  if (!(mask = (u8 *)AddToFreeList(m, malloc(n / 8))))
    return -1;
  if (CopyFromUserRead(m, mask, maskaddr, n / 8) == -1)
    return -1;
  CPU_ZERO(&sysmask);
  for (i = 0; i < n; ++i) {
    if (mask[i / 8] & (1 << (i % 8))) {
      CPU_SET(i, &sysmask);
    }
  }
  return sched_setaffinity(pid, sizeof(sysmask), &sysmask);
#else
  return 0;  // do nothing
#endif
}

static int SysSchedGetaffinity(struct Machine *m,  //
                               i32 pid,            //
                               u64 cpusetsize,     //
                               i64 maskaddr) {
  if (ValidateAffinityPid(m, pid) == -1)
    return -1;
#ifdef HAVE_SCHED_GETAFFINITY
  int rc;
  u8 *mask;
  size_t i, n;
  cpu_set_t sysmask;
  n = MIN(cpusetsize, CPU_SETSIZE / 8) * 8;
  if (!(mask = (u8 *)AddToFreeList(m, malloc(n / 8))))
    return -1;
  rc = sched_getaffinity(pid, sizeof(sysmask), &sysmask);
  unassert(rc == 0 || rc == -1);
  if (!rc) {
    rc = n / 8;
    memset(mask, 0, n / 8);
    for (i = 0; i < n; ++i) {
      if (CPU_ISSET(i, &sysmask)) {
        mask[i / 8] |= 1 << (i % 8);
      }
    }
    if (CopyToUserWrite(m, maskaddr, mask, n / 8) == -1)
      rc = -1;
  }
  return rc;
#else
  u8 *mask;
  unsigned i, rc, count;
  count = GetCpuCount();
  rc = ROUNDUP(count, 64) / 8;
  if (cpusetsize < rc)
    return einval();
  if (!(mask = (u8 *)AddToFreeList(m, calloc(1, rc))))
    return -1;
  count = MIN(count, rc * 8);
  for (i = 0; i < count; ++i) {
    mask[i / 8] |= 1 << (i % 8);
  }
  if (CopyToUserWrite(m, maskaddr, mask, rc) == -1)
    rc = -1;
  return rc;
#endif
}

static int SysPrctlGetTsc(struct Machine *m, i64 arg2) {
  u8 word[4];
  Write32(word, m->traprdtsc ? PR_TSC_SIGSEGV_LINUX : PR_TSC_ENABLE_LINUX);
  return CopyToUserWrite(m, arg2, word, sizeof(word));
}

static int SysPrctlSetTsc(struct Machine *m, i64 arg2) {
  switch (arg2) {
    case PR_TSC_ENABLE_LINUX:
      m->traprdtsc = false;
      return 0;
    case PR_TSC_SIGSEGV_LINUX:
      m->traprdtsc = true;
      return 0;
    default:
      return einval();
  }
}

static int SysPrctl(struct Machine *m, int op, i64 arg2, i64 arg3, i64 arg4,
                    i64 arg5) {
  switch (op) {
    case 1 /* PR_SET_PDEATHSIG */:
    case 4 /* PR_SET_DUMPABLE */:
    case 15 /* PR_SET_NAME */:
    case 0x59616d61 /* PR_SET_PTRACER */:
    case 0x53564d41 /* PR_SET_VMA */:
      return 0;
    case 2 /* PR_GET_PDEATHSIG */: {
      i32 z = 0;
      if (arg2 && CopyToUserWrite(m, arg2, &z, 4) == -1) return -1;
      return 0;
    }
    case 3 /* PR_GET_DUMPABLE */:
      return 1;
    case 16 /* PR_GET_NAME */: {
      char nm[16] = "orbi-guest";
      if (arg2 && CopyToUserWrite(m, arg2, nm, 16) == -1) return -1;
      return 0;
    }
    case PR_GET_TSC_LINUX:
      return SysPrctlGetTsc(m, arg2);
    case PR_SET_TSC_LINUX:
      return SysPrctlSetTsc(m, arg2);
#ifdef PR_CAPBSET_DROP
    case PR_CAPBSET_DROP_LINUX:
      return prctl(PR_CAPBSET_DROP, arg2, arg3, arg4, arg5);
#else
    case PR_CAPBSET_DROP_LINUX:
      return einval();
#endif
#ifdef PR_SET_NO_NEW_PRIVS
    case PR_SET_NO_NEW_PRIVS_LINUX:
      return prctl(PR_SET_NO_NEW_PRIVS, arg2, arg3, arg4, arg5);
#else
    case PR_SET_NO_NEW_PRIVS_LINUX:
      return einval();
#endif
    case PR_GET_SECCOMP_LINUX:
    case PR_SET_SECCOMP_LINUX:
      // avoid noisy feature check warnings in cosmopolitan
      if (!m->system->iscosmo)
        goto DefaultCase;
      return einval();
    default:
    DefaultCase:
      LOGF("unsupported %s op %#x", "prctl", op);
      return einval();
  }
}

static int SysArchPrctl(struct Machine *m, int op, i64 addr) {
#ifndef DISABLE_NONPOSIX
  u8 buf[8];
#endif
  switch (op) {
    case ARCH_SET_FS_LINUX:
      m->fs.base = addr;
      return 0;
#ifndef DISABLE_NONPOSIX
    case ARCH_SET_GS_LINUX:
      m->gs.base = addr;
      return 0;
    case ARCH_GET_FS_LINUX:
      Write64(buf, m->fs.base);
      return CopyToUserWrite(m, addr, buf, 8);
    case ARCH_GET_GS_LINUX:
      Write64(buf, m->gs.base);
      return CopyToUserWrite(m, addr, buf, 8);
    case ARCH_GET_CPUID_LINUX:
      return !m->trapcpuid;
    case ARCH_SET_CPUID_LINUX:
      m->trapcpuid = !addr;
      return 0;
#endif
    default:
      LOGF("unsupported %s op %#x", "arch_prctl", op);
      return einval();
  }
}

static u64 Prot2Page(int prot) {
  u64 key = 0;
  if (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC))
    return einval();
  if (prot & PROT_READ)
    key |= PAGE_U;
  if (prot & PROT_WRITE)
    key |= PAGE_RW | PAGE_U;
  if (~prot & PROT_EXEC)
    key |= PAGE_XD;
  return key;
}

static int SysMprotect(struct Machine *m, i64 addr, u64 size, int prot) {
  _Static_assert(PROT_READ == 1, "");
  _Static_assert(PROT_WRITE == 2, "");
  _Static_assert(PROT_EXEC == 4, "");
  int rc;
  int unsupported;
  if (size > NUMERIC_MAX(size_t))
    return eoverflow();
  if (!IsValidAddrSize(addr, size))
    return einval();
  if ((unsupported = prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC))) {
    LOGF("unsupported mprotect() protection: %#x", unsupported);
    return einval();
  }
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  u64 lkey = Prot2Page(prot);
  if (lkey != (u64)-1 && (size >= (64ULL << 20) || OrbiHasLazyVmaOverlap(addr, (i64)size))) {
    if (HasLinearMapping()) {
      long ps = FLAG_pagesize;
      i64 ha = ROUNDDOWN(addr, ps);
      i64 hb = ROUNDUP(addr + (i64)size, ps);
      int sprot = (prot & PROT_WRITE) ? (PROT_READ | PROT_WRITE)
                                      : ((prot & (PROT_READ | PROT_EXEC)) ? PROT_READ : PROT_NONE);
      if (ha < hb) (void)Mprotect(ToHost(ha), (size_t)(hb - ha), sprot, "lazy-lin");
    }
    OrbiRecordLazyVma(addr, (i64)size, lkey);
    if (size < (64ULL << 20)) {
      (void)ProtectVirtual(m->system, addr, size, prot, false);
    }
    rc = 0;
  } else {
    rc = ProtectVirtual(m->system, addr, size, prot, false);
    if (rc == -1 && errno == ENOMEM) {
      u64 probe_k = 0;
      if (lkey != (u64)-1 && OrbiLookupLazyVma((u64)(addr & -4096), &probe_k)) {
        OrbiRecordLazyVma(addr, (i64)size, lkey);
        rc = 0;
      }
    }
  }
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

static int SysMadvise(struct Machine *m, i64 addr, u64 len, int advice) {
  switch (advice) {
    case MADV_NORMAL_LINUX:
    case MADV_RANDOM_LINUX:
    case MADV_SEQUENTIAL_LINUX:
    case MADV_WILLNEED_LINUX:
    case 8:   // MADV_FREE
    case 10:  // MADV_DONTFORK
    case 11:  // MADV_DOFORK
    case 14:  // MADV_HUGEPAGE
    case 15:  // MADV_NOHUGEPAGE
    case 16:  // MADV_DONTDUMP
    case 17:  // MADV_DODUMP
    case 18:  // MADV_WIPEONFORK
      return 0;
    case MADV_DONTNEED_LINUX: {
      if (addr & 4095) return einval();
      if (!len) return 0;
      u64 alen = ROUNDUP(len, 4096);
      int rc = 0;
      BEGIN_NO_PAGE_FAULTS;
      LOCK(&m->system->mmap_lock);
      if (IsFullyMapped(m->system, addr, alen)) {
        /* Reclaim physical pages (decrements VmRSS / s->rss) and reset to zero-on-demand */
        if (ReserveVirtual(m->system, addr, alen, PAGE_RW | PAGE_U | PAGE_XD,
                           -1, 0, false, true) == -1) {
          rc = -1;
        }
      } else if (HasLinearMapping() && OrbiHasLazyVmaOverlap(addr, alen)) {
        long ps = FLAG_pagesize;
        i64 ia = ROUNDUP(addr, ps);
        i64 ib = ROUNDDOWN(addr + (i64)alen, ps);
        if (ia < ib) {
          (void)Mmap(ToHost(ia), (size_t)(ib - ia), PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS_, -1, 0, "madv-sparse");
        }
        if (addr < ia) memset(ToHost(addr), 0, (size_t)(MIN(addr + (i64)alen, ia) - addr));
        if (ib < addr + (i64)alen && ib >= ia) {
          memset(ToHost(ib), 0, (size_t)(addr + (i64)alen - ib));
        }
      } else {
        rc = enomem();
      }
      UNLOCK(&m->system->mmap_lock);
      END_NO_PAGE_FAULTS;
      return rc;
    }
    default:
      return einval();
  };
}

static int SysFallocate(struct Machine *m, i32 fd, i32 mode, i64 offset, i64 len) {
  if (offset < 0 || len <= 0) return einval();
  if (mode != 0) return 0;
  struct stat st;
  if (VfsFstat(fd, &st) == -1) return -1;
  if (offset + len > st.st_size) {
    return VfsFtruncate(fd, offset + len);
  }
  return 0;
}

// Linux returns the exact break that was asked for, while mapping memory
// up to the next page boundary. glibc's malloc() depends on that, since it
// assumes that heap memory past the old break was obtained by someone else
// if the break doesn't end up where it asked, i.e. "corrupted top size".
static i64 SysBrk(struct Machine *m, i64 addr) {
  long pagesize;
  i64 rc, size, want;
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  MEM_LOGF("brk(%#" PRIx64 ") currently %#" PRIx64, addr, m->system->brk);
  pagesize = FLAG_pagesize;
  want = addr;
  addr = ROUNDUP(addr, pagesize);
  if (addr >= kNullSize) {
    if (addr > m->system->brk) {
      size = addr - m->system->brk;
      CleanseMemory(m->system, size);
      if (m->system->rss < GetMaxRss(m->system)) {
        if (size / 4096 + m->system->vss < GetMaxVss(m->system)) {
          if (ReserveVirtual(m->system, m->system->brk, addr - m->system->brk,
                             PAGE_FILE | PAGE_RW | PAGE_U | PAGE_XD, -1, 0, 0,
                             0) != -1) {
            if (!m->system->brkchanged) {
              unassert(AddFileMap(m->system, m->system->brk,
                                  addr - m->system->brk, "[heap]", -1));
              m->system->brkchanged = true;
            }
            MEM_LOGF("increased break %" PRIx64 " -> %" PRIx64, m->system->brk,
                     addr);
            m->system->brk = addr;
          }
        } else {
          LOGF("not enough virtual memory (%lx / %#lx pages) to map size "
               "%#" PRIx64,
               m->system->vss, GetMaxVss(m->system), size);
        }
      } else {
        LOGF("ran out of resident memory (%#lx / %#lx pages)", m->system->rss,
             GetMaxRss(m->system));
      }
    } else if (addr < m->system->brk) {
      if (FreeVirtual(m->system, addr, m->system->brk - addr) != -1) {
        m->system->brk = addr;
      }
    }
    if (m->system->brk == addr) {
      m->system->brkcur = want;
    }
  }
  if (m->system->brkcur &&
      ROUNDUP(m->system->brkcur, pagesize) == m->system->brk) {
    rc = m->system->brkcur;
  } else {
    rc = m->system->brk;
  }
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

static int SysMunmap(struct Machine *m, i64 virt, u64 size) {
  int rc;
  if (__builtin_expect(g_orbi_weak_memory, 0)) OrbiWeakFenceFlush();
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  bool had_lazy = OrbiHasLazyVmaOverlap(virt, (i64)size);
  OrbiRecordLazyVma(virt, (i64)size, UINT64_MAX);
  rc = FreeVirtual(m->system, virt, size);
  if (had_lazy && HasLinearMapping() && size >= (u64)FLAG_pagesize) {
    i64 ha = ROUNDUP(virt, FLAG_pagesize);
    i64 hb = ROUNDDOWN(virt + (i64)size, FLAG_pagesize);
    if (ha < hb) (void)Munmap(ToHost(ha), (size_t)(hb - ha));
  }
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return rc;
}

int GetOflags(struct Machine *m, int fildes) {
  int oflags;
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    oflags = fd->oflags;
  } else {
    oflags = -1;
  }
  UNLOCK(&m->system->fds.lock);
  return oflags;
}

// Linux lets stack mappings grow downward as they're touched, until they
// bump into another mapping or RLIMIT_STACK. We map that memory upfront.
static int GrowDown(struct Machine *m, i64 virt, i64 size, u64 key) {
  i64 grow, limit, pagesize;
  pagesize = FLAG_pagesize;
  limit =
      MIN(Read64(m->system->rlim[RLIMIT_STACK_LINUX].cur), (u64)kMaxGrowDown);
  for (grow = 0; size + grow + pagesize <= limit; grow += pagesize) {
    if (virt - grow - pagesize < pagesize)
      break;  // avoid null page
    if (!IsFullyUnmapped(m->system, virt - grow - pagesize, pagesize))
      break;
  }
  if (!grow)
    return 0;
  if (ReserveVirtual(m->system, virt - grow, grow, key, -1, 0, false, false) ==
      -1) {
    return -1;
  }
  return 0;
}

static i64 SysMmapImpl(struct Machine *m, i64 virt, i64 size, int prot,
                       int flags, int fildes, i64 offset) {
  u64 key;
  int oflags;
  bool fixedmap;
  i64 newautomap;
  // linux ignores hints that are outside the address space. it's important
  // we do too, since our page tables only consider the lower 48 bits.
  if (virt != (i64)((u64)virt << 16) >> 16) {
    if (flags & (MAP_FIXED_LINUX | MAP_FIXED_NOREPLACE_LINUX))
      return enomem();
    virt = 0;
  }
  if (!IsValidAddrSize(virt, size))
    return einval();
  if ((flags & MAP_GROWSDOWN_LINUX) &&
      (!(flags & MAP_ANONYMOUS_LINUX) ||
       (flags & MAP_TYPE_LINUX) != MAP_PRIVATE_LINUX)) {
    return einval();
  }
  if ((key = Prot2Page(prot)) == (u64)-1)
    return einval();
  CleanseMemory(m->system, size);
  if (m->system->rss >= GetMaxRss(m->system)) {
    LOGF("ran out of resident memory (%lx / %lx pages)", m->system->rss,
         GetMaxRss(m->system));
    return enomem();
  }
  if (size / 4096 + m->system->vss > GetMaxVss(m->system)) {
    LOGF("not enough virtual memory (%lx / %lx pages) to map size %" PRIx64,
         m->system->vss, GetMaxVss(m->system), size);
    return enomem();
  }
  if (flags & MAP_ANONYMOUS_LINUX) {
    fildes = -1;
    if ((flags & MAP_TYPE_LINUX) == MAP_FILE_LINUX) {
      return einval();
    }
  } else if (offset < 0) {
    return einval();
  } else if (offset > NUMERIC_MAX(off_t)) {
    return eoverflow();
  }
  if (fildes != -1) {
    if ((oflags = GetOflags(m, fildes)) == -1)
      return -1;
    if ((oflags & O_ACCMODE) == O_WRONLY ||  //
        ((prot & PROT_WRITE) &&              //
         (oflags & O_APPEND)) ||             //
        ((prot & PROT_WRITE) &&              //
         (flags & MAP_SHARED_LINUX) &&       //
         (oflags & O_ACCMODE) != O_RDWR)) {  //
      errno = EACCES;
      return -1;
    }
  }
  if ((flags & MAP_ANONYMOUS_LINUX) &&
      ((flags & 0x4000 /* MAP_NORESERVE_LINUX */) || size >= (256LL << 20))) {
    long lps = HasLinearMapping() ? FLAG_pagesize : 4096;
    i64 svirt = virt;
    if (!svirt && !(flags & (MAP_FIXED_LINUX | MAP_FIXED_NOREPLACE_LINUX))) {
      svirt = OrbiAllocSparseAddr(size);
    } else if (!(flags & (MAP_FIXED_LINUX | MAP_FIXED_NOREPLACE_LINUX))) {
      i64 hlo = ROUNDDOWN(svirt, lps);
      i64 hsz = ROUNDUP(svirt + size, lps) - hlo;
      if ((svirt & (lps - 1)) || !IsFullyUnmapped(m->system, hlo, MIN(hsz, 65536)) ||
          OrbiHasLazyVmaOverlap(hlo, hsz)) {
        svirt = FindVirtual(m->system, ROUNDUP(svirt, lps), size);
        if (svirt == -1) svirt = OrbiAllocSparseAddr(size);
      }
    } else if ((flags & MAP_FIXED_NOREPLACE_LINUX)) {
      i64 hlo = ROUNDDOWN(svirt, lps);
      i64 hsz = ROUNDUP(svirt + size, lps) - hlo;
      if (!IsFullyUnmapped(m->system, hlo, MIN(hsz, 65536)) ||
          OrbiHasLazyVmaOverlap(hlo, MIN(hsz, 65536))) {
        errno = EEXIST;
        return -1;
      }
    }
    if (flags & MAP_FIXED_LINUX) {
      if (size <= (64LL << 20)) {
        (void)FreeVirtual(m->system, svirt, size);
      }
    }
    if (HasLinearMapping()) {
      long ps = FLAG_pagesize;
      i64 ha = ROUNDDOWN(svirt, ps);
      i64 hb = ROUNDUP(svirt + size, ps);
      int sprot = (prot & PROT_WRITE) ? (PROT_READ | PROT_WRITE)
                                      : ((prot & (PROT_READ | PROT_EXEC)) ? PROT_READ : PROT_NONE);
      void *got = Mmap(ToHost(ha), (size_t)(hb - ha), sprot,
                       MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS_, -1, 0, "sparse-lin");
      if (got != ToHost(ha)) {
        errno = ENOMEM;
        return -1;
      }
    }
    OrbiRecordLazyVma(svirt, size, key);
    return svirt;
  }
  newautomap = -1;
  fixedmap = false;
  if (flags & MAP_FIXED_LINUX) {
    fixedmap = true;
    goto CreateTheMap;
  }
  if (flags & MAP_FIXED_NOREPLACE_LINUX) {
    long lps = HasLinearMapping() ? FLAG_pagesize : 4096;
    i64 hlo = ROUNDDOWN(virt, lps);
    i64 hsz = ROUNDUP(virt + size, lps) - hlo;
    if (IsFullyUnmapped(m->system, hlo, hsz) && !OrbiHasLazyVmaOverlap(hlo, hsz)) {
      goto CreateTheMap;
    } else {
      MEM_LOGF("memory already exists on the interval"
               " [%" PRIx64 ",%" PRIx64 ")\n"
               "%s",
               virt, virt + size, FormatPml4t(g_machine));
      errno = EEXIST;
      virt = -1;
      goto Finished;
    }
  }
  if (HasLinearMapping() && FLAG_vabits <= 47 && !kSkew && !virt) {
    goto CreateTheMap;
  }
  {
    long lps = HasLinearMapping() ? FLAG_pagesize : 4096;
    i64 hlo = ROUNDDOWN(virt, lps);
    i64 hsz = ROUNDUP(virt + size, lps) - hlo;
    if (!virt || (HasLinearMapping() && (virt & (lps - 1))) ||
        !IsFullyUnmapped(m->system, hlo, hsz) ||
        OrbiHasLazyVmaOverlap(hlo, hsz)) {
      i64 search_from = virt ? ROUNDUP(virt, lps) : m->system->automap;
      if ((virt = FindVirtual(m->system, search_from, size)) == -1) {
        if ((virt = FindVirtual(m->system, m->system->automap, size)) == -1) {
          goto Finished;
        }
      }
      if (!search_from || search_from == m->system->automap) {
        newautomap = ROUNDUP(virt + size, FLAG_pagesize);
        if (newautomap >= FLAG_automapend) {
          newautomap = FLAG_automapstart;
        }
      }
    }
  }
CreateTheMap:
  virt = ReserveVirtual(m->system, virt, size, key, fildes, offset,
                        !!(flags & MAP_SHARED_LINUX), fixedmap);
  if (virt != -1 && newautomap != -1) {
    m->system->automap = newautomap;
  }
  if (virt != -1 && (flags & MAP_GROWSDOWN_LINUX) &&
      GrowDown(m, virt, size, key) == -1) {
    unassert(!FreeVirtual(m->system, virt, size));
    virt = enomem();
  }
Finished:
  return virt;
}

static i64 SysMmap(struct Machine *m, i64 virt, u64 size, int prot, int flags,
                   int fildes, i64 offset) {
  i64 res;
  if (fildes >= 0 && g_orbi_pod_shm_ptr && !(flags & MAP_ANONYMOUS_LINUX)) {
    u8 okind = 0;
    LOCK(&m->system->fds.lock);
    struct Fd *pfd = GetFd(&m->system->fds, fildes);
    if (pfd) okind = pfd->orbi_kind;
    UNLOCK(&m->system->fds.lock);
    if (okind == 3) {
      if (offset < 0 || (u64)offset + size > 16ULL * 1024ULL * 1024ULL) return einval();
      LOCK(&m->system->mmap_lock);
      if (!virt) {
        virt = ToGuest((u8 *)g_orbi_pod_shm_ptr + offset);
      }
      res = OrbiMapHostShared(m->system, virt, (u8 *)g_orbi_pod_shm_ptr + offset, size);
      UNLOCK(&m->system->mmap_lock);
      return res;
    }
  }
  BEGIN_NO_PAGE_FAULTS;
  LOCK(&m->system->mmap_lock);
  res = SysMmapImpl(m, virt, size, prot, flags, fildes, offset);
  unassert(CheckMemoryInvariants(m->system));
  UNLOCK(&m->system->mmap_lock);
  END_NO_PAGE_FAULTS;
  return res;
}

static i64 SysMremap(struct Machine *m, i64 old_address, u64 old_size,
                     u64 new_size, int flags, i64 new_address) {
  // would be nice to have
  // avoid being noisy in the logs
  // hope program has fallback for failure
  LOG_ONCE(MEM_LOGF("mremap() not supported yet"));
  return enomem();
}

static int XlatMsyncFlags(int flags) {
  int sysflags;
  if (flags & ~(MS_ASYNC_LINUX | MS_SYNC_LINUX | MS_INVALIDATE_LINUX)) {
    LOGF("unsupported msync() flags %#x", flags);
    return einval();
  }
  // According to POSIX, either MS_SYNC or MS_ASYNC must be specified
  // in flags, and indeed failure to include one of these flags will
  // cause msync() to fail on some systems. However, Linux permits a
  // call to msync() that specifies neither of these flags, with
  // semantics that are (currently) equivalent to specifying MS_ASYNC.
  // ──Quoth msync(2) of Linux Programmer's Manual
  if (flags & MS_ASYNC_LINUX) {
    sysflags = MS_ASYNC;
  } else if (flags & MS_SYNC_LINUX) {
    sysflags = MS_SYNC;
  } else {
    sysflags = MS_ASYNC;
  }
  if (flags & MS_INVALIDATE_LINUX) {
    sysflags |= MS_INVALIDATE;
  }
#ifdef __FreeBSD__
  // FreeBSD's manual says "The flags argument was both MS_ASYNC and
  // MS_INVALIDATE. Only one of these flags is allowed." which makes
  // following the POSIX recommendation somewhat difficult.
  if (sysflags == (MS_ASYNC | MS_INVALIDATE)) {
    sysflags = MS_INVALIDATE;
  }
#endif
  return sysflags;
}

static int SysMsync(struct Machine *m, i64 virt, u64 size, int flags) {
  if (size > NUMERIC_MAX(size_t))
    return eoverflow();
  if ((flags = XlatMsyncFlags(flags)) == -1)
    return -1;
  return SyncVirtual(m->system, virt, size, flags);
}

static int SysDup1(struct Machine *m, i32 fildes) {
  int lim;
  int oflags;
  int newfildes;
  struct Fd *fd;
  if (fildes < 0)
    return ebadf();
  if (!(lim = GetFileDescriptorLimit(m->system)))
    return emfile();
  if ((newfildes = VfsDup(fildes)) != -1) {
    if (newfildes >= lim) {
      VfsClose(newfildes);
      return emfile();
    }
    LOCK(&m->system->fds.lock);
    unassert(fd = GetFd(&m->system->fds, fildes));
    oflags = fd->oflags & ~O_CLOEXEC;
    unassert(ForkFd(&m->system->fds, fd, newfildes, oflags));
    UNLOCK(&m->system->fds.lock);
  }
  return newfildes;
}

static int Dup2(struct Machine *m, int fildes, int newfildes) {
  int rc;
  // POSIX.1-2007 lists dup2() as raising EINTR which seems impossible
  // so it'd be wonderful to learn what kernel(s) actually return this
  // noting Linux reproduces that in both its dup(2) and dup(3) manual
  RESTARTABLE(rc = VfsDup2(fildes, newfildes));
  return rc;
}

#ifdef HAVE_DUP3
static int Dup3(struct Machine *m, int fildes, int newfildes, int flags) {
  int rc;
  // The Linux Programmer's Manual also lists this as interruptible.
  RESTARTABLE(rc = VfsDup3(fildes, newfildes, flags));
  return rc;
}
#endif

static int SysDup2(struct Machine *m, i32 fildes, i32 newfildes) {
  int rc, oflags;
  struct Fd *fd;
  if (newfildes < 0) {
    LOGF("dup2() ebadf");
    return ebadf();
  }
  if (fildes == newfildes) {
    // no-op system call, but still must validate
    LOCK(&m->system->fds.lock);
    if (GetFd(&m->system->fds, fildes)) {
      rc = fildes;
    } else {
      rc = -1;
    }
    UNLOCK(&m->system->fds.lock);
  } else if (newfildes >= GetFileDescriptorLimit(m->system)) {
    return ebadf();
  } else if ((rc = Dup2(m, fildes, newfildes)) != -1) {
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, newfildes))) {
#ifndef HAVE_EPOLL_PWAIT1
      DarwinEpollNotifyClose(newfildes);
#endif
      dll_remove(&m->system->fds.list, &fd->elem);
      FreeFd(fd);
    }
    unassert(fd = GetFd(&m->system->fds, fildes));
    oflags = fd->oflags & ~O_CLOEXEC;
    unassert(ForkFd(&m->system->fds, fd, newfildes, oflags));
    UNLOCK(&m->system->fds.lock);
  }
  return rc;
}

static int SysDup3(struct Machine *m, i32 fildes, i32 newfildes, i32 flags) {
  int rc;
  int oflags;
  struct Fd *fd;
  if (newfildes < 0)
    return ebadf();
  if (fildes == newfildes)
    return einval();
  if (flags & ~O_CLOEXEC_LINUX)
    return einval();
  if (newfildes >= GetFileDescriptorLimit(m->system))
    return ebadf();
#ifdef HAVE_DUP3
  if ((rc = Dup3(m, fildes, newfildes, XlatOpenFlags(flags))) != -1) {
#else
  if ((rc = Dup2(m, fildes, newfildes)) != -1) {
    if (flags & O_CLOEXEC_LINUX) {
      unassert(!VfsFcntl(newfildes, F_SETFD, FD_CLOEXEC));
    }
#endif
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, newfildes))) {
#ifndef HAVE_EPOLL_PWAIT1
      DarwinEpollNotifyClose(newfildes);
#endif
      dll_remove(&m->system->fds.list, &fd->elem);
      FreeFd(fd);
    }
    unassert(fd = GetFd(&m->system->fds, fildes));
    oflags = fd->oflags & ~O_CLOEXEC;
    if (flags & O_CLOEXEC_LINUX) {
      oflags |= O_CLOEXEC;
    }
    unassert(ForkFd(&m->system->fds, fd, newfildes, oflags));
    UNLOCK(&m->system->fds.lock);
  }
  return rc;
}

static int SysDupf(struct Machine *m, i32 fildes, i32 minfildes, int cmd) {
  struct Fd *fd;
  int lim, oflags, newfildes;
  if (minfildes >= (lim = GetFileDescriptorLimit(m->system)))
    return emfile();
  if ((newfildes = VfsFcntl(fildes, cmd, minfildes)) != -1) {
    if (newfildes >= lim) {
      VfsClose(newfildes);
      return emfile();
    }
    LOCK(&m->system->fds.lock);
    unassert(fd = GetFd(&m->system->fds, fildes));
    oflags = fd->oflags & ~O_CLOEXEC;
    if (cmd == F_DUPFD_CLOEXEC) {
      oflags |= O_CLOEXEC;
    }
    unassert(ForkFd(&m->system->fds, fd, newfildes, oflags));
    UNLOCK(&m->system->fds.lock);
  }
  return newfildes;
}

static void FixupSock(int fd, int flags) {
  if (flags & SOCK_CLOEXEC_LINUX) {
    unassert(!VfsFcntl(fd, F_SETFD, FD_CLOEXEC));
  }
  if (flags & SOCK_NONBLOCK_LINUX) {
    unassert(!VfsFcntl(fd, F_SETFL, O_NDELAY));
  }
}

#ifndef BUILD_TIMESTAMP
#define BUILD_TIMESTAMP __TIMESTAMP__
#endif
#ifndef BLINK_VERSION
#define BLINK_VERSION "BLINK_VERSION_UNKNOWN"
#warning "-DBLINK_VERSION=... should be passed to blink/syscall.c"
#endif
#ifndef LINUX_VERSION
#define LINUX_VERSION "LINUX_VERSION_UNKNOWN"
#warning "-DLINUX_VERSION=... should be passed to blink/syscall.c"
#endif
#ifndef BLINK_COMMITS
#define BLINK_COMMITS "BLINK_COMMITS_UNKNOWN"
#warning "-DBLINK_COMMITS=... should be passed to blink/syscall.c"
#endif
#ifndef BLINK_UNAME_V
#define BLINK_UNAME_V "BLINK_UNAME_V_UNKNOWN"
#warning "-DBLINK_UNAME_V=... should be passed to blink/syscall.c"
#endif

static int SysUname(struct Machine *m, i64 utsaddr) {
  // glibc binaries won't run unless we report blink as a
  // modern linux kernel on top of genuine intel hardware
  struct utsname_linux uts;
  union {
    char host[sizeof(uts.nodename)];
    char domain[sizeof(uts.domainname)];
  } u;
  memset(&uts, 0, sizeof(uts));
  strcpy(uts.machine, "x86_64");
  strcpy(uts.sysname, "Linux");
  strcpy(uts.release, LINUX_VERSION "-blink-" BLINK_VERSION);
  strcpy(uts.version, "#" BLINK_COMMITS " " BLINK_UNAME_V " " BUILD_TIMESTAMP);
  memset(u.host, 0, sizeof(u.host));
  gethostname(u.host, sizeof(u.host) - 1);
  strcpy(uts.nodename, u.host);
#ifdef HAVE_GETDOMAINNAME
  memset(u.domain, 0, sizeof(u.domain));
  if (getdomainname(u.domain, sizeof(u.domain) - 1) != 0 || !*u.domain)
#endif
  {
    strcpy(u.domain, "(none)");
  }
  strcpy(uts.domainname, u.domain);
  return CopyToUser(m, utsaddr, &uts, sizeof(uts));
}

// linux won't create raw ip sockets without a protocol, and checks that
// before checking permission, whereas xnu would report eperm for users
static int CheckSocketProtocol(int family, int type, int protocol) {
  if (type == SOCK_RAW && !protocol &&
      (family == AF_INET
#ifdef AF_INET6
       || family == AF_INET6
#endif
       )) {
    errno = EPROTONOSUPPORT;
    return -1;
  }
  return 0;
}

// linux says EPROTONOSUPPORT when the protocol doesn't match the socket
// type, e.g. SOCK_STREAM w/ IPPROTO_UDP, whereas the bsds say EPROTOTYPE
static void FixSocketErrno(void) {
#ifndef __linux
  if (errno == EPROTOTYPE)
    errno = EPROTONOSUPPORT;
#endif
}

u8 OrbiGetFdKind(struct Machine *m, int fildes) {
  u8 k = 0;
  struct Fd *fd;
  if (fildes < 0) return 0;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) k = fd->orbi_kind;
  UNLOCK(&m->system->fds.lock);
  return k;
}

i32 OrbiGetFdVsockId(struct Machine *m, int fildes) {
  i32 v = -1;
  struct Fd *fd;
  if (fildes < 0) return -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes)) && fd->orbi_kind == 4) v = fd->orbi_vsock_id;
  UNLOCK(&m->system->fds.lock);
  return v;
}

int OrbiAllocReplayFd(struct Machine *m, int want_fd, int oflags, u8 orbi_kind, int socktype, i32 vsock_id) {
  struct Fd *fd;
  int vfd = VfsOpen(AT_FDCWD, "/dev/null", O_RDWR, 0);
  if (vfd == -1) return -1;
  if (want_fd >= 0 && vfd != want_fd) {
    LOCK(&m->system->fds.lock);
    bool busy = (GetFd(&m->system->fds, want_fd) != NULL);
    UNLOCK(&m->system->fds.lock);
    if (!busy && VfsDup2(vfd, want_fd) != -1) {
      VfsClose(vfd);
      vfd = want_fd;
    }
  }
  if (oflags & O_CLOEXEC) VfsFcntl(vfd, F_SETFD, FD_CLOEXEC);
  if (oflags & O_NDELAY) VfsFcntl(vfd, F_SETFL, O_NDELAY);
  LOCK(&m->system->fds.lock);
  unassert(fd = AddFd(&m->system->fds, vfd, oflags));
  fd->orbi_kind = orbi_kind;
  fd->socktype = socktype;
  fd->orbi_vsock_id = vsock_id;
  UNLOCK(&m->system->fds.lock);
  return vfd;
}

static size_t OrbiGatherIovs(const struct Iovs *iv, uint8_t *dst, size_t max_bytes) {
  size_t copied = 0;
  for (int i = 0; i < iv->i && copied < max_bytes; ++i) {
    size_t chunk = MIN(max_bytes - copied, iv->p[i].iov_len);
    memcpy(dst + copied, iv->p[i].iov_base, chunk);
    copied += chunk;
  }
  return copied;
}

static void OrbiScatterIovs(const struct Iovs *iv, const uint8_t *src, size_t len) {
  size_t off = 0;
  for (int i = 0; i < iv->i && off < len; ++i) {
    size_t chunk = MIN(len - off, iv->p[i].iov_len);
    memcpy(iv->p[i].iov_base, src + off, chunk);
    off += chunk;
  }
}

static bool OrbiExtractLoopbackPort(const struct sockaddr *sa, uint16_t *out_port, bool allow_any) {
  if (!sa) return false;
  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
    uint32_t ip = ntohl(sin->sin_addr.s_addr);
    if (ip == INADDR_LOOPBACK || (allow_any && ip == INADDR_ANY)) {
      *out_port = ntohs(sin->sin_port);
      return *out_port != 0;
    }
  } else if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
    const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
    static const uint8_t v6_loop[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t v6_any[16]  = {0};
    static const uint8_t v4_map_loop[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1};
    if (memcmp(b, v6_loop, 16) == 0 || memcmp(b, v4_map_loop, 16) == 0 ||
        (allow_any && memcmp(b, v6_any, 16) == 0)) {
      *out_port = ntohs(sin6->sin6_port);
      return *out_port != 0;
    }
  }
  return false;
}

static int SysSocket(struct Machine *m, i32 family, i32 type, i32 protocol) {
  struct Fd *fd;
  int lim, flags, fildes;
  flags = type & (SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  type &= ~(SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  if ((type = XlatSocketType(type)) == -1)
    return -1;
  if ((family = XlatSocketFamily(family)) == -1)
    return -1;
  if ((protocol = XlatSocketProtocol(protocol)) == -1)
    return -1;
  if (CheckSocketProtocol(family, type, protocol) == -1)
    return -1;
  if (!(lim = GetFileDescriptorLimit(m->system)))
    return emfile();
  int sysflags = O_RDWR | (flags & SOCK_CLOEXEC_LINUX ? O_CLOEXEC : 0) |
                 (flags & SOCK_NONBLOCK_LINUX ? O_NDELAY : 0);
  if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t vsid = -1, rerr = 0;
    int64_t rret = OrbiVsockReplay(-1, ORBI_IO_SOCKET, &vsid, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return -1; }
    if (!OrbiVsockIsSelfLoopReplay(vsid)) {
      return OrbiAllocReplayFd(m, (int)rret, sysflags, 4, type, vsid);
    }
    /* Intra-process self-loopback socket: fall through to create live loopback VfsSocket */
  }
  int32_t new_vsid = -1;
  if (flags)
    LOCK(&m->system->exec_lock);
  if ((fildes = VfsSocket(family, type, protocol)) == -1)
    FixSocketErrno();
  if (fildes != -1) {
    if (fildes >= lim) {
      VfsClose(fildes);
      fildes = emfile();
    } else {
      FixupSock(fildes, flags);
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
        new_vsid = OrbiVsockAllocId();
      }
      LOCK(&m->system->fds.lock);
      fd = AddFd(&m->system->fds, fildes, sysflags);
      fd->socktype = type;
      fd->orbi_kind = 4;
      fd->orbi_vsock_id = new_vsid;
      UNLOCK(&m->system->fds.lock);
    }
  }
  if (flags)
    UNLOCK(&m->system->exec_lock);
  if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(new_vsid, ORBI_IO_SOCKET, new_vsid, fildes, fildes < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return fildes;
}

static int SysSocketpair(struct Machine *m, i32 family, i32 type, i32 protocol,
                         i64 pipefds_addr) {
  struct Fd *fd;
  u8 fds_linux[2][4];
  int rc, lim, flags, sysflags, fds[2];
  flags = type & (SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  type &= ~(SOCK_NONBLOCK_LINUX | SOCK_CLOEXEC_LINUX);
  if ((type = XlatSocketType(type)) == -1)
    return -1;
  if ((family = XlatSocketFamily(family)) == -1)
    return -1;
  if ((protocol = XlatSocketProtocol(protocol)) == -1)
    return -1;
  if (CheckSocketProtocol(family, type, protocol) == -1)
    return -1;
  if (!IsValidMemory(m, pipefds_addr, sizeof(fds_linux), PROT_WRITE))
    return -1;
  if (!(lim = GetFileDescriptorLimit(m->system)))
    return emfile();
  sysflags = O_RDWR | (flags & SOCK_CLOEXEC_LINUX ? O_CLOEXEC : 0) |
             (flags & SOCK_NONBLOCK_LINUX ? O_NDELAY : 0);
  if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t vs1 = -1, rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(-1, ORBI_IO_SOCKETPAIR, &vs1, &rerr, &aux, &alen);
    if (rret < 0 || alen < 12 || !aux) { errno = rerr; return -1; }
    int32_t vs0 = 0;
    memcpy(&vs0, aux + 8, 4);
    int f0 = OrbiAllocReplayFd(m, (int)Read32(aux), sysflags, 4, type, vs0);
    int f1 = OrbiAllocReplayFd(m, (int)Read32(aux + 4), sysflags, 4, type, vs1);
    Write32(fds_linux[0], f0);
    Write32(fds_linux[1], f1);
    CopyToUserWrite(m, pipefds_addr, fds_linux, 8);
    return 0;
  }
  int32_t sp_vs0 = -1, sp_vs1 = -1;
  if (flags)
    LOCK(&m->system->exec_lock);
  if ((rc = VfsSocketpair(family, type, protocol, fds)) == -1)
    FixSocketErrno();
  if (rc != -1) {
    if (fds[0] >= lim || fds[1] >= lim) {
      VfsClose(fds[0]);
      VfsClose(fds[1]);
      rc = emfile();
    } else {
      FixupSock(fds[0], flags);
      FixupSock(fds[1], flags);
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
        sp_vs0 = OrbiVsockAllocId();
        sp_vs1 = OrbiVsockAllocId();
      }
      LOCK(&m->system->fds.lock);
      unassert(fd = AddFd(&m->system->fds, fds[0], sysflags));
      fd->socktype = type;
      fd->orbi_kind = 4;
      fd->orbi_vsock_id = sp_vs0;
      unassert(fd = AddFd(&m->system->fds, fds[1], sysflags));
      fd->socktype = type;
      fd->orbi_kind = 4;
      fd->orbi_vsock_id = sp_vs1;
      UNLOCK(&m->system->fds.lock);
      Write32(fds_linux[0], fds[0]);
      Write32(fds_linux[1], fds[1]);
      unassert(!CopyToUserWrite(m, pipefds_addr, fds_linux, sizeof(fds_linux)));
    }
  }
  if (flags)
    UNLOCK(&m->system->exec_lock);
  if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
    int saved_err = errno;
    uint8_t sp_aux[12] = {0};
    memcpy(sp_aux, fds_linux, 8);
    memcpy(sp_aux + 8, &sp_vs0, 4);
    OrbiVsockRecord(sp_vs0, ORBI_IO_SOCKETPAIR, sp_vs1, rc, rc < 0 ? saved_err : 0,
                    rc == 0 ? sp_aux : NULL, rc == 0 ? 12U : 0U);
    errno = saved_err;
  }
  return rc;
}

static u32 LoadAddrSize(struct Machine *m, i64 asa) {
  const u8 *p;
  if (asa && (p = (const u8 *)SchlepR(m, asa, 4))) {
    return Read32(p);
  } else {
    return 0;
  }
}

static int StoreAddrSize(struct Machine *m, i64 asa, socklen_t len) {
  u8 buf[4];
  if (!asa)
    return 0;
  Write32(buf, len);
  return CopyToUserWrite(m, asa, buf, sizeof(buf));
}

static int LoadSockaddr(struct Machine *m, i64 sockaddr_addr, u32 sockaddr_size,
                        struct sockaddr_storage *out_sockaddr) {
  const struct sockaddr_linux *sockaddr_linux;
  if ((sockaddr_linux = (const struct sockaddr_linux *)SchlepR(
           m, sockaddr_addr, sockaddr_size))) {
    return XlatSockaddrToHost(out_sockaddr, sockaddr_linux, sockaddr_size);
  } else {
    return -1;
  }
}

static int CheckSockaddr(struct Machine *m, i64 sockaddr_addr,
                         i64 sockaddr_size_addr) {
  const u8 *size;
  if (!sockaddr_size_addr)
    return 0;
  if (!(size = (const u8 *)SchlepRW(m, sockaddr_size_addr, 4)))
    return -1;
  if ((i32)Read32(size) < 0)
    return einval();
  return 0;
}

static int StoreSockaddr(struct Machine *m, i64 sockaddr_addr,
                         i64 sockaddr_size_addr, const struct sockaddr *sa,
                         socklen_t salen) {
  int got;
  u32 avail;
  struct sockaddr_storage_linux ss;
  if (!sockaddr_addr)
    return 0;
  if (!sockaddr_size_addr)
    return 0;
  avail = LoadAddrSize(m, sockaddr_size_addr);
  if (salen < sizeof(sa->sa_family) || sa->sa_family == AF_UNSPEC) {
    // the host didn't give us an address, e.g. recvfrom() on a connected
    // tcp socket, where linux says the address length is zero. xnu just
    // leaves msg_namelen unchanged, so callers must zero the sockaddr
    return StoreAddrSize(m, sockaddr_size_addr, 0);
  }
  if ((got = XlatSockaddrToLinux(&ss, sa, salen)) == -1)
    return -1;
  if (StoreAddrSize(m, sockaddr_size_addr, got) == -1)
    return -1;
  return CopyToUserWrite(m, sockaddr_addr, &ss, MIN(got, avail));
}

static int SysSocketName(struct Machine *m, i32 fildes, i64 sockaddr_addr,
                         i64 sockaddr_size_addr,
                         int SocketName(int, struct sockaddr *, socklen_t *)) {
  int rc;
  socklen_t addrlen;
  struct sockaddr_storage addr;
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fildes) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SOCKNAME, NULL, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    if (alen >= 4 && aux && sockaddr_addr && sockaddr_size_addr) {
      u32 cap = LoadAddrSize(m, sockaddr_size_addr);
      CopyToUserWrite(m, sockaddr_size_addr, (void *)aux, 4);
      u32 copy_n = MIN(cap, alen - 4U);
      if (copy_n > 0) CopyToUserWrite(m, sockaddr_addr, (void *)(aux + 4), copy_n);
    }
    return 0;
  }
  addrlen = sizeof(addr);
  rc = SocketName(fildes, (struct sockaddr *)&addr, &addrlen);
  if (rc != -1) {
    if (StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                      (struct sockaddr *)&addr, addrlen) == -1) {
      rc = -1;
    }
  }
  if (vsid >= 0 && OrbiRrIsRecord()) {
    int saved_err = errno;
    uint8_t sbuf[4 + sizeof(struct sockaddr_storage_linux)] = {0};
    uint32_t slen = 0;
    if (rc != -1 && sockaddr_addr && sockaddr_size_addr &&
        CopyFromUserRead(m, sbuf, sockaddr_size_addr, 4) == 0) {
      u32 out_sz = MIN(Read32(sbuf), (u32)sizeof(struct sockaddr_storage_linux));
      if (out_sz > 0) CopyFromUserRead(m, sbuf + 4, sockaddr_addr, out_sz);
      slen = 4U + out_sz;
    }
    OrbiVsockRecord(vsid, ORBI_IO_SOCKNAME, 0, rc, rc < 0 ? saved_err : 0,
                    slen ? sbuf : NULL, slen);
    errno = saved_err;
  }
  return rc;
}

static int SysGetsockname(struct Machine *m, int fd, i64 aa, i64 asa) {
  return SysSocketName(m, fd, aa, asa, VfsGetsockname);
}

static int SysGetpeername(struct Machine *m, int fd, i64 aa, i64 asa) {
  return SysSocketName(m, fd, aa, asa, VfsGetpeername);
}

static int GetNoRestart(struct Machine *m, int fildes, bool *norestart) {
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    *norestart = fd->norestart;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return ebadf();
  return 0;
}

#ifndef __linux
// linux honors SO_RCVTIMEO for accept(), and fails with EAGAIN once the
// timeout elapses, but xnu and the bsds ignore it and block forever. so
// we emulate linux by waiting for the listening socket to be readable.
static int WaitForAcceptTimeout(struct Machine *m, int fildes) {
  i64 ms;
  int rc, fl;
  struct pollfd pfd;
  struct timeval tv = {0};
  socklen_t len = sizeof(tv);
  if ((fl = VfsFcntl(fildes, F_GETFL)) == -1)
    return -1;
  if (fl & O_NONBLOCK)
    return 0;
  if (VfsGetsockopt(fildes, SOL_SOCKET, SO_RCVTIMEO, &tv, &len))
    return 0;
  if (!tv.tv_sec && !tv.tv_usec)
    return 0;
  if (tv.tv_sec >= INT_MAX / 1000) {
    ms = INT_MAX;
  } else {
    ms = (i64)tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
  }
  pfd.fd = fildes;
  pfd.events = POLLIN;
  pfd.revents = 0;
  INTERRUPTIBLE(false, rc = VfsPoll(&pfd, 1, ms));
  if (!rc)
    return eagain();
  return rc == -1 ? -1 : 0;
}
#endif

static int SysAccept4(struct Machine *m, i32 fildes, i64 sockaddr_addr,
                      i64 sockaddr_size_addr, i32 flags) {
  struct Fd *fd;
  socklen_t addrlen;
  bool restartable = false;
  int lim, newfd, socktype;
  struct sockaddr_storage addr;
  if (flags & ~(SOCK_CLOEXEC_LINUX | SOCK_NONBLOCK_LINUX))
    return einval();
  u8 okind = 0;
  i32 listen_vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    socktype = fd->socktype;
    restartable = !fd->norestart;
    okind = fd->orbi_kind;
    listen_vsid = fd->orbi_vsock_id;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd) {
    return -1;
  }
  if (!socktype) {
    errno = ENOTSOCK;
    return -1;
  }
  if (socktype != SOCK_STREAM) {
    return eopnotsupp();
  }
  if (!(lim = GetFileDescriptorLimit(m->system)))
    return emfile();
  if (okind == 4 && listen_vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t child_vsid = -1, rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(listen_vsid, ORBI_IO_ACCEPT, &child_vsid, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    int sysflags = O_RDWR | (flags & SOCK_CLOEXEC_LINUX ? O_CLOEXEC : 0) |
                   (flags & SOCK_NONBLOCK_LINUX ? O_NDELAY : 0);
    int cfd = OrbiAllocReplayFd(m, (int)rret, sysflags, 4, SOCK_STREAM, child_vsid);
    if (cfd >= 0 && alen >= 4 && aux && sockaddr_addr && sockaddr_size_addr) {
      u32 hlen = 0;
      memcpy(&hlen, aux, 4);
      if (hlen > 0 && 4U + hlen <= alen) {
        memcpy(&addr, aux + 4, MIN(hlen, (u32)sizeof(addr)));
        StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                      (struct sockaddr *)&addr, (socklen_t)hlen);
      }
    }
    return cfd;
  }
#ifndef __linux
  if (!restartable && WaitForAcceptTimeout(m, fildes) == -1)
    return -1;
#endif
  memset(&addr, 0, sizeof(addr));
  addrlen = sizeof(addr);
  INTERRUPTIBLE(restartable,
                newfd = VfsAccept(fildes, (struct sockaddr *)&addr, &addrlen));
  int32_t acc_vsid = -1;
  bool is_self_acc = false;
  if (newfd != -1) {
    if (newfd >= lim) {
      VfsClose(newfd);
      newfd = emfile();
    } else {
      FixupSock(newfd, flags);
      if (okind == 4 && listen_vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
        uint16_t pport = 0;
        if (OrbiExtractLoopbackPort((const struct sockaddr *)&addr, &pport, false) &&
            OrbiVsockConsumeSelfClientPort(pport)) {
          is_self_acc = true;
        } else {
          acc_vsid = OrbiVsockAllocId();
        }
      }
      struct Fd *cfd_obj = NULL;
      LOCK(&m->system->fds.lock);
      if (!(fd = GetFd(&m->system->fds, fildes)) ||
          !(cfd_obj = ForkFd(&m->system->fds, fd, newfd,
                             O_RDWR | (flags & SOCK_CLOEXEC_LINUX ? O_CLOEXEC : 0) |
                                 (flags & SOCK_NONBLOCK_LINUX ? O_NDELAY : 0)))) {
        VfsClose(newfd);
        newfd = -1;
      } else {
        cfd_obj->orbi_vsock_id = acc_vsid;
      }
      UNLOCK(&m->system->fds.lock);
      if (newfd != -1) {
        StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                      (struct sockaddr *)&addr, addrlen);
      }
    }
  }
  if (!is_self_acc && okind == 4 && listen_vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
    int saved_err = errno;
    uint8_t abuf[4 + sizeof(struct sockaddr_storage)];
    uint32_t alen_out = 0;
    if (newfd != -1 && addrlen > 0 && addrlen <= sizeof(addr)) {
      u32 hl32 = (u32)addrlen;
      memcpy(abuf, &hl32, 4);
      memcpy(abuf + 4, &addr, hl32);
      alen_out = 4U + hl32;
    }
    OrbiVsockRecord(listen_vsid, ORBI_IO_ACCEPT, acc_vsid, newfd,
                    newfd < 0 ? saved_err : 0, alen_out ? abuf : NULL, alen_out);
    errno = saved_err;
  }
  return newfd;
}

static int XlatSendFlags(int flags, int socktype) {
  int supported, hostflags;
  supported = MSG_OOB_LINUX |        //
              MSG_DONTROUTE_LINUX |  //
              MSG_NOSIGNAL_LINUX |   //
#ifdef MSG_EOR
              MSG_EOR_LINUX |
#endif
              MSG_DONTWAIT_LINUX;
  if (flags & ~supported) {
    LOGF("unsupported %s flags %#x", "send", flags & ~supported);
    return einval();
  }
  hostflags = 0;
  if (flags & MSG_OOB_LINUX) {
    if (socktype != SOCK_STREAM) {
      return eopnotsupp();
    }
    hostflags |= MSG_OOB;
  }
  if (flags & MSG_DONTROUTE_LINUX)
    hostflags |= MSG_DONTROUTE;
  if (flags & MSG_DONTWAIT_LINUX)
    hostflags |= MSG_DONTWAIT;
#ifdef MSG_EOR
  if (flags & MSG_EOR_LINUX)
    hostflags |= MSG_EOR;
#endif
  return hostflags;
}

static int XlatRecvFlags(int flags) {
  int supported, hostflags;
  supported = MSG_OOB_LINUX |    //
              MSG_PEEK_LINUX |   //
              MSG_TRUNC_LINUX |  //
#ifndef DISABLE_NONPOSIX
              MSG_DONTWAIT_LINUX |      //
              MSG_CMSG_CLOEXEC_LINUX |  //
#endif
              MSG_WAITALL_LINUX;
  if (flags & ~supported) {
    LOGF("unsupported %s flags %#x", "recv", flags & ~supported);
    return einval();
  }
  hostflags = 0;
  if (flags & MSG_OOB_LINUX)
    hostflags |= MSG_OOB;
  if (flags & MSG_PEEK_LINUX)
    hostflags |= MSG_PEEK;
  if (flags & MSG_TRUNC_LINUX)
    hostflags |= MSG_TRUNC;
  if (flags & MSG_WAITALL_LINUX)
    hostflags |= MSG_WAITALL;
  if (flags & MSG_DONTWAIT_LINUX)
    hostflags |= MSG_DONTWAIT;
#ifdef MSG_CMSG_CLOEXEC
  if (flags & MSG_CMSG_CLOEXEC_LINUX)
    hostflags |= MSG_CMSG_CLOEXEC;
#endif
  return hostflags;
}

static int UnXlatMsgFlags(int flags) {
  int guestflags = 0;
  if (flags & MSG_OOB) {
    guestflags |= MSG_OOB_LINUX;
    flags &= ~MSG_OOB;
  }
  if (flags & MSG_PEEK) {
    guestflags |= MSG_PEEK_LINUX;
    flags &= ~MSG_PEEK;
  }
  if (flags & MSG_TRUNC) {
    guestflags |= MSG_TRUNC_LINUX;
    flags &= ~MSG_TRUNC;
  }
  if (flags & MSG_CTRUNC) {
    guestflags |= MSG_CTRUNC_LINUX;
    flags &= ~MSG_CTRUNC;
  }
  if (flags & MSG_WAITALL) {
    guestflags |= MSG_WAITALL_LINUX;
    flags &= ~MSG_WAITALL;
  }
  if (flags & MSG_DONTROUTE) {
    guestflags |= MSG_DONTROUTE_LINUX;
    flags &= ~MSG_DONTROUTE;
  }
#ifdef MSG_EOR
  if (flags & MSG_EOR) {
    guestflags |= MSG_EOR_LINUX;
    flags &= ~MSG_EOR;
  }
#endif
#ifdef MSG_CMSG_CLOEXEC
#ifndef DISABLE_NONPOSIX
  if (flags & MSG_CMSG_CLOEXEC) {
    guestflags |= MSG_CMSG_CLOEXEC_LINUX;
    flags &= ~MSG_CMSG_CLOEXEC;
  }
#endif
#endif
  if (flags) {
    LOGF("unsupported %s flags %#x", "msg", flags);
  }
  return guestflags;
}

// we need to handle any shutdown via pipeline explicitly
// because blink always puts SIGPIPE in the SIG_IGN state
static i64 HandleSigpipe(struct Machine *m, i64 rc, int flags) {
#ifndef __linux
  // TODO(jart): Should we just intercept shutdown() state instead?
  if (rc == -1 && errno == ENOTCONN) {
    errno = EPIPE;
  }
#endif
  if (rc == -1 && errno == EPIPE &&
      !((flags & MSG_NOSIGNAL_LINUX) ||
        (m->sigmask & ((u64)1 << (SIGPIPE_LINUX - 1))))) {
    LOCK(&m->system->sig_lock);
    switch (Read64(m->system->hands[SIGPIPE_LINUX - 1].handler)) {
      case SIG_IGN_LINUX:
        break;
      case SIG_DFL_LINUX:
        TerminateSignal(m, SIGPIPE_LINUX, 0);
        errno = EPIPE;
        break;
      default:
        m->interrupted = true;
        Put64(m->ax, -EPIPE_LINUX);
        DeliverSignal(m, SIGPIPE_LINUX, SI_KERNEL_LINUX);
        break;
    }
    UNLOCK(&m->system->sig_lock);
  }
  return rc;
}

static bool IsSockAddrEmpty(const struct sockaddr *sa) {
  return (sa->sa_family == AF_INET &&
          !((const struct sockaddr_in *)sa)->sin_addr.s_addr) ||
         (sa->sa_family == AF_INET6 &&
          !Read64(((u8 *)&((struct sockaddr_in6 *)sa)->sin6_addr) + 0) &&
          !Read64(((u8 *)&((struct sockaddr_in6 *)sa)->sin6_addr) + 8));
}

// Operating systems like Linux let you sendmsg(buf, dest=0.0.0.0) where
// the empty destination address implies the source address. Other OSes,
// e.g. OpenBSD, do not implement this behavior. See also this Stack
// Exchange question: https://unix.stackexchange.com/a/419881/451352
static void EnsureSockAddrHasDestination(struct Machine *m, int fildes,
                                         struct sockaddr_storage *ss) {
#ifndef HAVE_SENDTO_ZERO
  struct Fd *fd;
  if (!IsSockAddrEmpty((const struct sockaddr *)ss))
    return;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    if (ss->ss_family == fd->saddr.sa.sa_family) {
      if (ss->ss_family == AF_INET) {
        memcpy(&((struct sockaddr_in *)ss)->sin_addr, &fd->saddr.sin.sin_addr,
               sizeof(fd->saddr.sin.sin_addr));
      } else if (ss->ss_family == AF_INET6) {
        memcpy(&((struct sockaddr_in6 *)ss)->sin6_addr,
               &fd->saddr.sin6.sin6_addr, sizeof(fd->saddr.sin6.sin6_addr));
      } else {
        unassert(!"inconsistent code");
        __builtin_unreachable();
      }
    } else if (ss->ss_family == AF_INET) {
      // if we do socket() followed by connect(0.0.0.0) assume 127.0.0.1
      ((struct sockaddr_in *)ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
  }
  UNLOCK(&m->system->fds.lock);
#endif
}

static i64 SysSendto(struct Machine *m,  //
                     i32 fildes,         //
                     i64 bufaddr,        //
                     u64 buflen,         //
                     i32 flags,          //
                     i64 sockaddr_addr,  //
                     i32 sockaddr_size) {
  ssize_t rc;
  int socktype;
  struct Fd *fd;
  struct Iovs iv;
  bool norestart;
  struct msghdr msg;
  int len, hostflags;
  struct sockaddr_storage ss;
  u8 okind = 0;
  i32 vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    socktype = fd->socktype;
    norestart = fd->norestart;
    okind = fd->orbi_kind;
    vsid = fd->orbi_vsock_id;
  } else {
    socktype = 0;
    norestart = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return ebadf();
  if (sockaddr_size < 0)
    return einval();
  if ((hostflags = XlatSendFlags(flags, socktype)) == -1)
    return -1;
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t req_len = (int32_t)MIN(buflen, (u64)0x7fffffff);
    int32_t rerr = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SEND, &req_len, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return HandleSigpipe(m, -1, flags); }
    return rret;
  }
  memset(&msg, 0, sizeof(msg));
  // "If sendto() is used on a connection-mode socket, the arguments
  // dest_addr and addrlen are ignored." ──Quoth the Linux Programmer's
  // Manual § send(2). However FreeBSD behaves differently.
  if (socktype != SOCK_STREAM && sockaddr_size) {
    if ((len = LoadSockaddr(m, sockaddr_addr, sockaddr_size, &ss)) != -1) {
      msg.msg_namelen = len;
      EnsureSockAddrHasDestination(m, fildes, &ss);
    } else {
      return -1;
    }
    msg.msg_name = &ss;
  }
  InitIovs(&iv);
  if ((rc = AppendIovsReal(m, &iv, bufaddr, buflen, PROT_READ)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    INTERRUPTIBLE(!norestart, rc = VfsSendmsg(fildes, &msg, hostflags));
  }
  FreeIovs(&iv);
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(vsid, ORBI_IO_SEND, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return HandleSigpipe(m, rc, flags);
}

static i64 SysRecvfrom(struct Machine *m,  //
                       i32 fildes,         //
                       i64 bufaddr,        //
                       u64 buflen,         //
                       i32 flags,          //
                       i64 sockaddr_addr,  //
                       i64 sockaddr_size_addr) {
  ssize_t rc;
  int hostflags;
  struct Iovs iv;
  struct msghdr msg;
  bool norestart = false;
  struct sockaddr_storage addr;
  if ((hostflags = XlatRecvFlags(flags)) == -1)
    return -1;
  if (GetNoRestart(m, fildes, &norestart) == -1)
    return -1;
  if (CheckSockaddr(m, sockaddr_addr, sockaddr_size_addr) == -1)
    return -1;
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fildes) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_RECV, NULL, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    if (rret >= 0 && aux && alen >= 4U) {
      u32 hlen = 0;
      memcpy(&hlen, aux, 4);
      if (hlen > 0 && 4U + hlen <= alen && sockaddr_addr && sockaddr_size_addr) {
        memcpy(&addr, aux + 4, MIN(hlen, (u32)sizeof(addr)));
        StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                      (struct sockaddr *)&addr, (socklen_t)hlen);
      }
      u32 doff = 4U + hlen;
      if (rret > 0 && doff < alen) {
        size_t copy_n = MIN((size_t)rret, (size_t)(alen - doff));
        CopyToUserWrite(m, bufaddr, (void *)(aux + doff), copy_n);
      }
    }
    return rret;
  }
  memset(&msg, 0, sizeof(msg));
  memset(&addr, 0, sizeof(addr));
  if (sockaddr_addr && sockaddr_size_addr) {
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
  }
  InitIovs(&iv);
  if ((rc = AppendIovsReal(m, &iv, bufaddr, buflen, PROT_WRITE)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    INTERRUPTIBLE(!norestart, rc = VfsRecvmsg(fildes, &msg, hostflags));
    if (vsid >= 0 && OrbiRrIsRecord()) {
      int saved_err = errno;
      u32 hlen = (rc >= 0 && msg.msg_name && msg.msg_namelen <= sizeof(addr))
                     ? (u32)msg.msg_namelen
                     : 0U;
      size_t pay = rc > 0 ? (size_t)rc : 0U;
      size_t tot_aux = (rc >= 0) ? (4U + hlen + pay) : 0U;
      uint8_t *abuf = tot_aux ? (uint8_t *)malloc(tot_aux) : NULL;
      if (abuf) {
        memcpy(abuf, &hlen, 4);
        if (hlen) memcpy(abuf + 4, &addr, hlen);
        if (pay) OrbiGatherIovs(&iv, abuf + 4 + hlen, pay);
      }
      OrbiVsockRecord(vsid, ORBI_IO_RECV, 0, rc, rc < 0 ? saved_err : 0, abuf, (uint32_t)tot_aux);
      free(abuf);
      errno = saved_err;
    }
    if (rc != -1) {
      StoreSockaddr(m, sockaddr_addr, sockaddr_size_addr,
                    (struct sockaddr *)msg.msg_name, msg.msg_namelen);
    }
  }
  FreeIovs(&iv);
  return rc;
}

static i64 SysSendmsg(struct Machine *m, i32 fildes, i64 msgaddr, i32 flags) {
  i32 len;
  u64 iovlen;
  ssize_t rc;
  i64 iovaddr;
  int socktype;
  struct Fd *fd;
  struct Iovs iv;
  bool norestart;
  struct msghdr msg;
  struct sockaddr_storage ss;
  const struct msghdr_linux *gm;
  u8 okind = 0;
  i32 vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    socktype = fd->socktype;
    norestart = fd->norestart;
    okind = fd->orbi_kind;
    vsid = fd->orbi_vsock_id;
  } else {
    socktype = 0;
    norestart = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return ebadf();
  if ((flags = XlatSendFlags(flags, socktype)) == -1)
    return -1;
  if (!(gm = (const struct msghdr_linux *)SchlepR(m, msgaddr, sizeof(*gm)))) {
    return -1;
  }
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t rerr = 0, sub_len = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SEND, &sub_len, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return HandleSigpipe(m, -1, flags); }
    return rret;
  }
  memset(&msg, 0, sizeof(msg));
  if (socktype != SOCK_STREAM && (len = Read32(gm->namelen)) > 0) {
    if ((len = LoadSockaddr(m, Read64(gm->name), len, &ss)) == -1) {
      return -1;
    }
    EnsureSockAddrHasDestination(m, fildes, &ss);
    msg.msg_name = &ss;
    msg.msg_namelen = len;
  }
#ifndef DISABLE_ANCILLARY
  if (SendAncillary(m, &msg, gm) == -1) {
    return -1;
  }
#else
  if (Read64(gm->controllen)) {
    LOGF("ancillary support disabled");
    return einval();
  }
#endif
  iovaddr = Read64(gm->iov);
  iovlen = Read64(gm->iovlen);
  if (!iovlen || iovlen > IOV_MAX_LINUX) {
    errno = EMSGSIZE;
    return -1;
  }
  InitIovs(&iv);
  if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_READ)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    INTERRUPTIBLE(!norestart, rc = VfsSendmsg(fildes, &msg, flags));
  }
  FreeIovs(&iv);
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(vsid, ORBI_IO_SEND, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return HandleSigpipe(m, rc, flags);
}

static i64 SysRecvmsg(struct Machine *m, i32 fildes, i64 msgaddr, i32 flags) {
  ssize_t rc;
  u64 iovlen;
  i64 iovaddr;
  struct Iovs iv;
  struct msghdr msg;
  bool norestart = false;
  struct msghdr_linux gm;
  struct sockaddr_storage addr;
  if ((flags = XlatRecvFlags(flags)) == -1)
    return -1;
  if (GetNoRestart(m, fildes, &norestart) == -1)
    return -1;
  if (CopyFromUserRead(m, &gm, msgaddr, sizeof(gm)) == -1)
    return -1;
  memset(&msg, 0, sizeof(msg));
  iovaddr = Read64(gm.iov);
  iovlen = Read64(gm.iovlen);
  if (!iovlen || iovlen > IOV_MAX_LINUX) {
    errno = EMSGSIZE;
    return -1;
  }
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fildes) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_RECVMSG, NULL, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    InitIovs(&iv);
    if (AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_WRITE) != -1) {
      if (aux && alen >= 8U) {
        u32 gflags = 0, hlen = 0;
        memcpy(&gflags, aux, 4);
        memcpy(&hlen, aux + 4, 4);
        Write32(gm.flags, gflags);
        Write64(gm.controllen, 0);
        unassert(CopyToUserWrite(m, msgaddr, &gm, sizeof(gm)) != -1);
        if (hlen > 0 && 8U + hlen <= alen && Read64(gm.name)) {
          memcpy(&addr, aux + 8, MIN(hlen, (u32)sizeof(addr)));
          StoreSockaddr(m, Read64(gm.name),
                        msgaddr + offsetof(struct msghdr_linux, namelen),
                        (struct sockaddr *)&addr, (socklen_t)hlen);
        }
        u32 doff = 8U + hlen;
        if (rret > 0 && doff < alen) {
          OrbiScatterIovs(&iv, aux + doff, MIN((size_t)rret, (size_t)(alen - doff)));
        }
      } else if (aux && alen >= 4U) {
        /* Cross-API compatibility if recorded via read()/recvfrom() */
        u32 hlen = 0;
        memcpy(&hlen, aux, 4);
        u32 doff = 4U + hlen;
        if (rret > 0 && doff < alen) {
          OrbiScatterIovs(&iv, aux + doff, MIN((size_t)rret, (size_t)(alen - doff)));
        }
      }
    }
    FreeIovs(&iv);
    return rret;
  }
  if (Read64(gm.controllen)) {
#ifndef DISABLE_ANCILLARY
    msg.msg_control = AddToFreeList(m, calloc(1, kMaxAncillary));
    msg.msg_controllen = kMaxAncillary;
#else
    LOGF("ancillary support disabled");
    return einval();
#endif
  }
  InitIovs(&iv);
  if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_WRITE)) != -1) {
    msg.msg_iov = iv.p;
    msg.msg_iovlen = iv.i;
    memset(&addr, 0, sizeof(addr));
    if (Read64(gm.name)) {
      msg.msg_name = &addr;
      msg.msg_namelen = sizeof(addr);
    }
    INTERRUPTIBLE(!norestart, rc = VfsRecvmsg(fildes, &msg, flags));
    if (vsid >= 0 && OrbiRrIsRecord()) {
      int saved_err = errno;
      u32 gfl = rc >= 0 ? (u32)UnXlatMsgFlags(msg.msg_flags) : 0U;
      u32 hlen = (rc >= 0 && msg.msg_name && msg.msg_namelen <= sizeof(addr))
                     ? (u32)msg.msg_namelen
                     : 0U;
      size_t pay = rc > 0 ? (size_t)rc : 0U;
      size_t tot_aux = (rc >= 0) ? (8U + hlen + pay) : 0U;
      uint8_t *abuf = tot_aux ? (uint8_t *)malloc(tot_aux) : NULL;
      if (abuf) {
        memcpy(abuf, &gfl, 4);
        memcpy(abuf + 4, &hlen, 4);
        if (hlen) memcpy(abuf + 8, &addr, hlen);
        if (pay) OrbiGatherIovs(&iv, abuf + 8 + hlen, pay);
      }
      OrbiVsockRecord(vsid, ORBI_IO_RECVMSG, 0, rc, rc < 0 ? saved_err : 0, abuf, (uint32_t)tot_aux);
      free(abuf);
      errno = saved_err;
    }
    if (rc != -1) {
      Write32(gm.flags, UnXlatMsgFlags(msg.msg_flags));
      unassert(CopyToUserWrite(m, msgaddr, &gm, sizeof(gm)) != -1);
#ifndef DISABLE_ANCILLARY
      if (ReceiveAncillary(m, &gm, &msg, flags) == -1) {
        FreeIovs(&iv);
        return -1;
      }
#endif
      if (Read64(gm.name)) {
        StoreSockaddr(m, Read64(gm.name),
                      msgaddr + offsetof(struct msghdr_linux, namelen),
                      (struct sockaddr *)&addr, msg.msg_namelen);
      }
    }
  }
  FreeIovs(&iv);
  return rc;
}

static i64 SysSendmmsg(struct Machine *m, i32 fildes, i64 msgsaddr, u32 msgcnt,
                       i32 flags) {
  u32 i;
  i64 rc;
  u8 word[4];
  const struct mmsghdr_linux *msgs;
  if (!(msgs = (const struct mmsghdr_linux *)SchlepRW(
            m, msgsaddr, msgcnt * sizeof(*msgs)))) {
    return -1;
  }
  for (i = 0; i < msgcnt; ++i) {
    if ((rc = SysSendmsg(m, fildes, msgsaddr + i * sizeof(*msgs), flags)) !=
        -1) {
      Write32(word, rc);
      unassert(CopyToUserWrite(m,
                               msgsaddr + i * sizeof(*msgs) +
                                   offsetof(struct mmsghdr_linux, len),
                               word, 4) != -1);
    } else {
      if (!i)
        return -1;
      if (errno == EINTR || errno == EWOULDBLOCK)
        break;
      LOGF("%s raised %s after doing work", "sendmmsg",
           DescribeHostErrno(errno));
      break;
    }
  }
  return i;
}

static i64 SysRecvmmsg(struct Machine *m, i32 fildes, i64 msgsaddr, u32 msgcnt,
                       i32 flags, i64 timeoutaddr) {
  u32 i;
  i64 rc;
  u8 word[4];
  i32 flags2;
  struct timespec_linux gt;
  const struct mmsghdr_linux *msgs;
  struct timespec ts, now, remain, deadline = {0};
  if (!(msgs = (const struct mmsghdr_linux *)SchlepRW(
            m, msgsaddr, msgcnt * sizeof(*msgs)))) {
    return -1;
  }
  if (timeoutaddr) {
    if (LoadTimespecR(m, timeoutaddr, &ts) == -1)
      return -1;
    deadline = AddTime(GetTime(), ts);
  }
  for (i = 0; i < msgcnt; ++i) {
    flags2 = flags & ~MSG_WAITFORONE_LINUX;
    if ((flags & MSG_WAITFORONE_LINUX) && i) {
      flags2 |= MSG_DONTWAIT_LINUX;
    }
    if ((rc = SysRecvmsg(m, fildes, msgsaddr + i * sizeof(*msgs), flags2)) !=
        -1) {
      Write32(word, rc);
      unassert(CopyToUserWrite(m,
                               msgsaddr + i * sizeof(*msgs) +
                                   offsetof(struct mmsghdr_linux, len),
                               word, 4) != -1);
    } else {
      if (!i)
        return -1;
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        break;
      // If an error occurs after at least one message has been
      // received, the call succeeds, and returns the number of messages
      // received. The error code is expected to be returned on a
      // subsequent call to recvmmsg(). In the current implementation,
      // however, the error code can be overwritten in the meantime by
      // an unrelated network event on a socket, for example an incoming
      // ICMP packet. ──Quoth the Linux Programmer's Manual § recvmmsg()
      LOGF("%s raised %s after doing work", "recvmmsg",
           DescribeHostErrno(errno));
      break;
    }
    // The timeout argument does not work as intended. The timeout is
    // checked only after the receipt of each datagram, so that if up to
    // vlen-1 datagrams are received before the timeout expires, but
    // then no further datagrams are received, the call will block
    // forever. ──Quoth the Linux Programmer's Manual § recvmmsg()
    if (timeoutaddr && CompareTime(GetTime(), deadline) >= 0) {
      break;
    }
  }
  if (timeoutaddr) {
    now = GetTime();
    if (CompareTime(now, deadline) >= 0) {
      remain = GetZeroTime();
    } else {
      remain = SubtractTime(deadline, now);
    }
    Write64(gt.sec, remain.tv_sec);
    Write64(gt.nsec, remain.tv_nsec);
    CopyToUserWrite(m, timeoutaddr, &gt, sizeof(gt));
  }
  return i;
}

static int SysConnectBind(struct Machine *m, i32 fildes, i64 sockaddr_addr,
                          u32 sockaddr_size,
                          int impl(int, const struct sockaddr *, socklen_t)) {
  int rc, len;
  struct Fd *fd;
  socklen_t addrlen;
  bool norestart = false;
  struct sockaddr_storage addr;
  if (GetNoRestart(m, fildes, &norestart) == -1)
    return -1;
  if ((len = LoadSockaddr(m, sockaddr_addr, sockaddr_size, &addr)) != -1) {
    addrlen = len;
    if (impl == VfsConnect) {
      EnsureSockAddrHasDestination(m, fildes, &addr);
    }
  } else {
    return -1;
  }
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fildes) : -1;
  uint16_t cb_op = (impl == VfsConnect) ? ORBI_IO_CONNECT : ORBI_IO_BIND;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    int64_t rret = OrbiVsockReplay(vsid, cb_op, NULL, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return -1; }
    if (impl == VfsBind) {
      LOCK(&m->system->fds.lock);
      if ((fd = GetFd(&m->system->fds, fildes))) memcpy(&fd->saddr, &addr, sizeof(fd->saddr));
      UNLOCK(&m->system->fds.lock);
    }
    return 0;
  }
  INTERRUPTIBLE(!norestart,
                (rc = impl(fildes, (const struct sockaddr *)&addr, addrlen)));
  if (rc != -1 && impl == VfsBind) {
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, fildes))) {
      memcpy(&fd->saddr, &addr, sizeof(fd->saddr));
    }
    UNLOCK(&m->system->fds.lock);
    if (vsid >= 0 && OrbiRrIsRecord()) {
      struct sockaddr_storage bsa = {0};
      socklen_t blen = sizeof(bsa);
      uint16_t bport = 0;
      if (VfsGetsockname(fildes, (struct sockaddr *)&bsa, &blen) == 0 &&
          OrbiExtractLoopbackPort((const struct sockaddr *)&bsa, &bport, true)) {
        OrbiVsockNoteSelfBind(vsid, bport);
      }
    }
  }
  if (vsid >= 0 && OrbiRrIsRecord()) {
    int saved_err = errno;
    uint16_t dport = 0;
    if (impl == VfsConnect &&
        (rc == 0 || (rc == -1 && (saved_err == EINPROGRESS || saved_err == EAGAIN))) &&
        OrbiExtractLoopbackPort((const struct sockaddr *)&addr, &dport, false) &&
        OrbiVsockCheckSelfConnectRecord(vsid, dport)) {
      struct sockaddr_storage lsa = {0};
      socklen_t llen = sizeof(lsa);
      uint16_t sport = 0;
      if (VfsGetsockname(fildes, (struct sockaddr *)&lsa, &llen) == 0 &&
          OrbiExtractLoopbackPort((const struct sockaddr *)&lsa, &sport, true)) {
        OrbiVsockNoteSelfClientPort(sport);
      }
      LOCK(&m->system->fds.lock);
      if ((fd = GetFd(&m->system->fds, fildes))) fd->orbi_vsock_id = -1;
      UNLOCK(&m->system->fds.lock);
      errno = saved_err;
      return rc;
    }
    OrbiVsockRecord(vsid, cb_op, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return rc;
}

static int SysBind(struct Machine *m, int fd, i64 aa, u32 as) {
  return SysConnectBind(m, fd, aa, as, VfsBind);
}

static int SysConnect(struct Machine *m, int fd, i64 aa, u32 as) {
  return SysConnectBind(m, fd, aa, as, VfsConnect);
}

static int UnXlatSocketType(int x) {
  if (x == SOCK_STREAM)
    return SOCK_STREAM_LINUX;
  if (x == SOCK_DGRAM)
    return SOCK_DGRAM_LINUX;
  LOGF("%s %d not supported yet", "socket type", x);
  return einval();
}

static int GetsockoptInt32(struct Machine *m, i32 fd, int level, int optname,
                           i64 optvaladdr, i64 optvalsizeaddr, int xlat(int)) {
  u8 *psize;
  u8 gval[4];
  int rc, val;
  socklen_t optvalsize;
  u32 optvalsize_linux;
  if (!(psize = (u8 *)SchlepRW(m, optvalsizeaddr, 4)))
    return -1;
  optvalsize_linux = Read32(psize);
  if (!IsValidMemory(m, optvaladdr, optvalsize_linux, PROT_WRITE))
    return -1;
  optvalsize = sizeof(val);
  if ((rc = VfsGetsockopt(fd, level, optname, &val, &optvalsize)) != -1) {
    if ((val = xlat(val)) == -1)
      return -1;
    Write32(gval, val);
    CopyToUserWrite(m, optvaladdr, &gval, MIN(sizeof(gval), optvalsize_linux));
    Write32(psize, sizeof(gval));
  }
  return rc;
}

static int SetsockoptLinger(struct Machine *m, i32 fildes, i64 optvaladdr,
                            u32 optvalsize) {
  struct linger hl;
  const struct linger_linux *gl;
  if (optvalsize < sizeof(*gl))
    return einval();
  if (!(gl =
            (const struct linger_linux *)SchlepR(m, optvaladdr, sizeof(*gl)))) {
    return -1;
  }
  hl.l_onoff = (i32)Read32(gl->onoff);
  hl.l_linger = (i32)Read32(gl->linger);
  return VfsSetsockopt(fildes, SOL_SOCKET, SO_LINGER_, &hl, sizeof(hl));
}

static int GetsockoptLinger(struct Machine *m, i32 fd, i64 optvaladdr,
                            i64 optvalsizeaddr) {
  int rc;
  u8 *psize;
  struct linger hl;
  socklen_t optvalsize;
  u32 optvalsize_linux;
  struct linger_linux gl;
  if (!(psize = (u8 *)SchlepRW(m, optvalsizeaddr, 4)))
    return -1;
  optvalsize_linux = Read32(psize);
  if (!IsValidMemory(m, optvaladdr, optvalsize_linux, PROT_WRITE))
    return -1;
  optvalsize = sizeof(hl);
  if ((rc = VfsGetsockopt(fd, SOL_SOCKET, SO_LINGER_, &hl, &optvalsize)) !=
      -1) {
    Write32(gl.onoff, hl.l_onoff);
    Write32(gl.linger, hl.l_linger);
    CopyToUserWrite(m, optvaladdr, &gl, MIN(sizeof(gl), optvalsize_linux));
    Write32(psize, sizeof(gl));
  }
  return rc;
}

// Linux rounds socket timeouts up to a whole number of jiffies, so the
// smallest nonzero timeout lasts at least 1/HZ seconds. Some programs depend
// on this, e.g. setting SO_RCVTIMEO to 1µs and then expecting a datagram that
// was just sent over loopback to arrive. XNU honors tiny timeouts exactly and
// delivers loopback packets asynchronously, so such reads fail with EAGAIN.
// Do the same rounding as Linux with HZ=250 so that every host behaves alike.
// Linux rounds socket timeouts up to a whole number of jiffies, so the
// smallest nonzero timeout lasts at least 1/HZ seconds. Some programs depend
// on this, e.g. setting SO_RCVTIMEO to 1µs and then expecting a datagram that
// was just sent over loopback to arrive. XNU honors tiny timeouts exactly and
// delivers loopback packets asynchronously, so such reads fail with EAGAIN.
// Do the same as Linux's sock_set_timeout() with HZ=250 so hosts behave alike.
static int SetsockoptTimeout(struct Machine *m, i32 fildes, int sysoptname,
                             i64 optvaladdr, u32 optvalsize) {
  int rc;
  i64 sec, usec;
  u8 tv[16];
  struct Fd *fd;
  struct timeval htv;
  const i64 kJiffyUs = 1000000 / 250;
  if (optvalsize < sizeof(tv))
    return einval();
  if (CopyFromUserRead(m, tv, optvaladdr, sizeof(tv)) == -1)
    return -1;
  sec = Read64(tv);
  usec = Read64(tv + 8);
  if (usec < 0 || usec >= 1000000) {
    errno = EDOM;
    return -1;
  }
  if (sec < 0) {
    sec = usec = 0;  // linux treats negative timeouts as infinite
  } else {
    usec = (usec + kJiffyUs - 1) / kJiffyUs * kJiffyUs;
    if (usec == 1000000) {
      usec = 0;
      ++sec;
    }
  }
  // linux's timeval layout only matches the host's on 64-bit hosts
  htv.tv_sec = MIN(sec, NUMERIC_MAX(time_t));
  htv.tv_usec = usec;
  rc = VfsSetsockopt(fildes, SOL_SOCKET, sysoptname, &htv, sizeof(htv));
  if (rc != -1 && sysoptname == SO_RCVTIMEO) {
    LOCK(&m->system->fds.lock);
    if ((fd = GetFd(&m->system->fds, fildes))) {
      fd->norestart = sec || usec;
    }
    UNLOCK(&m->system->fds.lock);
  }
  return rc;
}

static int SysSetsockoptImpl(struct Machine *m, i32 fildes, i32 level, i32 optname,
                             i64 optvaladdr, u32 optvalsize);

static int SysSetsockopt(struct Machine *m, i32 fildes, i32 level, i32 optname,
                         i64 optvaladdr, u32 optvalsize) {
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fildes) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SETSOCKOPT, NULL, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return -1; }
    return 0;
  }
  int rc = SysSetsockoptImpl(m, fildes, level, optname, optvaladdr, optvalsize);
  if (vsid >= 0 && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(vsid, ORBI_IO_SETSOCKOPT, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return rc;
}

static int SysSetsockoptImpl(struct Machine *m, i32 fildes, i32 level, i32 optname,
                             i64 optvaladdr, u32 optvalsize) {
  void *optval;
  int syslevel, sysoptname;
  switch (level) {
    case SOL_SOCKET_LINUX:
      switch (optname) {
        case SO_LINGER_LINUX:
          return SetsockoptLinger(m, fildes, optvaladdr, optvalsize);
        case SO_RCVTIMEO_LINUX:
          return SetsockoptTimeout(m, fildes, SO_RCVTIMEO, optvaladdr,
                                   optvalsize);
        case SO_SNDTIMEO_LINUX:
          return SetsockoptTimeout(m, fildes, SO_SNDTIMEO, optvaladdr,
                                   optvalsize);
        default:
          break;
      }
      break;
    default:
      break;
  }
  if (optvalsize > 256)
    return einval();
  if (XlatSocketLevel(level, &syslevel) == -1)
    return -1;
  if ((sysoptname = XlatSocketOptname(level, optname)) == -1)
    return -1;
  if (!(optval = SchlepR(m, optvaladdr, optvalsize)))
    return -1;
  return VfsSetsockopt(fildes, syslevel, sysoptname, optval, optvalsize);
}

static int SysGetsockoptImpl(struct Machine *m, i32 fildes, i32 level, i32 optname,
                             i64 optvaladdr, i64 optvalsizeaddr);

static int SysGetsockopt(struct Machine *m, i32 fildes, i32 level, i32 optname,
                         i64 optvaladdr, i64 optvalsizeaddr) {
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fildes) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_GETSOCKOPT, NULL, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    if (alen >= 4 && aux && optvalsizeaddr) {
      u8 in_sz[4] = {0};
      CopyFromUserRead(m, in_sz, optvalsizeaddr, 4);
      u32 cap = Read32(in_sz);
      CopyToUserWrite(m, optvalsizeaddr, (void *)aux, 4);
      u32 copy_n = MIN(cap, alen - 4U);
      if (copy_n > 0 && optvaladdr) CopyToUserWrite(m, optvaladdr, (void *)(aux + 4), copy_n);
    }
    return 0;
  }
  int rc = SysGetsockoptImpl(m, fildes, level, optname, optvaladdr, optvalsizeaddr);
  if (vsid >= 0 && OrbiRrIsRecord()) {
    int saved_err = errno;
    uint8_t gbuf[4 + 256] = {0};
    uint32_t glen = 0;
    if (rc != -1 && optvalsizeaddr && CopyFromUserRead(m, gbuf, optvalsizeaddr, 4) == 0) {
      u32 out_sz = MIN(Read32(gbuf), 256U);
      if (out_sz > 0 && optvaladdr) CopyFromUserRead(m, gbuf + 4, optvaladdr, out_sz);
      glen = 4U + out_sz;
    }
    OrbiVsockRecord(vsid, ORBI_IO_GETSOCKOPT, 0, rc, rc < 0 ? saved_err : 0,
                    glen ? gbuf : NULL, glen);
    errno = saved_err;
  }
  return rc;
}

static int SysGetsockoptImpl(struct Machine *m, i32 fildes, i32 level, i32 optname,
                             i64 optvaladdr, i64 optvalsizeaddr) {
  int rc;
  void *optval;
  socklen_t optvalsize;
  u8 optvalsize_linux[4];
  int syslevel, sysoptname;
  switch (level) {
    case SOL_SOCKET_LINUX:
      switch (optname) {
        case SO_TYPE_LINUX:
          return GetsockoptInt32(m, fildes, SOL_SOCKET, SO_TYPE, optvaladdr,
                                 optvalsizeaddr, UnXlatSocketType);
        case SO_ERROR_LINUX:
          return GetsockoptInt32(m, fildes, SOL_SOCKET, SO_ERROR, optvaladdr,
                                 optvalsizeaddr, XlatErrno);
        case SO_LINGER_LINUX:
          return GetsockoptLinger(m, fildes, optvaladdr, optvalsizeaddr);
        default:
          break;
      }
      break;
    default:
      break;
  }
  if (XlatSocketLevel(level, &syslevel) == -1)
    return -1;
  if ((sysoptname = XlatSocketOptname(level, optname)) == -1)
    return -1;
  if (CopyFromUserRead(m, optvalsize_linux, optvalsizeaddr,
                       sizeof(optvalsize_linux)) == -1) {
    return -1;
  }
  optvalsize = Read32(optvalsize_linux);
  if (optvalsize > 256)
    return einval();
  if (!(optval = AddToFreeList(m, calloc(1, optvalsize))))
    return -1;
  rc = VfsGetsockopt(fildes, syslevel, sysoptname, optval, &optvalsize);
  Write32(optvalsize_linux, optvalsize);
  CopyToUserWrite(m, optvaladdr, optval, optvalsize);
  CopyToUserWrite(m, optvalsizeaddr, optvalsize_linux,
                  sizeof(optvalsize_linux));
  return rc;
}

#ifdef __SANITIZE_THREAD__
// System calls like read() copy data directly between the host kernel
// and guest memory. If guest threads perform racy i/o on the same guest
// buffer, then that's the guest's business, just like it would be under
// Linux. It's still memory safe, since system calls lock the pages they
// access, which makes munmap() wait. So we tell ThreadSanitizer to not
// report races whose stack is in the libc wrappers that perform the i/o.
// The symbols TSan matches are named like ___interceptor_readv, so we
// can't anchor the patterns with ^ but must avoid matching SysPreadv.
#ifdef __cplusplus
extern "C"
#endif
    const char *
    __tsan_default_suppressions(void) {
  return "race:interceptor_readv$\n"
         "race:interceptor_writev$\n"
         "race:interceptor_preadv$\n"
         "race:interceptor_pwritev$\n"
         "race:interceptor_recvmsg$\n"
         "race:interceptor_sendmsg$\n";
}
#endif

static i64 SysRead(struct Machine *m, i32 fildes, i64 addr, u64 size) {
  i64 rc;
  int oflags;
  struct Fd *fd;
  bool norestart;
  struct Iovs iv;
  ssize_t (*readv_impl)(int, const struct iovec *, int);
  if (size > NUMERIC_MAX(size_t))
    return eoverflow();
  u8 okind = 0;
  i32 vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(readv_impl = fd->cb->readv);
    oflags = fd->oflags;
    norestart = fd->norestart;
    okind = fd->orbi_kind;
    vsid = fd->orbi_vsock_id;
  } else {
    readv_impl = 0;
    oflags = 0;
    norestart = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return -1;
  if ((oflags & O_ACCMODE) == O_WRONLY)
    return ebadf();
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_RECV, NULL, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    if (rret > 0 && aux && alen >= 4U) {
      u32 hlen = 0;
      memcpy(&hlen, aux, 4);
      u32 doff = 4U + hlen;
      if (doff < alen) {
        size_t cn = MIN((size_t)rret, MIN((size_t)size, (size_t)(alen - doff)));
        CopyToUserWrite(m, addr, (void *)(aux + doff), cn);
        SetWriteAddr(m, addr, cn);
      }
    }
    return rret;
  }
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_WRITE)) != -1) {
      INTERRUPTIBLE(!norestart, rc = readv_impl(fildes, iv.p, iv.i));
      if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
        int saved_err = errno;
        size_t pay = rc > 0 ? (size_t)rc : 0U;
        size_t tot_aux = rc >= 0 ? (4U + pay) : 0U;
        uint8_t *abuf = tot_aux ? (uint8_t *)calloc(1, tot_aux) : NULL;
        if (abuf && pay) OrbiGatherIovs(&iv, abuf + 4, pay);
        OrbiVsockRecord(vsid, ORBI_IO_RECV, 0, rc, rc < 0 ? saved_err : 0, abuf, (uint32_t)tot_aux);
        free(abuf);
        errno = saved_err;
      }
      if (rc != -1)
        SetWriteAddr(m, addr, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
    if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
      u32 z = 0;
      OrbiVsockRecord(vsid, ORBI_IO_RECV, 0, 0, 0, &z, 4);
    }
  }
  return rc;
}

static i64 SysWrite(struct Machine *m, i32 fildes, i64 addr, u64 size) {
  i64 rc;
  int oflags;
  struct Fd *fd;
  bool norestart;
  struct Iovs iv;
  ssize_t (*writev_impl)(int, const struct iovec *, int);
  if (size > NUMERIC_MAX(size_t))
    return eoverflow();
  u8 okind = 0;
  i32 vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(writev_impl = fd->cb->writev);
    oflags = fd->oflags;
    norestart = fd->norestart;
    okind = fd->orbi_kind;
    vsid = fd->orbi_vsock_id;
  } else {
    writev_impl = 0;
    oflags = 0;
    norestart = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return -1;
  if ((oflags & O_ACCMODE) == O_RDONLY)
    return ebadf();
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t req_len = (int32_t)MIN(size, (u64)0x7fffffff);
    int32_t rerr = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SEND, &req_len, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return HandleSigpipe(m, -1, 0); }
    return rret;
  }
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_READ)) != -1) {
      INTERRUPTIBLE(!norestart, rc = writev_impl(fildes, iv.p, iv.i));
      if (rc != -1)
        SetReadAddr(m, addr, rc);
#ifndef __linux
      if (rc == -1 && errno == ENOBUFS && (oflags & O_NONBLOCK))
        errno = EAGAIN;
#endif
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(vsid, ORBI_IO_SEND, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return HandleSigpipe(m, rc, 0);
}

// FreeBSD doesn't do access mode check on read/write to pipes.
// Cygwin generally doesn't do access checks or is inconsistent.
// returns host open flags of fd, or -1 w/ errno if access isn't allowed
static long CheckFdAccess(struct Machine *m, i32 fildes, bool writable,
                          int errno_if_check_fails) {
  int oflags;
  struct Fd *fd;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    oflags = fd->oflags;
  } else {
    oflags = 0;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return -1;
  if ((writable && ((oflags & O_ACCMODE) == O_RDONLY)) ||
      (!writable && ((oflags & O_ACCMODE) == O_WRONLY))) {
    errno = errno_if_check_fails;
    return -1;
  }
  return oflags;
}

static i64 SysPread(struct Machine *m, i32 fildes, i64 addr, u64 size,
                    u64 offset) {
  ssize_t rc;
  struct Iovs iv;
  if (size > NUMERIC_MAX(size_t))
    return eoverflow();
  if (CheckFdAccess(m, fildes, false, EBADF) == -1)
    return -1;
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_WRITE)) != -1) {
      RESTARTABLE(rc = VfsPreadv(fildes, iv.p, iv.i, offset));
      if (rc != -1)
        SetWriteAddr(m, addr, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysPwrite(struct Machine *m, i32 fildes, i64 addr, u64 size,
                     u64 offset) {
  long oflags;
  ssize_t rc;
  struct Iovs iv;
  if (size > NUMERIC_MAX(size_t))
    return eoverflow();
  if ((oflags = CheckFdAccess(m, fildes, true, EBADF)) == -1)
    return -1;
  if (size) {
    InitIovs(&iv);
    if ((rc = AppendIovsReal(m, &iv, addr, size, PROT_READ)) != -1) {
#ifndef __linux
      // linux ignores the offset when the file was opened with O_APPEND
      // and appends the data instead, whereas the bsds honor the offset.
      // like pwrite(), this mustn't change the file position. note that
      // another thread sharing this fd could briefly see it moved.
      if (oflags & O_APPEND) {
        off_t pos;
        if ((pos = VfsSeek(fildes, 0, SEEK_CUR)) != -1) {
          RESTARTABLE(rc = VfsWritev(fildes, iv.p, iv.i));
          unassert(VfsSeek(fildes, pos, SEEK_SET) == pos);
        } else {
          rc = -1;
        }
      } else
#endif
      {
        RESTARTABLE(rc = VfsPwritev(fildes, iv.p, iv.i, offset));
      }
      if (rc != -1)
        SetReadAddr(m, addr, rc);
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysPreadv2(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                      i64 offset, i32 flags) {
  i64 rc;
  int oflags;
  struct Fd *fd;
  bool norestart;
  struct Iovs iv;
  ssize_t (*readv_impl)(int, const struct iovec *, int);
  if (flags) {
    LOGF("%s flags not supported yet: %#" PRIx32, "preadv2", flags);
    return einval();
  }
  if (iovlen > IOV_MAX_LINUX)
    return einval();
  u8 okind = 0;
  i32 vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(readv_impl = fd->cb->readv);
    oflags = fd->oflags;
    norestart = fd->norestart;
    okind = fd->orbi_kind;
    vsid = fd->orbi_vsock_id;
  } else {
    readv_impl = 0;
    oflags = 0;
    norestart = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return -1;
  if ((oflags & O_ACCMODE) == O_WRONLY)
    return ebadf();
  if (okind == 4 && vsid >= 0 && offset == -1 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    const uint8_t *aux = NULL;
    uint32_t alen = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_RECV, NULL, &rerr, &aux, &alen);
    if (rret < 0) { errno = rerr; return -1; }
    if (rret > 0 && iovlen && aux && alen >= 4U) {
      InitIovs(&iv);
      if (AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_WRITE) != -1) {
        u32 hlen = 0;
        memcpy(&hlen, aux, 4);
        u32 doff = 4U + hlen;
        if (doff < alen) OrbiScatterIovs(&iv, aux + doff, MIN((size_t)rret, (size_t)(alen - doff)));
      }
      FreeIovs(&iv);
    }
    return rret;
  }
  if (iovlen) {
    InitIovs(&iv);
    if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_WRITE)) != -1) {
      if (iv.i) {
        if (offset == -1) {
          INTERRUPTIBLE(!norestart, rc = readv_impl(fildes, iv.p, iv.i));
          if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
            int saved_err = errno;
            size_t pay = rc > 0 ? (size_t)rc : 0U;
            size_t tot_aux = rc >= 0 ? (4U + pay) : 0U;
            uint8_t *abuf = tot_aux ? (uint8_t *)calloc(1, tot_aux) : NULL;
            if (abuf && pay) OrbiGatherIovs(&iv, abuf + 4, pay);
            OrbiVsockRecord(vsid, ORBI_IO_RECV, 0, rc, rc < 0 ? saved_err : 0, abuf, (uint32_t)tot_aux);
            free(abuf);
            errno = saved_err;
          }
        } else if (offset < 0) {
          return einval();
        } else if (offset > NUMERIC_MAX(off_t)) {
          return eoverflow();
        } else {
          RESTARTABLE(rc = VfsPreadv(fildes, iv.p, iv.i, offset));
        }
      } else {
        rc = 0;
      }
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysPwritev2(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                       i64 offset, i32 flags) {
  i64 rc;
  int oflags;
  struct Fd *fd;
  bool norestart;
  struct Iovs iv;
  ssize_t (*writev_impl)(int, const struct iovec *, int);
  if (flags) {
    LOGF("%s flags not supported yet: %#" PRIx32, "pwritev2", flags);
    return einval();
  }
  if (iovlen > IOV_MAX_LINUX)
    return einval();
  u8 okind = 0;
  i32 vsid = -1;
  LOCK(&m->system->fds.lock);
  if ((fd = GetFd(&m->system->fds, fildes))) {
    unassert(fd->cb);
    unassert(writev_impl = fd->cb->writev);
    oflags = fd->oflags;
    norestart = fd->norestart;
    okind = fd->orbi_kind;
    vsid = fd->orbi_vsock_id;
  } else {
    writev_impl = 0;
    oflags = 0;
    norestart = false;
  }
  UNLOCK(&m->system->fds.lock);
  if (!fd)
    return -1;
  if ((oflags & O_ACCMODE) == O_RDONLY)
    return ebadf();
  if (okind == 4 && vsid >= 0 && offset == -1 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
    int32_t rerr = 0, sub_len = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SEND, &sub_len, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return HandleSigpipe(m, -1, 0); }
    return rret;
  }
  if (iovlen) {
    InitIovs(&iv);
    if ((rc = AppendIovsGuest(m, &iv, iovaddr, iovlen, PROT_READ)) != -1) {
      if (iv.i) {
        if (offset == -1) {
          INTERRUPTIBLE(!norestart, rc = writev_impl(fildes, iv.p, iv.i));
          if (okind == 4 && vsid >= 0 && __builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsRecord()) {
            int saved_err = errno;
            OrbiVsockRecord(vsid, ORBI_IO_SEND, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
            errno = saved_err;
          }
          rc = HandleSigpipe(m, rc, 0);
        } else if (offset < 0) {
          return einval();
        } else if (offset > NUMERIC_MAX(off_t)) {
          return eoverflow();
        } else {
          RESTARTABLE(rc = VfsPwritev(fildes, iv.p, iv.i, offset));
        }
      } else {
        rc = 0;
      }
    }
    FreeIovs(&iv);
  } else {
    rc = 0;
  }
  return rc;
}

static i64 SysReadv(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen) {
  return SysPreadv2(m, fildes, iovaddr, iovlen, -1, 0);
}

static i64 SysWritev(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen) {
  return SysPwritev2(m, fildes, iovaddr, iovlen, -1, 0);
}

static i64 SysPreadv(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                     i64 offset) {
  if (offset < 0)
    return einval();
  return SysPreadv2(m, fildes, iovaddr, iovlen, offset, 0);
}

static i64 SysPwritev(struct Machine *m, i32 fildes, i64 iovaddr, u32 iovlen,
                      i64 offset) {
  if (offset < 0)
    return einval();
  return SysPwritev2(m, fildes, iovaddr, iovlen, offset, 0);
}

static i64 SysSendfile(struct Machine *m, i32 out_fd, i32 in_fd, i64 offsetaddr,
                       u64 count) {
  int err;
  u64 toto;
  i64 pos;
  long out_oflags;
  ssize_t got, done, wrote;
  u8 *buf, *offsetp = 0;
  size_t chunk, maxchunk = 16384;
  if ((out_oflags = CheckFdAccess(m, out_fd, true, EBADF)) == -1)
    return -1;
  if (CheckFdAccess(m, in_fd, false, EBADF) == -1)
    return -1;
  if (offsetaddr && !(offsetp = (u8 *)SchlepRW(m, offsetaddr, 8)))
    return -1;
  if (!(buf = (u8 *)AddToFreeList(m, malloc(maxchunk))))
    return -1;
  if (offsetp) {
    pos = Read64(offsetp);
    if (pos < 0)
      return einval();
    if ((u64)pos + count < count || (u64)pos + count > NUMERIC_MAX(off_t))
      return eoverflow();
  } else {
    // linux only advances the file offset by the number of bytes that
    // were actually sent, so we read with pread() and set it ourselves
    // at the end. if in_fd isn't seekable, then we fall back to read()
    err = errno;
    if ((pos = VfsSeek(in_fd, 0, SEEK_CUR)) == -1)
      errno = err;
  }
  for (toto = 0; toto < count;) {
    chunk = MIN(count - toto, maxchunk);
    if (pos != -1) {
      got = VfsPread(in_fd, buf, chunk, pos + toto);
    } else {
      got = VfsRead(in_fd, buf, chunk);
    }
    if (got == -1)
      goto OnFailure;
    if (got == 0)
      break;
    for (done = 0; done < got; done += wrote) {
      if ((wrote = VfsWrite(out_fd, buf + done, got - done)) == -1)
        goto OnFailure;
      toto += wrote;
    }
  }
  if (offsetp) {
    Write64(offsetp, pos + toto);
  } else if (pos != -1) {
    VfsSeek(in_fd, pos + toto, SEEK_SET);
  }
  return toto;
OnFailure:
  err = errno;
  if (offsetp) {
    Write64(offsetp, pos + toto);
  } else if (pos != -1) {
    VfsSeek(in_fd, pos + toto, SEEK_SET);
  }
  errno = err;
#ifndef __linux
  // bsds say ENOBUFS when a unix socket fills up with tiny writes,
  // whereas linux would say EAGAIN if the socket is non-blocking
  if (errno == ENOBUFS && (out_oflags & O_NONBLOCK))
    errno = EAGAIN;
#else
  (void)out_oflags;
#endif
  if (toto) {
    LOGF("sendfile() partial failure: %s", DescribeHostErrno(errno));
    return toto;
  } else {
    return -1;
  }
}

static int UnXlatDt(int x) {
#ifndef DT_UNKNOWN
  return DT_UNKNOWN_LINUX;
#else
  switch (x) {
    XLAT(DT_UNKNOWN, DT_UNKNOWN_LINUX);
    XLAT(DT_FIFO, DT_FIFO_LINUX);
    XLAT(DT_CHR, DT_CHR_LINUX);
    XLAT(DT_DIR, DT_DIR_LINUX);
    XLAT(DT_BLK, DT_BLK_LINUX);
    XLAT(DT_REG, DT_REG_LINUX);
    XLAT(DT_LNK, DT_LNK_LINUX);
    XLAT(DT_SOCK, DT_SOCK_LINUX);
    default:
      __builtin_unreachable();
  }
#endif
}

static i64 Getdents(struct Machine *m, i32 fildes, i64 addr, i64 size,
                    struct Fd *fd) {
  i64 i;
  int type;
  off_t off;
  int reclen;
  size_t len;
  struct stat st;
  struct dirent *ent;
  struct dirent_linux rec;
  if (size < sizeof(rec) - sizeof(rec.name))
    return einval();
  if ((fd->oflags & O_DIRECTORY) != O_DIRECTORY)
    return enotdir();
  if (!IsValidMemory(m, addr, size, PROT_WRITE))
    return -1;
  if (VfsFstat(fd->fildes, &st) || !st.st_nlink)
    return enoent();
  if (!fd->dirstream && !(fd->dirstream = VfsOpendir(fd->fildes))) {
    return -1;
  }
#if defined(__APPLE__) && defined(HAVE_SEEKDIR)
  // apfs reports st_nlink=2 for deleted directories, but they'll read
  // as empty, without even the . and .. entries that real dirs have
  if (fd->dir_idx == 0) {
    ent = VfsReaddir(fd->dirstream);
    VfsRewinddir(fd->dirstream);
    if (!ent)
      return enoent();
  }
#endif
  for (i = 0; i + sizeof(rec) <= size; i += reclen) {
    if (!(ent = VfsReaddir(fd->dirstream)))
      break;
    off = ++fd->dir_idx;
    len = strlen(ent->d_name);
    if (len + 1 > sizeof(rec.name)) {
      LOGF("ignoring %zu byte d_name: %s", len, ent->d_name);
      reclen = 0;
      continue;
    }
#ifdef DT_UNKNOWN
    type = UnXlatDt(ent->d_type);
#else
    struct stat st;
    if (fstatat(fd->fildes, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
      LOGF("getdents() fstatat(%d, %s) failed: %s", fd->fildes, ent->d_name,
           DescribeHostErrno(errno));
      type = DT_UNKNOWN_LINUX;
    } else {
      if (S_ISDIR(st.st_mode)) {
        type = DT_DIR_LINUX;
      } else if (S_ISCHR(st.st_mode)) {
        type = DT_CHR_LINUX;
      } else if (S_ISBLK(st.st_mode)) {
        type = DT_BLK_LINUX;
      } else if (S_ISFIFO(st.st_mode)) {
        type = DT_FIFO_LINUX;
      } else if (S_ISLNK(st.st_mode)) {
        type = DT_LNK_LINUX;
      } else if (S_ISSOCK(st.st_mode)) {
        type = DT_SOCK_LINUX;
      } else if (S_ISREG(st.st_mode)) {
        type = DT_REG_LINUX;
      } else {
        LOGF("unknown st_mode %d", st.st_mode);
        type = DT_UNKNOWN_LINUX;
      }
    }
#endif
    reclen = ROUNDUP(8 + 8 + 2 + 1 + len + 1, 8);
    memset(&rec, 0, sizeof(rec));
    Write64(rec.ino, ent->d_ino);
    Write64(rec.off, off);
    Write16(rec.reclen, reclen);
    Write8(rec.type, type);
    strcpy(rec.name, ent->d_name);
    CopyToUserWrite(m, addr + i, &rec, reclen);
  }
  return i;
}

static i64 SysGetdents(struct Machine *m, i32 fildes, i64 addr, i64 size) {
  i64 rc;
  struct Fd *fd;
  if (!(fd = GetAndLockFd(m, fildes)))
    return -1;
  rc = Getdents(m, fildes, addr, size, fd);
  UnlockFd(fd);
  return rc;
}

static int SysSetTidAddress(struct Machine *m, i64 ctid) {
  m->ctid = ctid;
  return m->tid;
}

static int SysFadvise(struct Machine *m, u32 fd, u64 offset, u64 len,
                      i32 advice) {
  return 0;
}

static i64 SysLseek(struct Machine *m, i32 fildes, i64 offset, int whence) {
  i64 rc;
  struct Fd *fd;
  if (offset > NUMERIC_MAX(off_t))
    return eoverflow();
  if (offset < -NUMERIC_MAX(off_t) - 1)
    return eoverflow();
  if (!(fd = GetAndLockFd(m, fildes)))
    return -1;
  if (!fd->dirstream && (fd->oflags & O_DIRECTORY)) {
    fd->dirstream = VfsOpendir(fd->fildes);
  }
  if (!fd->dirstream) {
    rc = VfsSeek(fd->fildes, offset, XlatWhence(whence));
  } else if (whence == SEEK_SET_LINUX) {
    if (offset < 0) {
      rc = einval();
    } else {
      VfsRewinddir(fd->dirstream);
      fd->dir_idx = 0;
      while (fd->dir_idx < offset && VfsReaddir(fd->dirstream)) {
        ++fd->dir_idx;
      }
      rc = offset;
    }
  } else if (whence == SEEK_CUR_LINUX && offset == 0) {
    rc = fd->dir_idx;
  } else {
    rc = einval();
  }
  UnlockFd(fd);
  return rc;
}

static i64 SysFtruncate(struct Machine *m, i32 fildes, i64 length) {
  i64 rc;
  if (length < 0)
    return einval();
  if (length > NUMERIC_MAX(off_t))
    return eoverflow();
  if (CheckFdAccess(m, fildes, true, EINVAL) == -1)
    return -1;
  RESTARTABLE(rc = VfsFtruncate(fildes, length));
  return rc;
}

static int XlatFaccessatFlags(int x) {
  int res = 0;
  if (x & AT_EACCESS_LINUX) {
#if !defined(__EMSCRIPTEN__) && !defined(__CYGWIN__)
    res |= AT_EACCESS;
#endif
    x &= ~AT_EACCESS_LINUX;
  }
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
  if (x) {
    LOGF("%s() flags %d not supported", "faccessat", x);
    return -1;
  }
  return res;
}

static int SysFaccessat2(struct Machine *m, i32 dirfd, i64 path, i32 mode,
                         i32 flags) {
  return VfsAccess(GetDirFildes(dirfd), LoadStr(m, path), XlatAccess(mode),
                   XlatFaccessatFlags(flags));
}

static int SysFaccessat(struct Machine *m, i32 dirfd, i64 path, i32 mode) {
  return SysFaccessat2(m, dirfd, path, mode, 0);
}

static int SysFstat(struct Machine *m, i32 fd, i64 staddr) {
  int rc;
  struct stat st;
  struct stat_linux gst;
  if ((rc = VfsFstat(fd, &st)) != -1) {
    if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiGetFdKind(m, fd) == 4) {
      struct Fd *fdo;
      LOCK(&m->system->fds.lock);
      fdo = GetFd(&m->system->fds, fd);
      if (fdo && fdo->socktype) st.st_mode = (st.st_mode & ~S_IFMT) | S_IFSOCK;
      UNLOCK(&m->system->fds.lock);
    }
    XlatStatToLinux(&gst, &st);
    if (CopyToUserWrite(m, staddr, &gst, sizeof(gst)) == -1)
      rc = -1;
  }
  return rc;
}

static int XlatFstatatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
#ifndef DISABLE_NONPOSIX
  if (x & AT_NO_AUTOMOUNT_LINUX) {
#if defined(AT_NO_AUTOMOUNT) && defined(DISABLE_VFS)
    res |= AT_NO_AUTOMOUNT;
#endif
    x &= ~AT_NO_AUTOMOUNT_LINUX;
  }
#endif
  if (x) {
    LOGF("%s() flags %d not supported", "fstatat", x);
    return -1;
  }
  return res;
}

// Parses path like "/dev/fd/3" returning its file descriptor or -1.
static int ParseDevFd(const char *path) {
  int fd = 0;
  if (strncmp(path, "/dev/fd/", 8))
    return -1;
  path += 8;
  if (!*path)
    return -1;
  for (; *path; ++path) {
    if (!('0' <= *path && *path <= '9') || fd > (INT_MAX - 9) / 10)
      return -1;
    fd = fd * 10 + (*path - '0');
  }
  return fd;
}

static int SysFstatat(struct Machine *m, i32 dirfd, i64 pathaddr, i64 staddr,
                      i32 flags) {
  int rc;
  struct stat st;
  const char *path;
  struct stat_linux gst;
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
#ifndef DISABLE_NONPOSIX
  if (flags & AT_EMPTY_PATH_LINUX) {
    flags &= ~AT_EMPTY_PATH_LINUX;
    if (!*path) {
      flags &= ~(AT_SYMLINK_NOFOLLOW_LINUX | 0x800 /* AT_NO_AUTOMOUNT */ |
                 0x6000 /* AT_STATX_SYNC_TYPE */);
      if (flags) {
        LOGF("%s() flags %d not supported", "fstatat(AT_EMPTY_PATH)", flags);
        return einval();
      }
      return SysFstat(m, dirfd, staddr);
    }
  }
#endif
#ifndef __linux
  // Linux guests expect stat("/dev/fd/N") to agree with fstat(N). Some
  // platforms report the devfs entry instead, e.g. MacOS puts different
  // values in st_dev and st_mode.
  if (!(flags & AT_SYMLINK_NOFOLLOW_LINUX) && (rc = ParseDevFd(path)) != -1) {
    if ((rc = SysFstat(m, rc, staddr)) == -1 && errno == EBADF)
      errno = ENOENT;
    return rc;
  }
#endif
  if ((rc = VfsStat(GetDirFildes(dirfd), path, &st, XlatFstatatFlags(flags))) !=
      -1) {
    XlatStatToLinux(&gst, &st);
    if (CopyToUserWrite(m, staddr, &gst, sizeof(gst)) == -1)
      rc = -1;
  }
  return rc;
}

static int XlatFchownatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
#ifdef AT_EMPTY_PATH
#ifndef DISABLE_NONPOSIX
  if (x & AT_EMPTY_PATH_LINUX) {
    res |= AT_EMPTY_PATH;
    x &= ~AT_EMPTY_PATH_LINUX;
  }
#endif
#endif
  if (x) {
    LOGF("%s() flags %#x not supported", "fchownat", x);
    return -1;
  }
  return res;
}

static int SysFchown(struct Machine *m, i32 fildes, u32 uid, u32 gid) {
  return VfsFchown(fildes, uid, gid);
}

static int SysFchownat(struct Machine *m, i32 dirfd, i64 pathaddr, u32 uid,
                       u32 gid, i32 flags) {
  const char *path;
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
#ifndef DISABLE_NONPOSIX
  if (flags & AT_EMPTY_PATH_LINUX) {
    flags &= AT_EMPTY_PATH_LINUX;
    if (!*path) {
      if (flags) {
        LOGF("%s() flags %d not supported", "fchownat(AT_EMPTY_PATH)", flags);
        return -1;
      }
      return SysFchown(m, dirfd, uid, gid);
    }
  }
#endif
  return VfsChown(GetDirFildes(dirfd), path, uid, gid,
                  XlatFchownatFlags(flags));
}

static int SysChown(struct Machine *m, i64 pathaddr, u32 uid, u32 gid) {
  return SysFchownat(m, AT_FDCWD_LINUX, pathaddr, uid, gid, 0);
}

static int SysLchown(struct Machine *m, i64 pathaddr, u32 uid, u32 gid) {
  return SysFchownat(m, AT_FDCWD_LINUX, pathaddr, uid, gid,
                     AT_SYMLINK_NOFOLLOW_LINUX);
}

#if !defined(DISABLE_OVERLAYS)
static int SysChroot(struct Machine *m, i64 path) {
  return SetOverlays(LoadStr(m, path), false);
}
#elif !defined(DISABLE_VFS)
static int SysChroot(struct Machine *m, i64 path) {
  return VfsChroot(LoadStr(m, path));
}
#endif

#ifndef DISABLE_VFS
static int SysMount(struct Machine *m, i64 source, i64 target, i64 fstype,
                    i64 mountflags, i64 data) {
  // No xlat, the VFS system will handle raw Linux options.
  return VfsMount(LoadStr(m, source), LoadStr(m, target), LoadStr(m, fstype),
                  mountflags, (void *)(uintptr_t)data);
}
#endif

static int SysSync(struct Machine *m) {
#ifdef HAVE_SYNC
  sync();
  return 0;
#else
  // sync() is an xsi extension to posix. not having sync() puts us in a
  // difficult position because the libc wrapper for sync() can't report
  // errors. the best we can do is sync what we know and report an error
  struct Dll *e;
  int *p2, *p = 0;
  size_t i, n = 0;
  LOGF("host platform doesn't support sync()");
  LOCK(&m->system->fds.lock);
  for (e = dll_first(m->system->fds.list); e;
       e = dll_next(m->system->fds.list, e)) {
    if ((p2 = (int *)realloc(p, (n + 1) * sizeof(*p)))) {
      (p = p2)[n++] = FD_CONTAINER(e)->fildes;
    } else {
      break;
    }
  }
  UNLOCK(&m->system->fds.lock);
  for (i = 0; i < n; ++i) {
    VfsFsync(p[i]);
  }
  free(p);
  return enosys();
#endif
}

static int SysGetCpu(struct Machine *m, i64 opt_out_cpu_addr,
                     i64 opt_out_node_addr) {
  u8 i32buf[4];
  int rc, cpu, node;
  if ((opt_out_cpu_addr &&
       !IsValidMemory(m, opt_out_cpu_addr, 4, PROT_WRITE)) ||
      (opt_out_node_addr &&
       !IsValidMemory(m, opt_out_node_addr, 4, PROT_WRITE)))
    return -1;
  rc = GetCpu(&cpu, &node);
  if (rc != -1) {
    if (opt_out_cpu_addr) {
      Write32(i32buf, cpu);
      CopyToUserWrite(m, opt_out_cpu_addr, i32buf, sizeof(i32buf));
    }
    if (opt_out_node_addr) {
      Write32(i32buf, node);
      CopyToUserWrite(m, opt_out_node_addr, i32buf, sizeof(i32buf));
    }
  }
  return rc;
}

static int CheckSyncable(int fildes) {
#ifndef __linux
  // FreeBSD doesn't return EINVAL like Linux does when trying to
  // synchronize character devices, e.g. /dev/null. An unresolved
  // question though is if FreeBSD actually does something here.
  struct stat st;
  if (!VfsFstat(fildes, &st) &&  //
      (S_ISCHR(st.st_mode) ||    //
       S_ISFIFO(st.st_mode) ||   //
       S_ISLNK(st.st_mode) ||    //
       S_ISSOCK(st.st_mode))) {
    return einval();
  }
#endif
  return 0;
}

static int SysFsync(struct Machine *m, i32 fildes) {
  if (CheckSyncable(fildes) == -1)
    return -1;
#ifdef F_FULLSYNC
  int rc;
  // MacOS fsync() provides weaker guarantees than Linux fsync()
  // https://mjtsai.com/blog/2022/02/17/apple-ssd-benchmarks-and-f_fullsync/
  if ((rc = VfsFcntl(fildes, F_FULLFSYNC, 0))) {
    // If the FULLFSYNC failed, fall back to attempting an fsync(). It
    // shouldn't be possible for fullfsync to fail on the local file
    // system (on OSX), so failure indicates that FULLFSYNC isn't
    // supported for this file system. So, attempt an fsync and (for
    // now) ignore the overhead of a superfluous fcntl call. It'd be
    // better to detect fullfsync support once and avoid the fcntl call
    // every time sync is called. ──Quoth SQLite (os_unix.c) It's also
    // possible for F_FULLFSYNC to fail on Cosmopolitan Libc when our
    // binary isn't running on MacOS.
    rc = VfsFsync(fildes);
  }
  return rc;
#else
  return VfsFsync(fildes);
#endif
}

static int SysFdatasync(struct Machine *m, i32 fildes) {
  if (CheckSyncable(fildes) == -1)
    return -1;
#ifdef F_FULLSYNC
  int rc;
  if ((rc = VfsFcntl(fildes, F_FULLFSYNC, 0))) {
    rc = VfsFsync(fildes);
  }
  return rc;
#elif defined(__APPLE__)
  // fdatasync() on HFS+ doesn't yet flush the file size if it changed
  // correctly so currently we default to the macro that redefines
  // fdatasync() to fsync(). ──Quoth SQLite (os_unix.c)
  return VfsFsync(fildes);
#elif defined(__HAIKU__)
  // Haiku doesn't have fdatasync() yet
  return VfsFsync(fildes);
#else
  return VfsFdatasync(fildes);
#endif
}

static int SysChdir(struct Machine *m, i64 path) {
  return VfsChdir(LoadStr(m, path));
}

static int SysFchdir(struct Machine *m, i32 fildes) {
  return VfsFchdir(fildes);
}

static int XlatLock(int x) {
  switch (x) {
    case LOCK_UN_LINUX:
      return LOCK_UN;
    case LOCK_SH_LINUX:
      return LOCK_SH;
    case LOCK_SH_LINUX | LOCK_NB_LINUX:
      return LOCK_SH | LOCK_NB;
    case LOCK_EX_LINUX:
      return LOCK_EX;
    case LOCK_EX_LINUX | LOCK_NB_LINUX:
      return LOCK_EX | LOCK_NB;
    default:
      LOGF("bad flock() type: %#x", x);
      return einval();
  }
}

static int SysFlock(struct Machine *m, i32 fd, i32 lock) {
  if ((lock = XlatLock(lock)) == -1)
    return -1;
  return VfsFlock(fd, lock);
}

static int SysShutdown(struct Machine *m, i32 fd, i32 how) {
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fd) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SHUTDOWN, NULL, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return -1; }
    return 0;
  }
  int rc = VfsShutdown(fd, XlatShutdown(how));
  if (vsid >= 0 && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(vsid, ORBI_IO_SHUTDOWN, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return rc;
}

static int SysListen(struct Machine *m, i32 fd, i32 backlog) {
  i32 vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? OrbiGetFdVsockId(m, fd) : -1;
  if (vsid >= 0 && OrbiRrIsReplay()) {
    int32_t rerr = 0;
    int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_LISTEN, NULL, &rerr, NULL, NULL);
    if (rret < 0) { errno = rerr; return -1; }
    return 0;
  }
  int rc = VfsListen(fd, backlog);
  if (vsid >= 0 && OrbiRrIsRecord()) {
    int saved_err = errno;
    OrbiVsockRecord(vsid, ORBI_IO_LISTEN, 0, rc, rc < 0 ? saved_err : 0, NULL, 0);
    errno = saved_err;
  }
  return rc;
}

static int SysMkdirat(struct Machine *m, i32 dirfd, i64 path, i32 mode) {
  return VfsMkdir(GetDirFildes(dirfd), LoadStr(m, path), mode);
}

static int SysMkdir(struct Machine *m, i64 path, i32 mode) {
  return SysMkdirat(m, AT_FDCWD_LINUX, path, mode);
}

static int SysFchmod(struct Machine *m, i32 fd, u32 mode) {
  return VfsFchmod(fd, mode);
}

static int SysFchmodat(struct Machine *m, i32 dirfd, i64 path, u32 mode) {
  return VfsChmod(GetDirFildes(dirfd), LoadStr(m, path), mode, 0);
}

static int SysFchmodat2(struct Machine *m, i32 dirfd, i64 pathaddr, u32 mode,
                        i32 flags) {
  struct stat st;
  const char *path;
  if (flags & ~(AT_SYMLINK_NOFOLLOW_LINUX | AT_EMPTY_PATH_LINUX))
    return einval();
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
  if ((flags & AT_EMPTY_PATH_LINUX) && !*path) {
    if (dirfd == AT_FDCWD_LINUX)
      return VfsChmod(AT_FDCWD, ".", mode, 0);
    return VfsFchmod(dirfd, mode);
  }
  if (flags & AT_SYMLINK_NOFOLLOW_LINUX) {
    // linux doesn't let you change the mode of a symlink, but bsds do
    if (VfsStat(GetDirFildes(dirfd), path, &st, AT_SYMLINK_NOFOLLOW) == -1)
      return -1;
    if (S_ISLNK(st.st_mode))
      return eopnotsupp();
    return VfsChmod(GetDirFildes(dirfd), path, mode, AT_SYMLINK_NOFOLLOW);
  }
  return VfsChmod(GetDirFildes(dirfd), path, mode, 0);
}

static int SysFcntlLock(struct Machine *m, int systemfd, int cmd, i64 arg) {
  int rc;
  int whence;
  int syscmd;
  struct flock flock;
  struct flock_linux flock_linux;
  if (CopyFromUserRead(m, &flock_linux, arg, sizeof(flock_linux))) {
    return -1;
  }
  if (cmd == F_SETLK_LINUX) {
    syscmd = F_SETLK;
  } else if (cmd == F_SETLKW_LINUX) {
    syscmd = F_SETLKW;
  } else {
    syscmd = F_GETLK;
  }
  flock.l_pid = Read32(flock_linux.pid);
  if (Read16(flock_linux.type) == F_RDLCK_LINUX) {
    flock.l_type = F_RDLCK;
  } else if (Read16(flock_linux.type) == F_WRLCK_LINUX) {
    flock.l_type = F_WRLCK;
  } else if (Read16(flock_linux.type) == F_UNLCK_LINUX) {
    if (syscmd == F_GETLK)
      return einval();  // bsds allow it but linux doesn't
    flock.l_type = F_UNLCK;
  } else {
    return einval();
  }
  if ((whence = XlatWhence(Read16(flock_linux.whence))) == -1)
    return -1;
  flock.l_whence = whence;
  flock.l_start = Read64(flock_linux.start);
  flock.l_len = Read64(flock_linux.len);
  RESTARTABLE(rc = VfsFcntl(systemfd, syscmd, &flock));
  if (rc != -1 && syscmd == F_GETLK) {
    if (flock.l_type == F_RDLCK) {
      Write16(flock_linux.type, F_RDLCK_LINUX);
    } else if (flock.l_type == F_WRLCK) {
      Write16(flock_linux.type, F_WRLCK_LINUX);
    } else {
      Write16(flock_linux.type, F_UNLCK_LINUX);
    }
    if (flock.l_whence == SEEK_END) {
      Write16(flock_linux.whence, SEEK_END_LINUX);
    } else if (flock.l_whence == SEEK_CUR) {
      Write16(flock_linux.whence, SEEK_CUR_LINUX);
    } else {
      Write16(flock_linux.whence, SEEK_SET_LINUX);
    }
    Write64(flock_linux.start, flock.l_start);
    Write64(flock_linux.len, flock.l_len);
    Write32(flock_linux.pid, flock.l_pid);
    CopyToUserWrite(m, arg, &flock_linux, sizeof(flock_linux));
  }
  return rc;
}

#ifdef HAVE_F_GETOWN_EX
static int UnxlatFownerType(int type) {
  if (type == F_OWNER_TID)
    return F_OWNER_TID_LINUX;
  if (type == F_OWNER_PID)
    return F_OWNER_PID_LINUX;
  if (type == F_OWNER_PGRP)
    return F_OWNER_PGRP_LINUX;
  LOGF("unknown f_owner_ex::type %d", type);
  return einval();
}
#endif

#ifdef F_SETOWN
static int SysFcntlSetownEx(struct Machine *m, i32 fildes, i64 addr) {
  const struct f_owner_ex_linux *gowner;
  if (!(gowner = (const struct f_owner_ex_linux *)SchlepR(m, addr,
                                                          sizeof(*gowner)))) {
    return -1;
  }
#ifdef HAVE_F_GETOWN_EX
  struct f_owner_ex howner;
  switch (Read32(gowner->type)) {
    case F_OWNER_TID_LINUX:
      howner.type = F_OWNER_TID;
      howner.pid = (i32)Read32(gowner->pid);
      break;
    case F_OWNER_PID_LINUX:
      howner.type = F_OWNER_PID;
      howner.pid = (i32)Read32(gowner->pid);
      break;
    case F_OWNER_PGRP_LINUX:
      howner.type = F_OWNER_PGRP;
      howner.pid = (i32)Read32(gowner->pid);
      break;
    default:
      LOGF("unknown f_owner_ex::type %" PRId32, Read32(gowner->type));
      return einval();
  }
  return VfsFcntl(fildes, F_SETOWN_EX, &howner);
#else
  pid_t pid;
  switch (Read32(gowner->type)) {
    case F_OWNER_PID_LINUX:
      pid = (i32)Read32(gowner->pid);
      break;
    case F_OWNER_PGRP_LINUX:
      pid = (i32)-Read32(gowner->pid);
      break;
    case F_OWNER_TID_LINUX:
      // POSIX doesn't specify fcntl() as applying per-thread
      if (!(pid = (i32)Read32(gowner->pid)) || pid == m->system->pid) {
        break;
      }
      // fallthrough
    default:
      LOGF("unknown f_owner_ex::type %" PRId32, Read32(gowner->type));
      return einval();
  }
  return VfsFcntl(fildes, F_SETOWN, pid);
#endif
}
#endif

#ifdef F_GETOWN
static int SysFcntlGetownEx(struct Machine *m, i32 fildes, i64 addr) {
  int rc;
  struct f_owner_ex_linux gowner;
  if (!IsValidMemory(m, addr, sizeof(gowner), PROT_WRITE))
    return -1;
#ifdef HAVE_F_GETOWN_EX
  int type;
  struct f_owner_ex howner;
  if ((rc = VfsFcntl(fildes, F_GETOWN_EX, &howner)) != -1) {
    if ((type = UnxlatFownerType(howner.type)) != -1) {
      Write32(gowner.type, type);
      Write32(gowner.pid, howner.pid);
      CopyToUserWrite(m, addr, &gowner, sizeof(gowner));
    } else {
      rc = -1;
    }
  }
#else
  if ((rc = VfsFcntl(fildes, F_GETOWN)) != -1) {
    if (rc >= 0) {
      Write32(gowner.type, F_OWNER_PID_LINUX);
      Write32(gowner.pid, rc);
    } else {
      Write32(gowner.type, F_OWNER_PGRP_LINUX);
      Write32(gowner.pid, -rc);
    }
    CopyToUserWrite(m, addr, &gowner, sizeof(gowner));
  }
#endif
  return rc;
}
#endif

static int SysFcntl(struct Machine *m, i32 fildes, i32 cmd, i64 arg) {
  int rc, fl;
  struct Fd *fd;
  if (cmd == F_DUPFD_LINUX) {
    return SysDupf(m, fildes, arg, F_DUPFD);
  } else if (cmd == F_DUPFD_CLOEXEC_LINUX) {
    return SysDupf(m, fildes, arg, F_DUPFD_CLOEXEC);
  }
  if (!(fd = GetAndLockFd(m, fildes)))
    return -1;
  if (cmd == F_GETFD_LINUX) {
    rc = (fd->oflags & O_CLOEXEC) ? FD_CLOEXEC_LINUX : 0;
  } else if (cmd == F_GETFL_LINUX) {
    rc = UnXlatOpenFlags(fd->oflags);
  } else if (cmd == F_SETFD_LINUX) {
    if (!(arg & ~FD_CLOEXEC_LINUX)) {
      if (VfsFcntl(fd->fildes, F_SETFD, arg ? FD_CLOEXEC : 0) != -1) {
        fd->oflags &= ~O_CLOEXEC;
        if (arg)
          fd->oflags |= O_CLOEXEC;
        rc = 0;
      } else {
        rc = -1;
      }
    } else {
      rc = einval();
    }
  } else if (cmd == F_SETFL_LINUX) {
    fl = XlatOpenFlags(arg & (O_APPEND_LINUX | O_ASYNC_LINUX | O_DIRECT_LINUX |
                              O_NOATIME_LINUX | O_NDELAY_LINUX));
    if (VfsFcntl(fd->fildes, F_SETFL, fl) != -1) {
      fd->oflags &= ~SETFL_FLAGS;
      fd->oflags |= fl;
      rc = 0;
    } else {
      rc = -1;
    }
  } else if (cmd == F_SETLK_LINUX ||   //
             cmd == F_SETLKW_LINUX ||  //
             cmd == F_GETLK_LINUX) {
    UnlockFd(fd);
    return SysFcntlLock(m, fildes, cmd, arg);
#ifdef F_SETOWN
  } else if (cmd == F_SETOWN_LINUX) {
    rc = VfsFcntl(fd->fildes, F_SETOWN, arg);
#endif
#ifdef F_GETOWN
  } else if (cmd == F_GETOWN_LINUX) {
    rc = VfsFcntl(fd->fildes, F_GETOWN);
#endif
#ifndef DISABLE_NONPOSIX
#ifdef HAVE_F_GETOWN_EX
  } else if (cmd == F_SETOWN_EX_LINUX) {
    rc = SysFcntlSetownEx(m, fd->fildes, arg);
#endif
#ifdef HAVE_F_GETOWN_EX
  } else if (cmd == F_GETOWN_EX_LINUX) {
    rc = SysFcntlGetownEx(m, fd->fildes, arg);
#endif
#endif
  } else {
    LOGF("missing fcntl() command %" PRId32, cmd);
    rc = einval();
  }
  UnlockFd(fd);
  return rc;
}

static ssize_t SysReadlinkat(struct Machine *m, int dirfd, i64 pathaddr,
                             i64 bufaddr, i64 bufsiz) {
  char *buf;
  ssize_t rc;
  const char *path;
#ifdef DISABLE_VFS
  const char *exe;
#endif
  // This system call raises EINVAL when "bufsiz is not positive."
  // ──Quoth the Linux Programmer's Manual § readlink(2). Some libc
  // implementations (e.g. Musl) consider it to be posixly incorrect.
  if (bufsiz <= 0)
    return einval();
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
#ifdef DISABLE_VFS
  // the host either lacks /proc or will tell us the path of blink
  if (!strcmp(path, "/proc/self/exe") && (exe = m->system->elf.exe)) {
    rc = MIN(strlen(exe), (size_t)bufsiz);
    if (CopyToUserWrite(m, bufaddr, (void *)exe, rc) == -1)
      rc = -1;
    return rc;
  }
#endif
  if (!(buf = (char *)AddToFreeList(m, malloc(bufsiz))))
    return -1;
  if ((rc = VfsReadlink(GetDirFildes(dirfd), path, buf, bufsiz)) != -1) {
    if (CopyToUserWrite(m, bufaddr, buf, rc) == -1)
      rc = -1;
  }
  return rc;
}

static int SysChmod(struct Machine *m, i64 path, u32 mode) {
  return SysFchmodat(m, AT_FDCWD_LINUX, path, mode);
}

static int SysTruncate(struct Machine *m, i64 pathaddr, i64 length) {
  int rc, fd;
  const char *path;
  if (length < 0)
    return einval();
  if (length > NUMERIC_MAX(off_t))
    return eoverflow();
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
  RESTARTABLE(fd = VfsOpen(AT_FDCWD, path, O_RDWR | O_CLOEXEC, 0));
  if (fd == -1)
    return -1;
  rc = VfsFtruncate(fd, length);
  VfsClose(fd);
  return rc;
}

static int SysSymlinkat(struct Machine *m, i64 targetpath, i32 newdirfd,
                        i64 linkpath) {
  return VfsSymlink(LoadStr(m, targetpath), GetDirFildes(newdirfd),
                    LoadStr(m, linkpath));
}

static int SysSymlink(struct Machine *m, i64 targetpath, i64 linkpath) {
  return SysSymlinkat(m, targetpath, AT_FDCWD_LINUX, linkpath);
}

static int SysReadlink(struct Machine *m, i64 path, i64 bufaddr, u64 size) {
  return SysReadlinkat(m, AT_FDCWD_LINUX, path, bufaddr, size);
}

static int SysMknodat(struct Machine *m, i32 dirfd, i64 path, i32 mode,
                      u64 dev) {
  _Static_assert(S_IFIFO == 0010000, "");   // pipe
  _Static_assert(S_IFCHR == 0020000, "");   // character device
  _Static_assert(S_IFDIR == 0040000, "");   // directory
  _Static_assert(S_IFBLK == 0060000, "");   // block device
  _Static_assert(S_IFREG == 0100000, "");   // regular file
  _Static_assert(S_IFLNK == 0120000, "");   // symbolic link
  _Static_assert(S_IFSOCK == 0140000, "");  // socket
  _Static_assert(S_IFMT == 0170000, "");    // mask of file types above
  if ((mode & S_IFMT) == S_IFIFO) {
    return VfsMkfifo(GetDirFildes(dirfd), LoadStr(m, path), mode & ~S_IFMT);
  } else {
    LOGF("mknod mode %#o not supported yet", mode);
    return enosys();
  }
}

static int SysMknod(struct Machine *m, i64 path, i32 mode, u64 dev) {
  return SysMknodat(m, AT_FDCWD_LINUX, path, mode, dev);
}

static int XlatPrio(int x) {
  switch (x) {
    XLAT(0, PRIO_PROCESS);
    XLAT(1, PRIO_PGRP);
    XLAT(2, PRIO_USER);
    default:
      return einval();
  }
}

static int SysGetpriority(struct Machine *m, i32 which, u32 who) {
  int rc, syswhich;
  if ((syswhich = XlatPrio(which)) == -1)
    return -1;
  errno = 0;
  rc = getpriority(syswhich, who);
  if (rc == -1 && errno) {
    // xnu says einval when no process matches, e.g. who=-1, but linux
    // says esrch, and only uses einval for invalid `which` arguments
    if (errno == EINVAL)
      errno = ESRCH;
    return -1;
  }
  return MAX(-20, MIN(19, rc)) + 20;
}

static int SysSetpriority(struct Machine *m, i32 which, u32 who, int prio) {
  return setpriority(XlatPrio(which), who, prio);
}

static int XlatUnlinkatFlags(int x) {
  int res = 0;
  if (x & AT_REMOVEDIR_LINUX) {
    res |= AT_REMOVEDIR;
    x &= ~AT_REMOVEDIR_LINUX;
  }
  if (x) {
    LOGF("%s() flags %#x not supported", "unlinkat", x);
    return einval();
  }
  return res;
}

static int SysUnlinkat(struct Machine *m, i32 dirfd, i64 pathaddr, i32 flags) {
  int rc;
  const char *path;
  dirfd = GetDirFildes(dirfd);
  if ((flags = XlatUnlinkatFlags(flags)) == -1)
    return -1;
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
  rc = VfsUnlink(dirfd, path, flags);
#ifndef __linux
  // POSIX.1 says unlink(directory) raises EPERM but on Linux
  // it always raises EISDIR, which is so much less ambiguous
  if (rc == -1 && !flags && errno == EPERM) {
    struct stat st;
    if (!fstatat(dirfd, path, &st, 0) && S_ISDIR(st.st_mode)) {
      errno = EISDIR;
    } else {
      errno = EPERM;
    }
  }
#endif
  return rc;
}

static int SysUnlink(struct Machine *m, i64 pathaddr) {
  return SysUnlinkat(m, AT_FDCWD_LINUX, pathaddr, 0);
}

static int SysRmdir(struct Machine *m, i64 path) {
  return SysUnlinkat(m, AT_FDCWD_LINUX, path, AT_REMOVEDIR_LINUX);
}

static int SysRenameat2(struct Machine *m, int srcdirfd, i64 srcpath,
                        int dstdirfd, i64 dstpathaddr, i32 flags) {
  struct stat st;
  i32 unsupported;
  const char *dstpath;
  i32 supported = RENAME_NOREPLACE_LINUX;
  if ((unsupported = flags & ~supported)) {
    LOGF("%s flags not supported yet: %#" PRIx32, "renameat2", unsupported);
    return einval();
  }
  if (!(dstpath = LoadStr(m, dstpathaddr)))
    return -1;
  // TODO: check for renameat2 in configure script
  if ((flags & RENAME_NOREPLACE_LINUX) &&
      !VfsStat(GetDirFildes(dstdirfd), dstpath, &st, AT_SYMLINK_NOFOLLOW)) {
    errno = EEXIST;
    return -1;
  }
  return VfsRename(GetDirFildes(srcdirfd), LoadStr(m, srcpath),
                   GetDirFildes(dstdirfd), dstpath);
}

static int SysRenameat(struct Machine *m, int srcdirfd, i64 srcpath,
                       int dstdirfd, i64 dstpath) {
  return SysRenameat2(m, srcdirfd, srcpath, dstdirfd, dstpath, 0);
}

static int SysRename(struct Machine *m, i64 src, i64 dst) {
  return SysRenameat(m, AT_FDCWD_LINUX, src, AT_FDCWD_LINUX, dst);
}

static int XlatLinkatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    res |= AT_SYMLINK_FOLLOW;
    x &= ~AT_SYMLINK_FOLLOW_LINUX;
  }
  if (x) {
    LOGF("%s() flags %d not supported", "linkat", x);
    return -1;
  }
  return res;
}

static i32 SysLinkat(struct Machine *m,  //
                     i32 olddirfd,       //
                     i64 oldpath,        //
                     i32 newdirfd,       //
                     i64 newpath,        //
                     i32 flags) {
  int fildes;
  const char *oldname, *newname;
  if (!(oldname = LoadStr(m, oldpath)) || !(newname = LoadStr(m, newpath)))
    return -1;
  if ((flags & AT_SYMLINK_FOLLOW_LINUX) && IsTmpfilePath(m, oldname, &fildes))
    return LinkTmpfile(m, fildes, GetDirFildes(newdirfd), newname);
  return VfsLink(GetDirFildes(olddirfd), oldname, GetDirFildes(newdirfd),
                 newname, XlatLinkatFlags(flags));
}

static int SysLink(struct Machine *m, i64 existingpath, i64 newpath) {
  return SysLinkat(m, AT_FDCWD_LINUX, existingpath, AT_FDCWD_LINUX, newpath, 0);
}

static bool IsBlinkSig(struct System *s, int sig) {
  unassert(1 <= sig && sig <= 64);
  return !!(s->blinksigs & ((u64)1 << (sig - 1)));
}

static void ResetTimerDispositions(struct System *s) {
  struct itimerval it;
  memset(&it, 0, sizeof(it));
  setitimer(ITIMER_REAL, &it, 0);
}

static void ResetSignalDispositions(struct System *s) {
  int sig;
  int syssig;
  LOCK(&s->sig_lock);
  for (sig = 1; sig <= 64; ++sig) {
    if (!IsBlinkSig(s, sig) &&
        Read64(s->hands[sig - 1].handler) != SIG_IGN_LINUX &&
        Read64(s->hands[sig - 1].handler) != SIG_DFL_LINUX &&
        (syssig = XlatSignal(sig)) != -1) {
      Write64(s->hands[sig - 1].handler, SIG_DFL_LINUX);
      SetHostSignalDefault(sig);
    }
  }
  UNLOCK(&s->sig_lock);
}

static void ExecveBlink(struct Machine *m, char *prog, char **argv,
                        char **envp) {
  char *execfn;
  sigset_t block;
  if (m->system->exec) {
    // it's worth blocking signals on the outside of the if statement
    // since open() during the executable check, might possibly EINTR
    // and the same could apply to calling close() on our cloexec fds
    execfn = prog;
    sigfillset(&block);
    unassert(!pthread_sigmask(SIG_BLOCK, &block, &m->system->exec_sigmask));
    if (CanEmulateExecutable(m, &prog, &argv)) {
      // point of no return
      // prog/argv/envp are copied onto the freelist
      m->sysdepth = 0;
      CollectPageLocks(m);
      // TODO(jart): Prevent possibility of stack overflow.
      SYS_LOGF("m->system->exec(%s)", prog);
      SysCloseExec(m->system);
      ResetTimerDispositions(m->system);
      ResetSignalDispositions(m->system);
      ReleaseMachineFutex(m);
      ReapProcessFutexes(m->system->pid);
      _Exit(m->system->exec(execfn, prog, argv, envp));
    }
    unassert(!pthread_sigmask(SIG_SETMASK, &m->system->exec_sigmask, 0));
  }
}

static int SysExecve(struct Machine *m, i64 pa, i64 aa, i64 ea) {
  char *prog, **argv, **envp;
  if (!(prog = CopyStr(m, pa)))
    return -1;
  if (!(argv = CopyStrList(m, aa)))
    return -1;
  if (!(envp = CopyStrList(m, ea)))
    return -1;
  LOCK(&m->system->exec_lock);
  ExecveBlink(m, prog, argv, envp);
  SYS_LOGF("execve(%s)", prog);
  VfsExecve(prog, argv, envp);
  UNLOCK(&m->system->exec_lock);
  return -1;
}

static int SysPtrace(struct Machine *m, i64 req, i32 pid, i64 addr, i64 data) {
#ifdef HAVE_THREADS
  struct Machine *target = NULL;
  LOCK(&m->system->machines_lock);
  for (struct Dll *e = dll_first(m->system->machines); e;
       e = dll_next(m->system->machines, e)) {
    struct Machine *om = MACHINE_CONTAINER(e);
    if (om->tid == pid) {
      target = om;
      break;
    }
  }
  if (!target) {
    UNLOCK(&m->system->machines_lock);
    return esrch();
  }
  if (req == 16 /* PTRACE_ATTACH */ || req == 0x4206 /* PTRACE_SEIZE */) {
    atomic_store_explicit(&target->orbi_ptrace_stop_req, true, memory_order_release);
    atomic_store_explicit(&target->attention, true, memory_order_release);
    UNLOCK(&m->system->machines_lock);
    for (int w = 0; w < 2500; ++w) {
      if (target->insyscall ||
          atomic_load_explicit(&target->orbi_ptrace_stopped, memory_order_acquire)) {
        break;
      }
      usleep(20);
    }
    if (req == 16) {
      atomic_store_explicit(&target->orbi_wait_stop_pending, true, memory_order_release);
    }
    return 0;
  }
  if (req == 0x4207 /* PTRACE_INTERRUPT */) {
    atomic_store_explicit(&target->orbi_wait_stop_pending, true, memory_order_release);
    UNLOCK(&m->system->machines_lock);
    return 0;
  }
  if (req == 17 /* PTRACE_DETACH */ || req == 7 /* PTRACE_CONT */) {
    atomic_store_explicit(&target->orbi_ptrace_stop_req, false, memory_order_release);
    atomic_store_explicit(&target->orbi_ptrace_stopped, false, memory_order_release);
    UNLOCK(&m->system->machines_lock);
    return 0;
  }
  if (req == 12 /* PTRACE_GETREGS */ || req == 0x4204 /* PTRACE_GETREGSET */) {
    u64 regs[27] = {0};
    regs[0]  = Read64(target->r15);
    regs[1]  = Read64(target->r14);
    regs[2]  = Read64(target->r13);
    regs[3]  = Read64(target->r12);
    regs[4]  = Read64(target->bp);
    regs[5]  = Read64(target->bx);
    regs[6]  = Read64(target->r11);
    regs[7]  = Read64(target->r10);
    regs[8]  = Read64(target->r9);
    regs[9]  = Read64(target->r8);
    regs[10] = Read64(target->ax);
    regs[11] = Read64(target->cx);
    regs[12] = Read64(target->dx);
    regs[13] = Read64(target->si);
    regs[14] = Read64(target->di);
    regs[15] = Read64(target->ax);
    regs[16] = target->ip;
    regs[17] = 0x33ULL;
    regs[18] = target->flags;
    regs[19] = Read64(target->sp);
    regs[20] = 0x2bULL;
    regs[21] = (u64)target->fs.base;
    regs[22] = (u64)target->gs.base;
    UNLOCK(&m->system->machines_lock);
    if (req == 12) {
      if (CopyToUserWrite(m, data, regs, sizeof(regs)) == -1) return -1;
      return 0;
    }
    if (addr != 1 /* NT_PRSTATUS */) return einval();
    u64 iov[2] = {0, 0};
    if (CopyFromUserRead(m, iov, data, 16) == -1) return -1;
    size_t clen = iov[1] < sizeof(regs) ? (size_t)iov[1] : sizeof(regs);
    if (clen > 0 && CopyToUserWrite(m, (i64)iov[0], regs, clen) == -1) return -1;
    iov[1] = clen;
    if (CopyToUserWrite(m, data, iov, 16) == -1) return -1;
    return 0;
  }
  UNLOCK(&m->system->machines_lock);
  if (req == 1 /* PTRACE_PEEKTEXT */ || req == 2 /* PTRACE_PEEKDATA */) {
    u64 val = 0;
    if (CopyFromUserRead(m, &val, addr, 8) == -1) return -1;
    if (data && CopyToUserWrite(m, data, &val, 8) == -1) return -1;
    return 0;
  }
  return 0;
#else
  return enosys();
#endif
}

static int SysWait4(struct Machine *m, int pid, i64 opt_out_wstatus_addr,
                    int options, i64 opt_out_rusage_addr) {
  int rc;
  int wstatus;
  i32 gwstatus;
  u8 gwstatusb[4];
  struct rusage hrusage;
  struct rusage_linux grusage;
  int raw_options = options;
  if ((options = XlatWait(options)) == -1)
    return -1;
  if ((opt_out_wstatus_addr && !IsValidMemory(m, opt_out_wstatus_addr,
                                              sizeof(gwstatusb), PROT_WRITE)) ||
      (opt_out_rusage_addr &&
       !IsValidMemory(m, opt_out_rusage_addr, sizeof(grusage), PROT_WRITE))) {
    return -1;
  }
#ifdef HAVE_THREADS
  if (m->is_vm_tracer) {
    int stopped_tid = -1;
    LOCK(&m->system->machines_lock);
    for (struct Dll *e = dll_first(m->system->machines); e;
         e = dll_next(m->system->machines, e)) {
      struct Machine *om = MACHINE_CONTAINER(e);
      if (pid > 0 && om->tid != pid) continue;
      bool exp = true;
      if (atomic_compare_exchange_strong(&om->orbi_wait_stop_pending, &exp, false)) {
        stopped_tid = om->tid;
        break;
      }
    }
    UNLOCK(&m->system->machines_lock);
    if (stopped_tid > 0) {
      if (opt_out_wstatus_addr) {
        Write32(gwstatusb, (19 /* SIGSTOP */ << 8) | 0x7f);
        CopyToUserWrite(m, opt_out_wstatus_addr, gwstatusb, 4);
      }
      return stopped_tid;
    }
    if (options & WNOHANG) return 0;
  }
  {
    int tr_tid = atomic_load_explicit(&g_orbi_vm_tracer_tid, memory_order_acquire);
    if (tr_tid > 0 && (pid == tr_tid || pid == -1)) {
      if (options & WNOHANG) {
        if (!atomic_load_explicit(&g_orbi_vm_tracer_done, memory_order_acquire)) {
          if (pid == tr_tid) return 0;
        } else {
          atomic_store_explicit(&g_orbi_vm_tracer_tid, 0, memory_order_release);
          if (opt_out_wstatus_addr) {
            Write32(gwstatusb, g_orbi_vm_tracer_status);
            CopyToUserWrite(m, opt_out_wstatus_addr, gwstatusb, 4);
          }
          return tr_tid;
        }
      } else if (pid == tr_tid || (raw_options & 0x40000000 /* __WALL */)) {
        while (!atomic_load_explicit(&g_orbi_vm_tracer_done, memory_order_acquire)) {
          usleep(100);
        }
        atomic_store_explicit(&g_orbi_vm_tracer_tid, 0, memory_order_release);
        if (opt_out_wstatus_addr) {
          Write32(gwstatusb, g_orbi_vm_tracer_status);
          CopyToUserWrite(m, opt_out_wstatus_addr, gwstatusb, 4);
        }
        return tr_tid;
      }
    }
  }
#endif
#ifdef HAVE_WAIT4
  if (__builtin_expect(g_orbi_warp_enabled, 0) && !(options & WNOHANG)) OrbiRrEnterBlocking(0);
  RESTARTABLE(rc = wait4(pid, &wstatus, options, &hrusage));
  if (__builtin_expect(g_orbi_warp_enabled, 0) && !(options & WNOHANG)) OrbiRrLeaveBlocking();
#else
  memset(&hrusage, 0, sizeof(hrusage));
  if (opt_out_rusage_addr && (!pid || pid == -1)) {
    LOGF("wait4(rusage) with indeterminate pid not possible on this platform");
  } else {
    getrusage(pid < 0 ? -pid : pid, &hrusage);
  }
  if (__builtin_expect(g_orbi_warp_enabled, 0) && !(options & WNOHANG)) OrbiRrEnterBlocking(0);
  RESTARTABLE(rc = waitpid(pid, &wstatus, options));
  if (__builtin_expect(g_orbi_warp_enabled, 0) && !(options & WNOHANG)) OrbiRrLeaveBlocking();
#endif
  if (rc != -1 && rc != 0) {
    if (opt_out_wstatus_addr) {
#ifdef WIFCONTINUED
      if (WIFCONTINUED(wstatus)) {
        gwstatus = 0xffff;
        SYS_LOGF("pid %d continued", rc);
      } else
#endif
          if (WIFEXITED(wstatus)) {
        int exitcode = WEXITSTATUS(wstatus) & 255;
        int gsig = 0;
        if (g_bus && rc > 0 && exitcode >= 129 && exitcode <= 192) {
          struct ChildRssSlot *tslot = &g_bus->child_rss[rc & (kChildRssSlots - 1)];
          if (atomic_load_explicit(&tslot->pid, memory_order_acquire) == rc) {
            gsig = atomic_exchange_explicit(&tslot->termsig, 0, memory_order_acq_rel);
          }
        }
        if (gsig > 0) {
          gwstatus = gsig & 127;
        } else {
          gwstatus = exitcode << 8;
        }
        SYS_LOGF("pid %d exited %d", rc, exitcode);
      } else if (WIFSTOPPED(wstatus)) {
        int stopsig;
        stopsig = UnXlatSignal(WSTOPSIG(wstatus));
        gwstatus = stopsig << 8 | 127;
        SYS_LOGF("pid %d stopped %s", rc, DescribeSignal(stopsig));
      } else {
        int termsig;
        unassert(WIFSIGNALED(wstatus));
        termsig = UnXlatSignal(WTERMSIG(wstatus));
        SYS_LOGF("pid %d terminated %s", rc, DescribeSignal(termsig));
        gwstatus = termsig & 127;
      }
      Write32(gwstatusb, gwstatus);
      CopyToUserWrite(m, opt_out_wstatus_addr, gwstatusb, sizeof(gwstatusb));
    }
    if (opt_out_rusage_addr) {
      XlatRusageToLinux(&grusage, &hrusage);
      if (g_bus && rc > 0) {
        struct ChildRssSlot *slot = &g_bus->child_rss[rc & (kChildRssSlots - 1)];
        if (atomic_load_explicit(&slot->pid, memory_order_acquire) == rc) {
          long ch_hwm = atomic_load_explicit(&slot->hwm_pages, memory_order_acquire);
          if (ch_hwm > 0) {
            Write64(grusage.maxrss, (u64)ch_hwm * 4ULL);
          }
        }
      }
      CopyToUserWrite(m, opt_out_rusage_addr, &grusage, sizeof(grusage));
    }
  }
  return rc;
}

static int SysGetrusage(struct Machine *m, i32 resource, i64 rusageaddr) {
  int rc;
  struct rusage hrusage;
  struct rusage_linux grusage;
  if ((rc = getrusage(XlatRusage(resource), &hrusage)) != -1) {
    XlatRusageToLinux(&grusage, &hrusage);
    if (resource == 0 || resource == 1) {
      /* RUSAGE_SELF / RUSAGE_THREAD: exact guest peak RSS in KiB */
      long cur_p = atomic_load_explicit(&m->system->rss, memory_order_relaxed);
      long hwm_p = atomic_load_explicit(&g_orbi_rss_hwm_pages, memory_order_relaxed);
      if (hwm_p < cur_p) hwm_p = cur_p;
      if (hwm_p < 1) hwm_p = 1;
      Write64(grusage.maxrss, (u64)hwm_p * 4ULL);
      /* Isolate guest page-fault counters from host MAP_JIT/Mach faults */
      long g_minflt = atomic_load_explicit(&m->system->memstat.committed, memory_order_relaxed);
      Write64(grusage.minflt, g_minflt > 0 ? (u64)g_minflt : 0);
      Write64(grusage.majflt, 0);
      Write64(grusage.ixrss, 0);
      Write64(grusage.idrss, 0);
      Write64(grusage.isrss, 0);
      Write64(grusage.nswap, 0);
    } else if (resource == -1 && g_bus) {
      /* RUSAGE_CHILDREN: exact peak child guest RSS in KiB */
      long ch_p = atomic_load_explicit(&g_bus->max_children_hwm_pages, memory_order_acquire);
      if (ch_p > 0) {
        Write64(grusage.maxrss, (u64)ch_p * 4ULL);
      }
    }
    if (CopyToUserWrite(m, rusageaddr, &grusage, sizeof(grusage)) == -1) {
      rc = -1;
    }
  }
  return rc;
}

// returns true if blink keeps track of resource limit itself, which is
// the case for the ones it enforces, as well as the ones the host lacks
// (e.g. macOS doesn't have RLIMIT_NICE) since those are inconsequential
static bool IsSupportedResourceLimit(int resource) {
  if (resource == RLIMIT_AS_LINUX ||    //
      resource == RLIMIT_DATA_LINUX ||  //
      resource == RLIMIT_NOFILE_LINUX) {
    return true;
  }
  return 0 <= resource && resource < RLIM_NLIMITS_LINUX &&
         XlatResource(resource) == -1;
}

static void GetResourceLimit_(struct Machine *m, int resource,
                              struct rlimit_linux *lux) {
  LOCK(&m->system->mmap_lock);
  memcpy(lux, m->system->rlim + resource, sizeof(*lux));
  UNLOCK(&m->system->mmap_lock);
}

static int SetResourceLimit(struct Machine *m, int resource,
                            const struct rlimit_linux *lux) {
  int rc;
  LOCK(&m->system->mmap_lock);
  if (Read64(lux->cur) <= Read64(m->system->rlim[resource].max) &&
      Read64(lux->max) <= Read64(m->system->rlim[resource].max)) {
    memcpy(m->system->rlim + resource, lux, sizeof(*lux));
    rc = 0;
  } else {
    rc = eperm();
  }
  UNLOCK(&m->system->mmap_lock);
  return rc;
}

static int SysGetrlimit(struct Machine *m, i32 resource, i64 rlimitaddr) {
  int rc;
  struct rlimit rlim;
  struct rlimit_linux lux;
  if (IsSupportedResourceLimit(resource)) {
    GetResourceLimit_(m, resource, &lux);
    return CopyToUserWrite(m, rlimitaddr, &lux, sizeof(lux));
  }
  if ((rc = getrlimit(XlatResource(resource), &rlim)) != -1) {
    XlatRlimitToLinux(&lux, &rlim);
    if (CopyToUserWrite(m, rlimitaddr, &lux, sizeof(lux)) == -1)
      rc = -1;
  }
  return rc;
}

static int SysSetrlimit(struct Machine *m, i32 resource, i64 rlimitaddr) {
  int sysresource;
  struct rlimit rlim;
  const struct rlimit_linux *lux;
  if (!(lux = (const struct rlimit_linux *)SchlepR(m, rlimitaddr,
                                                   sizeof(*lux)))) {
    return -1;
  }
  if (IsSupportedResourceLimit(resource)) {
    return SetResourceLimit(m, resource, lux);
  }
  if ((sysresource = XlatResource(resource)) == -1)
    return -1;
  XlatLinuxToRlimit(sysresource, &rlim, lux);
  return setrlimit(sysresource, &rlim);
}

static int SysPrlimit(struct Machine *m, i32 pid, i32 resource,
                      i64 new_rlimit_addr, i64 old_rlimit_addr) {
  if (pid && pid != m->system->pid) {
    return eperm();
  }
#ifndef TINY
  if ((old_rlimit_addr &&
       !IsValidMemory(m, old_rlimit_addr, sizeof(struct rlimit_linux),
                      PROT_WRITE)) &&
      (new_rlimit_addr &&
       !IsValidMemory(m, new_rlimit_addr, sizeof(struct rlimit_linux),
                      PROT_READ))) {
    return -1;
  }
#endif
  if ((old_rlimit_addr && SysGetrlimit(m, resource, old_rlimit_addr) == -1) ||
      (new_rlimit_addr && SysSetrlimit(m, resource, new_rlimit_addr) == -1)) {
    return -1;
  }
  return 0;
}

static int SysSysinfo(struct Machine *m, i64 siaddr) {
  struct sysinfo_linux si;
  if (sysinfo_linux(&si) == -1)
    return -1;
  CopyToUserWrite(m, siaddr, &si, sizeof(si));
  return 0;
}

static i64 SysGetcwd(struct Machine *m, i64 bufaddr, i64 size) {
  i64 res;
  size_t n;
  char buf[PATH_MAX + 1];
  if (size < 0)
    return enomem();
  if (VfsGetcwd(buf, sizeof(buf))) {
    n = strlen(buf) + 1;
    if (size < n) {
      res = erange();
    } else if (CopyToUserWrite(m, bufaddr, buf, n) != -1) {
      res = n;
    } else {
      res = -1;
    }
  } else {
    res = -1;
  }
  return res;
}

static ssize_t SysGetrandom(struct Machine *m, i64 a, size_t n, int f) {
  char *p;
  ssize_t rc;
  int besteffort, unsupported;
  f &= GRND_NONBLOCK_LINUX | GRND_RANDOM_LINUX;
  if (n) {
    if (!(p = (char *)AddToFreeList(m, malloc(n))))
      return -1;
    RESTARTABLE(rc = GetRandom(p, n, f));
    if (rc != -1) {
      if (CopyToUserWrite(m, a, p, rc) == -1) {
        rc = -1;
      }
    }
  } else {
    rc = 0;
  }
  return rc;
}

void OnSignal(int sig, siginfo_t *si, void *uc) {
  SIG_LOGF("OnSignal(%s)", DescribeSignal(UnXlatSignal(sig)));
  EnqueueSignal(g_machine, UnXlatSignal(sig));
}

static int SysSigaction(struct Machine *m, int sig, i64 act, i64 old,
                        u64 sigsetsize) {
  int syssig;
  u64 flags = 0;
  i64 handler = 0;
  bool isignored = false;
  struct sigaction syshand;
  struct sigaction_linux hand;
  u32 supported = SA_SIGINFO_LINUX |    //
                  SA_RESTART_LINUX |    //
                  SA_ONSTACK_LINUX |    //
                  SA_NODEFER_LINUX |    //
                  SA_RESTORER_LINUX |   //
                  SA_RESETHAND_LINUX |  //
#ifdef SA_NOCLDWAIT
                  SA_NOCLDWAIT_LINUX |  //
#endif
                  SA_NOCLDSTOP_LINUX;
  if (sigsetsize != 8)
    return einval();
  if (!(1 <= sig && sig <= 64))
    return einval();
  if (sig == SIGKILL_LINUX || sig == SIGSTOP_LINUX)
    return einval();
  if (old && !IsValidMemory(m, old, sizeof(hand), PROT_WRITE))
    return -1;
  memset(&hand, 0, sizeof(hand));
  if (act) {
    if (CopyFromUserRead(m, &hand, act, sizeof(hand)) == -1)
      return -1;
    flags = Read64(hand.flags);
    handler = Read64(hand.handler);
    if (handler == SIG_IGN_LINUX) {
      flags &= ~SA_NOCLDWAIT_LINUX;
    }
    if (flags & ~supported) {
      LOGF("unrecognized sigaction() flags: %#" PRIx64, flags & ~supported);
      return einval();
    }
    switch (handler) {
      case SIG_DFL_LINUX:
        isignored = IsSignalIgnoredByDefault(sig);
        break;
      case SIG_IGN_LINUX:
        isignored = true;
        break;
      default:
        if (!(flags & SA_RESTORER_LINUX)) {
          LOGF("sigaction() flags missing SA_RESTORER");
          return einval();
        }
        if (!IsValidMemory(m, Read64(hand.restorer), 1, PROT_EXEC)) {
          LOGF("sigaction() SA_RESTORER at %" PRIx64 " isn't executable",
               Read64(hand.restorer));
          return -1;
        }
        break;
    }
  }
  LOCK(&m->system->sig_lock);
  if (old) {
    CopyToUserWrite(m, old, &m->system->hands[sig - 1], sizeof(hand));
  }
  if (act) {
    m->system->hands[sig - 1] = hand;
    if (isignored) {
      m->signals &= ~((u64)1 << (sig - 1));
    }
    if ((syssig = XlatSignal(sig)) != -1 && !IsBlinkSig(m->system, sig)) {
      sigfillset(&syshand.sa_mask);
      syshand.sa_flags = SA_SIGINFO;
      if (flags & SA_NOCLDSTOP_LINUX)
        syshand.sa_flags |= SA_NOCLDSTOP;
#ifdef SA_NOCLDWAIT
      if (flags & SA_NOCLDWAIT_LINUX)
        syshand.sa_flags |= SA_NOCLDWAIT;
#endif
      switch (handler) {
        case SIG_DFL_LINUX:
          if (IsSignalDefaultEmulated(sig)) {
            syshand.sa_sigaction = OnSignal;
          } else {
            syshand.sa_handler = SIG_DFL;
          }
          break;
        case SIG_IGN_LINUX:
          syshand.sa_handler = SIG_IGN;
          break;
        default:
          syshand.sa_sigaction = OnSignal;
          break;
      }
      if (sigaction(syssig, &syshand, 0)) {
        LOGF("system sigaction(%s) returned %s", DescribeSignal(sig),
             DescribeHostErrno(errno));
      }
    }
  }
  UNLOCK(&m->system->sig_lock);
  return 0;
}

// some kernels won't schedule ITIMER_REAL more than 100,000,000 seconds
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#define HAVE_ITIMER_LIMIT
#endif

// some kernels coalesce timers by making them fire late, by an amount
// that's proportional to the duration, e.g. 5% by default on FreeBSD
#if defined(__APPLE__) || defined(__FreeBSD__)
#define HAVE_TIMER_LEEWAY
#endif

#ifdef HAVE_ITIMER_LIMIT
// XNU and the BSDs won't schedule ITIMER_REAL more than 100,000,000 seconds
// (~3 years) in the future, so larger requests get clamped. We remember the
// deadline that was actually requested, so that alarm(), getitimer() and
// setitimer() report the remaining time which linux programs would expect.
#define kMaxItimerSecs 100000000

// clamps new timer value to what the host supports, returning true if the
// requested value was too large, in which case *deadline is computed
static bool ClampItimerReal(struct itimerval *it, struct timespec *deadline) {
  if (it->it_interval.tv_sec > kMaxItimerSecs)
    it->it_interval.tv_sec = kMaxItimerSecs;
  if (it->it_value.tv_sec <= kMaxItimerSecs)
    return false;
  *deadline = AddTime(GetMonotonic(), FromSeconds(it->it_value.tv_sec));
  it->it_value.tv_sec = kMaxItimerSecs;
  return true;
}

// fixes old timer value reported by host, if we had clamped it earlier
static void UnclampItimerReal(struct System *s, struct itimerval *it) {
  struct timespec now, left;
  if (!s->alarm_clamped)
    return;
  if (!it->it_value.tv_sec && !it->it_value.tv_usec)
    return;
  now = GetMonotonic();
  if (CompareTime(now, s->alarm_deadline) < 0) {
    left = SubtractTime(s->alarm_deadline, now);
    it->it_value.tv_sec = left.tv_sec;
    it->it_value.tv_usec = left.tv_nsec / 1000;
  }
}
#endif

static int Getitimer(struct Machine *m, int which, struct itimerval *it) {
  int rc;
#ifdef HAVE_ITIMER_LIMIT
  if (which == ITIMER_REAL_LINUX) {
    LOCK(&m->system->sig_lock);
    if ((rc = getitimer(ITIMER_REAL, it)) != -1)
      UnclampItimerReal(m->system, it);
    UNLOCK(&m->system->sig_lock);
    return rc;
  }
#endif
  return getitimer(UnXlatItimer(which), it);
}

static int Setitimer(struct Machine *m, int which, struct itimerval *neu,
                     struct itimerval *old) {
  int rc;
#ifdef HAVE_ITIMER_LIMIT
  if (which == ITIMER_REAL_LINUX) {
    bool clamped = false;
    struct timespec deadline = {0, 0};
    if (neu)
      clamped = ClampItimerReal(neu, &deadline);
    LOCK(&m->system->sig_lock);
    if ((rc = setitimer(ITIMER_REAL, neu, old)) != -1) {
      UnclampItimerReal(m->system, old);
      if (neu) {
        m->system->alarm_clamped = clamped;
        m->system->alarm_deadline = deadline;
      }
    }
    UNLOCK(&m->system->sig_lock);
    return rc;
  }
#endif
  return setitimer(UnXlatItimer(which), neu, old);
}

static int SysGetitimer(struct Machine *m, int which, i64 curvaladdr) {
  int rc;
  struct itimerval it;
  struct itimerval_linux git;
  if ((rc = Getitimer(m, which, &it)) != -1) {
    XlatItimervalToLinux(&git, &it);
    CopyToUserWrite(m, curvaladdr, &git, sizeof(git));
  }
  return rc;
}

static int SysSetitimer(struct Machine *m, int which, i64 neuaddr,
                        i64 oldaddr) {
  int rc;
  struct itimerval_linux gold;
  struct itimerval neu, *neup, old;
  const struct itimerval_linux *git = 0;
  if ((neuaddr && !(git = (const struct itimerval_linux *)SchlepR(
                        m, neuaddr, sizeof(*git)))) ||
      (oldaddr && !IsValidMemory(m, oldaddr, sizeof(gold), PROT_WRITE))) {
    return -1;
  }
  if (git) {
    XlatLinuxToItimerval(&neu, git);
    neup = &neu;
  } else {
    neup = 0;
  }
  if ((rc = Setitimer(m, which, neup, &old)) != -1) {
    if (oldaddr) {
      XlatItimervalToLinux(&gold, &old);
      CopyToUserWrite(m, oldaddr, &gold, sizeof(gold));
    }
  }
  return rc;
}

// Sleeps for a relative amount of time on the host.
//
// XNU and FreeBSD add "leeway" to timers so they can coalesce wakeups,
// and the amount added is roughly proportional to the requested duration,
// e.g. 10ms sleeps usually take 11ms or more on macOS. To be as precise
// as Linux, we sleep for 3/4 of the remaining time until little remains.
// That costs a few extra wakeups, but avoids overshooting by more than a
// few microseconds.
static int HostNanosleep(const struct timespec *req, struct timespec *rem) {
  if (__builtin_expect(g_orbi_warp_enabled || g_orbi_rr_enabled, 0)) {
    int64_t rns = (int64_t)req->tv_sec * 1000000000LL + req->tv_nsec;
    int64_t rem_ns = 0;
    int r = OrbiRrSleepNs(rns, &rem_ns);
    if (r != 0 && rem) {
      rem->tv_sec = (time_t)(rem_ns / 1000000000LL);
      rem->tv_nsec = (long)(rem_ns % 1000000000LL);
    }
    return r;
  }
#ifdef HAVE_TIMER_LEEWAY
  clockid_t clock;
  struct timespec now, deadline, ts;
  // use the same host clock as the guest's CLOCK_MONOTONIC, so that if
  // the guest measures how long it slept, it'll never see an undershoot
  unassert(!XlatClock(CLOCK_MONOTONIC_LINUX, &clock));
  unassert(!clock_gettime(clock, &now));
  deadline = AddTime(now, *req);
  for (;;) {
    if (CompareTime(now, deadline) >= 0)
      return 0;
    ts = SubtractTime(deadline, now);
    if (ts.tv_sec || ts.tv_nsec > 50000) {
      struct timespec quarter;
      quarter.tv_sec = ts.tv_sec / 4;
      quarter.tv_nsec = ts.tv_sec % 4 * 250000000 + ts.tv_nsec / 4;
      ts = SubtractTime(ts, quarter);
    }
    if (nanosleep(&ts, 0)) {
      if (errno == EINTR && rem) {
        unassert(!clock_gettime(clock, &now));
        if (CompareTime(now, deadline) < 0) {
          *rem = SubtractTime(deadline, now);
        } else {
          *rem = GetZeroTime();
        }
      }
      return -1;
    }
    unassert(!clock_gettime(clock, &now));
  }
#else
  return nanosleep(req, rem);
#endif
}

static int SysNanosleep(struct Machine *m, i64 req, i64 rem) {
  struct timespec_linux gt;
  const struct timespec_linux *gtp;
  struct timespec ts, now, deadline;
  now = GetTime();
  if ((rem && !IsValidMemory(m, rem, sizeof(gtp), PROT_WRITE)) ||
      !(gtp = (const struct timespec_linux *)SchlepR(m, req, sizeof(*gtp)))) {
    return -1;
  }
  ts.tv_sec = Read64(gtp->sec);
  ts.tv_nsec = Read64(gtp->nsec);
  if (ts.tv_sec < 0)
    return einval();
  if (!(0 <= ts.tv_nsec && ts.tv_nsec < 1000000000))
    return einval();
  if (__builtin_expect(g_orbi_warp_enabled || g_orbi_rr_enabled, 0)) {
    int64_t rns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    int64_t rem_ns = 0;
    if (OrbiRrSleepNs(rns, &rem_ns) != 0) {
      if (CheckInterrupt(m, false) && rem) {
        Write64(gt.sec, rem_ns / 1000000000LL);
        Write64(gt.nsec, rem_ns % 1000000000LL);
        CopyToUserWrite(m, rem, &gt, sizeof(gt));
      }
      return -1;
    }
    return 0;
  }
  deadline = AddTime(now, ts);
  for (;;) {
    if (CompareTime(now, deadline) >= 0)
      return 0;
    ts = SubtractTime(deadline, now);
    if (HostNanosleep(&ts, 0)) {
      unassert(errno == EINTR);
      // this may run a guest signal handler before returning
      if (CheckInterrupt(m, false)) {
        // a signal was delivered or is about to be delivered
        if (rem) {
          // rem is only updated when -1 w/ eintr is returned
          now = GetTime();
          if (CompareTime(now, deadline) < 0) {
            ts = SubtractTime(deadline, now);
          } else {
            ts = GetZeroTime();
          }
          Write64(gt.sec, ts.tv_sec);
          Write64(gt.nsec, ts.tv_nsec);
          CopyToUserWrite(m, rem, &gt, sizeof(gt));
        }
        return -1;
      }
    }
    // sleep apis aren't nearly as fast and reliable as time apis
    // even if nanosleep() claims it slept the full time we check
    now = GetTime();
  }
}

static int SysClockNanosleep(struct Machine *m, int clock, int flags,
                             i64 reqaddr, i64 remaddr) {
  int rc;
  clockid_t sysclock;
  struct timespec req, rem;
  struct timespec_linux gtimespec;
  if (XlatClock(clock, &sysclock) == -1)
    return -1;
  if (flags & ~TIMER_ABSTIME_LINUX)
    return einval();
  if (CopyFromUserRead(m, &gtimespec, reqaddr, sizeof(gtimespec)) == -1) {
    return -1;
  }
  req.tv_sec = Read64(gtimespec.sec);
  req.tv_nsec = Read64(gtimespec.nsec);
  if (__builtin_expect(g_orbi_warp_enabled || g_orbi_rr_enabled, 0)) {
    int64_t rns = 0;
    if (flags & TIMER_ABSTIME_LINUX) {
      struct timespec cur;
      int knd = (clock == CLOCK_REALTIME_LINUX) ? ORBI_CLK_REALTIME : ORBI_CLK_MONOTONIC;
      OrbiRrClockGettime(knd, sysclock, &cur);
      if (CompareTime(cur, req) < 0) {
        struct timespec d = SubtractTime(req, cur);
        rns = (int64_t)d.tv_sec * 1000000000LL + d.tv_nsec;
      }
    } else {
      rns = (int64_t)req.tv_sec * 1000000000LL + req.tv_nsec;
    }
    int64_t rem_ns = 0;
    if (rns > 0 && OrbiRrSleepNs(rns, &rem_ns) != 0) {
      if (CheckInterrupt(m, false) && !(flags & TIMER_ABSTIME_LINUX) && remaddr) {
        Write64(gtimespec.sec, rem_ns / 1000000000LL);
        Write64(gtimespec.nsec, rem_ns % 1000000000LL);
        CopyToUserWrite(m, remaddr, &gtimespec, sizeof(gtimespec));
      }
      return -1;
    }
    return 0;
  }
TryAgain:
#if defined(TIMER_ABSTIME) && !defined(__OpenBSD__)
  flags = flags & TIMER_ABSTIME_LINUX ? TIMER_ABSTIME : 0;
  if ((rc = clock_nanosleep(sysclock, flags, &req, &rem))) {
    errno = rc;
    rc = -1;
  }
#else
  if (!flags) {
    // relative sleeps work the same for all clocks that track time
    // passing, e.g. CLOCK_UPTIME_RAW which XNU uses for monotonic
    if (sysclock != CLOCK_PROCESS_CPUTIME_ID &&
        sysclock != CLOCK_THREAD_CPUTIME_ID) {
      rc = HostNanosleep(&req, &rem);
    } else {
      rc = einval();
    }
  } else {
    struct timespec now;
    if (!(rc = clock_gettime(sysclock, &now))) {
      if (CompareTime(now, req) < 0) {
        req = SubtractTime(req, now);
        rc = HostNanosleep(&req, &rem);
      } else {
        rc = 0;
      }
    }
  }
#endif
  if (rc == -1 && errno == EINTR) {
    if (CheckInterrupt(m, false)) {
      if (!flags && remaddr) {
        Write64(gtimespec.sec, rem.tv_sec);
        Write64(gtimespec.nsec, rem.tv_nsec);
        CopyToUserWrite(m, remaddr, &gtimespec, sizeof(gtimespec));
      }
    } else {
      if (!flags) {
        req = rem;
      }
      goto TryAgain;
    }
  }
  return rc;
}

static int SigsuspendActual(struct Machine *m, u64 mask) {
  int rc;
  u64 oldmask;
  sigset_t block_host, oldmask_host;
  oldmask = m->sigmask;
  unassert(!sigfillset(&block_host));
  unassert(!pthread_sigmask(SIG_BLOCK, &block_host, &oldmask_host));
  m->sigmask = mask;
  SIG_LOGF("sigmask push %" PRIx64, m->sigmask);
  m->issigsuspend = true;
  NORESTART(rc, sigsuspend(&oldmask_host));
  m->issigsuspend = false;
  unassert(!pthread_sigmask(SIG_SETMASK, &oldmask_host, 0));
  m->sigmask = oldmask;
  SIG_LOGF("sigmask pop %" PRIx64, m->sigmask);
  return rc;
}

static int SigsuspendPolyfill(struct Machine *m, u64 mask) {
  long nanos;
  u64 oldmask;
  struct timespec ts;
  oldmask = m->sigmask;
  m->sigmask = mask;
  nanos = 1;
  while (!CheckInterrupt(m, false)) {
    if (nanos > 256) {
      if (nanos < 10 * 1000) {
#ifdef HAVE_SCHED_YIELD
        sched_yield();
#endif
      } else {
        ts = FromNanoseconds(nanos);
        if (nanosleep(&ts, 0)) {
          unassert(errno == EINTR);
          continue;
        }
      }
    }
    if (nanos < 100 * 1000 * 1000) {
      nanos <<= 1;
    }
  }
  m->sigmask = oldmask;
  return -1;
}

static int SysSigsuspend(struct Machine *m, i64 maskaddr, i64 sigsetsize) {
  u8 word[8];
  if (sigsetsize != 8)
    return einval();
  if (CopyFromUserRead(m, word, maskaddr, 8) == -1)
    return -1;
#ifdef __EMSCRIPTEN__
  return SigsuspendPolyfill(m, Read64(word));
#else
  return SigsuspendActual(m, Read64(word));
#endif
}

static int SysSigaltstack(struct Machine *m, i64 newaddr, i64 oldaddr) {
  bool isonstack;
  int supported, unsupported;
  const struct sigaltstack_linux *ss = 0;
  supported = SS_ONSTACK_LINUX | SS_DISABLE_LINUX | SS_AUTODISARM_LINUX;
  isonstack =
      (~Read32(m->sigaltstack.flags) & SS_DISABLE_LINUX) &&
      Read64(m->sp) >= Read64(m->sigaltstack.sp) &&
      Read64(m->sp) <= Read64(m->sigaltstack.sp) + Read64(m->sigaltstack.size);
  if (newaddr) {
    if (isonstack) {
      LOGF("can't change sigaltstack whilst on sigaltstack");
      return eperm();
    }
    if (!(ss = (const struct sigaltstack_linux *)SchlepR(m, newaddr,
                                                         sizeof(*ss)))) {
      LOGF("couldn't schlep new sigaltstack: %#" PRIx64, newaddr);
      return -1;
    }
    if ((unsupported = Read32(ss->flags) & ~supported)) {
      LOGF("unsupported %s flags: %#x", "sigaltstack", unsupported);
      return einval();
    }
    if (~Read32(ss->flags) & SS_DISABLE_LINUX) {
      if (Read64(ss->size) < MINSIGSTKSZ_LINUX) {
        LOGF("sigaltstack ss_size=%#" PRIx64 " must be at least %#x",
             Read64(ss->size), MINSIGSTKSZ_LINUX);
        return enomem();
      }
      if (!IsValidMemory(m, Read64(ss->sp), Read64(ss->size),
                         PROT_READ | PROT_WRITE)) {
        LOGF("sigaltstack ss_sp=%#" PRIx64 " ss_size=%#" PRIx64
             " didn't exist with read+write permission",
             Read64(ss->sp), Read64(ss->size));
        return -1;
      }
    }
  }
  if (oldaddr) {
    Write32(m->sigaltstack.flags,
            Read32(m->sigaltstack.flags) & ~SS_ONSTACK_LINUX);
    if (isonstack) {
      Write32(m->sigaltstack.flags,
              Read32(m->sigaltstack.flags) | SS_ONSTACK_LINUX);
    }
    CopyToUserWrite(m, oldaddr, &m->sigaltstack, sizeof(m->sigaltstack));
  }
  if (ss) {
    memcpy(&m->sigaltstack, ss, sizeof(*ss));
  }
  return 0;
}

static int SysClockGettime(struct Machine *m, int clock, i64 ts) {
  int rc;
  clockid_t sysclock;
  struct timespec htimespec;
  struct timespec_linux gtimespec;
  int kind = ORBI_CLK_MONOTONIC;
  if (clock == CLOCK_REALTIME_LINUX || clock == 5 /* CLOCK_REALTIME_COARSE */) {
    sysclock = CLOCK_REALTIME;
    kind = ORBI_CLK_REALTIME;
  } else if (XlatClock(clock, &sysclock) == -1) {
    return -1;
  }
  if ((rc = OrbiRrClockGettime(kind, sysclock, &htimespec)) != -1) {
    if (ts) {
      Write64(gtimespec.sec, htimespec.tv_sec);
      Write64(gtimespec.nsec, htimespec.tv_nsec);
      CopyToUserWrite(m, ts, &gtimespec, sizeof(gtimespec));
    }
  }
  return rc;
}

#ifdef HAVE_CLOCK_SETTIME
static int SysClockSettime(struct Machine *m, int clock, i64 ts) {
  clockid_t sysclock;
  struct timespec ht;
  const struct timespec_linux *gt;
  if (XlatClock(clock, &sysclock) == -1)
    return -1;
  if ((gt = (const struct timespec_linux *)SchlepR(m, ts, sizeof(*gt)))) {
    ht.tv_sec = Read64(gt->sec);
    ht.tv_nsec = Read64(gt->nsec);
  }
  return clock_settime(sysclock, &ht);
}
#endif

static int SysClockGetres(struct Machine *m, int clock, i64 ts) {
  int rc;
  clockid_t sysclock;
  struct timespec htimespec;
  struct timespec_linux gtimespec;
  if (XlatClock(clock, &sysclock) == -1)
    return -1;
  if ((rc = clock_getres(sysclock, &htimespec)) != -1) {
    if (ts) {
      Write64(gtimespec.sec, htimespec.tv_sec);
      Write64(gtimespec.nsec, htimespec.tv_nsec);
      CopyToUserWrite(m, ts, &gtimespec, sizeof(gtimespec));
    }
  }
  return rc;
}

static int SysGettimeofday(struct Machine *m, i64 tv, i64 tz) {
  int rc;
  void *htimezonep;
  struct timeval htimeval;
  struct timeval_linux gtimeval;
#ifdef HAVE_STRUCT_TIMEZONE
  struct timezone htimezone;
  struct timezone_linux gtimezone;
  memset(&htimezone, 0, sizeof(htimezone));
  htimezonep = tz ? &htimezone : 0;
#else
  htimezonep = 0;
#endif
  if (__builtin_expect(g_orbi_warp_enabled || g_orbi_rr_enabled, 0)) {
    struct timespec rts;
    rc = OrbiRrClockGettime(ORBI_CLK_GETTIMEOFDAY, CLOCK_REALTIME, &rts);
    htimeval.tv_sec = rts.tv_sec;
    htimeval.tv_usec = (suseconds_t)(rts.tv_nsec / 1000);
    if (htimezonep) (void)gettimeofday(&htimeval, htimezonep);
    htimeval.tv_sec = rts.tv_sec;
    htimeval.tv_usec = (suseconds_t)(rts.tv_nsec / 1000);
  } else {
    rc = gettimeofday(&htimeval, htimezonep);
  }
  if (rc != -1) {
    Write64(gtimeval.sec, htimeval.tv_sec);
    Write64(gtimeval.usec, htimeval.tv_usec);
    if (CopyToUserWrite(m, tv, &gtimeval, sizeof(gtimeval)) == -1) {
      return -1;
    }
    // "If tzp is not a null pointer, the behavior is unspecified."
    // ──Quoth the POSIX.1 IEEE Std 1003.1-2017 for gettimeofday().
    if (tz) {
#ifdef HAVE_STRUCT_TIMEZONE
      Write32(gtimezone.minuteswest, htimezone.tz_minuteswest);
      Write32(gtimezone.dsttime, htimezone.tz_dsttime);
      if (CopyToUserWrite(m, tz, &gtimezone, sizeof(gtimezone)) == -1) {
        return -1;
      }
#else
      rc = enotsup();
#endif
    }
  }
  return rc;
}

static i64 SysTime(struct Machine *m, i64 addr) {
  u8 buf[8];
  time_t secs;
  if (__builtin_expect(g_orbi_warp_enabled || g_orbi_rr_enabled, 0)) {
    struct timespec rts;
    if (OrbiRrClockGettime(ORBI_CLK_TIME_SEC, CLOCK_REALTIME, &rts) == -1)
      return -1;
    secs = rts.tv_sec;
  } else {
    if ((secs = time(0)) == (time_t)-1)
      return -1;
  }
  if (addr) {
    Write64(buf, secs);
    if (CopyToUserWrite(m, addr, buf, sizeof(buf)) == -1)
      return -1;
  }
  return secs;
}

static i64 SysTimes(struct Machine *m, i64 bufaddr) {
  // no conversion needed thanks to getauxval(AT_CLKTCK)
  clock_t res;
  struct tms tms;
  struct tms_linux gtms;
  if ((res = times(&tms)) == (clock_t)-1)
    return -1;
  Write64(gtms.utime, tms.tms_utime);
  Write64(gtms.stime, tms.tms_stime);
  Write64(gtms.cutime, tms.tms_cutime);
  Write64(gtms.cstime, tms.tms_cstime);
  if (CopyToUserWrite(m, bufaddr, &gtms, sizeof(gtms)) == -1)
    return -1;
  return res;
}

static struct timespec ConvertUtimeTimespec(const struct timespec_linux *tv) {
  struct timespec ts;
  switch (Read64(tv->nsec)) {
    case UTIME_NOW_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_NOW;
      return ts;
    case UTIME_OMIT_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_OMIT;
      return ts;
    default:
      ts.tv_sec = Read64(tv->sec);
      ts.tv_nsec = Read64(tv->nsec);
      return ts;
  }
}

static struct timespec ConvertUtimeTimeval(const struct timeval_linux *tv) {
  i64 x;
  struct timespec ts;
  switch ((x = Read64(tv->usec))) {
    case UTIME_NOW_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_NOW;
      return ts;
    case UTIME_OMIT_LINUX:
      ts.tv_sec = 0;
      ts.tv_nsec = UTIME_OMIT;
      return ts;
    default:
      ts.tv_sec = Read64(tv->sec);
      if (0 <= x && x < 1000000) {
        ts.tv_nsec = x * 1000;
      } else {
        // make sure system call will einval
        // should not overlap with magnums above
        ts.tv_nsec = 1000000666;
      }
      return ts;
  }
}

static void ConvertUtimeTimespecs(struct timespec *ts,
                                  const struct timespec_linux *tv) {
  ts[0] = ConvertUtimeTimespec(tv + 0);
  ts[1] = ConvertUtimeTimespec(tv + 1);
}

static void ConvertUtimeTimevals(struct timespec *ts,
                                 const struct timeval_linux *tv) {
  ts[0] = ConvertUtimeTimeval(tv + 0);
  ts[1] = ConvertUtimeTimeval(tv + 1);
}

static int XlatUtimensatFlags(int x) {
  int res = 0;
  if (x & AT_SYMLINK_FOLLOW_LINUX) {
    x &= ~AT_SYMLINK_FOLLOW_LINUX;  // default behavior
  }
  if (x & AT_SYMLINK_NOFOLLOW_LINUX) {
    res |= AT_SYMLINK_NOFOLLOW;
    x &= ~AT_SYMLINK_NOFOLLOW_LINUX;
  }
  if (x) {
    LOGF("%s() flags %d not supported", "utimensat", x);
    return -1;
  }
  return res;
}

static int SysUtime(struct Machine *m, i64 pathaddr, i64 timesaddr) {
  const char *path;
  struct timespec ts[2];
  const struct utimbuf_linux *t;
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
  if (!timesaddr)
    return VfsUtime(AT_FDCWD, path, 0, 0);
  if ((t = (const struct utimbuf_linux *)SchlepR(m, timesaddr, sizeof(*t)))) {
    ts[0].tv_sec = Read64(t->actime);
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = Read64(t->modtime);
    ts[1].tv_nsec = 0;
    return VfsUtime(AT_FDCWD, path, ts, 0);
  } else {
    return -1;
  }
}

static int SysUtimes(struct Machine *m, i64 pathaddr, i64 tvsaddr) {
  const char *path;
  struct timespec ts[2];
  const struct timeval_linux *tv;
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
  if (!tvsaddr)
    return VfsUtime(AT_FDCWD, path, 0, 0);
  if ((tv = (const struct timeval_linux *)SchlepR(
           m, tvsaddr, sizeof(struct timeval_linux) * 2))) {
    ConvertUtimeTimevals(ts, tv);
    return VfsUtime(AT_FDCWD, path, ts, 0);
  } else {
    return -1;
  }
}

static int SysFutimesat(struct Machine *m, i32 dirfd, i64 pathaddr,
                        i64 tvsaddr) {
  const char *path;
  struct timespec ts[2];
  const struct timeval_linux *tv;
  if (!(path = LoadStr(m, pathaddr)))
    return -1;
  if (!tvsaddr)
    return VfsUtime(GetDirFildes(dirfd), path, 0, 0);
  if ((tv = (const struct timeval_linux *)SchlepR(
           m, tvsaddr, sizeof(struct timeval_linux) * 2))) {
    ConvertUtimeTimevals(ts, tv);
    return VfsUtime(GetDirFildes(dirfd), path, ts, 0);
  } else {
    return -1;
  }
}

static int SysUtimensat(struct Machine *m, i32 fd, i64 pathaddr, i64 tvsaddr,
                        i32 flags) {
  const char *path;
  struct timespec ts[2], *tsp;
  const struct timespec_linux *tv;
  if (!pathaddr) {
    path = 0;
  } else if (!(path = LoadStr(m, pathaddr))) {
    return -1;
  }
  if (tvsaddr) {
    if ((tv = (const struct timespec_linux *)SchlepR(
             m, tvsaddr, sizeof(struct timespec_linux) * 2))) {
      ConvertUtimeTimespecs(ts, tv);
      tsp = ts;
    } else {
      return -1;
    }
  } else {
    tsp = 0;
  }
  if ((flags = XlatUtimensatFlags(flags)) == -1)
    return -1;
  if (path) {
    return VfsUtime(GetDirFildes(fd), path, tsp, flags);
  } else {
    if (flags) {
      LOGF("%s() flags %d not supported", "utimensat(path=null)", flags);
      return einval();
    }
    return VfsFutime(fd, tsp);
  }
}

static int LoadFdSet(struct Machine *m, int nfds, fd_set *fds, i64 addr) {
  u64 w;
  int fd;
  unsigned o;
  const u64 *p;
  if ((p = (const u64 *)SchlepRW(m, addr, FD_SETSIZE_LINUX / 8))) {
    FD_ZERO(fds);
    for (fd = 0; fd < nfds; fd += 64) {
      w = p[fd >> 6];
      while (w) {
        o = bsr(w);
        w &= ~((u64)1 << o);
        if (fd + o < nfds) {
          FD_SET(fd + o, fds);
        }
      }
    }
    return 0;
  } else {
    return -1;
  }
}

static int SaveFdSet(struct Machine *m, int nfds, const fd_set *fds, i64 addr) {
  int fd;
  u8 p[FD_SETSIZE_LINUX / 8] = {0};
  for (fd = 0; fd < nfds; ++fd) {
    if (FD_ISSET(fd, fds)) {
      p[fd >> 3] |= 1 << (fd & 7);
    }
  }
  return CopyToUserWrite(m, addr, p, FD_SETSIZE_LINUX / 8);
}

static i32 Select(struct Machine *m,          //
                  i32 nfds,                   //
                  i64 readfds_addr,           //
                  i64 writefds_addr,          //
                  i64 exceptfds_addr,         //
                  struct timespec *timeoutp,  //
                  const u64 *sigmaskp_guest) {
  int fildes, rc;
  i32 setsize;
  u64 oldmask_guest = 0;
  fd_set readfds, writefds, exceptfds, readyreadfds, readywritefds,
      readyexceptfds;
  struct pollfd hfds[1];
  struct timespec now, wait, remain, deadline = {0};
  struct Fd *fd;
  int (*poll_impl)(struct pollfd *, nfds_t, int);
  int64_t sel_target_virt = 0;
  if (timeoutp) {
    int64_t t_ns = (int64_t)timeoutp->tv_sec * 1000000000LL + timeoutp->tv_nsec;
    if (__builtin_expect(g_orbi_warp_enabled, 0) && t_ns > 0) {
      sel_target_virt = OrbiRrNowVirtMonoNs() + t_ns;
    }
    deadline = AddTime(GetTime(), *timeoutp);
  }
  setsize = MIN(FD_SETSIZE, FD_SETSIZE_LINUX);
  if (nfds < 0 || nfds > setsize) {
    LOGF("select() nfds=%d can't exceed %d on this platform", nfds, setsize);
    return einval();
  }
  if (readfds_addr) {
    if (LoadFdSet(m, nfds, &readfds, readfds_addr) == -1) {
      return -1;
    }
  } else {
    FD_ZERO(&readfds);
  }
  if (writefds_addr) {
    if (LoadFdSet(m, nfds, &writefds, writefds_addr) == -1) {
      return -1;
    }
  } else {
    FD_ZERO(&writefds);
  }
  if (exceptfds_addr) {
    if (LoadFdSet(m, nfds, &exceptfds, exceptfds_addr) == -1) {
      return -1;
    }
  } else {
    FD_ZERO(&exceptfds);
  }
  FD_ZERO(&readyreadfds);
  FD_ZERO(&readywritefds);
  FD_ZERO(&readyexceptfds);
  if (sigmaskp_guest) {
    oldmask_guest = m->sigmask;
    m->sigmask = *sigmaskp_guest;
    SIG_LOGF("sigmask push %" PRIx64, m->sigmask);
  }
  struct pollfd stack_pfds[64];
  struct pollfd *pfds = stack_pfds;
  int npfds = 0;
  for (fildes = 0; fildes < nfds; ++fildes) {
    if (FD_ISSET(fildes, &readfds) || FD_ISSET(fildes, &writefds) ||
        FD_ISSET(fildes, &exceptfds)) {
      ++npfds;
    }
  }
  if (npfds > 64) {
    pfds = (struct pollfd *)AddToFreeList(m, calloc((size_t)npfds, sizeof(struct pollfd)));
    if (!pfds) {
      if (sigmaskp_guest) m->sigmask = oldmask_guest;
      return enomem();
    }
  }

  for (;;) {
    if (CheckInterrupt(m, false)) {
      rc = eintr();
      break;
    }
    int k = 0;
    int vrc = 0;
    bool bad_fd = false;
    bool has_vsock_wait = false;
    LOCK(&m->system->fds.lock);
    for (fildes = 0; fildes < nfds; ++fildes) {
      short evs = ((FD_ISSET(fildes, &readfds) ? POLLIN : 0) |
                   (FD_ISSET(fildes, &writefds) ? POLLOUT : 0) |
                   (FD_ISSET(fildes, &exceptfds) ? POLLPRI : 0));
      if (!evs) continue;
      struct Fd *sfd = GetFd(&m->system->fds, fildes);
      if (!sfd) {
        bad_fd = true;
        break;
      }
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay() &&
          sfd->orbi_kind == 4 && sfd->orbi_vsock_id >= 0) {
        u32 want_ep = ((evs & POLLIN) ? 0x001U : 0U) | ((evs & POLLOUT) ? 0x004U : 0U);
        u32 rev_ep = OrbiVsockPollEvents(sfd->orbi_vsock_id, want_ep);
        has_vsock_wait = true;
        if (FD_ISSET(fildes, &readfds) && (rev_ep & (0x001U | 0x008U | 0x010U))) {
          ++vrc;
          FD_SET(fildes, &readyreadfds);
        }
        if (FD_ISSET(fildes, &writefds) && (rev_ep & (0x004U | 0x008U))) {
          ++vrc;
          FD_SET(fildes, &readywritefds);
        }
        continue;
      }
      pfds[k].fd = fildes;
      pfds[k].events = evs;
      pfds[k].revents = 0;
      ++k;
    }
    UNLOCK(&m->system->fds.lock);
    if (bad_fd) {
      rc = ebadf();
      break;
    }
    if (vrc > 0) {
      rc = vrc;
      break;
    }

    int wait_ms = -1;
    if (has_vsock_wait) {
      wait_ms = (timeoutp && CompareTime(GetTime(), deadline) >= 0) ? 0 : 1;
    } else if (timeoutp) {
      if (__builtin_expect(g_orbi_warp_enabled, 0) && sel_target_virt > 0) {
        int64_t rv = sel_target_virt - OrbiRrNowVirtMonoNs();
        wait_ms = (rv <= 0) ? 0 : 2;
      } else {
        now = GetTime();
        if (CompareTime(now, deadline) >= 0) {
          wait_ms = 0;
        } else {
          remain = SubtractTime(deadline, now);
          long long ms = ToMilliseconds(remain);
          if (ms == 0 && (remain.tv_sec > 0 || remain.tv_nsec > 0)) ms = 1;
          wait_ms = (ms > INT_MAX) ? INT_MAX : (int)ms;
        }
      }
    }

    if (__builtin_expect(g_orbi_warp_enabled, 0) && wait_ms != 0) OrbiRrEnterBlocking(sel_target_virt);
    int prc = VfsPoll(pfds, (nfds_t)k, wait_ms);
    bool sel_warped_done = false;
    if (__builtin_expect(g_orbi_warp_enabled, 0) && wait_ms != 0) {
      if (prc == 0 && sel_target_virt > 0) sel_warped_done = OrbiRrIdleTick(sel_target_virt);
      OrbiRrLeaveBlocking();
    }
    if (prc == -1) {
      if (errno == EINTR) {
        if (CheckInterrupt(m, false)) {
          rc = eintr();
          break;
        }
        continue;
      }
      rc = -1;
      break;
    }

    rc = 0;
    if (prc > 0) {
      for (int idx = 0; idx < k; ++idx) {
        int fd_i = pfds[idx].fd;
        short rev = pfds[idx].revents;
        if (!rev) continue;
        if (rev & POLLNVAL) {
          rc = ebadf();
          break;
        }
        if (FD_ISSET(fd_i, &readfds) && (rev & (POLLIN | POLLHUP | POLLERR))) {
          ++rc;
          FD_SET(fd_i, &readyreadfds);
        }
        if (FD_ISSET(fd_i, &writefds) && (rev & (POLLOUT | POLLERR))) {
          ++rc;
          FD_SET(fd_i, &readywritefds);
        }
        if (FD_ISSET(fd_i, &exceptfds) && (rev & POLLPRI)) {
          ++rc;
          FD_SET(fd_i, &readyexceptfds);
        }
      }
    }
    if (rc != 0 || wait_ms == 0 || sel_warped_done ||
        (timeoutp && !sel_target_virt && CompareTime(GetTime(), deadline) >= 0)) {
      break;
    }
  }
  (void)fd;
  (void)hfds;
  (void)wait;
  (void)poll_impl;
  if (sigmaskp_guest) {
    m->sigmask = oldmask_guest;
    SIG_LOGF("sigmask pop %" PRIx64, m->sigmask);
  }
  if (rc != -1) {
    if ((readfds_addr &&
         SaveFdSet(m, nfds, &readyreadfds, readfds_addr) == -1) ||
        (writefds_addr &&
         SaveFdSet(m, nfds, &readywritefds, writefds_addr) == -1) ||
        (exceptfds_addr &&
         SaveFdSet(m, nfds, &readyexceptfds, exceptfds_addr) == -1)) {
      return -1;
    }
  }
#ifndef DISABLE_NONPOSIX
  if (timeoutp) {
    now = GetTime();
    if (CompareTime(now, deadline) < 0) {
      *timeoutp = SubtractTime(deadline, now);
    } else {
      *timeoutp = GetZeroTime();
    }
  }
#endif
  return rc;
}

static i32 SysSelect(struct Machine *m, i32 nfds, i64 readfds_addr,
                     i64 writefds_addr, i64 exceptfds_addr, i64 timeout_addr) {
  i32 rc;
  struct timespec timeout, *timeoutp;
#ifndef DISABLE_NONPOSIX
  struct timeval_linux timeout_linux;
#endif
  const struct timeval_linux *timeoutp_linux;
  if (timeout_addr) {
    if ((timeoutp_linux = (const struct timeval_linux *)SchlepRW(
             m, timeout_addr, sizeof(*timeoutp_linux)))) {
      timeout.tv_sec = Read64(timeoutp_linux->sec);
      timeout.tv_nsec = Read64(timeoutp_linux->usec);
      if (0 <= timeout.tv_sec &&
          (0 <= timeout.tv_nsec && timeout.tv_nsec < 1000000)) {
        timeout.tv_nsec *= 1000;
        timeoutp = &timeout;
      } else {
        return einval();
      }
    } else {
      return -1;
    }
  } else {
    timeoutp = 0;
    memset(&timeout, 0, sizeof(timeout));
  }
  rc =
      Select(m, nfds, readfds_addr, writefds_addr, exceptfds_addr, timeoutp, 0);
#ifndef DISABLE_NONPOSIX
  if (timeout_addr) {
    Write64(timeout_linux.sec, timeout.tv_sec);
    Write64(timeout_linux.usec, (timeout.tv_nsec + 999) / 1000);
    CopyToUserWrite(m, timeout_addr, &timeout_linux, sizeof(timeout_linux));
  }
#endif
  return rc;
}

static i32 SysPselect(struct Machine *m, i32 nfds, i64 readfds_addr,
                      i64 writefds_addr, i64 exceptfds_addr, i64 timeout_addr,
                      i64 pselect6_addr) {
  i32 rc;
  u64 sigmask, *sigmaskp;
  const struct sigset_linux *sm;
  const struct pselect6_linux *ps;
  struct timespec timeout, *timeoutp;
#ifndef DISABLE_NONPOSIX
  struct timespec_linux timeout_linux;
#endif
  if (timeout_addr) {
    if (LoadTimespecRW(m, timeout_addr, &timeout) == -1)
      return -1;
    timeoutp = &timeout;
  } else {
    timeoutp = 0;
    memset(&timeout, 0, sizeof(timeout));
  }
  if (pselect6_addr) {
    if ((ps = (const struct pselect6_linux *)SchlepR(m, pselect6_addr,
                                                     sizeof(*ps)))) {
      if (Read64(ps->sigmaskaddr)) {
        if (Read64(ps->sigmasksize) == 8) {
          if ((sm = (const struct sigset_linux *)SchlepR(
                   m, Read64(ps->sigmaskaddr), sizeof(*sm)))) {
            sigmask = Read64(sm->sigmask);
            sigmaskp = &sigmask;
          } else {
            return -1;
          }
        } else {
          return einval();
        }
      } else {
        sigmaskp = 0;
      }
    } else {
      return -1;
    }
  } else {
    sigmaskp = 0;
  }
  rc = Select(m, nfds, readfds_addr, writefds_addr, exceptfds_addr, timeoutp,
              sigmaskp);
#ifndef DISABLE_NONPOSIX
  if (timeout_addr) {
    Write64(timeout_linux.sec, timeout.tv_sec);
    Write64(timeout_linux.nsec, timeout.tv_nsec);
    CopyToUserWrite(m, timeout_addr, &timeout_linux, sizeof(timeout_linux));
  }
#endif
  return rc;
}

static int Poll(struct Machine *m, i64 fdsaddr, u64 nfds,
                struct timespec deadline) {
  u64 i, gfdssize;
  int fildes, rc, ev;
  struct pollfd stack_hfds[64];
  struct pollfd *hfds = stack_hfds;
  struct pollfd_linux *gfds;
  struct timespec now, remain;
  if (ckd_mul(&gfdssize, nfds, sizeof(struct pollfd_linux)) ||
      gfdssize > 0x7ffff000) {
    return einval();
  }
  gfds = (struct pollfd_linux *)AddToFreeList(m, malloc(gfdssize ? gfdssize : 1));
  if (!gfds) return enomem();
  if (nfds > 64) {
    hfds = (struct pollfd *)AddToFreeList(m, calloc(nfds, sizeof(struct pollfd)));
    if (!hfds) return enomem();
  }
  if (gfdssize > 0) {
    CopyFromUserRead(m, gfds, fdsaddr, gfdssize);
  }

  int64_t poll_target_virt = 0;
  if (__builtin_expect(g_orbi_warp_enabled, 0) && deadline.tv_sec != GetMaxTime().tv_sec) {
    struct timespec n0 = GetTime();
    if (CompareTime(n0, deadline) < 0) {
      struct timespec d0 = SubtractTime(deadline, n0);
      poll_target_virt = OrbiRrNowVirtMonoNs() + (int64_t)d0.tv_sec * 1000000000LL + d0.tv_nsec;
    }
  }

  rc = 0;
  for (;;) {
    if (CheckInterrupt(m, false)) {
      return eintr();
    }

    bool has_nval = false;
    bool has_vsock_wait = false;
    int vrc = 0;
    LOCK(&m->system->fds.lock);
    for (i = 0; i < nfds; ++i) {
      Write16(gfds[i].revents, 0);
      fildes = (i32)Read32(gfds[i].fd);
      if (fildes < 0) {
        hfds[i].fd = -1;
        hfds[i].events = 0;
        hfds[i].revents = 0;
        continue;
      }
      struct Fd *pfd_obj = GetFd(&m->system->fds, fildes);
      if (!pfd_obj) {
        hfds[i].fd = -1;
        hfds[i].events = 0;
        hfds[i].revents = POLLNVAL;
        Write16(gfds[i].revents, POLLNVAL_LINUX);
        has_nval = true;
      } else if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay() &&
                 pfd_obj->orbi_kind == 4 && pfd_obj->orbi_vsock_id >= 0) {
        ev = Read16(gfds[i].events);
        u32 want_ep = (((ev & (POLLIN_LINUX | 0x0040)) ? 0x001U : 0U) |
                       ((ev & (POLLOUT_LINUX | 0x0100)) ? 0x004U : 0U));
        u32 rev_ep = OrbiVsockPollEvents(pfd_obj->orbi_vsock_id, want_ep);
        has_vsock_wait = true;
        hfds[i].fd = -1;
        hfds[i].events = 0;
        hfds[i].revents = 0;
        int out_ev = 0;
        if (rev_ep & 0x001U) out_ev |= POLLIN_LINUX;
        if (rev_ep & 0x004U) out_ev |= POLLOUT_LINUX;
        if (rev_ep & 0x008U) out_ev |= POLLERR_LINUX;
        if (rev_ep & 0x010U) out_ev |= POLLHUP_LINUX;
        if (out_ev) {
          Write16(gfds[i].revents, out_ev);
          ++vrc;
        }
      } else {
        ev = Read16(gfds[i].events);
        hfds[i].fd = fildes;
        hfds[i].events = (((ev & (POLLIN_LINUX | 0x0040)) ? POLLIN : 0) |
                          ((ev & (POLLOUT_LINUX | 0x0100)) ? POLLOUT : 0) |
                          ((ev & POLLPRI_LINUX) ? POLLPRI : 0));
        hfds[i].revents = 0;
      }
    }
    UNLOCK(&m->system->fds.lock);

    if (has_nval || vrc > 0) {
      rc = 0;
      for (i = 0; i < nfds; ++i) {
        if (Read16(gfds[i].revents)) ++rc;
      }
      break;
    }

    int wait_ms = -1;
    if (has_vsock_wait) {
      wait_ms = (deadline.tv_sec != GetMaxTime().tv_sec && CompareTime(GetTime(), deadline) >= 0) ? 0 : 1;
    } else if (deadline.tv_sec != GetMaxTime().tv_sec) {
      if (__builtin_expect(g_orbi_warp_enabled, 0) && poll_target_virt > 0) {
        int64_t rv = poll_target_virt - OrbiRrNowVirtMonoNs();
        wait_ms = (rv <= 0) ? 0 : 2;
      } else {
        now = GetTime();
        if (CompareTime(now, deadline) >= 0) {
          wait_ms = 0;
        } else {
          remain = SubtractTime(deadline, now);
          long long ms = ToMilliseconds(remain);
          if (ms == 0 && (remain.tv_sec > 0 || remain.tv_nsec > 0)) ms = 1;
          wait_ms = (ms > INT_MAX) ? INT_MAX : (int)ms;
        }
      }
    }

    if (__builtin_expect(g_orbi_warp_enabled, 0) && wait_ms != 0) OrbiRrEnterBlocking(poll_target_virt);
    int prc = VfsPoll(hfds, (nfds_t)nfds, wait_ms);
    bool poll_warped_done = false;
    if (__builtin_expect(g_orbi_warp_enabled, 0) && wait_ms != 0) {
      if (prc == 0 && poll_target_virt > 0) poll_warped_done = OrbiRrIdleTick(poll_target_virt);
      OrbiRrLeaveBlocking();
    }
    if (prc == -1) {
      if (errno == EINTR) {
        if (CheckInterrupt(m, false)) {
          return eintr();
        }
        continue;
      }
      return -1;
    }

    rc = 0;
    if (prc > 0) {
      for (i = 0; i < nfds; ++i) {
        short rev = hfds[i].revents;
        if (!rev) continue;
        ev = 0;
        if (rev & (POLLIN | POLLRDNORM)) ev |= POLLIN_LINUX;
        if (rev & POLLPRI) {
          struct stat st;
          fildes = (i32)Read32(gfds[i].fd);
          if (VfsFstat(fildes, &st) || !S_ISREG(st.st_mode)) ev |= POLLPRI_LINUX;
        }
        if (rev & (POLLOUT | POLLWRNORM)) ev |= POLLOUT_LINUX;
        if (rev & POLLERR) ev |= POLLERR_LINUX;
        if (rev & POLLHUP) ev |= POLLHUP_LINUX;
        if (rev & POLLNVAL) ev |= POLLNVAL_LINUX;
        if (ev) {
          Write16(gfds[i].revents, ev);
          ++rc;
        }
      }
    }

    if (rc > 0 || wait_ms == 0 || poll_warped_done ||
        (deadline.tv_sec != GetMaxTime().tv_sec && !poll_target_virt && CompareTime(GetTime(), deadline) >= 0)) {
      break;
    }
  }

  if (rc >= 0 && nfds > 0) {
    CopyToUserWrite(m, fdsaddr, gfds, nfds * sizeof(*gfds));
  }
  return rc;
}

static int SysPoll(struct Machine *m, i64 fdsaddr, u64 nfds, i32 timeout_ms) {
  struct timespec deadline;
  if (timeout_ms < 0) {
    deadline = GetMaxTime();
  } else {
    deadline = AddTime(GetTime(), FromMilliseconds(timeout_ms));
  }
  return Poll(m, fdsaddr, nfds, deadline);
}

static int SysPpoll(struct Machine *m, i64 fdsaddr, u64 nfds, i64 timeoutaddr,
                    i64 sigmaskaddr, u64 sigsetsize) {
  int rc;
  u64 oldmask = 0;
  const struct sigset_linux *sm;
  struct timespec_linux timeout_linux;
  struct timespec now, timeout, remain, deadline;
  if (sigmaskaddr) {
    if (sigsetsize != 8)
      return einval();
    if ((sm = (const struct sigset_linux *)SchlepR(m, sigmaskaddr,
                                                   sizeof(*sm)))) {
      oldmask = m->sigmask;
      m->sigmask = Read64(sm->sigmask);
      SIG_LOGF("sigmask push %" PRIx64, m->sigmask);
    } else {
      return -1;
    }
  }
  if (!CheckInterrupt(m, false)) {
    if (timeoutaddr) {
      if (LoadTimespecRW(m, timeoutaddr, &timeout) == -1)
        return -1;
      deadline = AddTime(GetTime(), timeout);
      rc = Poll(m, fdsaddr, nfds, deadline);
      now = GetTime();
      if (CompareTime(now, deadline) >= 0) {
        remain = FromMilliseconds(0);
      } else {
        remain = SubtractTime(deadline, now);
      }
      Write64(timeout_linux.sec, remain.tv_sec);
      Write64(timeout_linux.nsec, remain.tv_nsec);
      CopyToUserWrite(m, timeoutaddr, &timeout_linux, sizeof(timeout_linux));
    } else {
      rc = Poll(m, fdsaddr, nfds, GetMaxTime());
    }
  } else {
    rc = -1;
  }
  if (sigmaskaddr) {
    m->sigmask = oldmask;
    SIG_LOGF("sigmask pop %" PRIx64, m->sigmask);
  }
  return rc;
}

static int SysSigprocmask(struct Machine *m, int how, i64 setaddr,
                          i64 oldsetaddr, u64 sigsetsize) {
  u64 set;
  u8 word[8];
  sigset_t ss;
  const u8 *neu;
  int sig, delivered;
  if (sigsetsize != 8) {
    return einval();
  }
  if (how != SIG_BLOCK_LINUX &&    //
      how != SIG_UNBLOCK_LINUX &&  //
      how != SIG_SETMASK_LINUX) {
    return einval();
  }
  if (setaddr) {
    if (!(neu = (const u8 *)SchlepR(m, setaddr, 8))) {
      return -1;
    }
  } else {
    neu = 0;
  }
  if (oldsetaddr) {
    SIG_LOGF("sigmask read %" PRIx64, m->sigmask);
    Write64(word, m->sigmask);
    if (CopyToUserWrite(m, oldsetaddr, word, 8) == -1) {
      return -1;
    }
  }
  if (setaddr) {
    set = Read64(neu);
    if (how == SIG_BLOCK_LINUX) {
      m->sigmask |= set;
    } else if (how == SIG_UNBLOCK_LINUX) {
      m->sigmask &= ~set;
    } else if (how == SIG_SETMASK_LINUX) {
      m->sigmask = set;
    } else {
      __builtin_unreachable();
    }
    XlatLinuxToSigset(&ss, m->sigmask & ((u64)1 << (SIGTSTP_LINUX - 1) |
                                         (u64)1 << (SIGTTIN_LINUX - 1) |
                                         (u64)1 << (SIGTTOU_LINUX - 1)));
    sigprocmask(SIG_BLOCK, &ss, 0);
  }
  Put64(m->ax, 0);
  do {
    if ((sig = ConsumeSignal(m, &delivered, 0))) {
      TerminateSignal(m, sig, 0);
    }
  } while (delivered && DeliverSignalRecursively(m, delivered));
  return 0;
}

static int SysSigpending(struct Machine *m, i64 setaddr) {
  u8 word[8];
  Write64(word, m->signals);
  return CopyToUserWrite(m, setaddr, word, 8);
}

static int SysKill(struct Machine *m, int pid, int sig) {
  if (!(0 <= sig && sig <= 64)) return einval();
  if (sig > 0 && sig != SIGKILL_LINUX && sig != SIGSTOP_LINUX &&
      (pid == m->system->pid || pid == 0 || pid == -m->system->pid)) {
    if (~m->sigmask & ((u64)1 << (sig - 1))) {
      int rc = 0;
      LOCK(&m->system->sig_lock);
      switch (Read64(m->system->hands[sig - 1].handler)) {
        case SIG_DFL_LINUX:
          if (!IsSignalIgnoredByDefault(sig)) {
            UNLOCK(&m->system->sig_lock);
            TerminateSignal(m, sig, SI_USER_LINUX);
            return 0;
          }
          // fallthrough
        case SIG_IGN_LINUX:
          rc = 0;
          break;
        default:
          Put64(m->ax, 0);
          m->interrupted = true;
          DeliverSignal(m, sig, SI_USER_LINUX);
          rc = -1;
          break;
      }
      UNLOCK(&m->system->sig_lock);
      return rc;
    } else {
      EnqueueSignal(m, sig);
      return 0;
    }
  }
  return kill(pid, sig ? XlatSignal(sig) : 0);
}

static bool IsValidThreadId(struct System *s, int tid) {
  return tid == s->pid ||
         (kMinThreadId <= tid && tid < kMinThreadId + kMaxThreadIds);
}

static int SysTkill(struct Machine *m, int tid, int sig) {
#if defined(HAVE_FORK) || defined(HAVE_THREADS)
  bool found;
  int rc, err;
  if (tid < 0)
    return einval();
  if (!(0 <= sig && sig <= 64)) {
    LOGF("tkill(%d, %d) failed due to bogus signal", tid, sig);
    return einval();
  }
  // trigger signal immediately if possible
  if (tid == m->tid) {
    if (!sig) {
      return 0;  // signal zero only checks the thread exists
    } else if (sig == SIGSTOP_LINUX || sig == SIGKILL_LINUX) {
      return raise(XlatSignal(sig));
    } else if (~m->sigmask & ((u64)1 << (sig - 1))) {
      LOCK(&m->system->sig_lock);
      switch (Read64(m->system->hands[sig - 1].handler)) {
        case SIG_DFL_LINUX:
          if (!IsSignalIgnoredByDefault(sig)) {
            UNLOCK(&m->system->sig_lock);
            TerminateSignal(m, sig, 0);
            return 0;
          }
          // fallthrough
        case SIG_IGN_LINUX:
          rc = 0;
          break;
        default:
          Put64(m->ax, 0);
          m->interrupted = true;
          DeliverSignal(m, sig, SI_TKILL_LINUX);
          rc = -1;
          break;
      }
      UNLOCK(&m->system->sig_lock);
      return rc;
    } else {
      m->signals |= (u64)1 << (sig - 1);
      return 0;
    }
  }
  if (!IsValidThreadId(m->system, tid)) {
    LOGF("tkill(%d, %d) failed due to bogus thread id", tid, sig);
    return esrch();
  }
  err = 0;
  found = 0;
#ifndef DISABLE_THREADS
  {
    struct Dll *e;
    LOCK(&m->system->machines_lock);
    for (e = dll_first(m->system->machines); e;
         e = dll_next(m->system->machines, e)) {
      struct Machine *m2;
      m2 = MACHINE_CONTAINER(e);
      if (m2->tid == tid) {
        if (sig) {
          EnqueueSignal(m2, sig);
          // thread that hasn't started yet will notice m2->attention
          err = m2->hasthread ? pthread_kill(m2->thread, SIGSYS) : 0;
        } else {
          err = m2->hasthread ? pthread_kill(m2->thread, 0) : 0;
        }
        found = true;
        break;
      }
    }
    UNLOCK(&m->system->machines_lock);
  }
#endif
  if (!found) {
    return SysKill(m, tid, sig);
  }
  if (!err) {
    return 0;
  } else {
    errno = err;
    return -1;
  }
#else
  return SysKill(m, tid, sig);
#endif /* HAVE_THREADS */
}

static int SysTgkill(struct Machine *m, int pid, int tid, int sig) {
  if (pid < 1 || tid < 1)
    return einval();
  if (pid != m->system->pid)
    return eperm();
#ifdef HAVE_THREADS
  return SysTkill(m, tid, sig);
#else
  if (tid != pid)
    return esrch();
  return SysKill(m, tid, sig);
#endif
}

static int SysPause(struct Machine *m) {
  int rc;
  NORESTART(rc, pause());
  return rc;
}

static int SysSetsid(struct Machine *m) {
  return setsid();
}

static i32 SysGetsid(struct Machine *m, i32 pid) {
  return getsid(pid);
}

static int SysGetpid(struct Machine *m) {
  return m->is_vm_tracer ? m->tid : m->system->pid;
}

static int SysGettid(struct Machine *m) {
  return m->tid;
}

static int SysGetppid(struct Machine *m) {
  return m->is_vm_tracer ? m->system->pid : getppid();
}

static int SysGetuid(struct Machine *m) {
  return getuid();
}

static int SysGetgid(struct Machine *m) {
  return getgid();
}

static int SysGeteuid(struct Machine *m) {
  return geteuid();
}

static int SysGetegid(struct Machine *m) {
  return getegid();
}

static i32 SysGetgroups(struct Machine *m, i32 size, i64 addr) {
  u8 i32buf[4];
  if (size < 0) return einval();
  if (!size) return 1;
  if (!IsValidMemory(m, addr, 4, PROT_WRITE)) return -1;
  Write32(i32buf, (u32)getegid());
  if (CopyToUserWrite(m, addr, i32buf, 4) == -1) return -1;
  return 1;
}

static i32 SysSetgroups(struct Machine *m, i32 size, i64 addr) {
#ifdef HAVE_SETGROUPS
  int i;
  gid_t *group;
  const u8 *group_linux;
  if (!(group_linux = (const u8 *)SchlepR(m, addr, (size_t)size * 4)) ||
      !(group = (gid_t *)AddToFreeList(m, malloc(size * sizeof(gid_t))))) {
    return -1;
  }
  for (i = 0; i < size; ++i) {
    group[i] = Read32(group_linux + (size_t)i * 4);
  }
  return setgroups(size, group);
#else
  return enosys();
#endif
}

static i32 SysSetresuid(struct Machine *m,  //
                        u32 real,           //
                        u32 effective,      //
                        u32 saved) {
#ifdef HAVE_SETRESUID
  return setresuid(real, effective, saved);
#elif defined(HAVE_SETREUID)
  // we're going to assume "saved uids" don't exist if the platform
  // doesn't provide the api for changing them. this lets us ignore
  // complexity regarding how setruid() vs. setresuid() impact uids
  return setreuid(real, effective);
#else
  if (real == -1 && effective == -1)
    return 0;
  if (real == -1)
    return seteuid(effective);
  if (real != effective)
    return enosys();
  return setuid(real);
#endif
}

static i32 SysSetresgid(struct Machine *m,  //
                        u32 real,           //
                        u32 effective,      //
                        u32 saved) {
#ifdef HAVE_SETRESGID
  return setresgid(real, effective, saved);
#elif defined(HAVE_SETREGID)
  // we're going to assume "saved gids" don't exist if the platform
  // doesn't provide the api for changing them. this lets us ignore
  // complexity regarding how setrgid() vs. setresgid() impact gids
  return setregid(real, effective);
#else
  if (real == -1 && effective == -1)
    return 0;
  if (real == -1)
    return setegid(effective);
  if (real != effective)
    return enosys();
  return setgid(real);
#endif
}

static int SysSetreuid(struct Machine *m, u32 real, u32 effective) {
#ifdef HAVE_SETRESUID
  // If the real user ID is set (i.e., ruid is not -1) or the effective
  // user ID is set to a value not equal to the previous real user ID,
  // the saved set-user-ID will be set to the new effective user ID.
  // ──Quoth the Linux Programmer's Manual § setreuid()
  if (real != -1 || (effective != -1 && effective != getuid())) {
    if (effective == -1)
      effective = geteuid();
    return setresuid(real, effective, effective);
  } else {
    return setresuid(real, effective, -1);
  }
#else
  return SysSetresuid(m, real, effective, -1);
#endif
}

static int SysSetregid(struct Machine *m, u32 real, u32 effective) {
#ifdef HAVE_SETRESUID
  if (real != -1 || (effective != -1 && effective != getgid())) {
    if (effective == -1)
      effective = getegid();
    return setresgid(real, effective, effective);
  } else {
    return setresgid(real, effective, -1);
  }
#else
  return SysSetresgid(m, real, effective, -1);
#endif
}

static i32 SysGetresuid(struct Machine *m,  //
                        i64 realaddr,       //
                        i64 effectiveaddr,  //
                        i64 savedaddr) {
  u8 *real = 0;
  u8 *saved = 0;
  u8 *effective = 0;
  uid_t uid, euid, suid;
  if ((realaddr && !(real = (u8 *)SchlepW(m, realaddr, 4))) ||
      (savedaddr && !(saved = (u8 *)SchlepW(m, savedaddr, 4))) ||
      (effectiveaddr && !(effective = (u8 *)SchlepW(m, effectiveaddr, 4)))) {
    return -1;
  }
#ifdef HAVE_SETRESUID
  if (getresuid(&uid, &euid, &suid) == -1)
    return -1;
#else
  uid = getuid();
  euid = geteuid();
  suid = euid;
#endif
  if (real)
    Write32(real, uid);
  if (saved)
    Write32(saved, suid);
  if (effective)
    Write32(effective, euid);
  return 0;
}

static i32 SysGetresgid(struct Machine *m,  //
                        i64 realaddr,       //
                        i64 effectiveaddr,  //
                        i64 savedaddr) {
  u8 *real = 0;
  u8 *saved = 0;
  u8 *effective = 0;
  gid_t gid, egid, sgid;
  if ((realaddr && !(real = (u8 *)SchlepW(m, realaddr, 4))) ||
      (savedaddr && !(saved = (u8 *)SchlepW(m, savedaddr, 4))) ||
      (effectiveaddr && !(effective = (u8 *)SchlepW(m, effectiveaddr, 4)))) {
    return -1;
  }
#ifdef HAVE_SETRESUID
  if (getresgid(&gid, &egid, &sgid) == -1)
    return -1;
#else
  gid = getgid();
  egid = getegid();
  sgid = egid;
#endif
  if (real)
    Write32(real, gid);
  if (saved)
    Write32(saved, sgid);
  if (effective)
    Write32(effective, egid);
  return 0;
}

static int SysSchedYield(struct Machine *m) {
#ifdef HAVE_SCHED_YIELD
  return sched_yield();
#else
  return 0;
#endif
}

static int SysUmask(struct Machine *m, int mask) {
  return umask(mask);
}

static int SysSetuid(struct Machine *m, int uid) {
  return setuid(uid);
}

static int SysSetgid(struct Machine *m, int gid) {
  return setgid(gid);
}

static int SysGetpgid(struct Machine *m, int pid) {
  return getpgid(pid);
}

static int SysGetpgrp(struct Machine *m) {
  return getpgid(0);
}

static int SysAlarm(struct Machine *m, unsigned seconds) {
#ifdef HAVE_ITIMER_LIMIT
  struct itimerval neu, old;
  memset(&neu, 0, sizeof(neu));
  neu.it_value.tv_sec = seconds;
  if (Setitimer(m, ITIMER_REAL_LINUX, &neu, &old) == -1)
    return -1;
  // linux rounds to nearest second, but returns 1 if any time remains
  if (!old.it_value.tv_sec && old.it_value.tv_usec)
    return 1;
  return MIN(old.it_value.tv_sec + (old.it_value.tv_usec >= 500000), INT_MAX);
#else
  return alarm(seconds);
#endif
}

static int SysSetpgid(struct Machine *m, int pid, int gid) {
  return setpgid(pid, gid);
}

static int SysCreat(struct Machine *m, i64 path, int mode) {
  return SysOpenat(m, AT_FDCWD_LINUX, path,
                   O_WRONLY_LINUX | O_CREAT_LINUX | O_TRUNC_LINUX, mode);
}

static int SysAccess(struct Machine *m, i64 path, int mode) {
  return SysFaccessat(m, AT_FDCWD_LINUX, path, mode);
}

static int SysStat(struct Machine *m, i64 path, i64 st) {
  return SysFstatat(m, AT_FDCWD_LINUX, path, st, 0);
}

static int SysLstat(struct Machine *m, i64 path, i64 st) {
  return SysFstatat(m, AT_FDCWD_LINUX, path, st, AT_SYMLINK_NOFOLLOW_LINUX);
}

static int SysOpen(struct Machine *m, i64 path, int flags, int mode) {
  return SysOpenat(m, AT_FDCWD_LINUX, path, flags, mode);
}

static int SysAccept(struct Machine *m, int fd, i64 sa, i64 sas) {
  return SysAccept4(m, fd, sa, sas, 0);
}

static int SysSchedSetparam(struct Machine *m, int pid, i64 paramaddr) {
  if (pid < 0 || !paramaddr)
    return einval();
  return 0;
}

static int SysSchedGetparam(struct Machine *m, int pid, i64 paramaddr) {
  u8 param[8];
  if (pid < 0 || !paramaddr)
    return einval();
  Write32(param, 0);
  CopyToUserWrite(m, paramaddr, param, 8);
  return 0;
}

static int SysSchedSetscheduler(struct Machine *m, int pid, int policy,
                                i64 paramaddr) {
  if (pid < 0 || !paramaddr)
    return einval();
  return 0;
}

static int SysSchedGetscheduler(struct Machine *m, int pid) {
  if (pid < 0)
    return einval();
  return SCHED_OTHER_LINUX;
}

static int SysSchedGetPriorityMax(struct Machine *m, int policy) {
  return 0;
}

static int SysSchedGetPriorityMin(struct Machine *m, int policy) {
  return 0;
}

static int SysPipe(struct Machine *m, i64 pipefds_addr) {
  return SysPipe2(m, pipefds_addr, 0);
}

#ifdef HAVE_EPOLL_PWAIT1

static i32 SysEpollCreate1(struct Machine *m, i32 flags) {
  int lim, fildes, oflags, sysflags;
  oflags = 0;
  sysflags = 0;
  if (flags & EPOLL_CLOEXEC_LINUX) {
    oflags |= O_CLOEXEC;
    sysflags |= EPOLL_CLOEXEC;
    flags &= ~EPOLL_CLOEXEC_LINUX;
  }
  if (flags) {
    LOGF("unsupported %s flags: %#x", "epoll_create1", flags);
    return einval();
  }
  if (!(lim = GetFileDescriptorLimit(m->system)))
    return emfile();
  if ((fildes = epoll_create1(sysflags)) != -1) {
    if (fildes >= lim) {
      close(fildes);
      fildes = emfile();
    } else {
      LOCK(&m->system->fds.lock);
      unassert(AddFd(&m->system->fds, fildes, oflags));
      UNLOCK(&m->system->fds.lock);
    }
  }
  return fildes;
}

static i32 SysEpollCreate(struct Machine *m, i32 size) {
  if (size <= 0)
    return einval();
  return SysEpollCreate1(m, 0);
}

static i32 SysEpollCtl(struct Machine *m, i32 epfd, i32 op, i32 fd,
                       i64 eventaddr) {
  struct epoll_event epe, *pepe;
  const struct epoll_event_linux *gepe;
  switch (op) {
    case EPOLL_CTL_DEL_LINUX:
      pepe = 0;
      break;
    case EPOLL_CTL_ADD_LINUX:
    case EPOLL_CTL_MOD_LINUX:
      if (!(gepe = (const struct epoll_event_linux *)SchlepR(m, eventaddr,
                                                             sizeof(*gepe)))) {
        return -1;
      }
      epe.events = Read32(gepe->events);
      epe.data.u64 = Read64(gepe->data);
      pepe = &epe;
      break;
    default:
      return einval();
  }
  return epoll_ctl(epfd, op, fd, pepe);
}

static i32 EpollPwait(struct Machine *m, i32 epfd, i64 eventsaddr,
                      i32 maxevents, struct timespec deadline, i64 sigmaskaddr,
                      u64 sigsetsize) {
  i32 i, rc;
  u64 oldmask_guest = 0;
  sigset_t block, oldmask;
  struct epoll_event *events;
  struct timespec now, waitfor;
  struct epoll_event_linux *gevents;
  const struct sigset_linux *sigmaskp_guest = 0;
  if (maxevents <= 0)
    return einval();
  if (sigmaskaddr) {
    if (sigsetsize != 8)
      return einval();
    if (!(sigmaskp_guest = (const struct sigset_linux *)SchlepR(
              m, sigmaskaddr, sizeof(*sigmaskp_guest)))) {
      return -1;
    }
  }
  if (!IsValidMemory(m, eventsaddr,
                     maxevents * sizeof(struct epoll_event_linux),
                     PROT_WRITE) ||
      !(events = (struct epoll_event *)AddToFreeList(
            m, calloc(maxevents, sizeof(struct epoll_event)))) ||
      !(gevents = (struct epoll_event_linux *)AddToFreeList(
            m, calloc(maxevents, sizeof(struct epoll_event_linux))))) {
    return -1;
  }
  unassert(!sigfillset(&block));
  unassert(!pthread_sigmask(SIG_BLOCK, &block, &oldmask));
  if (sigmaskp_guest) {
    oldmask_guest = m->sigmask;
    m->sigmask = Read64(sigmaskp_guest->sigmask);
    SIG_LOGF("sigmask push %" PRIx64, m->sigmask);
  }
  if (!CheckInterrupt(m, false)) {
    do {
      now = GetTime();
      if (CompareTime(now, deadline) < 0) {
        waitfor = SubtractTime(deadline, now);
      } else {
        waitfor = GetZeroTime();
      }
#if defined(HAVE_EPOLL_PWAIT2) && !defined(MUSL_CROSS_MAKE)
      rc = epoll_pwait2(epfd, events, maxevents, &waitfor, &oldmask);
#else
      rc = epoll_pwait(epfd, events, maxevents,
                       ConvertTimeToInt(ToMilliseconds(waitfor)), &oldmask);
#endif
      if (rc == -1 && errno == EINTR) {
        if (CheckInterrupt(m, false)) {
          break;
        }
      } else {
        break;
      }
    } while (1);
  } else {
    rc = -1;
  }
  if (sigmaskp_guest) {
    m->sigmask = oldmask_guest;
    SIG_LOGF("sigmask pop %" PRIx64, m->sigmask);
  }
  unassert(!pthread_sigmask(SIG_SETMASK, &oldmask, 0));
  if (rc != -1) {
    for (i = 0; i < rc; ++i) {
      Write32(gevents[i].events, events[i].events);
      Write64(gevents[i].data, events[i].data.u64);
    }
    unassert(!CopyToUserWrite(m, eventsaddr, gevents,
                              rc * sizeof(struct epoll_event_linux)));
  }
  return rc;
}

static i32 SysEpollPwait(struct Machine *m, i32 epfd, i64 eventsaddr,
                         i32 maxevents, i32 timeout, i64 sigmaskaddr,
                         u64 sigsetsize) {
  struct timespec deadline;
  if (timeout >= 0) {
    deadline = AddTime(GetTime(), FromMilliseconds(timeout));
  } else {
    deadline = GetMaxTime();
  }
  return EpollPwait(m, epfd, eventsaddr, maxevents, deadline, sigmaskaddr,
                    sigsetsize);
}

static i32 SysEpollPwait2(struct Machine *m, i32 epfd, i64 eventsaddr,
                          i32 maxevents, i64 timeoutaddr, i64 sigmaskaddr,
                          u64 sigsetsize) {
  struct timespec ts, deadline;
  if (timeoutaddr) {
    if (LoadTimespecR(m, timeoutaddr, &ts) == -1)
      return -1;
    deadline = AddTime(GetTime(), ts);
  } else {
    deadline = GetMaxTime();
  }
  return EpollPwait(m, epfd, eventsaddr, maxevents, deadline, sigmaskaddr,
                    sigsetsize);
}

static int SysEpollWait(struct Machine *m, i32 epfd, i64 eventsaddr,
                        i32 maxevents, i32 timeout) {
  return SysEpollPwait(m, epfd, eventsaddr, maxevents, timeout, 0, 8);
}

#endif /* HAVE_EPOLL_PWAIT1 */

void (*g_win64_syscall_hook)(struct Machine *m, u32 thunk_id) = 0;

void OpSyscall(P) {
  size_t mark;
  u64 ax, di, si, dx, r0, r8, r9;
  unassert(!m->nofault);
  if (__builtin_expect(g_orbi_weak_memory, 0)) OrbiWeakFenceFlush();
  if (__builtin_expect(g_win64_syscall_hook != 0, 0) &&
      (Get64(m->ax) & 0xFFFFFFFFFFFF0000ULL) == 0x57490000ULL) {
    g_win64_syscall_hook(m, (u32)(Get64(m->ax) & 0xFFFFULL));
    CollectPageLocks(m);
    CollectGarbage(m, 0);
    return;
  }
  if (Get64(m->ax) == 0xE4) {
    // clock_gettime() is
    //   1) called frequently,
    //   2) latency sensitive, and
    //   3) usually implemented as a VDSO.
    // Therefore we exempt it from system call tracing.
    ax = SysClockGettime(m, Get64(m->di), Get64(m->si));
    Put64(m->ax, ax != -1 ? ax : -(XlatErrno(errno) & 0xfff));
    return;
  }
  STATISTIC(++syscalls);
  // make sure blinkenlights display is up to date before performing any
  // potentially blocking operations which would otherwise freeze things
  if (m->system->redraw && m->tid == m->system->pid) {
    m->system->redraw(true);
  }
  // unlike pure opcodes where we'll confidently longjmp out of segfault
  // handlers, system calls are too complex to do that safely, and it is
  // therefore of the highest importance that they never crash under any
  // circumstances. in order to do ensure that we need to lock any pages
  // the system call accesses, so the user can't munmap() them away from
  // some other thread. since we don't want to slow down instructions by
  // adding locking logic to the tranlation lookaside buffer, we need to
  // ensure any memory references the system call performs will tlb miss
  m->insyscall = true;
  m->orbi_syscall_done = false;
  if (!m->sysdepth++) {
    u64 snr = Get64(m->ax) & 0xfff;
    /* Only invalidate the 16 MB user-space TLB on VM-mutating syscalls (mmap/mprotect/munmap/brk/mremap/madvise/shmat/clone/fork/vfork)! */
    if (snr == 9 || snr == 10 || snr == 11 || snr == 12 || snr == 25 ||
        snr == 28 || snr == 30 || snr == 56 || snr == 57 || snr == 58 || snr == 67) {
      atomic_store_explicit(&m->invalidated, true, memory_order_relaxed);
    }
  }
  // to make system calls simpler and safer, any temporary memory that's
  // allocated will be added to a free list to be collected later. since
  // OpSyscall() is potentially recursive when SA_RESTART signals happen
  // we need to save the current mark, so we don't collect parent's data
  mark = m->freelist.n;
  m->interrupted = false;
  ax = Get64(m->ax);
  di = Get64(m->di);
  si = Get64(m->si);
  dx = Get64(m->dx);
  r0 = Get64(m->r10);
  r8 = Get64(m->r8);
  r9 = Get64(m->r9);
  bool blk_io_sys = false;
  if (!m->orbi_lazy_fv_wait &&
      !atomic_load_explicit(&g_orbi_fv_release_siblings, memory_order_relaxed)) {
    u64 snr_fv = ax & 0xfff;
    if (snr_fv == 0x0ca /* futex */ || snr_fv == 0x007 /* poll */ ||
        snr_fv == 0x017 /* select */ || snr_fv == 0x0e8 /* epoll_wait */ ||
        snr_fv == 0x119 /* epoll_pwait */ || snr_fv == 0x10f /* ppoll */ ||
        snr_fv == 0x10e /* pselect6 */ || snr_fv == 0x023 /* nanosleep */ ||
        snr_fv == 0x0e6 /* clock_nanosleep */) {
      atomic_store_explicit(&g_orbi_fv_release_siblings, 1, memory_order_release);
    }
  }
  if (__builtin_expect(g_orbi_warp_enabled || g_orbi_sched_rr_enabled, 0)) {
    u64 nrx = ax & 0xfff;
    if (nrx == 0x000 /* read */ || nrx == 0x013 /* readv */ ||
        nrx == 0x02a /* connect */ || nrx == 0x02b /* accept */ ||
        nrx == 0x02d /* recvfrom */ || nrx == 0x02f /* recvmsg */ ||
        nrx == 0x120 /* accept4 */) {
      blk_io_sys = true;
      OrbiRrEnterBlocking(0);
    }
  }
  switch (ax & 0xfff) {
    SYSCALL(3, 0x000, "read", SysRead, STRACE_READ);
    SYSCALL(3, 0x001, "write", SysWrite, STRACE_WRITE);
    SYSCALL(3, 0x002, "open", SysOpen, STRACE_OPEN);
    SYSCALL(1, 0x003, "close", SysClose, STRACE_CLOSE);
    SYSCALL(2, 0x004, "stat", SysStat, STRACE_STAT);
    SYSCALL(2, 0x005, "fstat", SysFstat, STRACE_FSTAT);
    SYSCALL(2, 0x006, "lstat", SysLstat, STRACE_LSTAT);
    SYSCALL(3, 0x007, "poll", SysPoll, STRACE_3);
    SYSCALL(3, 0x008, "lseek", SysLseek, STRACE_LSEEK);
    SYSCALL(6, 0x009, "mmap", SysMmap, STRACE_MMAP);
    SYSCALL(4, 0x011, "pread", SysPread, STRACE_PREAD);
    SYSCALL(4, 0x012, "pwrite", SysPwrite, STRACE_PWRITE);
    SYSCALL(5, 0x017, "select", SysSelect, STRACE_SELECT);
    SYSCALL(5, 0x019, "mremap", SysMremap, STRACE_5);
    SYSCALL(6, 0x10E, "pselect6", SysPselect, STRACE_6);
    SYSCALL(3, 0x01A, "msync", SysMsync, STRACE_3);
    SYSCALL(3, 0x00A, "mprotect", SysMprotect, STRACE_MPROTECT);
    SYSCALL(2, 0x00B, "munmap", SysMunmap, STRACE_MUNMAP);
    SYSCALL(4, 0x00D, "rt_sigaction", SysSigaction, STRACE_SIGACTION);
    SYSCALL(4, 0x00E, "rt_sigprocmask", SysSigprocmask, STRACE_SIGPROCMASK);
    SYSCALL(3, 0x010, "ioctl", SysIoctl, STRACE_3);
    SYSCALL(3, 0x013, "readv", SysReadv, STRACE_READV);
    SYSCALL(3, 0x014, "writev", SysWritev, STRACE_WRITEV);
    SYSCALL(2, 0x015, "access", SysAccess, STRACE_ACCESS);
    SYSCALL(3, 0x10D, "faccessat", SysFaccessat, STRACE_FACCESSAT);
    SYSCALL(4, 0x1b7, "faccessat2", SysFaccessat2, STRACE_FACCESSAT2);
    SYSCALL(4, 0x1C4, "fchmodat2", SysFchmodat2, STRACE_FCHMODAT);
    SYSCALL(0, 0x018, "sched_yield", SysSchedYield, STRACE_0);
    SYSCALL(3, 0x01C, "madvise", SysMadvise, STRACE_3);
    SYSCALL(1, 0x020, "dup", SysDup1, STRACE_DUP);
    SYSCALL(2, 0x021, "dup2", SysDup2, STRACE_DUP2);
    SYSCALL(0, 0x022, "pause", SysPause, STRACE_PAUSE);
    SYSCALL(2, 0x023, "nanosleep", SysNanosleep, STRACE_NANOSLEEP);
    SYSCALL(2, 0x024, "getitimer", SysGetitimer, STRACE_2);
    SYSCALL(1, 0x025, "alarm", SysAlarm, STRACE_ALARM);
    SYSCALL(3, 0x026, "setitimer", SysSetitimer, STRACE_3);
    SYSCALL(0, 0x027, "getpid", SysGetpid, STRACE_GETPID);
    SYSCALL(0, 0x0BA, "gettid", SysGettid, STRACE_GETTID);
    SYSCALL(1, 0x03F, "uname", SysUname, STRACE_1);
    SYSCALL(3, 0x048, "fcntl", SysFcntl, STRACE_FCNTL);
    SYSCALL(2, 0x049, "flock", SysFlock, STRACE_2);
    SYSCALL(1, 0x04A, "fsync", SysFsync, STRACE_FSYNC);
    SYSCALL(1, 0x04B, "fdatasync", SysFdatasync, STRACE_FDATASYNC);
    SYSCALL(2, 0x04C, "truncate", SysTruncate, STRACE_TRUNCATE);
    SYSCALL(2, 0x04D, "ftruncate", SysFtruncate, STRACE_FTRUNCATE);
    SYSCALL(2, 0x04F, "getcwd", SysGetcwd, STRACE_GETCWD);
    SYSCALL(1, 0x050, "chdir", SysChdir, STRACE_CHDIR);
    SYSCALL(1, 0x051, "fchdir", SysFchdir, STRACE_FCHOWN);
    SYSCALL(2, 0x052, "rename", SysRename, STRACE_RENAME);
    SYSCALL(2, 0x053, "mkdir", SysMkdir, STRACE_MKDIR);
    SYSCALL(1, 0x054, "rmdir", SysRmdir, STRACE_RMDIR);
    SYSCALL(2, 0x055, "creat", SysCreat, STRACE_CREAT);
    SYSCALL(2, 0x056, "link", SysLink, STRACE_LINK);
    SYSCALL(1, 0x057, "unlink", SysUnlink, STRACE_UNLINK);
    SYSCALL(2, 0x058, "symlink", SysSymlink, STRACE_SYMLINK);
    SYSCALL(3, 0x059, "readlink", SysReadlink, STRACE_READLINK);
    SYSCALL(2, 0x05A, "chmod", SysChmod, STRACE_CHMOD);
    SYSCALL(2, 0x05B, "fchmod", SysFchmod, STRACE_FCHOWN);
    SYSCALL(3, 0x05C, "chown", SysChown, STRACE_CHOWN);
    SYSCALL(3, 0x05D, "fchown", SysFchown, STRACE_FCHOWN);
    SYSCALL(3, 0x05E, "lchown", SysLchown, STRACE_LCHOWN);
    SYSCALL(5, 0x104, "fchownat", SysFchownat, STRACE_CHOWNAT);
    SYSCALL(1, 0x05F, "umask", SysUmask, STRACE_UMASK);
    SYSCALL(2, 0x060, "gettimeofday", SysGettimeofday, STRACE_2);
    SYSCALL(2, 0x061, "getrlimit", SysGetrlimit, STRACE_GETRLIMIT);
    SYSCALL(2, 0x062, "getrusage", SysGetrusage, STRACE_2);
    SYSCALL(1, 0x064, "times", SysTimes, STRACE_1);
    SYSCALL(4, 0x065, "ptrace", SysPtrace, STRACE_4);
    SYSCALL(0, 0x06F, "getpgrp", SysGetpgrp, STRACE_GETPGRP);
    SYSCALL(0, 0x070, "setsid", SysSetsid, STRACE_SETSID);
    SYSCALL(2, 0x073, "getgroups", SysGetgroups, STRACE_2);
    SYSCALL(1, 0x079, "getpgid", SysGetpgid, STRACE_GETPGID);
    SYSCALL(1, 0x07C, "getsid", SysGetsid, STRACE_1);
    SYSCALL(1, 0x07F, "rt_sigpending", SysSigpending, STRACE_1);
    SYSCALL(2, 0x089, "statfs", SysStatfs, STRACE_2);
    SYSCALL(2, 0x08A, "fstatfs", SysFstatfs, STRACE_2);
    SYSCALL(2, 0x06D, "setpgid", SysSetpgid, STRACE_2);
    SYSCALL(0, 0x066, "getuid", SysGetuid, STRACE_GETUID);
    SYSCALL(0, 0x068, "getgid", SysGetgid, STRACE_GETGID);
    SYSCALL(1, 0x069, "setuid", SysSetuid, STRACE_SETUID);
    SYSCALL(1, 0x06A, "setgid", SysSetgid, STRACE_SETGID);
    SYSCALL(0, 0x06B, "geteuid", SysGeteuid, STRACE_GETEUID);
    SYSCALL(0, 0x06C, "getegid", SysGetegid, STRACE_GETEGID);
    SYSCALL(0, 0x06E, "getppid", SysGetppid, STRACE_GETPPID);
    SYSCALL(2, 0x071, "setreuid", SysSetreuid, STRACE_SETREUID);
    SYSCALL(2, 0x072, "setregid", SysSetregid, STRACE_SETREGID);
    SYSCALL(2, 0x082, "rt_sigsuspend", SysSigsuspend, STRACE_SIGSUSPEND);
    SYSCALL(2, 0x083, "sigaltstack", SysSigaltstack, STRACE_2);
    SYSCALL(3, 0x085, "mknod", SysMknod, STRACE_3);
    SYSCALL(2, 0x09E, "arch_prctl", SysArchPrctl, STRACE_2);
    SYSCALL(2, 0x0A0, "setrlimit", SysSetrlimit, STRACE_SETRLIMIT);
    SYSCALL(0, 0x0A2, "sync", SysSync, STRACE_SYNC);
    SYSCALL(2, 0x0A8, "getcpu", SysGetCpu, STRACE_GETCPU);
    SYSCALL(2, 0x135, "getcpu", SysGetCpu, STRACE_GETCPU);
    SYSCALL(3, 0x0D9, "getdents", SysGetdents, STRACE_3);
    SYSCALL(1, 0x0DA, "set_tid_address", SysSetTidAddress, STRACE_1);
    SYSCALL(4, 0x0DD, "fadvise", SysFadvise, STRACE_4);
#ifdef HAVE_CLOCK_SETTIME
    SYSCALL(2, 0x0E3, "clock_settime", SysClockSettime, STRACE_2);
#endif
    SYSCALL(2, 0x0E5, "clock_getres", SysClockGetres, STRACE_2);
    SYSCALL(4, 0x0E6, "clock_nanosleep", SysClockNanosleep, STRACE_CLOCK_SLEEP);
    SYSCALL(2, 0x084, "utime", SysUtime, STRACE_2);
    SYSCALL(2, 0x0EB, "utimes", SysUtimes, STRACE_2);
    SYSCALL(3, 0x105, "futimesat", SysFutimesat, STRACE_3);
    SYSCALL(4, 0x118, "utimensat", SysUtimensat, STRACE_UTIMENSAT);
    SYSCALL(4, 0x101, "openat", SysOpenat, STRACE_OPENAT);
    SYSCALL(3, 0x102, "mkdirat", SysMkdirat, STRACE_MKDIRAT);
    SYSCALL(4, 0x106, "fstatat", SysFstatat, STRACE_FSTATAT);
    SYSCALL(3, 0x107, "unlinkat", SysUnlinkat, STRACE_UNLINKAT);
    SYSCALL(4, 0x108, "renameat", SysRenameat, STRACE_RENAMEAT);
    SYSCALL(5, 0x109, "linkat", SysLinkat, STRACE_LINKAT);
    SYSCALL(3, 0x10A, "symlinkat", SysSymlinkat, STRACE_SYMLINKAT);
    SYSCALL(4, 0x10B, "readlinkat", SysReadlinkat, STRACE_READLINKAT);
    SYSCALL(3, 0x10C, "fchmodat", SysFchmodat, STRACE_FCHMODAT);
#ifndef DISABLE_SOCKETS
    SYSCALL(3, 0x029, "socket", SysSocket, STRACE_SOCKET);
    SYSCALL(3, 0x02A, "connect", SysConnect, STRACE_CONNECT);
    SYSCALL(3, 0x02B, "accept", SysAccept, STRACE_ACCEPT);
    SYSCALL(4, 0x120, "accept4", SysAccept4, STRACE_ACCEPT4);
    SYSCALL(6, 0x02C, "sendto", SysSendto, STRACE_SENDTO);
    SYSCALL(6, 0x02D, "recvfrom", SysRecvfrom, STRACE_RECVFROM);
    SYSCALL(3, 0x02E, "sendmsg", SysSendmsg, STRACE_3);
    SYSCALL(3, 0x02F, "recvmsg", SysRecvmsg, STRACE_3);
#ifndef DISABLE_NONPOSIX
    SYSCALL(4, 0x133, "sendmmsg", SysSendmmsg, STRACE_4);
    SYSCALL(5, 0x12B, "recvmmsg", SysRecvmmsg, STRACE_5);
#endif
    SYSCALL(2, 0x030, "shutdown", SysShutdown, STRACE_2);
    SYSCALL(3, 0x031, "bind", SysBind, STRACE_BIND);
    SYSCALL(2, 0x032, "listen", SysListen, STRACE_LISTEN);
    SYSCALL(3, 0x033, "getsockname", SysGetsockname, STRACE_GETSOCKNAME);
    SYSCALL(3, 0x034, "getpeername", SysGetpeername, STRACE_GETPEERNAME);
    SYSCALL(5, 0x036, "setsockopt", SysSetsockopt, STRACE_5);
    SYSCALL(5, 0x037, "getsockopt", SysGetsockopt, STRACE_5);
#endif /* DISABLE_SOCKETS */
#ifdef HAVE_FORK
    SYSCALL(0, 0x039, "fork", SysFork, STRACE_FORK);
#ifndef DISABLE_NONPOSIX
    SYSCALL(0, 0x03A, "vfork", SysVfork, STRACE_VFORK);
#endif
    SYSCALL(4, 0x03D, "wait4", SysWait4, STRACE_WAIT4);
    SYSCALL(2, 0x03E, "kill", SysKill, STRACE_KILL);
#endif /* HAVE_FORK */
#ifdef HAVE_THREADS
    SYSCALL(6, 0x0CA, "futex", SysFutex, STRACE_FUTEX);
#endif
#if defined(HAVE_FORK) || defined(HAVE_THREADS)
    SYSCALL(1, 0x016, "pipe", SysPipe, STRACE_PIPE);
#ifndef DISABLE_NONPOSIX
    SYSCALL(2, 0x125, "pipe2", SysPipe2, STRACE_PIPE2);
#endif
    SYSCALL(6, 0x038, "clone", SysClone, STRACE_CLONE);
    SYSCALL(2, 0x0C8, "tkill", SysTkill, STRACE_TKILL);
    SYSCALL(3, 0x0EA, "tgkill", SysTgkill, STRACE_3);
    SYSCALL(3, 0x03B, "execve", SysExecve, STRACE_3);
    SYSCALL(4, 0x035, "socketpair", SysSocketpair, STRACE_SOCKETPAIR);
    SYSCALL(2, 0x111, "set_robust_list", SysSetRobustList, STRACE_2);
    SYSCALL(3, 0x112, "get_robust_list", SysGetRobustList, STRACE_3);
    SYSCALL(2, 0x08C, "getpriority", SysGetpriority, STRACE_2);
    SYSCALL(3, 0x08D, "setpriority", SysSetpriority, STRACE_3);
    SYSCALL(2, 0x08E, "sched_set_param", SysSchedSetparam, STRACE_2);
    SYSCALL(2, 0x08F, "sched_get_param", SysSchedGetparam, STRACE_2);
    SYSCALL(3, 0x090, "sched_set_scheduler", SysSchedSetscheduler, STRACE_3);
    SYSCALL(1, 0x091, "sched_get_scheduler", SysSchedGetscheduler, STRACE_1);
    SYSCALL(1, 0x092, "sched_get_priority_max", SysSchedGetPriorityMax,
            STRACE_1);
    SYSCALL(1, 0x093, "sched_get_priority_min", SysSchedGetPriorityMin,
            STRACE_1);
#ifndef DISABLE_NONPOSIX
    SYSCALL(3, 0x0CB, "sched_set_affinity", SysSchedSetaffinity, STRACE_3);
#endif
#endif /* defined(HAVE_FORK) || defined(HAVE_THREADS) */
#ifndef DISABLE_NONPOSIX
    SYSCALL(4, 0x028, "sendfile", SysSendfile, STRACE_4);
    SYSCALL(3, 0x0CC, "sched_get_affinity", SysSchedGetaffinity, STRACE_3);
    SYSCALL(1, 0x00C, "brk", SysBrk, STRACE_1);
    SYSCALL(1, 0x063, "sysinfo", SysSysinfo, STRACE_1);
    SYSCALL(2, 0x074, "setgroups", SysSetgroups, STRACE_2);
    SYSCALL(3, 0x075, "setresuid", SysSetresuid, STRACE_SETRESUID);
    SYSCALL(3, 0x076, "getresuid", SysGetresuid, STRACE_3);
    SYSCALL(3, 0x077, "setresgid", SysSetresgid, STRACE_SETRESGID);
    SYSCALL(3, 0x078, "getresgid", SysGetresgid, STRACE_3);
    SYSCALL(5, 0x09D, "prctl", SysPrctl, STRACE_5);
#if !defined(DISABLE_OVERLAYS) || !defined(DISABLE_VFS)
    SYSCALL(1, 0x0A1, "chroot", SysChroot, STRACE_CHROOT);
#endif
#ifndef DISABLE_VFS
    SYSCALL(5, 0x0A5, "mount", SysMount, STRACE_MOUNT);
#endif
    SYSCALL(3, 0x124, "dup3", SysDup3, STRACE_DUP3);
    SYSCALL(4, 0x103, "mknodat", SysMknodat, STRACE_4);
    SYSCALL(4, 0x127, "preadv", SysPreadv, STRACE_PREADV);
    SYSCALL(4, 0x128, "pwritev", SysPwritev, STRACE_PWRITEV);
    SYSCALL(4, 0x12E, "prlimit", SysPrlimit, STRACE_PRLIMIT);
    SYSCALL(5, 0x10F, "ppoll", SysPpoll, STRACE_5);
    SYSCALL(5, 0x13C, "renameat2", SysRenameat2, STRACE_RENAMEAT2);
    SYSCALL(3, 0x13E, "getrandom", SysGetrandom, STRACE_GETRANDOM);
    SYSCALL(5, 0x147, "preadv2", SysPreadv2, STRACE_PREADV2);
    SYSCALL(5, 0x148, "pwritev2", SysPwritev2, STRACE_PWRITEV2);
    SYSCALL(3, 0x1B4, "close_range", SysCloseRange, STRACE_3);
#ifdef HAVE_EPOLL_PWAIT1
    SYSCALL(1, 0x0D5, "epoll_create", SysEpollCreate, STRACE_1);
    SYSCALL(1, 0x123, "epoll_create1", SysEpollCreate1, STRACE_1);
    SYSCALL(4, 0x0E9, "epoll_ctl", SysEpollCtl, STRACE_4);
    SYSCALL(4, 0x0E8, "epoll_wait", SysEpollWait, STRACE_4);
    SYSCALL(6, 0x119, "epoll_pwait", SysEpollPwait, STRACE_6);
    SYSCALL(6, 0x1B9, "epoll_pwait2", SysEpollPwait2, STRACE_6);
#else
    SYSCALL(1, 0x0D5, "epoll_create", SysDarwinEpollCreate, STRACE_1);
    SYSCALL(1, 0x123, "epoll_create1", SysDarwinEpollCreate1, STRACE_1);
    SYSCALL(4, 0x0E9, "epoll_ctl", SysDarwinEpollCtl, STRACE_4);
    SYSCALL(4, 0x0E8, "epoll_wait", SysDarwinEpollWait, STRACE_4);
    SYSCALL(6, 0x119, "epoll_pwait", SysDarwinEpollPwait, STRACE_6);
    SYSCALL(6, 0x1B9, "epoll_pwait2", SysDarwinEpollPwait2, STRACE_6);
    SYSCALL(1, 0x11C, "eventfd", SysDarwinEventfd, STRACE_1);
    SYSCALL(2, 0x122, "eventfd2", SysDarwinEventfd2, STRACE_2);
#endif /* HAVE_EPOLL_PWAIT1 */
    SYSCALL(4, 0x11D, "fallocate", SysFallocate, STRACE_4);
#endif /* DISABLE_NONPOSIX */
    case 0x1B3:  // clone3 -> glibc falls back cleanly to clone()
    case 0x14C:  // statx -> glibc falls back cleanly to newfstatat()
      ax = enosys();
      break;
    case 0x3C:
      SYS_LOGF("%s(%#" PRIx64 ")", "exit", di);
      SysExit(m, di);
    case 0xE7:
      SYS_LOGF("%s(%#" PRIx64 ")", "exit_group", di);
      SysExitGroup(m, di);
    case 0x00F:
      SigRestore(m);
      m->interrupted = true;  // preevnt ax clobber
      break;
    case 0x146:
      // avoid noisy copy_file_range() feature check in cosmo
    case 0x1BC:
      // avoid noisy landlock_create_ruleset() feature check in cosmo
    case 0x500:
      // Cosmopolitan uses this number to trigger ENOSYS for testing.
      if (!m->system->iscosmo)
        goto DefaultCase;
      ax = enosys();
      break;
    case 0x14E:
      // rseq() isn't supported, but cosmo malloc() and glibc probe for
      // it at startup and fall back gracefully, so don't log it missing
      ax = enosys();
      break;
    case 0x0C9:
      // time() is also noisy in some environments.
      ax = SysTime(m, di);
      break;
    default:
    DefaultCase:
      LOGF("missing syscall 0x%03" PRIx64, ax);
      ax = enosys();
      break;
  }
  if (__builtin_expect(blk_io_sys, 0)) {
    OrbiRrLeaveBlocking();
  }
  if (!m->interrupted) {
    Put64(m->ax, ax != -1 ? ax : -(XlatErrno(errno) & 0xfff));
  }
  m->orbi_syscall_done = true;
  unassert(--m->sysdepth >= 0);
  CollectPageLocks(m);
  unassert(!m->pagelocks.i || m->sysdepth);
  CollectGarbage(m, mark);
  while (__builtin_expect(atomic_load_explicit(&g_orbi_fv_quiesce, memory_order_acquire) ||
                          atomic_load_explicit(&m->orbi_ptrace_stop_req, memory_order_acquire), 0)) {
    usleep(20);
  }
  m->insyscall = false;
}
