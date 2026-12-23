#include "darwin_epoll.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "assert.h"
#include "endian.h"
#include "errno.h"
#include "fds.h"
#include "linux.h"
#include "log.h"
#include "macros.h"
#include "ndelay.h"
#include "orbi_sandbox.h"
#include "signal.h"
#include "syscall.h"
#include "timespec.h"
#include "vfs.h"

#define MAX_DARWIN_EPOLLS   64
#define MAX_EPOLL_FDS       65536
#define MAX_DARWIN_EVENTFDS 512

#define EFD_SEMAPHORE_LINUX 0x00000001
#define EFD_CLOEXEC_LINUX   O_CLOEXEC_LINUX
#define EFD_NONBLOCK_LINUX  O_NDELAY_LINUX

struct DarwinEpollEntry {
  bool active;
  bool disabled_oneshot;
  bool has_read_kev;
  bool has_write_kev;
  bool is_vsock;
  int32_t vsock_id;
  int host_fd;
  uint64_t fd_gen;
  u32 events;
  u64 data;
};

struct DarwinEpoll {
  bool in_use;
  pid_t owner_pid;
  int kqfd;
  int epfd;
  int internal_wfd;
  int rr_cursor;
  int max_bound;
  struct DarwinEpollEntry *entries; /* MAX_EPOLL_FDS direct-indexed table */
};

struct DarwinEventfd {
  bool in_use;
  int rfd;
  int wfd;
  u64 counter;
  bool semaphore;
  bool nonblock;
};

static pthread_mutex_t g_epoll_mu = PTHREAD_MUTEX_INITIALIZER;
static struct DarwinEpoll g_epolls[MAX_DARWIN_EPOLLS];
static atomic_int g_active_epolls = 0;

static pthread_mutex_t g_eventfd_mu = PTHREAD_MUTEX_INITIALIZER;
static struct DarwinEventfd g_eventfds[MAX_DARWIN_EVENTFDS];

static void RebuildEpollKqueueAfterForkLocked(struct DarwinEpoll *ep) {
  int kqfd = kqueue();
  if (kqfd == -1) return;
  kqfd = OrbiMoveToHighFd(kqfd, 900);
  fcntl(kqfd, F_SETFD, FD_CLOEXEC);
  ep->kqfd = kqfd;
  ep->owner_pid = getpid();

  struct timespec zts = {0, 0};
  uint64_t wake_gen = 0;
  int wake_hfd = VfsGetHostFdAndGen(ep->epfd, &wake_gen);
  if (wake_hfd >= 0) {
    struct kevent wkev;
    EV_SET(&wkev, (uintptr_t)wake_hfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void *)(intptr_t)-1);
    (void)kevent(kqfd, &wkev, 1, NULL, 0, &zts);
  }
  if (!ep->entries) return;
  for (int fd = 0; fd < ep->max_bound; ++fd) {
    struct DarwinEpollEntry *ent = &ep->entries[fd];
    if (!ent->active || ent->is_vsock || ent->disabled_oneshot || ent->host_fd < 0) continue;
    u16 extra = (ent->events & EPOLLET_LINUX) ? EV_CLEAR : 0;
    if (ent->has_read_kev) {
      struct kevent rkev;
      EV_SET(&rkev, (uintptr_t)ent->host_fd, EVFILT_READ, EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)fd);
      (void)kevent(kqfd, &rkev, 1, NULL, 0, &zts);
    }
    if (ent->has_write_kev) {
      struct kevent wkev2;
      EV_SET(&wkev2, (uintptr_t)ent->host_fd, EVFILT_WRITE, EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)fd);
      (void)kevent(kqfd, &wkev2, 1, NULL, 0, &zts);
    }
  }
}

static struct DarwinEpoll *FindEpollLocked(int epfd) {
  pid_t me = getpid();
  for (int i = 0; i < MAX_DARWIN_EPOLLS; ++i) {
    if (g_epolls[i].in_use && g_epolls[i].epfd == epfd) {
      if (__builtin_expect(g_epolls[i].owner_pid != me, 0)) {
        RebuildEpollKqueueAfterForkLocked(&g_epolls[i]);
      }
      return &g_epolls[i];
    }
  }
  return NULL;
}

static void KqRemoveEntryLocked(struct DarwinEpoll *ep, struct DarwinEpollEntry *ent) {
  if (!ent->active) return;
  if (ep->kqfd >= 0 && ent->host_fd >= 0) {
    struct kevent chg[2];
    int n = 0;
    struct timespec zts = {0, 0};
    if (ent->has_read_kev) {
      EV_SET(&chg[n++], (uintptr_t)ent->host_fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }
    if (ent->has_write_kev) {
      EV_SET(&chg[n++], (uintptr_t)ent->host_fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }
    if (n > 0) {
      int saved = errno;
      (void)kevent(ep->kqfd, chg, n, NULL, 0, &zts);
      errno = saved;
    }
  }
  memset(ent, 0, sizeof(*ent));
}

void DarwinEpollNotifyClose(int guest_fd) {
  if (guest_fd < 0 || guest_fd >= MAX_EPOLL_FDS) return;
  if (atomic_load_explicit(&g_active_epolls, memory_order_relaxed) <= 0) return;

  int saved_errno = errno;
  pthread_mutex_lock(&g_epoll_mu);
  for (int i = 0; i < MAX_DARWIN_EPOLLS; ++i) {
    struct DarwinEpoll *ep = &g_epolls[i];
    if (ep->in_use && ep->entries && ep->entries[guest_fd].active) {
      KqRemoveEntryLocked(ep, &ep->entries[guest_fd]);
    }
  }
  pthread_mutex_unlock(&g_epoll_mu);
  errno = saved_errno;
}

static int DarwinEpollCloseCb(int fildes) {
  int wfd = -1;
  int kqfd = -1;
  struct DarwinEpollEntry *entries = NULL;
  pthread_mutex_lock(&g_epoll_mu);
  struct DarwinEpoll *ep = FindEpollLocked(fildes);
  if (ep) {
    wfd = ep->internal_wfd;
    kqfd = ep->kqfd;
    entries = ep->entries;
    memset(ep, 0, sizeof(*ep));
    atomic_fetch_sub_explicit(&g_active_epolls, 1, memory_order_relaxed);
  }
  pthread_mutex_unlock(&g_epoll_mu);
  free(entries);
  if (kqfd != -1) close(kqfd);
  if (wfd != -1) VfsClose(wfd);
  return VfsClose(fildes);
}

static int DarwinEnottyTcgetwinsize(int fd, struct winsize *ws) {
  (void)fd;
  (void)ws;
  errno = ENOTTY;
  return -1;
}

static int DarwinEnottyTcsetwinsize(int fd, const struct winsize *ws) {
  (void)fd;
  (void)ws;
  errno = ENOTTY;
  return -1;
}

static const struct FdCb kFdCbDarwinEpoll = {
    .close = DarwinEpollCloseCb,
    .readv = VfsReadv,
    .writev = VfsWritev,
    .poll = VfsPoll,
    .tcgetattr = VfsTcgetattr,
    .tcsetattr = VfsTcsetattr,
    .tcgetwinsize = DarwinEnottyTcgetwinsize,
    .tcsetwinsize = DarwinEnottyTcsetwinsize,
};

i32 SysDarwinEpollCreate1(struct Machine *m, i32 flags) {
  int oflags = 0;
  if (flags & EPOLL_CLOEXEC_LINUX) {
    oflags |= O_CLOEXEC;
    flags &= ~EPOLL_CLOEXEC_LINUX;
  }
  if (flags) return einval();

  int lim = GetFileDescriptorLimit(m->system);
  if (!lim) return emfile();

  int kqfd = kqueue();
  if (kqfd == -1) return -1;
  kqfd = OrbiMoveToHighFd(kqfd, 900);
  fcntl(kqfd, F_SETFD, FD_CLOEXEC);

  int fds[2];
  if (VfsPipe(fds) == -1) {
    close(kqfd);
    return -1;
  }
  int hi_w = VfsFcntl(fds[1], F_DUPFD_CLOEXEC, 58000);
  if (hi_w >= 58000) {
    VfsClose(fds[1]);
    fds[1] = hi_w;
  }
  VfsFcntl(fds[0], F_SETFL, O_NDELAY);
  VfsFcntl(fds[1], F_SETFL, O_NDELAY);
  VfsFcntl(fds[1], F_SETFD, FD_CLOEXEC);
  if (oflags & O_CLOEXEC) {
    VfsFcntl(fds[0], F_SETFD, FD_CLOEXEC);
  }
  if (fds[0] >= lim) {
    close(kqfd);
    VfsClose(fds[0]);
    VfsClose(fds[1]);
    return emfile();
  }

  /* Register internal wake pipe on kqfd */
  uint64_t wake_gen = 0;
  int wake_hfd = VfsGetHostFdAndGen(fds[0], &wake_gen);
  if (wake_hfd >= 0) {
    struct kevent wkev;
    struct timespec zts = {0, 0};
    EV_SET(&wkev, (uintptr_t)wake_hfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void *)(intptr_t)-1);
    (void)kevent(kqfd, &wkev, 1, NULL, 0, &zts);
  }

  struct DarwinEpollEntry *entries =
      (struct DarwinEpollEntry *)calloc(MAX_EPOLL_FDS, sizeof(struct DarwinEpollEntry));
  if (!entries) {
    close(kqfd);
    VfsClose(fds[0]);
    VfsClose(fds[1]);
    return enomem();
  }

  pthread_mutex_lock(&g_epoll_mu);
  struct DarwinEpoll *slot = NULL;
  for (int i = 0; i < MAX_DARWIN_EPOLLS; ++i) {
    if (!g_epolls[i].in_use) {
      slot = &g_epolls[i];
      memset(slot, 0, sizeof(*slot));
      slot->in_use = true;
      slot->owner_pid = getpid();
      slot->kqfd = kqfd;
      slot->epfd = fds[0];
      slot->internal_wfd = fds[1];
      slot->entries = entries;
      atomic_fetch_add_explicit(&g_active_epolls, 1, memory_order_relaxed);
      break;
    }
  }
  pthread_mutex_unlock(&g_epoll_mu);

  if (!slot) {
    free(entries);
    close(kqfd);
    VfsClose(fds[0]);
    VfsClose(fds[1]);
    return emfile();
  }

  LOCK(&m->system->fds.lock);
  struct Fd *fdobj = AddFd(&m->system->fds, fds[0], O_RDONLY | oflags);
  unassert(fdobj != NULL);
  fdobj->cb = &kFdCbDarwinEpoll;
  UNLOCK(&m->system->fds.lock);
  return fds[0];
}

i32 SysDarwinEpollCreate(struct Machine *m, i32 size) {
  if (size <= 0) return einval();
  return SysDarwinEpollCreate1(m, 0);
}

static int KqProgramEntryLocked(struct DarwinEpoll *ep, int guest_fd, int host_fd,
                                uint64_t fd_gen, u32 events, u64 data) {
  struct DarwinEpollEntry *ent = &ep->entries[guest_fd];
  /* Always arm EVFILT_READ so peer hangup (EV_EOF -> EPOLLHUP/EPOLLRDHUP) is caught */
  bool want_r = true;
  bool want_w = !!(events & (EPOLLOUT_LINUX | EPOLLWRNORM_LINUX));
  u16 extra = (events & EPOLLET_LINUX) ? EV_CLEAR : 0;

  struct kevent chg[2];
  int n = 0;
  if (want_r) {
    EV_SET(&chg[n++], (uintptr_t)host_fd, EVFILT_READ,
           EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)guest_fd);
  } else if (ent->active && ent->has_read_kev) {
    EV_SET(&chg[n++], (uintptr_t)host_fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
  }

  if (want_w) {
    EV_SET(&chg[n++], (uintptr_t)host_fd, EVFILT_WRITE,
           EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)guest_fd);
  } else if (ent->active && ent->has_write_kev) {
    EV_SET(&chg[n++], (uintptr_t)host_fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
  }

  struct timespec zts = {0, 0};
  for (int i = 0; i < n; ++i) {
    if (kevent(ep->kqfd, &chg[i], 1, NULL, 0, &zts) == -1) {
      if ((chg[i].flags & EV_DELETE) && (errno == ENOENT || errno == EBADF)) {
        continue;
      }
      /* EVFILT_WRITE on a read-only pipe returns EINVAL on XNU; ignore if not requested */
      if (chg[i].filter == EVFILT_READ && errno == EINVAL && !(events & (EPOLLIN_LINUX | EPOLLRDNORM_LINUX))) {
        want_r = false;
        continue;
      }
      if (errno == EINVAL || errno == ENODEV) {
        errno = EPERM; /* Linux returns EPERM when adding non-pollable regular files to epoll */
      }
      return -1;
    }
  }

  ent->active = true;
  ent->disabled_oneshot = false;
  ent->has_read_kev = want_r;
  ent->has_write_kev = want_w;
  ent->host_fd = host_fd;
  ent->fd_gen = fd_gen;
  ent->events = events;
  ent->data = data;
  return 0;
}

i32 SysDarwinEpollCtl(struct Machine *m, i32 epfd, i32 op, i32 fd, i64 eventaddr) {
  u32 events = 0;
  u64 data = 0;
  if (epfd == fd || fd < 0 || fd >= MAX_EPOLL_FDS) return (fd < 0 || fd >= MAX_EPOLL_FDS) ? ebadf() : einval();

  if (op == EPOLL_CTL_ADD_LINUX || op == EPOLL_CTL_MOD_LINUX) {
    const struct epoll_event_linux *gepe =
        (const struct epoll_event_linux *)SchlepR(m, eventaddr, sizeof(*gepe));
    if (!gepe) return -1;
    events = Read32(gepe->events);
    data = Read64(gepe->data);
  } else if (op != EPOLL_CTL_DEL_LINUX) {
    return einval();
  }

  /* Hold fds.lock across VFS lookup + g_epoll_mu + kqueue programming so
   * concurrent SysClose(fd) on another thread can never close/recycle host_fd
   * mid-epoll_ctl (eliminates TOCTOU EBADF & recycled-host_fd kqueue aliasing). */
  LOCK(&m->system->fds.lock);
  struct Fd *tfd = GetFd(&m->system->fds, fd);
  bool target_exists = (tfd != NULL);
  i32 vsock_id = (tfd && tfd->orbi_kind == 4) ? tfd->orbi_vsock_id : -1;
  if (!target_exists) {
    UNLOCK(&m->system->fds.lock);
    return ebadf();
  }

  if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay() && vsock_id >= 0) {
    int rc_vs = 0;
    int wake_wfd = -1;
    pthread_mutex_lock(&g_epoll_mu);
    struct DarwinEpoll *ep = FindEpollLocked(epfd);
    if (!ep || !ep->entries) {
      pthread_mutex_unlock(&g_epoll_mu);
      UNLOCK(&m->system->fds.lock);
      return ebadf();
    }
    struct DarwinEpollEntry *ent = &ep->entries[fd];
    if (op == EPOLL_CTL_ADD_LINUX) {
      if (ent->active && ent->is_vsock && ent->vsock_id == vsock_id) {
        rc_vs = eexist();
      } else {
        memset(ent, 0, sizeof(*ent));
        ent->active = true;
        ent->is_vsock = true;
        ent->vsock_id = vsock_id;
        ent->events = events;
        ent->data = data;
        if (fd + 1 > ep->max_bound) ep->max_bound = fd + 1;
        wake_wfd = ep->internal_wfd;
      }
    } else if (op == EPOLL_CTL_MOD_LINUX) {
      if (!ent->active) {
        rc_vs = enoent();
      } else {
        ent->disabled_oneshot = false;
        ent->is_vsock = true;
        ent->vsock_id = vsock_id;
        ent->events = events;
        ent->data = data;
        if (fd + 1 > ep->max_bound) ep->max_bound = fd + 1;
        wake_wfd = ep->internal_wfd;
      }
    } else if (op == EPOLL_CTL_DEL_LINUX) {
      if (!ent->active) rc_vs = enoent();
      else memset(ent, 0, sizeof(*ent));
    }
    pthread_mutex_unlock(&g_epoll_mu);
    UNLOCK(&m->system->fds.lock);
    if (wake_wfd >= 0) {
      uint8_t wb = 1;
      (void)VfsWrite(wake_wfd, &wb, 1);
    }
    return rc_vs;
  }

  uint64_t cur_gen = 0;
  int host_fd = VfsGetHostFdAndGen(fd, &cur_gen);
  if (host_fd == -1) {
    UNLOCK(&m->system->fds.lock);
    return ebadf();
  }
  if (host_fd == -2) {
    UNLOCK(&m->system->fds.lock);
    return eperm();
  }

  int rc = 0;
  pthread_mutex_lock(&g_epoll_mu);
  struct DarwinEpoll *ep = FindEpollLocked(epfd);
  if (!ep || !ep->entries) {
    pthread_mutex_unlock(&g_epoll_mu);
    UNLOCK(&m->system->fds.lock);
    return ebadf();
  }

  struct DarwinEpollEntry *ent = &ep->entries[fd];
  /* Evict stale entry if guest FD number was closed and reused */
  if (ent->active && (ent->fd_gen != cur_gen || ent->host_fd != host_fd)) {
    KqRemoveEntryLocked(ep, ent);
  }

  if (op == EPOLL_CTL_ADD_LINUX) {
    if (ent->active) {
      rc = eexist();
    } else {
      rc = KqProgramEntryLocked(ep, fd, host_fd, cur_gen, events, data);
      if (rc == 0 && fd + 1 > ep->max_bound) ep->max_bound = fd + 1;
    }
  } else if (op == EPOLL_CTL_MOD_LINUX) {
    if (!ent->active) {
      rc = enoent();
    } else {
      rc = KqProgramEntryLocked(ep, fd, host_fd, cur_gen, events, data);
      if (rc == 0 && fd + 1 > ep->max_bound) ep->max_bound = fd + 1;
    }
  } else if (op == EPOLL_CTL_DEL_LINUX) {
    if (!ent->active) {
      rc = enoent();
    } else {
      KqRemoveEntryLocked(ep, ent);
      rc = 0;
    }
  }
  pthread_mutex_unlock(&g_epoll_mu);
  UNLOCK(&m->system->fds.lock);
  return rc;
}

static i32 DarwinEpollPwaitCommon(struct Machine *m, i32 epfd, i64 eventsaddr,
                                  i32 maxevents, struct timespec deadline,
                                  i64 sigmaskaddr, u64 sigsetsize) {
  int64_t ep_target_virt = 0;
  bool has_finite = (deadline.tv_sec != GetMaxTime().tv_sec);
  bool is_zero_poll = false;
  if (has_finite) {
    struct timespec now0 = GetTime();
    if (CompareTime(now0, deadline) >= 0) {
      is_zero_poll = true;
    } else if (__builtin_expect(g_orbi_warp_enabled, 0)) {
      struct timespec d0 = SubtractTime(deadline, now0);
      ep_target_virt = OrbiRrNowVirtMonoNs() + (int64_t)d0.tv_sec * 1000000000LL + d0.tv_nsec;
    }
  }
  if (maxevents <= 0) return einval();
  const struct sigset_linux *sigmaskp_guest = NULL;
  if (sigmaskaddr) {
    if (sigsetsize != 8) return einval();
    sigmaskp_guest = (const struct sigset_linux *)SchlepR(
        m, sigmaskaddr, sizeof(*sigmaskp_guest));
    if (!sigmaskp_guest) return -1;
  }
  if (!IsValidMemory(m, eventsaddr,
                     (size_t)maxevents * sizeof(struct epoll_event_linux),
                     PROT_WRITE)) {
    return efault();
  }

  pthread_mutex_lock(&g_epoll_mu);
  struct DarwinEpoll *ep_init = FindEpollLocked(epfd);
  int kqfd = ep_init ? ep_init->kqfd : -1;
  pthread_mutex_unlock(&g_epoll_mu);
  if (kqfd < 0) return ebadf();

  u64 oldmask_guest = m->sigmask;
  if (sigmaskp_guest) {
    m->sigmask = Read64(sigmaskp_guest->sigmask);
  }

  struct kevent stack_kevs[256];
  struct epoll_event_linux stack_gevs[128];
  int stack_out_fds[128];

  int kev_cap = (maxevents <= 128) ? (maxevents * 2) : 256;
  struct epoll_event_linux *gevents = (maxevents <= 128) ? stack_gevs :
      (struct epoll_event_linux *)calloc((size_t)maxevents, sizeof(struct epoll_event_linux));
  int *out_fds = (maxevents <= 128) ? stack_out_fds :
      (int *)malloc((size_t)maxevents * sizeof(int));
  if (!gevents || !out_fds) {
    if (maxevents > 128) { free(gevents); free(out_fds); }
    if (sigmaskp_guest) m->sigmask = oldmask_guest;
    return enomem();
  }

  int out_count = 0;
  int err_rc = 0;
  if (__builtin_expect(g_orbi_warp_enabled, 0) && !is_zero_poll) {
    OrbiRrEnterBlocking(ep_target_virt);
  }

  while (1) {
    if (atomic_load_explicit(&m->killed, memory_order_acquire)) {
      if (__builtin_expect(g_orbi_warp_enabled, 0) && !is_zero_poll) OrbiRrLeaveBlocking();
      SysExit(m, 0);
    }
    if (CheckInterrupt(m, false)) {
      err_rc = -1;
      break;
    }

    bool has_any_vsock = false;
    if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
      LOCK(&m->system->fds.lock);
      pthread_mutex_lock(&g_epoll_mu);
      struct DarwinEpoll *epv = FindEpollLocked(epfd);
      if (epv && epv->entries && epv->max_bound > 0) {
        int bound = epv->max_bound;
        int start = epv->rr_cursor % bound;
        for (int step = 0; step < bound && out_count < maxevents; ++step) {
          int fd = (start + step) % bound;
          struct DarwinEpollEntry *ent = &epv->entries[fd];
          if (!ent->active || !ent->is_vsock) continue;
          struct Fd *vfd = GetFd(&m->system->fds, fd);
          i32 cur_vsid = (vfd && vfd->orbi_kind == 4) ? vfd->orbi_vsock_id : -1;
          if (cur_vsid != ent->vsock_id) {
            memset(ent, 0, sizeof(*ent));
            continue;
          }
          has_any_vsock = true;
          if (ent->disabled_oneshot) continue;
          u32 lev = OrbiVsockPollEvents(ent->vsock_id, ent->events);
          if (!lev) continue;
          out_fds[out_count] = fd;
          Write32(gevents[out_count].events, lev);
          Write64(gevents[out_count].data, ent->data);
          ++out_count;
          epv->rr_cursor = (fd + 1) % bound;
          if (ent->events & EPOLLONESHOT_LINUX) ent->disabled_oneshot = true;
        }
      }
      pthread_mutex_unlock(&g_epoll_mu);
      UNLOCK(&m->system->fds.lock);
      if (has_any_vsock) OrbiVsockCheckIdleExhausted();
      if (out_count > 0) break;
    }

    struct timespec now = GetTime();
    struct timespec wait_ts = {0, 0};
    struct timespec *wait_ptr = &wait_ts;
    if (has_any_vsock) {
      OrbiVsockCheckIdleExhausted();
      if (OrbiVsockAnyRemainingWork()) {
        wait_ts.tv_sec = 0;
        wait_ts.tv_nsec = 100000L; /* 100us slice while virtual sockets have work */
      } else {
        wait_ts.tv_sec = 0;
        wait_ts.tv_nsec = 5000000L; /* 5ms idle check on exhausted virtual sockets */
      }
    } else if (!has_finite) {
      /* Block natively until I/O readiness or signal EINTR (0.00% idle CPU) */
      wait_ptr = NULL;
    } else if (ep_target_virt > 0) {
      int64_t rv = ep_target_virt - OrbiRrNowVirtMonoNs();
      if (rv > 0) {
        wait_ts.tv_sec = 0;
        wait_ts.tv_nsec = (long)(rv < 1500000LL ? rv : 1500000LL);
      }
    } else if (CompareTime(now, deadline) < 0) {
      wait_ts = SubtractTime(deadline, now);
    }

    int nkev = kevent(kqfd, NULL, 0, stack_kevs, kev_cap, wait_ptr);
    if (nkev == -1) {
      if (errno == EINTR) {
        if (CheckInterrupt(m, false)) {
          err_rc = -1;
          break;
        }
        continue;
      }
      err_rc = -1;
      break;
    }

    if (nkev > 0) {
      pthread_mutex_lock(&g_epoll_mu);
      struct DarwinEpoll *ep = FindEpollLocked(epfd);
      if (ep && ep->entries) {
        for (int i = 0; i < nkev; ++i) {
          intptr_t ufd = (intptr_t)stack_kevs[i].udata;
          if (ufd == -1) {
            uint8_t drain[64];
            while (VfsRead(epfd, drain, sizeof(drain)) > 0) {}
            continue;
          }
          if (ufd < 0 || ufd >= MAX_EPOLL_FDS) continue;
          int fd = (int)ufd;

          struct DarwinEpollEntry *ent = &ep->entries[fd];
          if (!ent->active || ent->disabled_oneshot) continue;

          /* Verify FD generation matches current open VFS FD (prevents cross-thread stale delivery!) */
          uint64_t live_gen = 0;
          int live_hfd = VfsGetHostFdAndGen(fd, &live_gen);
          if (live_hfd < 0 || live_gen != ent->fd_gen || live_hfd != ent->host_fd) {
            KqRemoveEntryLocked(ep, ent);
            continue;
          }

          u32 lev = 0;
          const struct kevent *kv = &stack_kevs[i];
          if (kv->flags & EV_ERROR) {
            if (kv->data != 0) lev |= EPOLLERR_LINUX;
          } else if (kv->filter == EVFILT_READ) {
            if (ent->events & (EPOLLIN_LINUX | EPOLLRDNORM_LINUX)) {
              if (kv->data > 0 || (kv->flags & EV_EOF) || true) {
                lev |= EPOLLIN_LINUX;
              }
            }
            if (kv->flags & EV_EOF) {
              if (ent->events & EPOLLRDHUP_LINUX) lev |= EPOLLRDHUP_LINUX;
              if (kv->fflags != 0) lev |= EPOLLERR_LINUX | EPOLLHUP_LINUX;
              else if (kv->data == 0) lev |= EPOLLHUP_LINUX;
            }
          } else if (kv->filter == EVFILT_WRITE) {
            if (ent->events & (EPOLLOUT_LINUX | EPOLLWRNORM_LINUX)) {
              lev |= EPOLLOUT_LINUX;
            }
            if (kv->flags & EV_EOF) {
              lev |= EPOLLHUP_LINUX;
              if (kv->fflags != 0) lev |= EPOLLERR_LINUX;
            }
          }

          if (!lev) continue;

          /* Coalesce read + write events for the same FD into one epoll_event */
          int merged_idx = -1;
          for (int j = 0; j < out_count; ++j) {
            if (out_fds[j] == fd) {
              merged_idx = j;
              break;
            }
          }
          if (merged_idx != -1) {
            u32 prev = Read32(gevents[merged_idx].events);
            Write32(gevents[merged_idx].events, prev | lev);
          } else if (out_count < maxevents) {
            out_fds[out_count] = fd;
            Write32(gevents[out_count].events, lev);
            Write64(gevents[out_count].data, ent->data);
            ++out_count;
          }

          if (ent->events & EPOLLONESHOT_LINUX) {
            ent->disabled_oneshot = true;
            struct kevent dis[2];
            int nd = 0;
            struct timespec zts = {0, 0};
            if (ent->has_read_kev) EV_SET(&dis[nd++], (uintptr_t)ent->host_fd, EVFILT_READ, EV_DISABLE, 0, 0, (void *)(intptr_t)fd);
            if (ent->has_write_kev) EV_SET(&dis[nd++], (uintptr_t)ent->host_fd, EVFILT_WRITE, EV_DISABLE, 0, 0, (void *)(intptr_t)fd);
            if (nd > 0) (void)kevent(ep->kqfd, dis, nd, NULL, 0, &zts);
          }
        }
      }
      pthread_mutex_unlock(&g_epoll_mu);
    }

    if (out_count > 0) break;
    if (ep_target_virt > 0) {
      if (OrbiRrIdleTick(ep_target_virt)) break;
      continue;
    }
    now = GetTime();
    if (CompareTime(now, deadline) >= 0) break;
  }

  if (__builtin_expect(g_orbi_warp_enabled, 0) && !is_zero_poll) {
    OrbiRrLeaveBlocking();
  }
  if (sigmaskp_guest) {
    m->sigmask = oldmask_guest;
  }

  if (err_rc == 0 && out_count > 0) {
    CopyToUserWrite(m, eventsaddr, gevents,
                    (size_t)out_count * sizeof(struct epoll_event_linux));
  }

  if (maxevents > 128) {
    free(gevents);
    free(out_fds);
  }
  return (err_rc < 0) ? err_rc : out_count;
}

i32 SysDarwinEpollPwait(struct Machine *m, i32 epfd, i64 eventsaddr,
                        i32 maxevents, i32 timeout, i64 sigmaskaddr,
                        u64 sigsetsize) {
  struct timespec deadline;
  if (timeout >= 0) {
    deadline = AddTime(GetTime(), FromMilliseconds(timeout));
  } else {
    deadline = GetMaxTime();
  }
  return DarwinEpollPwaitCommon(m, epfd, eventsaddr, maxevents, deadline,
                                sigmaskaddr, sigsetsize);
}

i32 SysDarwinEpollPwait2(struct Machine *m, i32 epfd, i64 eventsaddr,
                         i32 maxevents, i64 timeoutaddr, i64 sigmaskaddr,
                         u64 sigsetsize) {
  struct timespec ts, deadline;
  if (timeoutaddr) {
    const struct timespec_linux *gts =
        (const struct timespec_linux *)SchlepR(m, timeoutaddr, sizeof(*gts));
    if (!gts) return -1;
    ts.tv_sec = Read64(gts->sec);
    ts.tv_nsec = Read64(gts->nsec);
    if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) return einval();
    deadline = AddTime(GetTime(), ts);
  } else {
    deadline = GetMaxTime();
  }
  return DarwinEpollPwaitCommon(m, epfd, eventsaddr, maxevents, deadline,
                                sigmaskaddr, sigsetsize);
}

i32 SysDarwinEpollWait(struct Machine *m, i32 epfd, i64 eventsaddr,
                       i32 maxevents, i32 timeout) {
  return SysDarwinEpollPwait(m, epfd, eventsaddr, maxevents, timeout, 0, 8);
}

/* ==================== eventfd / eventfd2 ==================== */

static struct DarwinEventfd *FindEventfdLocked(int rfd) {
  for (int i = 0; i < MAX_DARWIN_EVENTFDS; ++i) {
    if (g_eventfds[i].in_use && g_eventfds[i].rfd == rfd) {
      return &g_eventfds[i];
    }
  }
  return NULL;
}

static int DarwinEventfdCloseCb(int fildes) {
  int wfd = -1;
  pthread_mutex_lock(&g_eventfd_mu);
  struct DarwinEventfd *ef = FindEventfdLocked(fildes);
  if (ef) {
    wfd = ef->wfd;
    memset(ef, 0, sizeof(*ef));
  }
  pthread_mutex_unlock(&g_eventfd_mu);
  if (wfd != -1) VfsClose(wfd);
  return VfsClose(fildes);
}

static ssize_t DarwinEventfdReadvCb(int fildes, const struct iovec *iov, int iovcnt) {
  size_t total = 0;
  for (int i = 0; i < iovcnt; ++i) total += iov[i].iov_len;
  if (total < 8) return einval();

  while (1) {
    pthread_mutex_lock(&g_eventfd_mu);
    struct DarwinEventfd *ef = FindEventfdLocked(fildes);
    if (!ef) {
      pthread_mutex_unlock(&g_eventfd_mu);
      return ebadf();
    }
    if (ef->counter > 0) {
      char drain[64];
      while (VfsRead(ef->rfd, drain, sizeof(drain)) > 0) {}
      u64 val = ef->semaphore ? 1 : ef->counter;
      ef->counter -= val;
      if (ef->counter > 0) {
        char wake = 1;
        (void)VfsWrite(ef->wfd, &wake, 1);
      }
      pthread_mutex_unlock(&g_eventfd_mu);

      u8 buf[8];
      Write64(buf, val);
      size_t rem = 8, off = 0;
      for (int i = 0; i < iovcnt && rem > 0; ++i) {
        size_t chunk = MIN(rem, iov[i].iov_len);
        memcpy(iov[i].iov_base, buf + off, chunk);
        off += chunk;
        rem -= chunk;
      }
      return 8;
    }
    bool nonblock = ef->nonblock;
    pthread_mutex_unlock(&g_eventfd_mu);

    if (nonblock) return eagain();
    struct pollfd pfd = {.fd = fildes, .events = POLLIN};
    if (VfsPoll(&pfd, 1, -1) == -1) return -1;
  }
}

static ssize_t DarwinEventfdWritevCb(int fildes, const struct iovec *iov, int iovcnt) {
  size_t total = 0;
  for (int i = 0; i < iovcnt; ++i) total += iov[i].iov_len;
  if (total < 8) return einval();

  u8 buf[8] = {0};
  size_t rem = 8, off = 0;
  for (int i = 0; i < iovcnt && rem > 0; ++i) {
    size_t chunk = MIN(rem, iov[i].iov_len);
    memcpy(buf + off, iov[i].iov_base, chunk);
    off += chunk;
    rem -= chunk;
  }
  u64 add = Read64(buf);
  if (add == UINT64_MAX) return einval();

  pthread_mutex_lock(&g_eventfd_mu);
  struct DarwinEventfd *ef = FindEventfdLocked(fildes);
  if (!ef) {
    pthread_mutex_unlock(&g_eventfd_mu);
    return ebadf();
  }
  if (UINT64_MAX - 1 - ef->counter < add) {
    bool nonblock = ef->nonblock;
    pthread_mutex_unlock(&g_eventfd_mu);
    return nonblock ? eagain() : einval();
  }
  ef->counter += add;
  if (ef->counter > 0) {
    char wake = 1;
    (void)VfsWrite(ef->wfd, &wake, 1);
  }
  pthread_mutex_unlock(&g_eventfd_mu);
  return 8;
}

static const struct FdCb kFdCbDarwinEventfd = {
    .close = DarwinEventfdCloseCb,
    .readv = DarwinEventfdReadvCb,
    .writev = DarwinEventfdWritevCb,
    .poll = VfsPoll,
    .tcgetattr = VfsTcgetattr,
    .tcsetattr = VfsTcsetattr,
    .tcgetwinsize = DarwinEnottyTcgetwinsize,
    .tcsetwinsize = DarwinEnottyTcsetwinsize,
};

i32 SysDarwinEventfd2(struct Machine *m, u32 initval, i32 flags) {
  int supported = EFD_SEMAPHORE_LINUX | EFD_CLOEXEC_LINUX | EFD_NONBLOCK_LINUX;
  if (flags & ~supported) return einval();

  int lim = GetFileDescriptorLimit(m->system);
  if (!lim) return emfile();

  int fds[2];
  if (VfsPipe(fds) == -1) return -1;
  int hi_ew = VfsFcntl(fds[1], F_DUPFD_CLOEXEC, 58000);
  if (hi_ew >= 58000) {
    VfsClose(fds[1]);
    fds[1] = hi_ew;
  }
  VfsFcntl(fds[0], F_SETFL, O_NDELAY);
  VfsFcntl(fds[1], F_SETFL, O_NDELAY);
  VfsFcntl(fds[1], F_SETFD, FD_CLOEXEC);

  int oflags = O_RDWR;
  if (flags & EFD_CLOEXEC_LINUX) {
    oflags |= O_CLOEXEC;
    VfsFcntl(fds[0], F_SETFD, FD_CLOEXEC);
  }
  if (flags & EFD_NONBLOCK_LINUX) {
    oflags |= O_NDELAY;
  }
  if (fds[0] >= lim) {
    VfsClose(fds[0]);
    VfsClose(fds[1]);
    return emfile();
  }

  pthread_mutex_lock(&g_eventfd_mu);
  struct DarwinEventfd *slot = NULL;
  for (int i = 0; i < MAX_DARWIN_EVENTFDS; ++i) {
    if (!g_eventfds[i].in_use) {
      slot = &g_eventfds[i];
      slot->in_use = true;
      slot->rfd = fds[0];
      slot->wfd = fds[1];
      slot->counter = initval;
      slot->semaphore = !!(flags & EFD_SEMAPHORE_LINUX);
      slot->nonblock = !!(flags & EFD_NONBLOCK_LINUX);
      if (initval > 0) {
        char wake = 1;
        (void)VfsWrite(fds[1], &wake, 1);
      }
      break;
    }
  }
  pthread_mutex_unlock(&g_eventfd_mu);

  if (!slot) {
    VfsClose(fds[0]);
    VfsClose(fds[1]);
    return emfile();
  }

  LOCK(&m->system->fds.lock);
  struct Fd *fdobj = AddFd(&m->system->fds, fds[0], oflags);
  unassert(fdobj != NULL);
  fdobj->cb = &kFdCbDarwinEventfd;
  UNLOCK(&m->system->fds.lock);
  return fds[0];
}

i32 SysDarwinEventfd(struct Machine *m, u32 initval) {
  return SysDarwinEventfd2(m, initval, 0);
}
