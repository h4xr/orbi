#include "orbi_rr.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define ORBI_TRACE_MAGIC "ORBITRC2"
#define ORBI_MODE_NONE   0U
#define ORBI_MODE_RECORD 1U
#define ORBI_MODE_REPLAY 2U

#define TAG_SCHED_RLE 1U
#define TAG_CLOCK     2U
#define TAG_RANDOM    3U
#define TAG_COUNTER   4U

#define MAX_THREAD_SLOTS 128

struct OrbiTraceHeader {
  char magic[8];
  uint32_t version;
  uint32_t reserved;
  int64_t start_realtime_ns;
  int64_t start_monotonic_ns;
  int64_t final_virtual_ns_offset;
  uint64_t start_counter_ticks;
};

struct OrbiSchedRun {
  uint32_t tid;
  uint32_t count;
};

struct OrbiClockEvent {
  uint32_t kind;
  uint32_t _pad;
  int64_t sec;
  int64_t nsec;
};

struct OrbiThreadSlot {
  _Atomic int32_t in_use;
  _Atomic int32_t host_pid;
  _Atomic int32_t is_blocked;
  _Atomic uint32_t tid_seq;
  _Atomic int64_t wake_virt_ns;
};

/* Shared across fork()/execve() via dynamically sized MAP_SHARED file (ORBI_WARP_SHM) */
struct OrbiSharedPage {
  uint32_t initialized;
  uint32_t mode;
  uint32_t weak_memory;
  _Atomic uint32_t diverged;
  uint64_t total_shm_bytes;

  double warp_factor;
  _Atomic int64_t virtual_ns_offset;
  int64_t start_realtime_ns;
  int64_t start_monotonic_ns;
  int64_t replay_final_offset_ns;
  uint64_t start_counter_ticks;

  _Atomic uint32_t next_tid_seq;
  _Atomic uint32_t sched_spin;
  _Atomic uint32_t io_spin;
  _Atomic uint32_t warp_spin;

  /* Active recording RLE accumulator */
  uint32_t rec_has_cur;
  uint32_t rec_cur_tid;
  uint32_t rec_cur_count;

  /* Dynamically sized replay cursors & byte offsets from start of OrbiSharedPage */
  _Atomic uint32_t rep_sched_idx;
  uint32_t rep_sched_len;
  uint64_t rep_sched_off;

  _Atomic uint32_t rep_clock_rt_idx;
  _Atomic uint32_t rep_clock_mono_idx;
  uint32_t rep_clock_len;
  uint64_t rep_clock_off;

  _Atomic uint32_t rep_skip_streak;
  _Atomic uint32_t rep_match_streak;

  _Atomic uint32_t rep_cnt_idx;
  uint32_t rep_cnt_len;
  uint64_t rep_cnt_off;

  _Atomic uint32_t rep_rand_idx;
  uint32_t rep_rand_len;
  uint64_t rep_rand_off;

  /* Process-wide thread activity table for discrete-event idle-gated time-warp */
  struct OrbiThreadSlot slots[MAX_THREAD_SLOTS];
  _Atomic uint8_t tid_started[256];
  _Atomic uint8_t tid_exited[256];

  char trace_path[PATH_MAX];
};

bool g_orbi_rr_enabled = false;
bool g_orbi_sched_rr_enabled = false;
bool g_orbi_warp_enabled = false;
bool g_orbi_weak_memory = false;
_Thread_local int g_orbi_sb_count = 0;
atomic_uint_fast64_t g_orbi_chaos_hits = 0;

static struct OrbiSharedPage *g_rr_shm = NULL;
static size_t g_rr_shm_len = 0;
static int g_trace_fd = -1;
static bool g_rr_init_done = false;
static pthread_mutex_t g_rr_init_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local uint32_t tls_tid_seq = UINT32_MAX;
static _Thread_local int tls_sched_depth = 0;
static _Thread_local int tls_slot_idx = -1;
static _Thread_local int tls_block_depth = 0;

static inline int64_t HostMonoNs(void) {
  struct timespec ts;
  clock_gettime(CLOCK_UPTIME_RAW, &ts);
  return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static inline struct OrbiSchedRun *RepSchedPtr(void) {
  return (struct OrbiSchedRun *)((uint8_t *)g_rr_shm + g_rr_shm->rep_sched_off);
}
static inline struct OrbiClockEvent *RepClockPtr(void) {
  return (struct OrbiClockEvent *)((uint8_t *)g_rr_shm + g_rr_shm->rep_clock_off);
}
static inline uint64_t *RepCntPtr(void) {
  return (uint64_t *)((uint8_t *)g_rr_shm + g_rr_shm->rep_cnt_off);
}
static inline uint8_t *RepRandPtr(void) {
  return (uint8_t *)g_rr_shm + g_rr_shm->rep_rand_off;
}

static inline void SpinLock(_Atomic uint32_t *lk) {
  uint32_t exp = 0;
  int spins = 0;
  while (!atomic_compare_exchange_weak_explicit(
      lk, &exp, 1U, memory_order_acquire, memory_order_relaxed)) {
    exp = 0;
    if (++spins > 64) sched_yield();
  }
}

static inline bool SpinTryLock(_Atomic uint32_t *lk) {
  uint32_t exp = 0;
  return atomic_compare_exchange_strong_explicit(
      lk, &exp, 1U, memory_order_acquire, memory_order_relaxed);
}

static inline void SpinUnlock(_Atomic uint32_t *lk) {
  atomic_store_explicit(lk, 0U, memory_order_release);
}

static int WriteAllFd(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static void SyncHeaderOffsetLocked(void) {
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  struct OrbiTraceHeader hdr;
  memset(&hdr, 0, sizeof(hdr));
  memcpy(hdr.magic, ORBI_TRACE_MAGIC, 8);
  hdr.version = 2;
  hdr.start_realtime_ns = g_rr_shm->start_realtime_ns;
  hdr.start_monotonic_ns = g_rr_shm->start_monotonic_ns;
  hdr.final_virtual_ns_offset =
      atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
  hdr.start_counter_ticks = g_rr_shm->start_counter_ticks;
  (void)pwrite(g_trace_fd, &hdr, sizeof(hdr), 0);
}

static void FlushSchedRunLocked(void) {
  if (!g_rr_shm || !g_rr_shm->rec_has_cur || g_trace_fd < 0) return;
  uint8_t rec[9];
  rec[0] = TAG_SCHED_RLE;
  memcpy(rec + 1, &g_rr_shm->rec_cur_tid, 4);
  memcpy(rec + 5, &g_rr_shm->rec_cur_count, 4);
  lseek(g_trace_fd, 0, SEEK_END);
  (void)WriteAllFd(g_trace_fd, rec, sizeof(rec));
  g_rr_shm->rec_has_cur = 0;
  g_rr_shm->rec_cur_count = 0;
}

void OrbiRrRegisterThread(void) {
  if (!g_rr_shm) return;
  if (tls_tid_seq < 256U) {
    atomic_store_explicit(&g_rr_shm->tid_started[tls_tid_seq], 1U, memory_order_release);
  }
  if (tls_slot_idx >= 0) {
    atomic_store_explicit(&g_rr_shm->slots[tls_slot_idx].tid_seq, tls_tid_seq, memory_order_relaxed);
    return;
  }
  int pid = (int)getpid();
  for (int i = 0; i < MAX_THREAD_SLOTS; ++i) {
    int32_t expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &g_rr_shm->slots[i].in_use, &expected, 1,
            memory_order_acq_rel, memory_order_relaxed)) {
      atomic_store_explicit(&g_rr_shm->slots[i].host_pid, pid, memory_order_relaxed);
      atomic_store_explicit(&g_rr_shm->slots[i].tid_seq, tls_tid_seq, memory_order_relaxed);
      atomic_store_explicit(&g_rr_shm->slots[i].wake_virt_ns, 0, memory_order_relaxed);
      atomic_store_explicit(&g_rr_shm->slots[i].is_blocked, 0, memory_order_release);
      tls_slot_idx = i;
      return;
    }
  }
}

void OrbiRrUnregisterThread(void) {
  OrbiWeakFlushIfPending();
  if (!g_rr_shm) return;
  if (tls_tid_seq < 256U) {
    atomic_store_explicit(&g_rr_shm->tid_exited[tls_tid_seq], 1U, memory_order_release);
  }
  if (tls_slot_idx < 0 || tls_slot_idx >= MAX_THREAD_SLOTS) return;
  int i = tls_slot_idx;
  tls_slot_idx = -1;
  tls_block_depth = 0;
  atomic_store_explicit(&g_rr_shm->slots[i].wake_virt_ns, 0, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].is_blocked, 1, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].tid_seq, UINT32_MAX, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].host_pid, 0, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].in_use, 0, memory_order_release);
}

static void OrbiRrAtforkChild(void) {
  /* Child process after fork() gets its own slot & tid_seq! */
  tls_slot_idx = -1;
  tls_block_depth = 0;
  tls_sched_depth = 0;
  g_orbi_sb_count = 0;
  if (g_rr_shm) {
    tls_tid_seq = atomic_fetch_add_explicit(&g_rr_shm->next_tid_seq, 1U, memory_order_relaxed);
    OrbiRrRegisterThread();
  }
}

void OrbiRrFlush(void) {
  OrbiRrUnregisterThread();
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  SpinLock(&g_rr_shm->io_spin);
  FlushSchedRunLocked();
  SyncHeaderOffsetLocked();
  SpinUnlock(&g_rr_shm->io_spin);
}

static void ParseReplayTraceMmap(int rfd, size_t fsz, struct OrbiSharedPage *shm) {
  struct timespec rt, mt;
  clock_gettime(CLOCK_REALTIME, &rt);
  clock_gettime(CLOCK_UPTIME_RAW, &mt);
  shm->start_realtime_ns = rt.tv_sec * 1000000000LL + rt.tv_nsec;
  shm->start_monotonic_ns = mt.tv_sec * 1000000000LL + mt.tv_nsec;
  shm->replay_final_offset_ns = 0;

  if (fsz < sizeof(struct OrbiTraceHeader)) return;
  const uint8_t *raw = (const uint8_t *)mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, rfd, 0);
  if (raw == MAP_FAILED) return;

  const struct OrbiTraceHeader *hdr = (const struct OrbiTraceHeader *)raw;
  if (memcmp(hdr->magic, ORBI_TRACE_MAGIC, 8) != 0) {
    munmap((void *)raw, fsz);
    return;
  }
  shm->start_realtime_ns = hdr->start_realtime_ns;
  shm->start_monotonic_ns = hdr->start_monotonic_ns;
  shm->replay_final_offset_ns = hdr->final_virtual_ns_offset;
  shm->start_counter_ticks = hdr->start_counter_ticks;

  /* Pass 1: count exact channel capacities so zero events are ever truncated! */
  uint32_t n_sched = 0, n_clk = 0, n_cnt = 0, n_rand = 0;
  size_t pos = sizeof(struct OrbiTraceHeader);
  while (pos < fsz) {
    uint8_t tag = raw[pos++];
    if (tag == TAG_SCHED_RLE && pos + 8 <= fsz) {
      n_sched++;
      pos += 8;
    } else if (tag == TAG_CLOCK && pos + sizeof(struct OrbiClockEvent) <= fsz) {
      n_clk++;
      pos += sizeof(struct OrbiClockEvent);
    } else if (tag == TAG_RANDOM && pos + 4 <= fsz) {
      uint32_t rlen = 0;
      memcpy(&rlen, raw + pos, 4);
      pos += 4;
      if (pos + rlen > fsz) break;
      n_rand += rlen;
      pos += rlen;
    } else if (tag == TAG_COUNTER && pos + 8 <= fsz) {
      n_cnt++;
      pos += 8;
    } else {
      break;
    }
  }

  uint64_t cur_off = (sizeof(struct OrbiSharedPage) + 15ULL) & ~15ULL;
  shm->rep_sched_off = cur_off;
  cur_off = (cur_off + (uint64_t)n_sched * sizeof(struct OrbiSchedRun) + 15ULL) & ~15ULL;
  shm->rep_clock_off = cur_off;
  cur_off = (cur_off + (uint64_t)n_clk * sizeof(struct OrbiClockEvent) + 15ULL) & ~15ULL;
  shm->rep_cnt_off = cur_off;
  cur_off = (cur_off + (uint64_t)n_cnt * sizeof(uint64_t) + 15ULL) & ~15ULL;
  shm->rep_rand_off = cur_off;
  cur_off = (cur_off + (uint64_t)n_rand + 15ULL) & ~15ULL;

  if (cur_off <= shm->total_shm_bytes) {
    struct OrbiSchedRun *ps = (struct OrbiSchedRun *)((uint8_t *)shm + shm->rep_sched_off);
    struct OrbiClockEvent *pc = (struct OrbiClockEvent *)((uint8_t *)shm + shm->rep_clock_off);
    uint64_t *pt = (uint64_t *)((uint8_t *)shm + shm->rep_cnt_off);
    uint8_t *pr = (uint8_t *)shm + shm->rep_rand_off;

    pos = sizeof(struct OrbiTraceHeader);
    while (pos < fsz) {
      uint8_t tag = raw[pos++];
      if (tag == TAG_SCHED_RLE && pos + 8 <= fsz) {
        memcpy(&ps[shm->rep_sched_len++], raw + pos, 8);
        pos += 8;
      } else if (tag == TAG_CLOCK && pos + sizeof(struct OrbiClockEvent) <= fsz) {
        memcpy(&pc[shm->rep_clock_len++], raw + pos, sizeof(struct OrbiClockEvent));
        pos += sizeof(struct OrbiClockEvent);
      } else if (tag == TAG_RANDOM && pos + 4 <= fsz) {
        uint32_t rlen = 0;
        memcpy(&rlen, raw + pos, 4);
        pos += 4;
        if (pos + rlen > fsz) break;
        memcpy(pr + shm->rep_rand_len, raw + pos, rlen);
        shm->rep_rand_len += rlen;
        pos += rlen;
      } else if (tag == TAG_COUNTER && pos + 8 <= fsz) {
        memcpy(&pt[shm->rep_cnt_len++], raw + pos, 8);
        pos += 8;
      } else {
        break;
      }
    }
  }
  munmap((void *)raw, fsz);
}

static void ResolveCanonicalHostPath(const char *in, char out[PATH_MAX]) {
  if (!in || !in[0]) { out[0] = '\0'; return; }
  if (realpath(in, out)) return;
  char dc[PATH_MAX], bc[PATH_MAX], rd[PATH_MAX];
  snprintf(dc, sizeof(dc), "%s", in);
  snprintf(bc, sizeof(bc), "%s", in);
  if (realpath(dirname(dc), rd)) {
    snprintf(out, PATH_MAX, "%s/%s", rd, basename(bc));
  } else {
    snprintf(out, PATH_MAX, "%s", in);
  }
}

void OrbiRrInit(void) {
  if (g_rr_init_done) return;
  pthread_mutex_lock(&g_rr_init_mu);
  if (g_rr_init_done) {
    pthread_mutex_unlock(&g_rr_init_mu);
    return;
  }

  const char *tw_env = getenv("ORBI_TIME_WARP");
  const char *rec_env = getenv("ORBI_RECORD");
  const char *rep_env = getenv("ORBI_REPLAY");
  const char *wm_env = getenv("ORBI_WEAK_MEMORY");
  const char *shm_env = getenv("ORBI_WARP_SHM");

  bool any = (tw_env && atof(tw_env) > 1.0) ||
             (rec_env && rec_env[0]) ||
             (rep_env && rep_env[0]) ||
             (wm_env && strcmp(wm_env, "1") == 0) ||
             (shm_env && shm_env[0]);

  if (!any) {
    g_rr_init_done = true;
    pthread_mutex_unlock(&g_rr_init_mu);
    return;
  }

  char resolved_shm[PATH_MAX] = "";
  bool created_shm = false;
  if (!shm_env || !shm_env[0]) {
    uint32_t r = 0;
    (void)getentropy(&r, sizeof(r));
    snprintf(resolved_shm, sizeof(resolved_shm), "/private/tmp/.orbi-rr-%d-%08x.shm", (int)getpid(), r);
    created_shm = true;
  } else {
    ResolveCanonicalHostPath(shm_env, resolved_shm);
  }
  setenv("ORBI_WARP_SHM", resolved_shm, 1);

  /* Size shared memory dynamically to hold arbitrarily large replay traces! */
  size_t trace_fsz = 0;
  int rep_fd = -1;
  if (rep_env && rep_env[0]) {
    char rpath[PATH_MAX];
    ResolveCanonicalHostPath(rep_env, rpath);
    rep_fd = open(rpath, O_RDONLY);
    if (rep_fd >= 0) {
      struct stat tst;
      if (fstat(rep_fd, &tst) == 0 && tst.st_size > 0) {
        trace_fsz = (size_t)tst.st_size;
      }
    }
  }

  size_t want_bytes = ((sizeof(struct OrbiSharedPage) + trace_fsz * 2 + 65536ULL) + 16383ULL) & ~16383ULL;
  int sfd = open(resolved_shm, O_RDWR | O_CREAT, 0600);
  if (sfd >= 0) {
    struct stat st;
    if (fstat(sfd, &st) == 0) {
      if ((size_t)st.st_size < sizeof(struct OrbiSharedPage)) {
        (void)ftruncate(sfd, (off_t)want_bytes);
        created_shm = true;
      } else {
        want_bytes = (size_t)st.st_size;
      }
    }
    void *mp = mmap(NULL, want_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    close(sfd);
    if (mp != MAP_FAILED) {
      g_rr_shm = (struct OrbiSharedPage *)mp;
      g_rr_shm_len = want_bytes;
    }
  }

  if (g_rr_shm) {
    if (!g_rr_shm->initialized || created_shm) {
      g_rr_shm->total_shm_bytes = want_bytes;
      g_rr_shm->warp_factor = (tw_env && atof(tw_env) > 1.0) ? atof(tw_env) : 1.0;
      g_rr_shm->weak_memory = (wm_env && strcmp(wm_env, "1") == 0) ? 1U : 0U;
      if (rec_env && rec_env[0]) {
        g_rr_shm->mode = ORBI_MODE_RECORD;
        ResolveCanonicalHostPath(rec_env, g_rr_shm->trace_path);
      } else if (rep_env && rep_env[0]) {
        g_rr_shm->mode = ORBI_MODE_REPLAY;
        ResolveCanonicalHostPath(rep_env, g_rr_shm->trace_path);
      }
      struct timespec rt, mt;
      clock_gettime(CLOCK_REALTIME, &rt);
      clock_gettime(CLOCK_UPTIME_RAW, &mt);
      g_rr_shm->start_realtime_ns = rt.tv_sec * 1000000000LL + rt.tv_nsec;
      g_rr_shm->start_monotonic_ns = mt.tv_sec * 1000000000LL + mt.tv_nsec;
#if defined(__aarch64__)
      uint64_t cv = 0;
      asm volatile("mrs %0, cntvct_el0" : "=r"(cv));
      g_rr_shm->start_counter_ticks = cv;
#endif
      if (g_rr_shm->mode == ORBI_MODE_RECORD) {
        g_trace_fd = open(g_rr_shm->trace_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        SyncHeaderOffsetLocked();
      } else if (g_rr_shm->mode == ORBI_MODE_REPLAY && rep_fd >= 0) {
        ParseReplayTraceMmap(rep_fd, trace_fsz, g_rr_shm);
      }
      g_rr_shm->initialized = 1U;
    } else {
      if (g_rr_shm->mode == ORBI_MODE_RECORD && g_rr_shm->trace_path[0]) {
        g_trace_fd = open(g_rr_shm->trace_path, O_RDWR | O_APPEND);
      }
    }

    g_orbi_warp_enabled = (g_rr_shm->warp_factor > 1.0);
    g_orbi_weak_memory = (g_rr_shm->weak_memory != 0);
    g_orbi_rr_enabled = (g_rr_shm->mode != ORBI_MODE_NONE);
    g_orbi_sched_rr_enabled = (g_rr_shm->mode == ORBI_MODE_RECORD) ||
                              (g_rr_shm->mode == ORBI_MODE_REPLAY && g_rr_shm->rep_sched_len > 0);
    OrbiRrRegisterThread();
    pthread_atfork(NULL, NULL, OrbiRrAtforkChild);
    atexit(OrbiRrFlush);
  }
  if (rep_fd >= 0) close(rep_fd);

  g_rr_init_done = true;
  pthread_mutex_unlock(&g_rr_init_mu);
}

double OrbiRrGetWarpFactor(void) {
  return g_rr_shm ? g_rr_shm->warp_factor : 1.0;
}

int64_t OrbiRrGetVirtualOffsetNs(void) {
  return g_rr_shm
      ? atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed)
      : 0;
}

int64_t OrbiRrNowVirtMonoNs(void) {
  return HostMonoNs() + OrbiRrGetVirtualOffsetNs();
}

void OrbiRrEnterBlocking(int64_t wake_virt_mono_ns) {
  if (!g_rr_shm) return;
  if (tls_block_depth++ > 0) return;
  if (tls_slot_idx < 0) OrbiRrRegisterThread();
  if (tls_slot_idx >= 0 && tls_slot_idx < MAX_THREAD_SLOTS) {
    atomic_store_explicit(&g_rr_shm->slots[tls_slot_idx].wake_virt_ns,
                          wake_virt_mono_ns, memory_order_relaxed);
    atomic_store_explicit(&g_rr_shm->slots[tls_slot_idx].is_blocked,
                          1, memory_order_release);
  }
}

void OrbiRrLeaveBlocking(void) {
  if (!g_rr_shm) return;
  if (--tls_block_depth > 0) return;
  if (tls_block_depth < 0) tls_block_depth = 0;
  if (tls_slot_idx >= 0 && tls_slot_idx < MAX_THREAD_SLOTS) {
    atomic_store_explicit(&g_rr_shm->slots[tls_slot_idx].is_blocked,
                          0, memory_order_relaxed);
    atomic_store_explicit(&g_rr_shm->slots[tls_slot_idx].wake_virt_ns,
                          0, memory_order_release);
  }
}

/* Advances virtual clock ONLY when every live guest thread in the container is blocked! */
bool OrbiRrIdleTick(int64_t my_wake_virt_mono_ns) {
  if (!g_rr_shm || g_rr_shm->warp_factor <= 1.0) {
    return my_wake_virt_mono_ns > 0 && OrbiRrNowVirtMonoNs() >= my_wake_virt_mono_ns;
  }
  int64_t cur_virt = OrbiRrNowVirtMonoNs();
  if (my_wake_virt_mono_ns > 0 && cur_virt >= my_wake_virt_mono_ns) return true;

  if (!SpinTryLock(&g_rr_shm->warp_spin)) {
    return my_wake_virt_mono_ns > 0 && OrbiRrNowVirtMonoNs() >= my_wake_virt_mono_ns;
  }

  bool any_running = false;
  int64_t min_wake = INT64_MAX;
  cur_virt = OrbiRrNowVirtMonoNs();

  for (int i = 0; i < MAX_THREAD_SLOTS; ++i) {
    if (!atomic_load_explicit(&g_rr_shm->slots[i].in_use, memory_order_acquire)) {
      continue;
    }
    int pid = atomic_load_explicit(&g_rr_shm->slots[i].host_pid, memory_order_relaxed);
    if (pid > 0 && kill(pid, 0) == -1 && errno == ESRCH) {
      /* Reap slot belonging to a SIGKILL'd child process */
      atomic_store_explicit(&g_rr_shm->slots[i].in_use, 0, memory_order_release);
      continue;
    }
    int blk = atomic_load_explicit(&g_rr_shm->slots[i].is_blocked, memory_order_acquire);
    if (!blk) {
      any_running = true;
      break;
    }
    int64_t w = atomic_load_explicit(&g_rr_shm->slots[i].wake_virt_ns, memory_order_relaxed);
    if (w > cur_virt && w < min_wake) {
      min_wake = w;
    }
  }

  if (!any_running && min_wake < INT64_MAX && min_wake > cur_virt) {
    int64_t need = min_wake - cur_virt;
    int64_t max_step = (int64_t)(g_rr_shm->warp_factor * 2000000.0); /* 2ms slice * warp_factor */
    if (max_step < 1000000LL) max_step = 1000000LL;
    int64_t step = need < max_step ? need : max_step;
    atomic_fetch_add_explicit(&g_rr_shm->virtual_ns_offset, step, memory_order_acq_rel);
    if (g_rr_shm->mode == ORBI_MODE_RECORD) {
      SpinLock(&g_rr_shm->io_spin);
      SyncHeaderOffsetLocked();
      SpinUnlock(&g_rr_shm->io_spin);
    }
  }

  SpinUnlock(&g_rr_shm->warp_spin);
  return my_wake_virt_mono_ns > 0 && OrbiRrNowVirtMonoNs() >= my_wake_virt_mono_ns;
}

int OrbiRrSleepNs(int64_t req_ns, int64_t *rem_ns) {
  if (rem_ns) *rem_ns = 0;
  if (req_ns <= 0) return 0;
  if (!g_rr_shm) {
    struct timespec ts = {(time_t)(req_ns / 1000000000LL), (long)(req_ns % 1000000000LL)};
    struct timespec rm = {0, 0};
    int r = nanosleep(&ts, &rm);
    if (r != 0 && rem_ns) *rem_ns = rm.tv_sec * 1000000000LL + rm.tv_nsec;
    return r;
  }

  if (g_rr_shm->mode == ORBI_MODE_REPLAY && g_rr_shm->warp_factor <= 1.0) {
    return 0;
  }

  if (g_rr_shm->warp_factor <= 1.0) {
    OrbiRrEnterBlocking(0);
    struct timespec ts = {(time_t)(req_ns / 1000000000LL), (long)(req_ns % 1000000000LL)};
    struct timespec rm = {0, 0};
    int r = nanosleep(&ts, &rm);
    OrbiRrLeaveBlocking();
    if (r != 0 && rem_ns) *rem_ns = rm.tv_sec * 1000000000LL + rm.tv_nsec;
    return r;
  }

  int64_t target_virt = OrbiRrNowVirtMonoNs() + req_ns;
  OrbiRrEnterBlocking(target_virt);
  for (;;) {
    int64_t rem = target_virt - OrbiRrNowVirtMonoNs();
    if (rem <= 0) break;
    int64_t slice = rem < 1500000LL ? rem : 1500000LL; /* 1.5 ms host quantum */
    struct timespec ts = {0, (long)slice};
    if (nanosleep(&ts, NULL) != 0 && errno == EINTR) {
      int64_t left = target_virt - OrbiRrNowVirtMonoNs();
      if (rem_ns) *rem_ns = left > 0 ? left : 0;
      OrbiRrLeaveBlocking();
      return -1;
    }
    if (OrbiRrIdleTick(target_virt)) break;
  }
  OrbiRrLeaveBlocking();
  return 0;
}

int OrbiRrClockGettime(int kind, clockid_t host_clk, struct timespec *out) {
  if (g_rr_shm && g_rr_shm->mode == ORBI_MODE_REPLAY) {
    struct OrbiClockEvent *clks = RepClockPtr();
    _Atomic uint32_t *cursor = (kind == ORBI_CLK_MONOTONIC)
        ? &g_rr_shm->rep_clock_mono_idx
        : &g_rr_shm->rep_clock_rt_idx;
    SpinLock(&g_rr_shm->io_spin);
    uint32_t idx = atomic_load_explicit(cursor, memory_order_relaxed);
    while (idx < g_rr_shm->rep_clock_len && clks[idx].kind != (uint32_t)kind) {
      idx++;
    }
    if (idx < g_rr_shm->rep_clock_len) {
      out->tv_sec = (time_t)clks[idx].sec;
      out->tv_nsec = (long)clks[idx].nsec;
      atomic_store_explicit(cursor, idx + 1U, memory_order_relaxed);
      SpinUnlock(&g_rr_shm->io_spin);
      return 0;
    }
    SpinUnlock(&g_rr_shm->io_spin);
    int64_t base = (kind == ORBI_CLK_MONOTONIC)
        ? g_rr_shm->start_monotonic_ns
        : g_rr_shm->start_realtime_ns;
    int64_t tot = base + g_rr_shm->replay_final_offset_ns +
                  atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
    out->tv_sec = (time_t)(tot / 1000000000LL);
    out->tv_nsec = (long)(tot % 1000000000LL);
    return 0;
  }

  if (clock_gettime(host_clk, out) != 0) return -1;
  if (g_rr_shm) {
    int64_t off = atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
    if (off != 0) {
      int64_t tot = (int64_t)out->tv_sec * 1000000000LL + out->tv_nsec + off;
      out->tv_sec = (time_t)(tot / 1000000000LL);
      out->tv_nsec = (long)(tot % 1000000000LL);
    }
    if (g_rr_shm->mode == ORBI_MODE_RECORD && g_trace_fd >= 0) {
      uint8_t buf[1 + sizeof(struct OrbiClockEvent)];
      struct OrbiClockEvent ev;
      ev.kind = (uint32_t)kind;
      ev._pad = 0;
      ev.sec = (int64_t)out->tv_sec;
      ev.nsec = (int64_t)out->tv_nsec;
      buf[0] = TAG_CLOCK;
      memcpy(buf + 1, &ev, sizeof(ev));
      SpinLock(&g_rr_shm->io_spin);
      lseek(g_trace_fd, 0, SEEK_END);
      (void)WriteAllFd(g_trace_fd, buf, sizeof(buf));
      SpinUnlock(&g_rr_shm->io_spin);
    }
  }
  return 0;
}

uint64_t OrbiRrReadCounter(uint64_t raw_host_ticks, uint64_t freq_hz) {
  if (!g_rr_shm) return raw_host_ticks;
  if (g_rr_shm->mode == ORBI_MODE_REPLAY) {
    uint32_t idx = atomic_fetch_add_explicit(&g_rr_shm->rep_cnt_idx, 1U, memory_order_relaxed);
    if (idx < g_rr_shm->rep_cnt_len) {
      return RepCntPtr()[idx];
    }
    int64_t off_ns = g_rr_shm->replay_final_offset_ns +
                     atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
    uint64_t add_ticks = (uint64_t)(((double)off_ns * (double)freq_hz) / 1e9);
    return g_rr_shm->start_counter_ticks + add_ticks;
  }

  int64_t off_ns = atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
  uint64_t val = raw_host_ticks;
  if (off_ns > 0) {
    val += (uint64_t)(((double)off_ns * (double)freq_hz) / 1e9);
  }
  if (g_rr_shm->mode == ORBI_MODE_RECORD && g_trace_fd >= 0) {
    uint8_t buf[9];
    buf[0] = TAG_COUNTER;
    memcpy(buf + 1, &val, 8);
    SpinLock(&g_rr_shm->io_spin);
    lseek(g_trace_fd, 0, SEEK_END);
    (void)WriteAllFd(g_trace_fd, buf, 9);
    SpinUnlock(&g_rr_shm->io_spin);
  }
  return val;
}

bool OrbiRrRandom(void *buf, size_t len) {
  if (!g_rr_shm || g_rr_shm->mode == ORBI_MODE_NONE || len == 0) return false;
  if (g_rr_shm->mode == ORBI_MODE_REPLAY) {
    uint8_t *out = (uint8_t *)buf;
    uint8_t *pr = RepRandPtr();
    SpinLock(&g_rr_shm->io_spin);
    for (size_t i = 0; i < len; ++i) {
      uint32_t idx = atomic_fetch_add_explicit(&g_rr_shm->rep_rand_idx, 1U, memory_order_relaxed);
      if (idx < g_rr_shm->rep_rand_len) {
        out[i] = pr[idx];
      } else {
        uint64_t x = (uint64_t)g_rr_shm->start_realtime_ns ^ ((uint64_t)idx * 0x9e3779b97f4a7c15ULL);
        x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27; x *= 0x94d049bb133111ebULL;
        out[i] = (uint8_t)(x ^ (x >> 31));
      }
    }
    SpinUnlock(&g_rr_shm->io_spin);
    return true;
  }

  uint8_t *p = (uint8_t *)buf;
  size_t rem = len, off = 0;
  while (rem > 0) {
    size_t ch = rem > 256 ? 256 : rem;
    (void)getentropy(p + off, ch);
    off += ch;
    rem -= ch;
  }
  if (g_trace_fd >= 0) {
    uint8_t hdr[5];
    uint32_t l32 = (uint32_t)len;
    hdr[0] = TAG_RANDOM;
    memcpy(hdr + 1, &l32, 4);
    SpinLock(&g_rr_shm->io_spin);
    lseek(g_trace_fd, 0, SEEK_END);
    (void)WriteAllFd(g_trace_fd, hdr, 5);
    (void)WriteAllFd(g_trace_fd, p, len);
    SpinUnlock(&g_rr_shm->io_spin);
  }
  return true;
}

uint32_t OrbiRrAllocTidSeq(void) {
  OrbiRrInit();
  if (g_rr_shm) {
    return atomic_fetch_add_explicit(&g_rr_shm->next_tid_seq, 1U, memory_order_relaxed);
  }
  return 0;
}

void OrbiRrBindTidSeq(uint32_t seq) {
  tls_tid_seq = seq;
  OrbiRrRegisterThread();
}

uint32_t OrbiRrGetTidSeq(void) {
  if (tls_tid_seq == UINT32_MAX) {
    tls_tid_seq = OrbiRrAllocTidSeq();
    OrbiRrRegisterThread();
  }
  return tls_tid_seq;
}

static bool IsWantTidNotStartedYet(uint32_t want_tid) {
  if (!g_rr_shm) return false;
  if (want_tid >= atomic_load_explicit(&g_rr_shm->next_tid_seq, memory_order_acquire)) {
    return true;
  }
  if (want_tid < 256U &&
      !atomic_load_explicit(&g_rr_shm->tid_started[want_tid], memory_order_acquire)) {
    return true;
  }
  return false;
}

static bool IsWantTidBlockedOrExited(uint32_t want_tid) {
  if (!g_rr_shm) return false;
  if (IsWantTidNotStartedYet(want_tid)) {
    return false;
  }
  if (want_tid < 256U &&
      atomic_load_explicit(&g_rr_shm->tid_exited[want_tid], memory_order_acquire)) {
    return true;
  }
  for (int i = 0; i < MAX_THREAD_SLOTS; ++i) {
    if (!atomic_load_explicit(&g_rr_shm->slots[i].in_use, memory_order_acquire)) continue;
    if (atomic_load_explicit(&g_rr_shm->slots[i].tid_seq, memory_order_relaxed) == want_tid) {
      return atomic_load_explicit(&g_rr_shm->slots[i].is_blocked, memory_order_acquire) != 0;
    }
  }
  return false;
}

void OrbiRrSchedBegin(void) {
  if (!g_orbi_sched_rr_enabled || !g_rr_shm) return;
  if (tls_sched_depth++ > 0) return;
  uint32_t my_tid = OrbiRrGetTidSeq();

  if (g_rr_shm->mode == ORBI_MODE_RECORD) {
    SpinLock(&g_rr_shm->sched_spin);
    return;
  }

  /* ORBI_MODE_REPLAY: wait until RLE schedule head matches my_tid; abort fast on divergence! */
  struct OrbiSchedRun *ps = RepSchedPtr();
  int wait_iters = 0;
  uint32_t stalled_idx = UINT32_MAX;
  int64_t stall_start_ns = 0;

  for (;;) {
    if (atomic_load_explicit(&g_rr_shm->diverged, memory_order_relaxed)) {
      _Exit(75);
    }
    SpinLock(&g_rr_shm->sched_spin);
    uint32_t idx = atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed);
    if (idx >= g_rr_shm->rep_sched_len) {
      return;
    }
    uint32_t want_tid = ps[idx].tid;
    if (want_tid == my_tid) {
      uint32_t ms = atomic_fetch_add_explicit(&g_rr_shm->rep_match_streak, 1U, memory_order_relaxed) + 1U;
      if (ms >= 64U) {
        atomic_store_explicit(&g_rr_shm->rep_skip_streak, 0U, memory_order_relaxed);
      }
      return;
    }
    uint32_t want_cnt = ps[idx].count;
    SpinUnlock(&g_rr_shm->sched_spin);

    if (idx != stalled_idx) {
      stalled_idx = idx;
      stall_start_ns = HostMonoNs();
      wait_iters = 0;
    }

    if (++wait_iters < 512) {
      sched_yield();
    } else {
      if ((wait_iters & 31) == 0) {
        int64_t waited_ns = HostMonoNs() - stall_start_ns;
        if (waited_ns > 180000000LL &&
            want_tid >= atomic_load_explicit(&g_rr_shm->next_tid_seq, memory_order_acquire)) {
          SpinLock(&g_rr_shm->sched_spin);
          if (atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed) == idx &&
              want_tid >= atomic_load_explicit(&g_rr_shm->next_tid_seq, memory_order_acquire)) {
            uint32_t sk = atomic_fetch_add_explicit(&g_rr_shm->rep_skip_streak, 1U, memory_order_relaxed) + 1U;
            if (sk <= 16U) {
              return;
            }
          }
          SpinUnlock(&g_rr_shm->sched_spin);
        }
        /* NEVER skip a runnable thread! Only if want_tid is genuinely blocked in a syscall
         * (e.g. pthread_join FUTEX_WAIT that skipped a 1-op adaptive-spin waiter inc) or exited
         * for > 12ms do we allow bounded skips (<= 16), aborting immediately on real divergence. */
        if (want_cnt <= 2U && waited_ns > 80000000LL && IsWantTidBlockedOrExited(want_tid)) {
          SpinLock(&g_rr_shm->sched_spin);
          if (atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed) == idx &&
              IsWantTidBlockedOrExited(want_tid)) {
            uint32_t sk = atomic_fetch_add_explicit(&g_rr_shm->rep_skip_streak, 1U, memory_order_relaxed) + 1U;
            atomic_store_explicit(&g_rr_shm->rep_match_streak, 0U, memory_order_relaxed);
            if (sk > 16U) {
              SpinUnlock(&g_rr_shm->sched_spin);
              uint32_t expected = 0;
              if (atomic_compare_exchange_strong_explicit(
                      &g_rr_shm->diverged, &expected, 1U,
                      memory_order_acq_rel, memory_order_relaxed)) {
                fprintf(stderr,
                        "[orbi-replay] diverged at event #%u (expected tid=%u, arrived tid=%u); aborting replay\n",
                        idx, want_tid, my_tid);
                fflush(stderr);
              }
              _Exit(75);
            }
            atomic_store_explicit(&g_rr_shm->rep_sched_idx, idx + 1U, memory_order_relaxed);
          }
          SpinUnlock(&g_rr_shm->sched_spin);
          continue;
        }
        /* If schedule cursor has made zero progress for 350ms, replay diverged — abort fast! */
        if (waited_ns > 350000000LL &&
            atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed) == idx) {
          uint32_t expected = 0;
          if (atomic_compare_exchange_strong_explicit(
                  &g_rr_shm->diverged, &expected, 1U,
                  memory_order_acq_rel, memory_order_relaxed)) {
            fprintf(stderr,
                    "[orbi-replay] diverged at event #%u (expected tid=%u, arrived tid=%u); aborting replay\n",
                    idx, want_tid, my_tid);
            fflush(stderr);
          }
          _Exit(75);
        }
      }
      usleep(20);
    }
  }
}

void OrbiRrSchedEndEx(bool committed) {
  if (!g_orbi_sched_rr_enabled || !g_rr_shm) return;
  if (--tls_sched_depth > 0) return;
  if (committed) {
    uint32_t my_tid = OrbiRrGetTidSeq();
    if (g_rr_shm->mode == ORBI_MODE_RECORD) {
      SpinLock(&g_rr_shm->io_spin);
      if (g_rr_shm->rec_has_cur && g_rr_shm->rec_cur_tid == my_tid) {
        g_rr_shm->rec_cur_count++;
      } else {
        FlushSchedRunLocked();
        g_rr_shm->rec_has_cur = 1;
        g_rr_shm->rec_cur_tid = my_tid;
        g_rr_shm->rec_cur_count = 1;
      }
      SpinUnlock(&g_rr_shm->io_spin);
    } else if (g_rr_shm->mode == ORBI_MODE_REPLAY) {
      struct OrbiSchedRun *ps = RepSchedPtr();
      uint32_t idx = atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed);
      if (idx < g_rr_shm->rep_sched_len && ps[idx].tid == my_tid) {
        if (--ps[idx].count == 0) {
          atomic_store_explicit(&g_rr_shm->rep_sched_idx, idx + 1U, memory_order_relaxed);
        }
      }
    }
  }
  SpinUnlock(&g_rr_shm->sched_spin);
}

/* ============================================================================
 * Strict-FIFO Byte-Exact Store Buffer (x86-TSO Store->Load Delay Simulation)
 *   - Strict FIFO drain order (NEVER coalesces across slots -> preserves StoreStore!)
 *   - Byte-exact newest-to-oldest store-to-load forwarding across partial overlaps
 *   - Flushed on every LOCK/XCHG/MFENCE/futex/syscall/non-MOV op & thread exit
 * ============================================================================ */
struct WeakSbSlot {
  uint8_t *addr;
  uint8_t bytes[8];
  uint8_t size;
  uint8_t age;
};

#define WEAK_SB_CAP 8
static _Thread_local struct WeakSbSlot tls_sb[WEAK_SB_CAP];

static void DrainOldestSbSlot(void) {
  if (g_orbi_sb_count <= 0) return;
  struct WeakSbSlot s = tls_sb[0];
  for (int i = 1; i < g_orbi_sb_count; ++i) {
    tls_sb[i - 1] = tls_sb[i];
  }
  --g_orbi_sb_count;
  switch (s.size) {
    case 1:
      __atomic_store_n(s.addr, s.bytes[0], __ATOMIC_RELEASE);
      break;
    case 2: {
      uint16_t v;
      memcpy(&v, s.bytes, 2);
      __atomic_store_n((uint16_t *)s.addr, v, __ATOMIC_RELEASE);
      break;
    }
    case 4: {
      uint32_t v;
      memcpy(&v, s.bytes, 4);
      __atomic_store_n((uint32_t *)s.addr, v, __ATOMIC_RELEASE);
      break;
    }
    case 8: {
      uint64_t v;
      memcpy(&v, s.bytes, 8);
      __atomic_store_n((uint64_t *)s.addr, v, __ATOMIC_RELEASE);
      break;
    }
  }
}

void OrbiWeakFenceFlush(void) {
  while (g_orbi_sb_count > 0) {
    DrainOldestSbSlot();
  }
  atomic_thread_fence(memory_order_seq_cst);
}

static void BufferStoreSb(uint8_t *p, uint64_t x, uint8_t sz) {
  /* Single-threaded execution or unaligned writes flush FIFO first, then write through */
  if (!g_rr_shm ||
      atomic_load_explicit(&g_rr_shm->next_tid_seq, memory_order_relaxed) < 2U ||
      ((uintptr_t)p & ((uintptr_t)sz - 1U)) != 0) {
    if (g_orbi_sb_count > 0) OrbiWeakFenceFlush();
    memcpy(p, &x, sz);
    return;
  }
  if (g_orbi_sb_count == WEAK_SB_CAP) {
    DrainOldestSbSlot();
  }
  struct WeakSbSlot *slot = &tls_sb[g_orbi_sb_count++];
  slot->addr = p;
  memcpy(slot->bytes, &x, sz);
  slot->size = sz;
  slot->age = 0;
}

static void ForwardAndLoadBytes(uint8_t *p, uint8_t sz, uint8_t out[8]) {
  if (g_orbi_sb_count == 0) {
    memcpy(out, p, sz);
    return;
  }
  bool any_external = false;
  for (uint8_t k = 0; k < sz; ++k) {
    uint8_t *bp = p + k;
    bool hit = false;
    for (int i = g_orbi_sb_count - 1; i >= 0; --i) {
      if (bp >= tls_sb[i].addr && bp < tls_sb[i].addr + tls_sb[i].size) {
        out[k] = tls_sb[i].bytes[bp - tls_sb[i].addr];
        hit = true;
        break;
      }
    }
    if (!hit) {
      any_external = true;
    }
  }
  if (any_external) {
    /* Yield once before reading external shared location while store buffer is non-empty
       to widen legal TSO Store->Load reordering window without breaking FIFO or locks! */
    sched_yield();
    for (uint8_t k = 0; k < sz; ++k) {
      uint8_t *bp = p + k;
      bool hit = false;
      for (int i = g_orbi_sb_count - 1; i >= 0; --i) {
        if (bp >= tls_sb[i].addr && bp < tls_sb[i].addr + tls_sb[i].size) {
          hit = true;
          break;
        }
      }
      if (!hit) {
        out[k] = __atomic_load_n(bp, __ATOMIC_ACQUIRE);
      }
    }
    if (g_orbi_sb_count > 0 && ++tls_sb[0].age >= 3) {
      DrainOldestSbSlot();
    }
  }
}

uint8_t OrbiWeakLoad8(uint8_t *p) {
  uint8_t b[8];
  ForwardAndLoadBytes(p, 1, b);
  return b[0];
}

uint16_t OrbiWeakLoad16(uint8_t *p) {
  uint8_t b[8];
  uint16_t v;
  ForwardAndLoadBytes(p, 2, b);
  memcpy(&v, b, 2);
  return v;
}

uint32_t OrbiWeakLoad32(uint8_t *p) {
  uint8_t b[8];
  uint32_t v;
  ForwardAndLoadBytes(p, 4, b);
  memcpy(&v, b, 4);
  return v;
}

uint64_t OrbiWeakLoad64(uint8_t *p) {
  uint8_t b[8];
  uint64_t v;
  ForwardAndLoadBytes(p, 8, b);
  memcpy(&v, b, 8);
  return v;
}

void OrbiWeakStore8(uint8_t *p, uint64_t x) { BufferStoreSb(p, x & 0xffULL, 1); }
void OrbiWeakStore16(uint8_t *p, uint64_t x) { BufferStoreSb(p, x & 0xffffULL, 2); }
void OrbiWeakStore32(uint8_t *p, uint64_t x) { BufferStoreSb(p, x & 0xffffffffULL, 4); }
void OrbiWeakStore64(uint8_t *p, uint64_t x) { BufferStoreSb(p, x, 8); }
