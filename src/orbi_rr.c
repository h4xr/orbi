#include "orbi_rr.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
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

#define MAX_REPLAY_SCHED  65536
#define MAX_REPLAY_CLOCKS 16384
#define MAX_REPLAY_RAND   (256 * 1024)
#define MAX_REPLAY_CNTS   16384

/* Shared across fork()/execve() via MAP_SHARED file (ORBI_WARP_SHM) */
struct OrbiSharedPage {
  uint32_t initialized;
  uint32_t mode;
  uint32_t weak_memory;
  uint32_t _pad0;
  double warp_factor;
  _Atomic int64_t virtual_ns_offset;
  int64_t start_realtime_ns;
  int64_t start_monotonic_ns;
  int64_t replay_final_offset_ns;
  uint64_t start_counter_ticks;

  _Atomic uint32_t next_tid_seq;
  _Atomic uint32_t sched_spin;
  _Atomic uint32_t io_spin;

  /* Active recording RLE accumulator */
  uint32_t rec_has_cur;
  uint32_t rec_cur_tid;
  uint32_t rec_cur_count;

  /* De-multiplexed replay cursors & tables (shared across threads & forked children!) */
  _Atomic uint32_t rep_sched_idx;
  uint32_t rep_sched_len;
  _Atomic uint32_t rep_clock_idx;
  uint32_t rep_clock_len;
  _Atomic uint32_t rep_rand_idx;
  uint32_t rep_rand_len;
  _Atomic uint32_t rep_cnt_idx;
  uint32_t rep_cnt_len;

  char trace_path[PATH_MAX];
  struct OrbiSchedRun rep_sched[MAX_REPLAY_SCHED];
  struct OrbiClockEvent rep_clocks[MAX_REPLAY_CLOCKS];
  uint64_t rep_cnts[MAX_REPLAY_CNTS];
  uint8_t rep_rand[MAX_REPLAY_RAND];
};

bool g_orbi_rr_enabled = false;
bool g_orbi_sched_rr_enabled = false;
bool g_orbi_warp_enabled = false;
bool g_orbi_weak_memory = false;

static struct OrbiSharedPage *g_rr_shm = NULL;
static int g_trace_fd = -1;
static bool g_rr_init_done = false;
static pthread_mutex_t g_rr_init_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local uint32_t tls_tid_seq = UINT32_MAX;
static _Thread_local int tls_sched_depth = 0;

static inline void SpinLock(_Atomic uint32_t *lk) {
  uint32_t exp = 0;
  int spins = 0;
  while (!atomic_compare_exchange_weak_explicit(
      lk, &exp, 1U, memory_order_acquire, memory_order_relaxed)) {
    exp = 0;
    if (++spins > 64) sched_yield();
  }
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

static int ReadAllFd(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  size_t got = 0;
  while (got < len) {
    ssize_t n = read(fd, p + got, len - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    got += (size_t)n;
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

void OrbiRrFlush(void) {
  OrbiWeakFenceFlush();
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  SpinLock(&g_rr_shm->io_spin);
  FlushSchedRunLocked();
  SyncHeaderOffsetLocked();
  SpinUnlock(&g_rr_shm->io_spin);
}

static void ParseReplayTraceIntoShm(int fd, struct OrbiSharedPage *shm) {
  struct OrbiTraceHeader hdr;
  lseek(fd, 0, SEEK_SET);
  if (ReadAllFd(fd, &hdr, sizeof(hdr)) != 0 ||
      memcmp(hdr.magic, ORBI_TRACE_MAGIC, 8) != 0) {
    /* Graceful fallback if empty/invalid file */
    struct timespec rt, mt;
    clock_gettime(CLOCK_REALTIME, &rt);
    clock_gettime(CLOCK_UPTIME_RAW, &mt);
    shm->start_realtime_ns = rt.tv_sec * 1000000000LL + rt.tv_nsec;
    shm->start_monotonic_ns = mt.tv_sec * 1000000000LL + mt.tv_nsec;
    shm->replay_final_offset_ns = 0;
    return;
  }
  shm->start_realtime_ns = hdr.start_realtime_ns;
  shm->start_monotonic_ns = hdr.start_monotonic_ns;
  shm->replay_final_offset_ns = hdr.final_virtual_ns_offset;
  shm->start_counter_ticks = hdr.start_counter_ticks;

  uint8_t tag = 0;
  while (ReadAllFd(fd, &tag, 1) == 0) {
    if (tag == TAG_SCHED_RLE) {
      uint32_t tc[2];
      if (ReadAllFd(fd, tc, 8) != 0) break;
      if (shm->rep_sched_len < MAX_REPLAY_SCHED) {
        shm->rep_sched[shm->rep_sched_len].tid = tc[0];
        shm->rep_sched[shm->rep_sched_len].count = tc[1];
        shm->rep_sched_len++;
      }
    } else if (tag == TAG_CLOCK) {
      struct OrbiClockEvent ev;
      if (ReadAllFd(fd, &ev, sizeof(ev)) != 0) break;
      if (shm->rep_clock_len < MAX_REPLAY_CLOCKS) {
        shm->rep_clocks[shm->rep_clock_len++] = ev;
      }
    } else if (tag == TAG_RANDOM) {
      uint32_t rlen = 0;
      if (ReadAllFd(fd, &rlen, 4) != 0) break;
      uint8_t tmp[4096];
      uint32_t rem = rlen;
      while (rem > 0) {
        uint32_t ch = rem > sizeof(tmp) ? sizeof(tmp) : rem;
        if (ReadAllFd(fd, tmp, ch) != 0) { rem = 0; break; }
        for (uint32_t i = 0; i < ch && shm->rep_rand_len < MAX_REPLAY_RAND; ++i) {
          shm->rep_rand[shm->rep_rand_len++] = tmp[i];
        }
        rem -= ch;
      }
    } else if (tag == TAG_COUNTER) {
      uint64_t val = 0;
      if (ReadAllFd(fd, &val, 8) != 0) break;
      if (shm->rep_cnt_len < MAX_REPLAY_CNTS) {
        shm->rep_cnts[shm->rep_cnt_len++] = val;
      }
    } else {
      break;
    }
  }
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
  const char *shm_path = resolved_shm;

  int sfd = open(shm_path, O_RDWR | O_CREAT, 0600);
  if (sfd >= 0) {
    struct stat st;
    if (fstat(sfd, &st) == 0 && (size_t)st.st_size < sizeof(struct OrbiSharedPage)) {
      (void)ftruncate(sfd, (off_t)sizeof(struct OrbiSharedPage));
      created_shm = true;
    }
    void *mp = mmap(NULL, sizeof(struct OrbiSharedPage), PROT_READ | PROT_WRITE,
                    MAP_SHARED, sfd, 0);
    close(sfd);
    if (mp != MAP_FAILED) {
      g_rr_shm = (struct OrbiSharedPage *)mp;
    }
  }

  if (g_rr_shm) {
    if (!g_rr_shm->initialized || created_shm) {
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
        /* Truncate & write 64-byte ORBITRC2 header ONCE when root container starts! */
        g_trace_fd = open(g_rr_shm->trace_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        SyncHeaderOffsetLocked();
      } else if (g_rr_shm->mode == ORBI_MODE_REPLAY) {
        int rfd = open(g_rr_shm->trace_path, O_RDONLY);
        if (rfd >= 0) {
          ParseReplayTraceIntoShm(rfd, g_rr_shm);
          close(rfd);
        }
      }
      g_rr_shm->initialized = 1U;
    } else {
      /* Forked/exec'd child process: open existing record file in append mode (NO O_TRUNC!) */
      if (g_rr_shm->mode == ORBI_MODE_RECORD && g_rr_shm->trace_path[0]) {
        g_trace_fd = open(g_rr_shm->trace_path, O_RDWR | O_APPEND);
      }
    }

    g_orbi_warp_enabled = (g_rr_shm->warp_factor > 1.0);
    g_orbi_weak_memory = (g_rr_shm->weak_memory != 0);
    g_orbi_rr_enabled = (g_rr_shm->mode != ORBI_MODE_NONE);
    g_orbi_sched_rr_enabled = (g_rr_shm->mode == ORBI_MODE_RECORD) ||
                              (g_rr_shm->mode == ORBI_MODE_REPLAY && g_rr_shm->rep_sched_len > 0);
    atexit(OrbiRrFlush);
  }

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

  /* In REPLAY mode, complete sleeps immediately without double-counting replay_final_offset_ns! */
  if (g_rr_shm->mode == ORBI_MODE_REPLAY && g_rr_shm->warp_factor <= 1.0) {
    return 0;
  }
  double wf = g_rr_shm->warp_factor;
  if (wf > 1.0) {
    int64_t real_ns = (int64_t)((double)req_ns / wf);
    if (real_ns > 0) {
      struct timespec ts = {(time_t)(real_ns / 1000000000LL), (long)(real_ns % 1000000000LL)};
      struct timespec rm = {0, 0};
      if (nanosleep(&ts, &rm) != 0) {
        int64_t rem_scaled = (int64_t)((double)(rm.tv_sec * 1000000000LL + rm.tv_nsec) * wf);
        if (rem_ns) *rem_ns = rem_scaled;
        int64_t slept_virt = req_ns - rem_scaled;
        if (slept_virt > 0) {
          atomic_fetch_add_explicit(&g_rr_shm->virtual_ns_offset, slept_virt, memory_order_relaxed);
        }
        return -1;
      }
    }
    atomic_fetch_add_explicit(&g_rr_shm->virtual_ns_offset, req_ns - real_ns, memory_order_relaxed);
    if (g_rr_shm->mode == ORBI_MODE_RECORD) {
      SpinLock(&g_rr_shm->io_spin);
      SyncHeaderOffsetLocked();
      SpinUnlock(&g_rr_shm->io_spin);
    }
    return 0;
  }

  struct timespec ts = {(time_t)(req_ns / 1000000000LL), (long)(req_ns % 1000000000LL)};
  struct timespec rm = {0, 0};
  int r = nanosleep(&ts, &rm);
  if (r != 0 && rem_ns) *rem_ns = rm.tv_sec * 1000000000LL + rm.tv_nsec;
  return r;
}

int64_t OrbiRrScaleTimeoutNs(int64_t timeout_ns) {
  if (timeout_ns <= 0 || !g_rr_shm || g_rr_shm->warp_factor <= 1.0) return timeout_ns;
  int64_t scaled = (int64_t)((double)timeout_ns / g_rr_shm->warp_factor);
  return scaled > 0 ? scaled : 1000LL; /* min 1 us */
}

void OrbiRrAdvanceTimeoutNs(int64_t orig_ns, int64_t scaled_ns) {
  if (!g_rr_shm || orig_ns <= scaled_ns || g_rr_shm->warp_factor <= 1.0) return;
  atomic_fetch_add_explicit(&g_rr_shm->virtual_ns_offset, orig_ns - scaled_ns, memory_order_relaxed);
  if (g_rr_shm->mode == ORBI_MODE_RECORD) {
    SpinLock(&g_rr_shm->io_spin);
    SyncHeaderOffsetLocked();
    SpinUnlock(&g_rr_shm->io_spin);
  }
}

int OrbiRrClockGettime(int kind, clockid_t host_clk, struct timespec *out) {
  if (g_rr_shm && g_rr_shm->mode == ORBI_MODE_REPLAY) {
    uint32_t idx = atomic_fetch_add_explicit(&g_rr_shm->rep_clock_idx, 1U, memory_order_relaxed);
    if (idx < g_rr_shm->rep_clock_len) {
      out->tv_sec = (time_t)g_rr_shm->rep_clocks[idx].sec;
      out->tv_nsec = (long)g_rr_shm->rep_clocks[idx].nsec;
      return 0;
    }
    /* Past recorded clock calls (e.g. replaying `date` after recording `sleep 30`):
       return recorded baseline + recorded virtual warp offset (NEVER 0!) */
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
      return g_rr_shm->rep_cnts[idx];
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
    SpinLock(&g_rr_shm->io_spin);
    for (size_t i = 0; i < len; ++i) {
      uint32_t idx = atomic_fetch_add_explicit(&g_rr_shm->rep_rand_idx, 1U, memory_order_relaxed);
      if (idx < g_rr_shm->rep_rand_len) {
        out[i] = g_rr_shm->rep_rand[idx];
      } else {
        /* Deterministic PRNG extension derived from trace start timestamp */
        uint64_t x = (uint64_t)g_rr_shm->start_realtime_ns ^ ((uint64_t)idx * 0x9e3779b97f4a7c15ULL);
        x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27; x *= 0x94d049bb133111ebULL;
        out[i] = (uint8_t)(x ^ (x >> 31));
      }
    }
    SpinUnlock(&g_rr_shm->io_spin);
    return true;
  }

  /* ORBI_MODE_RECORD: generate entropy and record exact bytes */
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
}

uint32_t OrbiRrGetTidSeq(void) {
  if (tls_tid_seq == UINT32_MAX) {
    tls_tid_seq = OrbiRrAllocTidSeq();
  }
  return tls_tid_seq;
}

void OrbiRrSchedBegin(void) {
  if (!g_orbi_sched_rr_enabled || !g_rr_shm) return;
  if (tls_sched_depth++ > 0) return; /* Re-entrant safe */
  uint32_t my_tid = OrbiRrGetTidSeq();

  if (g_rr_shm->mode == ORBI_MODE_RECORD) {
    SpinLock(&g_rr_shm->sched_spin);
    /* Defer recording RLE increment until OrbiRrSchedEndEx(committed=true)! */
    return;
  }

  /* ORBI_MODE_REPLAY: wait until RLE schedule head matches my_tid */
  int wait_iters = 0;
  for (;;) {
    SpinLock(&g_rr_shm->sched_spin);
    uint32_t idx = atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed);
    if (idx >= g_rr_shm->rep_sched_len) {
      return; /* Schedule finished; hold sched_spin across op */
    }
    if (g_rr_shm->rep_sched[idx].tid == my_tid) {
      return; /* Advance cursor in OrbiRrSchedEndEx(true) only if op committed! */
    }
    SpinUnlock(&g_rr_shm->sched_spin);

    if (++wait_iters < 400) {
      sched_yield();
    } else if (wait_iters < 20400) {
      usleep(25);
    } else {
      /* Safety valve (~500ms): if recorded thread exited/diverged, advance turn to prevent hang */
      SpinLock(&g_rr_shm->sched_spin);
      uint32_t cur = atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed);
      if (cur == idx && cur < g_rr_shm->rep_sched_len) {
        atomic_store_explicit(&g_rr_shm->rep_sched_idx, cur + 1U, memory_order_relaxed);
      }
      SpinUnlock(&g_rr_shm->sched_spin);
      wait_iters = 0;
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
      uint32_t idx = atomic_load_explicit(&g_rr_shm->rep_sched_idx, memory_order_relaxed);
      if (idx < g_rr_shm->rep_sched_len && g_rr_shm->rep_sched[idx].tid == my_tid) {
        if (--g_rr_shm->rep_sched[idx].count == 0) {
          atomic_store_explicit(&g_rr_shm->rep_sched_idx, idx + 1U, memory_order_relaxed);
        }
      }
    }
  }
  SpinUnlock(&g_rr_shm->sched_spin);
}

/* ============================================================================
 * Weak-Memory Deferred Store Buffer (exposes x86 TSO StoreLoad bugs on amd64!)
 * ============================================================================ */
struct WeakSbSlot {
  uint8_t *addr;
  uint64_t val;
  uint8_t size;
  uint8_t age;
};

#define WEAK_SB_CAP 4
static _Thread_local struct WeakSbSlot tls_sb[WEAK_SB_CAP];
static _Thread_local int tls_sb_len = 0;

static void DrainOldestSbSlot(void) {
  if (tls_sb_len <= 0) return;
  struct WeakSbSlot s = tls_sb[0];
  for (int i = 1; i < tls_sb_len; ++i) tls_sb[i - 1] = tls_sb[i];
  --tls_sb_len;
  switch (s.size) {
    case 1: __atomic_store_n(s.addr, (uint8_t)s.val, __ATOMIC_RELAXED); break;
    case 2: { uint16_t v = (uint16_t)s.val; memcpy(s.addr, &v, 2); break; }
    case 4: { uint32_t v = (uint32_t)s.val; memcpy(s.addr, &v, 4); break; }
    case 8: { uint64_t v = s.val; memcpy(s.addr, &v, 8); break; }
  }
}

void OrbiWeakFenceFlush(void) {
  while (tls_sb_len > 0) {
    DrainOldestSbSlot();
  }
  atomic_thread_fence(memory_order_seq_cst);
}

static bool LookupForwardSb(uint8_t *p, uint8_t sz, uint64_t *out) {
  /* Newest store to exact address + width forwards to local load (Store-to-Load Forwarding!) */
  for (int i = tls_sb_len - 1; i >= 0; --i) {
    if (tls_sb[i].addr == p && tls_sb[i].size == sz) {
      *out = tls_sb[i].val;
      return true;
    }
    /* Partial overlap: flush entire store buffer for exact byte-level soundness */
    if (p < tls_sb[i].addr + tls_sb[i].size && tls_sb[i].addr < p + sz) {
      OrbiWeakFenceFlush();
      return false;
    }
  }
  return false;
}

static void BufferStoreSb(uint8_t *p, uint64_t x, uint8_t sz) {
  /* Single-threaded execution or unaligned writes go straight through */
  if (!g_rr_shm ||
      atomic_load_explicit(&g_rr_shm->next_tid_seq, memory_order_relaxed) < 2U ||
      ((uintptr_t)p & ((uintptr_t)sz - 1U)) != 0) {
    if (tls_sb_len > 0) OrbiWeakFenceFlush();
    memcpy(p, &x, sz);
    return;
  }
  /* Coalesce overwrite to same exact slot */
  for (int i = tls_sb_len - 1; i >= 0; --i) {
    if (tls_sb[i].addr == p && tls_sb[i].size == sz) {
      tls_sb[i].val = x;
      return;
    }
    if (p < tls_sb[i].addr + tls_sb[i].size && tls_sb[i].addr < p + sz) {
      OrbiWeakFenceFlush();
      break;
    }
  }
  if (tls_sb_len == WEAK_SB_CAP) {
    DrainOldestSbSlot();
  }
  tls_sb[tls_sb_len].addr = p;
  tls_sb[tls_sb_len].val = x;
  tls_sb[tls_sb_len].size = sz;
  tls_sb[tls_sb_len].age = 0;
  ++tls_sb_len;
}

/* Age buffered stores on subsequent loads so stores remain delayed across 2 loads (StoreLoad window!) */
static void AgeSbAfterLoad(void) {
  if (tls_sb_len > 0 && ++tls_sb[0].age >= 3) {
    DrainOldestSbSlot();
  }
}

uint8_t OrbiWeakLoad8(uint8_t *p) {
  uint64_t fw = 0;
  if (LookupForwardSb(p, 1, &fw)) return (uint8_t)fw;
  uint8_t v = __atomic_load_n(p, __ATOMIC_RELAXED);
  AgeSbAfterLoad();
  return v;
}

uint16_t OrbiWeakLoad16(uint8_t *p) {
  uint64_t fw = 0;
  if (LookupForwardSb(p, 2, &fw)) return (uint16_t)fw;
  uint16_t v;
  memcpy(&v, p, 2);
  AgeSbAfterLoad();
  return v;
}

uint32_t OrbiWeakLoad32(uint8_t *p) {
  uint64_t fw = 0;
  if (LookupForwardSb(p, 4, &fw)) return (uint32_t)fw;
  if (tls_sb_len > 0) sched_yield();
  uint32_t v;
  memcpy(&v, p, 4);
  AgeSbAfterLoad();
  return v;
}

uint64_t OrbiWeakLoad64(uint8_t *p) {
  uint64_t fw = 0;
  if (LookupForwardSb(p, 8, &fw)) return fw;
  if (tls_sb_len > 0) sched_yield();
  uint64_t v;
  memcpy(&v, p, 8);
  AgeSbAfterLoad();
  return v;
}

void OrbiWeakStore8(uint8_t *p, uint64_t x) { BufferStoreSb(p, x & 0xffULL, 1); }
void OrbiWeakStore16(uint8_t *p, uint64_t x) { BufferStoreSb(p, x & 0xffffULL, 2); }
void OrbiWeakStore32(uint8_t *p, uint64_t x) { BufferStoreSb(p, x & 0xffffffffULL, 4); }
void OrbiWeakStore64(uint8_t *p, uint64_t x) { BufferStoreSb(p, x, 8); }
