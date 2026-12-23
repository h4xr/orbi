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

#define ORBI_TRACE_MAGIC "ORBITRC3"
#define ORBI_MODE_NONE   0U
#define ORBI_MODE_RECORD 1U
#define ORBI_MODE_REPLAY 2U

#define TAG_SCHED_RLE 1U
#define TAG_CLOCK     2U
#define TAG_RANDOM    3U
#define TAG_COUNTER   4U
#define TAG_IO        5U
#define TAG_PROC_EXIT 6U
#define TAG_SELF_LOOP 7U
#define TAG_FUTEX_TMO 8U
#define TAG_FUTEX_BKT 9U

#define TL_SCHED_RLE  1U
#define TL_IO         2U

#define MAX_THREAD_SLOTS 128
#define MAX_LOCAL_TIDS   256
#define SCHED_BUCKETS    1024U

struct OrbiTraceHeader {
  char magic[8];
  uint32_t version;
  uint32_t recorded_chaos;
  int64_t start_realtime_ns;
  int64_t start_monotonic_ns;
  int64_t final_virtual_ns_offset;
  uint64_t start_counter_ticks;
};

struct OrbiClockSample {
  int64_t sec;
  int64_t nsec;
};

struct OrbiTlItem {
  uint8_t kind;
  uint8_t _pad;
  uint16_t io_op;
  uint32_t tid;
  uint32_t count;
};

struct OrbiVsockEv {
  uint16_t io_op;
  uint16_t tid_seq;
  int32_t sub_id;
  int64_t ret_val;
  int32_t err_val;
  uint32_t aux_len;
  const uint8_t *aux_ptr;
  uint8_t consumed;
};

struct OrbiVsockStream {
  struct OrbiVsockEv *accept_q;
  uint32_t accept_len, accept_cap, accept_idx;
  struct OrbiVsockEv *rx_q;
  uint32_t rx_len, rx_cap, rx_idx;
  struct OrbiVsockEv *tx_q;
  uint32_t tx_len, tx_cap, tx_idx;
  struct OrbiVsockEv *meta_q;
  uint32_t meta_len, meta_cap, meta_idx;
  int64_t affinity_wait_since_ns;
  uint32_t affinity_wait_idx;
  uint32_t chaos_accept_burst;
  bool is_listener;
  bool saw_eof;
  bool is_self_loop;
  bool has_ext_io;
};

struct OrbiTidReplayStreams {
  struct OrbiClockSample *rt;
  uint32_t rt_len, rt_cap, rt_idx;
  struct OrbiClockSample *mono;
  uint32_t mono_len, mono_cap, mono_idx;
  uint64_t *cnt;
  uint32_t cnt_len, cnt_cap, cnt_idx;
  uint8_t *rand_bytes;
  uint32_t rand_len, rand_cap, rand_idx;
  uint8_t *ftmo;
  uint32_t ftmo_len, ftmo_cap, ftmo_idx;
};

struct OrbiThreadSlot {
  _Atomic int32_t in_use;
  _Atomic int32_t host_pid;
  _Atomic int32_t is_blocked;
  _Atomic uint32_t proc_key;
  _Atomic uint32_t tid_seq;
  int32_t _pad;
  _Atomic int64_t wake_virt_ns;
};

/* Cross-process 64 KB shared page for discrete-event time-warp + trace append cursor */
struct OrbiSharedPage {
  uint32_t initialized;
  uint32_t mode;
  uint32_t weak_memory;
  uint32_t recorded_chaos;
  _Atomic uint32_t any_diverged;

  double warp_factor;
  _Atomic int64_t virtual_ns_offset;
  int64_t start_realtime_ns;
  int64_t start_monotonic_ns;
  int64_t replay_final_offset_ns;
  uint64_t start_counter_ticks;

  _Atomic uint64_t write_off;
  _Atomic uint32_t warp_spin;
  _Atomic uint32_t hdr_spin;
  _Atomic uint32_t exec_spin;

  struct {
    uint32_t cmd_hash;
    uint32_t count;
  } exec_buckets[128];

  struct OrbiThreadSlot slots[MAX_THREAD_SLOTS];
  char trace_path[PATH_MAX];
};

bool g_orbi_rr_enabled = false;
bool g_orbi_sched_rr_enabled = false;
bool g_orbi_warp_enabled = false;
bool g_orbi_weak_memory = false;
bool g_orbi_rr_recorded_chaos = false;
_Thread_local int g_orbi_sb_count = 0;
atomic_uint_fast64_t g_orbi_chaos_hits = 0;
atomic_uint_fast64_t g_orbi_chaos_delays = 0;
atomic_uint_fast64_t g_orbi_chaos_sites = 0;
bool g_orbi_chaos_stats = false;
static _Atomic uint64_t g_chaos_site_bitmap[64]; /* 4,096-slot lock-free PC site filter */
static _Atomic int g_chaos_summary_printed = 0;

void OrbiChaosNoteSite(uint64_t pc, bool delayed) {
  atomic_fetch_add_explicit(&g_orbi_chaos_hits, 1U, memory_order_relaxed);
  if (delayed) {
    atomic_fetch_add_explicit(&g_orbi_chaos_delays, 1U, memory_order_relaxed);
  }
  if (pc) {
    uint64_t h = (pc ^ (pc >> 12) ^ (pc >> 24)) * 0x9e3779b97f4a7c15ULL;
    uint32_t idx = (uint32_t)((h >> 52) & 4095U);
    uint64_t mask = 1ULL << (idx & 63U);
    uint64_t prev = atomic_fetch_or_explicit(&g_chaos_site_bitmap[idx >> 6], mask, memory_order_relaxed);
    if (!(prev & mask)) {
      atomic_fetch_add_explicit(&g_orbi_chaos_sites, 1U, memory_order_relaxed);
    }
  }
}

void OrbiChaosPrintSummaryIfRequested(void) {
  if (!g_orbi_chaos_stats) return;
  int exp = 0;
  if (!atomic_compare_exchange_strong(&g_chaos_summary_printed, &exp, 1)) return;
  uint64_t hits = atomic_load_explicit(&g_orbi_chaos_hits, memory_order_relaxed);
  uint64_t delays = atomic_load_explicit(&g_orbi_chaos_delays, memory_order_relaxed);
  uint64_t sites = atomic_load_explicit(&g_orbi_chaos_sites, memory_order_relaxed);
  char msg[192];
  int n = snprintf(msg, sizeof(msg),
                   "[orbi-chaos] preemption coverage: unique_sites=%llu delays=%llu hits=%llu\n",
                   (unsigned long long)sites,
                   (unsigned long long)delays,
                   (unsigned long long)hits);
  if (n > 0) (void)!write(2, msg, (size_t)n);
}

static struct OrbiSharedPage *g_rr_shm = NULL;
static int g_trace_fd = -1;
static const uint8_t *g_replay_mmap = NULL;
static size_t g_replay_mmap_len = 0;
static bool g_rr_init_done = false;
static pthread_mutex_t g_rr_init_mu = PTHREAD_MUTEX_INITIALIZER;

/* Process-local identity & unified replay state */
static uint32_t g_proc_key = 1U;
static _Atomic uint32_t g_fork_seq = 0U;
static _Atomic uint32_t g_exec_seq = 0U;
static uint32_t g_pending_child_key = 1U;
static _Atomic uint32_t g_local_next_tid = 0U;
static _Atomic int32_t g_live_threads = 0;
static _Atomic int32_t g_next_vsock_id = 0;
static _Atomic int g_proc_has_vsocks = 0;
static pthread_mutex_t g_vsock_mu = PTHREAD_MUTEX_INITIALIZER;
static struct OrbiVsockStream *g_vsocks = NULL;
static uint32_t g_vsocks_cap = 0U;
static struct OrbiVsockEv *g_vsock_creates = NULL;
static uint32_t g_vsock_creates_len = 0U, g_vsock_creates_cap = 0U, g_vsock_creates_idx = 0U;
struct OrbiSchedBucket {
  _Atomic uint32_t spin;
  struct OrbiTlItem *tl;
  uint32_t tl_len;
  uint32_t tl_cap;
  _Atomic uint32_t idx;
  uint32_t rec_has_cur;
  uint32_t rec_cur_tid;
  uint32_t rec_cur_count;
  _Atomic uint8_t is_futex_lock;
  uint8_t ignore_tid0;
};

static _Atomic uint32_t g_proc_diverged = 0U;
static _Atomic uint32_t g_proc_skip_streak = 0U;
static _Atomic uint32_t g_proc_match_streak = 0U;

static _Atomic int g_proc_loaded = 0;
static pthread_mutex_t g_proc_load_mu = PTHREAD_MUTEX_INITIALIZER;
static struct OrbiSchedBucket g_sbuckets[SCHED_BUCKETS];
static bool g_proc_clean_exit = false;
static bool g_tid0_is_supervisor = false;
static int32_t g_proc_crash_sig = 0;
static uint32_t g_vsock_replay_passes = 0U;
static int64_t g_proc_load_mono_ns = 0;
static int64_t g_proc_max_mono_ns = 0;
static int64_t g_proc_max_rt_ns = 0;
static _Atomic int64_t g_vsock_exhausted_since_ns = 0;
static _Atomic int64_t g_vsock_last_progress_ns = 0;
static _Atomic uint32_t g_vsock_replayed_events = 0U;
static struct { int32_t vsock_id; uint16_t port; bool emitted; } g_self_binds[32];
static int g_self_binds_cnt = 0;
static uint16_t g_self_cli_ports[128];
static int g_self_cli_ports_cnt = 0;
static pthread_mutex_t g_self_loop_mu = PTHREAD_MUTEX_INITIALIZER;
static struct OrbiTidReplayStreams g_tid_rep[MAX_LOCAL_TIDS];
static _Atomic uint8_t g_local_tid_started[MAX_LOCAL_TIDS];
static _Atomic uint8_t g_local_tid_exited[MAX_LOCAL_TIDS];

static _Thread_local uint32_t tls_tid_seq = UINT32_MAX;
static _Thread_local int tls_sched_depth = 0;
static _Thread_local int tls_slot_idx = -1;
static _Thread_local int tls_block_depth = 0;

int OrbiMoveToHighFd(int fd, int min_fd) {
  if (min_fd < 58000) min_fd = 58000;
  if (fd < 0 || fd >= min_fd) return fd;
  int fl = fcntl(fd, F_GETFD);
  int hi = fcntl(fd, (fl & FD_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD, min_fd);
  if (hi >= min_fd) {
    close(fd);
    return hi;
  }
  return fd;
}

static inline int64_t HostMonoNs(void) {
  struct timespec ts;
  clock_gettime(CLOCK_UPTIME_RAW, &ts);
  return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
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

static inline bool SpinTryLockBounded(_Atomic uint32_t *lk, int max_iters) {
  uint32_t exp = 0;
  for (int i = 0; i < max_iters; ++i) {
    exp = 0;
    if (atomic_compare_exchange_weak_explicit(
            lk, &exp, 1U, memory_order_acquire, memory_order_relaxed)) {
      return true;
    }
    if ((i & 63) == 63) usleep(10);
  }
  return false;
}

static inline void SpinUnlock(_Atomic uint32_t *lk) {
  atomic_store_explicit(lk, 0U, memory_order_release);
}

static void PwriteAllFd(int fd, const void *buf, size_t len, uint64_t off) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = pwrite(fd, p, len, (off_t)off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return;
    }
    p += n;
    off += (uint64_t)n;
    len -= (size_t)n;
  }
}

static void AppendTraceBytes(const void *buf, size_t len) {
  if (!g_rr_shm || g_trace_fd < 0 || len == 0) return;
  uint64_t off = atomic_fetch_add_explicit(&g_rr_shm->write_off, (uint64_t)len, memory_order_relaxed);
  PwriteAllFd(g_trace_fd, buf, len, off);
}

static void AppendTracePair(const void *hdr, size_t hlen, const void *payload, size_t plen) {
  if (!g_rr_shm || g_trace_fd < 0) return;
  uint64_t off = atomic_fetch_add_explicit(&g_rr_shm->write_off, (uint64_t)(hlen + plen), memory_order_relaxed);
  PwriteAllFd(g_trace_fd, hdr, hlen, off);
  if (plen > 0 && payload) {
    PwriteAllFd(g_trace_fd, payload, plen, off + hlen);
  }
}

static void SyncHeaderOffset(void) {
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  bool got_lk = SpinTryLockBounded(&g_rr_shm->hdr_spin, 4096);
  struct OrbiTraceHeader hdr;
  memset(&hdr, 0, sizeof(hdr));
  memcpy(hdr.magic, ORBI_TRACE_MAGIC, 8);
  hdr.version = 3;
  hdr.recorded_chaos = g_rr_shm->recorded_chaos;
  hdr.start_realtime_ns = g_rr_shm->start_realtime_ns;
  hdr.start_monotonic_ns = g_rr_shm->start_monotonic_ns;
  hdr.final_virtual_ns_offset =
      atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
  hdr.start_counter_ticks = g_rr_shm->start_counter_ticks;
  PwriteAllFd(g_trace_fd, &hdr, sizeof(hdr), 0);
  if (got_lk) SpinUnlock(&g_rr_shm->hdr_spin);
}

static void FlushBucketSchedHeld(uint16_t b) {
  struct OrbiSchedBucket *sb = &g_sbuckets[b];
  if (!sb->rec_has_cur || !g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) {
    sb->rec_has_cur = 0;
    sb->rec_cur_count = 0;
    return;
  }
  uint8_t rec[13];
  uint16_t tid16 = (uint16_t)sb->rec_cur_tid;
  rec[0] = TAG_SCHED_RLE;
  memcpy(rec + 1, &g_proc_key, 4);
  memcpy(rec + 5, &tid16, 2);
  memcpy(rec + 7, &b, 2);
  memcpy(rec + 9, &sb->rec_cur_count, 4);
  AppendTraceBytes(rec, sizeof(rec));
  sb->rec_has_cur = 0;
  sb->rec_cur_count = 0;
}

static void FlushAllSchedBuckets(void) {
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  for (uint16_t b = 0; b < SCHED_BUCKETS; ++b) {
    /* Bounded acquire so fatal signal exit cannot self-deadlock if a thread died mid-LOCK */
    if (SpinTryLockBounded(&g_sbuckets[b].spin, 1024)) {
      if (g_sbuckets[b].rec_has_cur) FlushBucketSchedHeld(b);
      SpinUnlock(&g_sbuckets[b].spin);
    } else if (g_sbuckets[b].rec_has_cur) {
      FlushBucketSchedHeld(b);
    }
  }
}

void OrbiRrNoteChaosEnabled(void) {
  if (g_rr_shm && g_rr_shm->mode == ORBI_MODE_RECORD) {
    g_rr_shm->recorded_chaos = 1U;
    SyncHeaderOffset();
  }
}

static struct OrbiVsockStream *EnsureVsockSlotLocked(int32_t vsock_id) {
  if (vsock_id < 0) return NULL;
  uint32_t u = (uint32_t)vsock_id;
  if (u >= g_vsocks_cap) {
    uint32_t ncap = g_vsocks_cap ? g_vsocks_cap : 64U;
    while (ncap <= u) ncap *= 2U;
    struct OrbiVsockStream *nv =
        (struct OrbiVsockStream *)realloc(g_vsocks, (size_t)ncap * sizeof(*nv));
    if (!nv) return NULL;
    memset(nv + g_vsocks_cap, 0, (size_t)(ncap - g_vsocks_cap) * sizeof(*nv));
    g_vsocks = nv;
    g_vsocks_cap = ncap;
  }
  return &g_vsocks[u];
}

static void PushVsockEv(struct OrbiVsockEv **arr, uint32_t *len, uint32_t *cap,
                        struct OrbiVsockEv ev) {
  if (*len == *cap) {
    *cap = *cap ? (*cap * 2U) : 16U;
    *arr = (struct OrbiVsockEv *)realloc(*arr, (size_t)(*cap) * sizeof(**arr));
  }
  (*arr)[(*len)++] = ev;
}

static void ResetLocalReplayContainers(void) {
  atomic_store_explicit(&g_proc_loaded, 0, memory_order_relaxed);
  pthread_mutex_init(&g_proc_load_mu, NULL);
  pthread_mutex_init(&g_vsock_mu, NULL);
  memset(g_sbuckets, 0, sizeof(g_sbuckets));
  atomic_store_explicit(&g_next_vsock_id, 0, memory_order_relaxed);
  atomic_store_explicit(&g_proc_has_vsocks, 0, memory_order_relaxed);
  g_vsocks = NULL;
  g_vsocks_cap = 0;
  g_vsock_creates = NULL;
  g_vsock_creates_len = g_vsock_creates_cap = g_vsock_creates_idx = 0;
  g_proc_clean_exit = false;
  memset(g_tid_rep, 0, sizeof(g_tid_rep));
  memset(g_local_tid_started, 0, sizeof(g_local_tid_started));
  memset(g_local_tid_exited, 0, sizeof(g_local_tid_exited));
  atomic_store_explicit(&g_proc_diverged, 0U, memory_order_relaxed);
  atomic_store_explicit(&g_proc_skip_streak, 0U, memory_order_relaxed);
  atomic_store_explicit(&g_proc_match_streak, 0U, memory_order_relaxed);
  g_proc_max_mono_ns = 0;
  g_proc_max_rt_ns = 0;
  g_vsock_replay_passes = 0;
  atomic_store_explicit(&g_vsock_replayed_events, 0U, memory_order_relaxed);
  g_tid0_is_supervisor = false;
}

static void EnsureProcReplayLoaded(void) {
  if (__builtin_expect(atomic_load_explicit(&g_proc_loaded, memory_order_acquire), 1)) return;
  pthread_mutex_lock(&g_proc_load_mu);
  if (atomic_load_explicit(&g_proc_loaded, memory_order_relaxed)) {
    pthread_mutex_unlock(&g_proc_load_mu);
    return;
  }
  if (!g_replay_mmap || g_replay_mmap_len < sizeof(struct OrbiTraceHeader)) {
    atomic_store_explicit(&g_proc_loaded, 1, memory_order_release);
    pthread_mutex_unlock(&g_proc_load_mu);
    return;
  }

  const uint8_t *raw = g_replay_mmap;
  size_t fsz = g_replay_mmap_len;
  size_t pos = sizeof(struct OrbiTraceHeader);
  uint32_t want_pk = g_proc_key;

  while (pos < fsz) {
    uint8_t tag = raw[pos++];
    if (tag == TAG_SCHED_RLE) {
      if (pos + 12 > fsz) break;
      uint32_t pk, cnt;
      uint16_t tid16, b16;
      memcpy(&pk, raw + pos, 4);
      memcpy(&tid16, raw + pos + 4, 2);
      memcpy(&b16, raw + pos + 6, 2);
      memcpy(&cnt, raw + pos + 8, 4);
      pos += 12;
      if (pk == want_pk && cnt > 0) {
        struct OrbiSchedBucket *sb = &g_sbuckets[b16 & (SCHED_BUCKETS - 1U)];
        if (sb->tl_len == sb->tl_cap) {
          sb->tl_cap = sb->tl_cap ? sb->tl_cap * 2U : 64U;
          sb->tl = (struct OrbiTlItem *)realloc(sb->tl, (size_t)sb->tl_cap * sizeof(struct OrbiTlItem));
        }
        struct OrbiTlItem *it = &sb->tl[sb->tl_len++];
        memset(it, 0, sizeof(*it));
        it->kind = TL_SCHED_RLE;
        it->tid = tid16;
        it->count = cnt;
      }
    } else if (tag == TAG_IO) {
      if (pos + 32 > fsz) break;
      uint32_t pk, alen;
      int32_t sub_id, vsock_id, err_val;
      uint16_t op, tid16;
      int64_t ret_val;
      memcpy(&pk, raw + pos, 4);
      memcpy(&sub_id, raw + pos + 4, 4);
      memcpy(&op, raw + pos + 8, 2);
      memcpy(&tid16, raw + pos + 10, 2);
      memcpy(&vsock_id, raw + pos + 12, 4);
      memcpy(&ret_val, raw + pos + 16, 8);
      memcpy(&err_val, raw + pos + 24, 4);
      memcpy(&alen, raw + pos + 28, 4);
      pos += 32;
      if (pos + alen > fsz) break;
      if (pk == want_pk) {
        atomic_store_explicit(&g_proc_has_vsocks, 1, memory_order_relaxed);
        struct OrbiVsockEv ev;
        ev.io_op = op;
        ev.tid_seq = tid16;
        ev.sub_id = sub_id;
        ev.ret_val = ret_val;
        ev.err_val = err_val;
        ev.aux_len = alen;
        ev.aux_ptr = alen ? (raw + pos) : NULL;
        ev.consumed = 0;
        if (op == ORBI_IO_SOCKET || op == ORBI_IO_SOCKETPAIR) {
          PushVsockEv(&g_vsock_creates, &g_vsock_creates_len, &g_vsock_creates_cap, ev);
          if (vsock_id >= 0) (void)EnsureVsockSlotLocked(vsock_id);
          if (sub_id >= 0) (void)EnsureVsockSlotLocked(sub_id);
        } else if (vsock_id >= 0) {
          if (op == ORBI_IO_ACCEPT && sub_id >= 0) {
            (void)EnsureVsockSlotLocked(sub_id);
          }
          struct OrbiVsockStream *vs = EnsureVsockSlotLocked(vsock_id);
          if (vs) {
            if (op == ORBI_IO_LISTEN) {
              vs->is_listener = true;
              PushVsockEv(&vs->meta_q, &vs->meta_len, &vs->meta_cap, ev);
            } else if (op == ORBI_IO_ACCEPT) {
              vs->is_listener = true;
              if (ret_val >= 0) vs->has_ext_io = true;
              PushVsockEv(&vs->accept_q, &vs->accept_len, &vs->accept_cap, ev);
            } else if (op == ORBI_IO_RECV || op == ORBI_IO_RECVMSG) {
              if (ret_val >= 0) vs->has_ext_io = true;
              PushVsockEv(&vs->rx_q, &vs->rx_len, &vs->rx_cap, ev);
            } else if (op == ORBI_IO_SEND) {
              PushVsockEv(&vs->tx_q, &vs->tx_len, &vs->tx_cap, ev);
            } else {
              PushVsockEv(&vs->meta_q, &vs->meta_len, &vs->meta_cap, ev);
            }
          }
        }
      }
      pos += alen;
    } else if (tag == TAG_CLOCK) {
      if (pos + 24 > fsz) break;
      uint32_t pk;
      uint16_t tid16, kind16;
      int64_t sec, nsec;
      memcpy(&pk, raw + pos, 4);
      memcpy(&tid16, raw + pos + 4, 2);
      memcpy(&kind16, raw + pos + 6, 2);
      memcpy(&sec, raw + pos + 8, 8);
      memcpy(&nsec, raw + pos + 16, 8);
      pos += 24;
      if (pk == want_pk) {
        struct OrbiTidReplayStreams *ts = &g_tid_rep[tid16 & (MAX_LOCAL_TIDS - 1)];
        int64_t tot_ns = sec * 1000000000LL + nsec;
        if (kind16 == ORBI_CLK_MONOTONIC) {
          if (tot_ns > g_proc_max_mono_ns) g_proc_max_mono_ns = tot_ns;
          if (ts->mono_len == ts->mono_cap) {
            ts->mono_cap = ts->mono_cap ? ts->mono_cap * 2U : 32U;
            ts->mono = (struct OrbiClockSample *)realloc(ts->mono, (size_t)ts->mono_cap * sizeof(*ts->mono));
          }
          ts->mono[ts->mono_len++] = (struct OrbiClockSample){sec, nsec};
        } else {
          if (tot_ns > g_proc_max_rt_ns) g_proc_max_rt_ns = tot_ns;
          if (ts->rt_len == ts->rt_cap) {
            ts->rt_cap = ts->rt_cap ? ts->rt_cap * 2U : 32U;
            ts->rt = (struct OrbiClockSample *)realloc(ts->rt, (size_t)ts->rt_cap * sizeof(*ts->rt));
          }
          ts->rt[ts->rt_len++] = (struct OrbiClockSample){sec, nsec};
        }
      }
    } else if (tag == TAG_COUNTER) {
      if (pos + 14 > fsz) break;
      uint32_t pk;
      uint16_t tid16;
      uint64_t ticks;
      memcpy(&pk, raw + pos, 4);
      memcpy(&tid16, raw + pos + 4, 2);
      memcpy(&ticks, raw + pos + 6, 8);
      pos += 14;
      if (pk == want_pk) {
        struct OrbiTidReplayStreams *ts = &g_tid_rep[tid16 & (MAX_LOCAL_TIDS - 1)];
        if (ts->cnt_len == ts->cnt_cap) {
          ts->cnt_cap = ts->cnt_cap ? ts->cnt_cap * 2U : 32U;
          ts->cnt = (uint64_t *)realloc(ts->cnt, (size_t)ts->cnt_cap * sizeof(uint64_t));
        }
        ts->cnt[ts->cnt_len++] = ticks;
      }
    } else if (tag == TAG_RANDOM) {
      if (pos + 10 > fsz) break;
      uint32_t pk, rlen;
      uint16_t tid16;
      memcpy(&pk, raw + pos, 4);
      memcpy(&tid16, raw + pos + 4, 2);
      memcpy(&rlen, raw + pos + 6, 4);
      pos += 10;
      if (pos + rlen > fsz) break;
      if (pk == want_pk && rlen > 0) {
        struct OrbiTidReplayStreams *ts = &g_tid_rep[tid16 & (MAX_LOCAL_TIDS - 1)];
        while (ts->rand_len + rlen > ts->rand_cap) {
          ts->rand_cap = ts->rand_cap ? ts->rand_cap * 2U : 256U;
          ts->rand_bytes = (uint8_t *)realloc(ts->rand_bytes, ts->rand_cap);
        }
        memcpy(ts->rand_bytes + ts->rand_len, raw + pos, rlen);
        ts->rand_len += rlen;
      }
      pos += rlen;
    } else if (tag == TAG_PROC_EXIT) {
      if (pos + 8 > fsz) break;
      uint32_t pk;
      int32_t ec;
      memcpy(&pk, raw + pos, 4);
      memcpy(&ec, raw + pos + 4, 4);
      pos += 8;
      if (pk == want_pk) {
        if (ec >= 0) {
          g_proc_clean_exit = true;
        } else if (ec > -1000) {
          g_proc_crash_sig = -ec;
        }
      }
    } else if (tag == TAG_SELF_LOOP) {
      if (pos + 8 > fsz) break;
      uint32_t pk;
      int32_t vsid;
      memcpy(&pk, raw + pos, 4);
      memcpy(&vsid, raw + pos + 4, 4);
      pos += 8;
      if (pk == want_pk && vsid >= 0) {
        atomic_store_explicit(&g_proc_has_vsocks, 1, memory_order_relaxed);
        struct OrbiVsockStream *vs = EnsureVsockSlotLocked(vsid);
        if (vs) vs->is_self_loop = true;
      }
    } else if (tag == TAG_FUTEX_TMO) {
      if (pos + 7 > fsz) break;
      uint32_t pk;
      uint16_t tid16;
      uint8_t tmo;
      memcpy(&pk, raw + pos, 4);
      memcpy(&tid16, raw + pos + 4, 2);
      tmo = raw[pos + 6];
      pos += 7;
      if (pk == want_pk) {
        struct OrbiTidReplayStreams *ts = &g_tid_rep[tid16 & (MAX_LOCAL_TIDS - 1)];
        if (ts->ftmo_len == ts->ftmo_cap) {
          ts->ftmo_cap = ts->ftmo_cap ? ts->ftmo_cap * 2U : 64U;
          ts->ftmo = (uint8_t *)realloc(ts->ftmo, ts->ftmo_cap);
        }
        ts->ftmo[ts->ftmo_len++] = tmo;
      }
    } else if (tag == TAG_FUTEX_BKT) {
      if (pos + 6 > fsz) break;
      uint32_t pk;
      uint16_t b16;
      memcpy(&pk, raw + pos, 4);
      memcpy(&b16, raw + pos + 4, 2);
      pos += 6;
      if (pk == want_pk) {
        atomic_store_explicit(&g_sbuckets[b16 & (SCHED_BUCKETS - 1U)].is_futex_lock, 1U, memory_order_relaxed);
      }
    } else {
      break;
    }
  }

  for (uint32_t b = 0; b < SCHED_BUCKETS; ++b) {
    struct OrbiSchedBucket *sb = &g_sbuckets[b];
    if (sb->tl_len == 0U) continue;
    bool has_tid0 = false;
    uint64_t worker_ops = 0, tid0_ops = 0;
    for (uint32_t i = 0; i < sb->tl_len; ++i) {
      if (sb->tl[i].tid == 0U) {
        has_tid0 = true;
        tid0_ops += sb->tl[i].count;
      } else {
        worker_ops += sb->tl[i].count;
      }
    }
    if (worker_ops >= 256U) {
      /* Shared-memory atomic race bucket: always enforce 100% strict zero-skip RLE! */
      atomic_store_explicit(&sb->is_futex_lock, 0U, memory_order_relaxed);
      if (has_tid0 && tid0_ops <= 64U) {
        /* Strip incidental tid=0 CPython page-offset hash collisions from worker race bucket */
        sb->ignore_tid0 = 1U;
        uint32_t dst = 0;
        for (uint32_t i = 0; i < sb->tl_len; ++i) {
          if (sb->tl[i].tid == 0U) continue;
          if (dst > 0U && sb->tl[dst - 1U].tid == sb->tl[i].tid) {
            sb->tl[dst - 1U].count += sb->tl[i].count;
          } else {
            sb->tl[dst++] = sb->tl[i];
          }
        }
        sb->tl_len = dst;
      }
    } else if (has_tid0 || worker_ops < 64U) {
      atomic_store_explicit(&sb->is_futex_lock, 1U, memory_order_relaxed);
    }
  }

  struct timespec ts_init;
  clock_gettime(CLOCK_MONOTONIC, &ts_init);
  g_proc_load_mono_ns = (int64_t)ts_init.tv_sec * 1000000000LL + ts_init.tv_nsec;
  atomic_store_explicit(&g_vsock_last_progress_ns, g_proc_load_mono_ns, memory_order_relaxed);
  bool has_vs = (atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed) != 0);
  bool activate_chaos = g_orbi_rr_recorded_chaos && has_vs && g_proc_crash_sig > 0;
  atomic_store_explicit(&g_proc_loaded, 1, memory_order_release);
  pthread_mutex_unlock(&g_proc_load_mu);
  OrbiOnSocketChaosReplayActive(activate_chaos);
}

void OrbiRrRegisterThread(void) {
  if (!g_rr_shm) return;
  if (tls_tid_seq < MAX_LOCAL_TIDS) {
    atomic_store_explicit(&g_local_tid_started[tls_tid_seq], 1U, memory_order_release);
  }
  if (tls_slot_idx >= 0) {
    atomic_store_explicit(&g_rr_shm->slots[tls_slot_idx].proc_key, g_proc_key, memory_order_relaxed);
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
      atomic_store_explicit(&g_rr_shm->slots[i].proc_key, g_proc_key, memory_order_relaxed);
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
  if (tls_tid_seq < MAX_LOCAL_TIDS) {
    uint8_t prev = atomic_exchange_explicit(&g_local_tid_exited[tls_tid_seq], 1U, memory_order_acq_rel);
    if (!prev) {
      atomic_fetch_sub_explicit(&g_live_threads, 1, memory_order_acq_rel);
    }
  }
  if (tls_slot_idx < 0 || tls_slot_idx >= MAX_THREAD_SLOTS) return;
  int i = tls_slot_idx;
  tls_slot_idx = -1;
  tls_block_depth = 0;
  atomic_store_explicit(&g_rr_shm->slots[i].wake_virt_ns, 0, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].is_blocked, 1, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].proc_key, 0U, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].tid_seq, UINT32_MAX, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].host_pid, 0, memory_order_relaxed);
  atomic_store_explicit(&g_rr_shm->slots[i].in_use, 0, memory_order_release);
}

uint32_t OrbiRrNextChildProcKey(void) {
  uint32_t fseq = atomic_fetch_add_explicit(&g_fork_seq, 1U, memory_order_relaxed) + 1U;
  return g_proc_key * 2654435761U + fseq;
}

void OrbiRrSetProcKey(uint32_t proc_key) {
  g_proc_key = proc_key ? proc_key : 1U;
  ResetLocalReplayContainers();
}

static void OrbiRrAtforkPrepare(void) {
  if (!g_rr_shm) return;
  if (g_rr_shm->mode == ORBI_MODE_RECORD) {
    FlushAllSchedBuckets();
  }
  g_pending_child_key = OrbiRrNextChildProcKey();
}

static void OrbiRrAtforkChild(void) {
  tls_slot_idx = -1;
  tls_block_depth = 0;
  tls_sched_depth = 0;
  g_orbi_sb_count = 0;
  if (g_rr_shm) {
    g_proc_key = g_pending_child_key;
    atomic_store_explicit(&g_fork_seq, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_exec_seq, 0U, memory_order_relaxed);
    atomic_store_explicit(&g_local_next_tid, 1U, memory_order_relaxed);
    atomic_store_explicit(&g_live_threads, 1, memory_order_relaxed);
    tls_tid_seq = 0U;
    ResetLocalReplayContainers();
    OrbiRrRegisterThread();
  }
}

static uint32_t HashCmdArgStr(uint32_t h, const char *s) {
  if (!s) return h;
  while (*s) {
    h ^= (uint8_t)(*s++);
    h *= 16777619U;
  }
  h ^= 0xffU;
  h *= 16777619U;
  return h;
}

void OrbiRrOnExecArgs(const char *prog, char *const argv[]) {
  if (!g_rr_shm) return;
  if (g_rr_shm->mode == ORBI_MODE_RECORD) {
    FlushAllSchedBuckets();
  }
  const char *base = prog ? strrchr(prog, '/') : NULL;
  base = base ? (base + 1) : (prog ? prog : "exec");
  uint32_t chash = HashCmdArgStr(2166136261U, base);
  if (argv && argv[0]) {
    for (int i = 1; i <= 3 && argv[i]; ++i) {
      chash = HashCmdArgStr(chash, argv[i]);
    }
  }
  if (!chash) chash = 1U;

  uint32_t inst = 1U;
  SpinLock(&g_rr_shm->exec_spin);
  int slot = -1;
  for (int i = 0; i < 128; ++i) {
    if (g_rr_shm->exec_buckets[i].cmd_hash == chash) {
      slot = i;
      break;
    }
    if (slot < 0 && g_rr_shm->exec_buckets[i].cmd_hash == 0U) {
      slot = i;
    }
  }
  if (slot >= 0) {
    g_rr_shm->exec_buckets[slot].cmd_hash = chash;
    inst = ++g_rr_shm->exec_buckets[slot].count;
  } else {
    inst = atomic_fetch_add_explicit(&g_exec_seq, 1U, memory_order_relaxed) + 1U;
  }
  SpinUnlock(&g_rr_shm->exec_spin);

  g_proc_key = chash * 2246822519U + inst;
  if (g_proc_key <= 1U) g_proc_key += 2U;
  atomic_store_explicit(&g_fork_seq, 0U, memory_order_relaxed);
  atomic_store_explicit(&g_local_next_tid, 0U, memory_order_relaxed);
  atomic_store_explicit(&g_live_threads, 0, memory_order_relaxed);
  tls_tid_seq = UINT32_MAX;
  pthread_mutex_lock(&g_self_loop_mu);
  g_self_binds_cnt = 0;
  g_self_cli_ports_cnt = 0;
  pthread_mutex_unlock(&g_self_loop_mu);
  if (OrbiRrIsReplay()) {
    OrbiOnSocketChaosReplayActive(false);
  }
  ResetLocalReplayContainers();
}

void OrbiRrRecordExit(int exit_code) {
  if (OrbiRrIsReplay() && g_rr_shm &&
      atomic_load_explicit(&g_rr_shm->any_diverged, memory_order_acquire)) {
    _Exit(75);
  }
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  FlushAllSchedBuckets();
  uint8_t rec[9];
  int32_t ec = (int32_t)exit_code;
  rec[0] = TAG_PROC_EXIT;
  memcpy(rec + 1, &g_proc_key, 4);
  memcpy(rec + 5, &ec, 4);
  AppendTraceBytes(rec, sizeof(rec));
}

void OrbiRrFlush(void) {
  OrbiChaosPrintSummaryIfRequested();
  OrbiRrUnregisterThread();
  if (!g_rr_shm || g_rr_shm->mode != ORBI_MODE_RECORD || g_trace_fd < 0) return;
  FlushAllSchedBuckets();
  SyncHeaderOffset();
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

  const char *pk_env = getenv("ORBI_RR_PROC_KEY");
  if (pk_env && pk_env[0]) {
    g_proc_key = (uint32_t)strtoul(pk_env, NULL, 10);
    if (!g_proc_key) g_proc_key = 1U;
    unsetenv("ORBI_RR_PROC_KEY");
  }
  const char *cs_env = getenv("ORBI_CHAOS_STATS");
  if (cs_env && strcmp(cs_env, "1") == 0) {
    g_orbi_chaos_stats = true;
    atexit(OrbiChaosPrintSummaryIfRequested);
    unsetenv("ORBI_CHAOS_STATS");
  }
  const char *pshm_env = getenv("ORBI_PROC_SHM");
  if (pshm_env && pshm_env[0]) {
    OrbiProcShmInitPath(pshm_env);
    unsetenv("ORBI_PROC_SHM");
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

  size_t shm_bytes = (sizeof(struct OrbiSharedPage) + 16383ULL) & ~16383ULL;
  int sfd = open(resolved_shm, O_RDWR | O_CREAT, 0600);
  if (sfd >= 0) {
    struct stat st;
    if (fstat(sfd, &st) == 0 && (size_t)st.st_size < shm_bytes) {
      (void)ftruncate(sfd, (off_t)shm_bytes);
      created_shm = true;
    }
    void *mp = mmap(NULL, shm_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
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
      atomic_store_explicit(&g_rr_shm->write_off, sizeof(struct OrbiTraceHeader), memory_order_relaxed);
      if (g_rr_shm->mode == ORBI_MODE_RECORD) {
        int rfd = open(g_rr_shm->trace_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        g_trace_fd = OrbiMoveToHighFd(rfd, 950);
        SyncHeaderOffset();
      }
      g_rr_shm->initialized = 1U;
    } else if (g_rr_shm->mode == ORBI_MODE_RECORD && g_rr_shm->trace_path[0]) {
      int rfd = open(g_rr_shm->trace_path, O_RDWR);
      g_trace_fd = OrbiMoveToHighFd(rfd, 950);
    }

    if (g_rr_shm->mode == ORBI_MODE_REPLAY && g_rr_shm->trace_path[0]) {
      int rfd = open(g_rr_shm->trace_path, O_RDONLY);
      if (rfd >= 0) {
        struct stat tst;
        if (fstat(rfd, &tst) == 0 && (size_t)tst.st_size >= sizeof(struct OrbiTraceHeader)) {
          const uint8_t *mp = (const uint8_t *)mmap(NULL, (size_t)tst.st_size, PROT_READ, MAP_PRIVATE, rfd, 0);
          if (mp != MAP_FAILED) {
            const struct OrbiTraceHeader *hdr = (const struct OrbiTraceHeader *)mp;
            if (memcmp(hdr->magic, ORBI_TRACE_MAGIC, 8) == 0) {
              g_replay_mmap = mp;
              g_replay_mmap_len = (size_t)tst.st_size;
              g_rr_shm->recorded_chaos = hdr->recorded_chaos;
              g_orbi_rr_recorded_chaos = (hdr->recorded_chaos != 0);
              g_rr_shm->start_realtime_ns = hdr->start_realtime_ns;
              g_rr_shm->start_monotonic_ns = hdr->start_monotonic_ns;
              g_rr_shm->replay_final_offset_ns = hdr->final_virtual_ns_offset;
              g_rr_shm->start_counter_ticks = hdr->start_counter_ticks;
            } else {
              munmap((void *)mp, (size_t)tst.st_size);
            }
          }
        }
        close(rfd);
      }
    }

    g_orbi_warp_enabled = (g_rr_shm->warp_factor > 1.0);
    g_orbi_weak_memory = (g_rr_shm->weak_memory != 0);
    g_orbi_rr_enabled = (g_rr_shm->mode != ORBI_MODE_NONE);
    g_orbi_sched_rr_enabled = (g_rr_shm->mode == ORBI_MODE_RECORD) ||
                              (g_rr_shm->mode == ORBI_MODE_REPLAY && g_replay_mmap != NULL);
    OrbiRrRegisterThread();
    pthread_atfork(OrbiRrAtforkPrepare, NULL, OrbiRrAtforkChild);
    atexit(OrbiRrFlush);
  }

  g_rr_init_done = true;
  pthread_mutex_unlock(&g_rr_init_mu);
}

bool OrbiRrIsRecord(void) {
  return g_rr_shm && g_rr_shm->mode == ORBI_MODE_RECORD;
}

bool OrbiRrIsReplay(void) {
  return g_rr_shm && g_rr_shm->mode == ORBI_MODE_REPLAY && g_replay_mmap != NULL;
}

bool OrbiRrHasVsocks(void) {
  return atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed) != 0;
}

void OrbiRrWaitTidStarted(uint32_t seq) {
  if (!g_orbi_rr_enabled || seq >= MAX_LOCAL_TIDS) return;
  if (atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed)) return;
  for (int i = 0; i < 2000; ++i) {
    if (atomic_load_explicit(&g_local_tid_started[seq], memory_order_acquire)) break;
    usleep(10);
  }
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
    if (!atomic_load_explicit(&g_rr_shm->slots[i].in_use, memory_order_acquire)) continue;
    int pid = atomic_load_explicit(&g_rr_shm->slots[i].host_pid, memory_order_relaxed);
    if (pid > 0 && kill(pid, 0) == -1 && errno == ESRCH) {
      atomic_store_explicit(&g_rr_shm->slots[i].in_use, 0, memory_order_release);
      continue;
    }
    if (!atomic_load_explicit(&g_rr_shm->slots[i].is_blocked, memory_order_acquire)) {
      any_running = true;
      break;
    }
    int64_t w = atomic_load_explicit(&g_rr_shm->slots[i].wake_virt_ns, memory_order_relaxed);
    if (w > cur_virt && w < min_wake) min_wake = w;
  }

  if (!any_running && min_wake < INT64_MAX && min_wake > cur_virt) {
    int64_t need = min_wake - cur_virt;
    int64_t max_step = (int64_t)(g_rr_shm->warp_factor * 2000000.0);
    if (max_step < 1000000LL) max_step = 1000000LL;
    int64_t step = need < max_step ? need : max_step;
    atomic_fetch_add_explicit(&g_rr_shm->virtual_ns_offset, step, memory_order_acq_rel);
    if (g_rr_shm->mode == ORBI_MODE_RECORD) {
      SyncHeaderOffset();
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
    /* Cap sleeps on replay to <=20ms while preserving EINTR for immediate signal delivery */
    int64_t capped_ns = req_ns > 20000000LL ? 20000000LL : req_ns;
    if (capped_ns > 0) {
      struct timespec ts_cap = {0, (long)capped_ns};
      struct timespec rm_cap = {0, 0};
      if (nanosleep(&ts_cap, &rm_cap) != 0) {
        if (rem_ns) *rem_ns = rm_cap.tv_sec * 1000000000LL + rm_cap.tv_nsec;
        return -1;
      }
    }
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
    int64_t slice = rem < 1500000LL ? rem : 1500000LL;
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

static _Thread_local int64_t tls_last_mono_ns = 0;
static _Thread_local int64_t tls_last_rt_ns = 0;

int OrbiRrPeekClockGettime(int kind, clockid_t host_clk, struct timespec *out) {
  if (OrbiRrIsReplay()) {
    EnsureProcReplayLoaded();
    int64_t cached = (kind == ORBI_CLK_MONOTONIC) ? tls_last_mono_ns : tls_last_rt_ns;
    if (cached > 0) {
      out->tv_sec = (time_t)(cached / 1000000000LL);
      out->tv_nsec = (long)(cached % 1000000000LL);
      return 0;
    }
  }
  if (clock_gettime(host_clk, out) != 0) return -1;
  if (g_rr_shm) {
    int64_t off = atomic_load_explicit(&g_rr_shm->virtual_ns_offset, memory_order_relaxed);
    if (off != 0) {
      int64_t tot = (int64_t)out->tv_sec * 1000000000LL + out->tv_nsec + off;
      out->tv_sec = (time_t)(tot / 1000000000LL);
      out->tv_nsec = (long)(tot % 1000000000LL);
    }
  }
  return 0;
}

int OrbiRrClockGettime(int kind, clockid_t host_clk, struct timespec *out) {
  if (OrbiRrIsReplay()) {
    EnsureProcReplayLoaded();
    uint32_t my_tid = OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1);
    struct OrbiTidReplayStreams *ts = &g_tid_rep[my_tid];
    if (kind == ORBI_CLK_MONOTONIC) {
      if (ts->mono_idx < ts->mono_len) {
        struct OrbiClockSample s = ts->mono[ts->mono_idx++];
        out->tv_sec = (time_t)s.sec;
        out->tv_nsec = (long)s.nsec;
        tls_last_mono_ns = s.sec * 1000000000LL + s.nsec;
        return 0;
      }
    } else {
      if (ts->rt_idx < ts->rt_len) {
        struct OrbiClockSample s = ts->rt[ts->rt_idx++];
        out->tv_sec = (time_t)s.sec;
        out->tv_nsec = (long)s.nsec;
        tls_last_rt_ns = s.sec * 1000000000LL + s.nsec;
        return 0;
      }
    }
    int64_t base;
    if (kind == ORBI_CLK_MONOTONIC) {
      base = g_proc_max_mono_ns > 0 ? g_proc_max_mono_ns
                                    : (g_rr_shm->start_monotonic_ns + g_rr_shm->replay_final_offset_ns);
    } else {
      base = g_proc_max_rt_ns > 0 ? g_proc_max_rt_ns
                                  : (g_rr_shm->start_realtime_ns + g_rr_shm->replay_final_offset_ns);
    }
    struct timespec ts_now;
    clock_gettime(CLOCK_MONOTONIC, &ts_now);
    int64_t now_m = (int64_t)ts_now.tv_sec * 1000000000LL + ts_now.tv_nsec;
    int64_t elapsed = (g_proc_load_mono_ns > 0 && now_m > g_proc_load_mono_ns)
                          ? (now_m - g_proc_load_mono_ns)
                          : 0;
    int64_t tot = base + elapsed +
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
      uint8_t buf[25];
      uint16_t tid16 = (uint16_t)(OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1));
      uint16_t kind16 = (uint16_t)kind;
      int64_t sec = (int64_t)out->tv_sec;
      int64_t nsec = (int64_t)out->tv_nsec;
      buf[0] = TAG_CLOCK;
      memcpy(buf + 1, &g_proc_key, 4);
      memcpy(buf + 5, &tid16, 2);
      memcpy(buf + 7, &kind16, 2);
      memcpy(buf + 9, &sec, 8);
      memcpy(buf + 17, &nsec, 8);
      AppendTraceBytes(buf, sizeof(buf));
    }
  }
  return 0;
}

uint64_t OrbiRrReadCounter(uint64_t raw_host_ticks, uint64_t freq_hz) {
  if (!g_rr_shm) return raw_host_ticks;
  if (OrbiRrIsReplay()) {
    EnsureProcReplayLoaded();
    uint32_t my_tid = OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1);
    struct OrbiTidReplayStreams *ts = &g_tid_rep[my_tid];
    if (ts->cnt_idx < ts->cnt_len) {
      return ts->cnt[ts->cnt_idx++];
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
    uint8_t buf[15];
    uint16_t tid16 = (uint16_t)(OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1));
    buf[0] = TAG_COUNTER;
    memcpy(buf + 1, &g_proc_key, 4);
    memcpy(buf + 5, &tid16, 2);
    memcpy(buf + 7, &val, 8);
    AppendTraceBytes(buf, sizeof(buf));
  }
  return val;
}

bool OrbiRrRandom(void *buf, size_t len) {
  if (!g_rr_shm || g_rr_shm->mode == ORBI_MODE_NONE || len == 0) return false;
  if (OrbiRrIsReplay()) {
    EnsureProcReplayLoaded();
    uint32_t my_tid = OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1);
    struct OrbiTidReplayStreams *ts = &g_tid_rep[my_tid];
    uint8_t *out = (uint8_t *)buf;
    for (size_t i = 0; i < len; ++i) {
      if (ts->rand_idx < ts->rand_len) {
        out[i] = ts->rand_bytes[ts->rand_idx++];
      } else {
        uint64_t idx = ts->rand_idx++;
        uint64_t x = (uint64_t)g_rr_shm->start_realtime_ns ^ (idx * 0x9e3779b97f4a7c15ULL);
        x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27; x *= 0x94d049bb133111ebULL;
        out[i] = (uint8_t)(x ^ (x >> 31));
      }
    }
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
    uint8_t hdr[11];
    uint16_t tid16 = (uint16_t)(OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1));
    uint32_t l32 = (uint32_t)len;
    hdr[0] = TAG_RANDOM;
    memcpy(hdr + 1, &g_proc_key, 4);
    memcpy(hdr + 5, &tid16, 2);
    memcpy(hdr + 7, &l32, 4);
    AppendTracePair(hdr, sizeof(hdr), p, len);
  }
  return true;
}

void OrbiRrRecordFutexTimeout(bool timed_out) {
  if (!OrbiRrIsRecord() || g_trace_fd < 0) return;
  if (atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed)) return;
  uint8_t buf[8];
  uint16_t tid16 = (uint16_t)(OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1));
  buf[0] = TAG_FUTEX_TMO;
  memcpy(buf + 1, &g_proc_key, 4);
  memcpy(buf + 5, &tid16, 2);
  buf[7] = timed_out ? 1U : 0U;
  AppendTraceBytes(buf, sizeof(buf));
}

int OrbiRrReplayFutexTimeout(void) {
  if (!OrbiRrIsReplay()) return -1;
  EnsureProcReplayLoaded();
  if (atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed)) return -1;
  uint32_t my_tid = OrbiRrGetTidSeq() & (MAX_LOCAL_TIDS - 1);
  struct OrbiTidReplayStreams *ts = &g_tid_rep[my_tid];
  if (ts->ftmo_idx < ts->ftmo_len) {
    return ts->ftmo[ts->ftmo_idx++] ? 1 : 0;
  }
  return -1;
}

uint32_t OrbiRrAllocTidSeq(void) {
  OrbiRrInit();
  atomic_fetch_add_explicit(&g_live_threads, 1, memory_order_acq_rel);
  return atomic_fetch_add_explicit(&g_local_next_tid, 1U, memory_order_relaxed);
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

static bool IsLocalTidNotStartedYet(uint32_t want_tid) {
  if (!g_rr_shm) return false;
  if (want_tid >= atomic_load_explicit(&g_local_next_tid, memory_order_acquire)) return true;
  if (want_tid < MAX_LOCAL_TIDS &&
      !atomic_load_explicit(&g_local_tid_started[want_tid], memory_order_acquire)) {
    return true;
  }
  return false;
}

static bool IsLocalTidBlockedOrExited(uint32_t want_tid) {
  if (!g_rr_shm) return false;
  if (IsLocalTidNotStartedYet(want_tid)) return false;
  if (want_tid < MAX_LOCAL_TIDS &&
      atomic_load_explicit(&g_local_tid_exited[want_tid], memory_order_acquire)) {
    return true;
  }
  for (int i = 0; i < MAX_THREAD_SLOTS; ++i) {
    if (!atomic_load_explicit(&g_rr_shm->slots[i].in_use, memory_order_acquire)) continue;
    if (atomic_load_explicit(&g_rr_shm->slots[i].proc_key, memory_order_relaxed) == g_proc_key &&
        atomic_load_explicit(&g_rr_shm->slots[i].tid_seq, memory_order_relaxed) == want_tid) {
      return atomic_load_explicit(&g_rr_shm->slots[i].is_blocked, memory_order_acquire) != 0;
    }
  }
  return false;
}

static _Noreturn void AbortReplayDivergence(uint32_t idx, uint32_t want_tid,
                                            uint32_t my_tid, const char *detail) {
  uint32_t expected = 0;
  if (atomic_compare_exchange_strong_explicit(
          &g_proc_diverged, &expected, 1U, memory_order_acq_rel, memory_order_relaxed)) {
    atomic_store_explicit(&g_rr_shm->any_diverged, 1U, memory_order_release);
    fprintf(stderr,
            "[orbi-replay] diverged at event #%u (expected tid=%u, arrived tid=%u%s); aborting replay\n",
            idx, want_tid, my_tid, detail ? detail : "");
    fflush(stderr);
    fprintf(stdout, "[orbi-replay] ABORTED (diverged at event #%u)\n", idx);
    fflush(stdout);
  }
  _Exit(75);
}

static _Thread_local bool tls_sched_locked = false;

__attribute__((weak)) void OrbiOnSocketChaosReplayActive(bool enable) { (void)enable; }

bool OrbiRrShouldReplayChaos(void) {
  return g_orbi_rr_enabled && g_rr_shm && g_rr_shm->mode == ORBI_MODE_REPLAY &&
         g_orbi_rr_recorded_chaos && g_proc_crash_sig > 0 &&
         atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed) != 0;
}

int32_t OrbiVsockAllocId(void) {
  atomic_store_explicit(&g_proc_has_vsocks, 1, memory_order_release);
  return atomic_fetch_add_explicit(&g_next_vsock_id, 1, memory_order_relaxed);
}

void OrbiVsockRecord(int32_t vsock_id, uint16_t io_op, int32_t sub_vsock_id,
                     int64_t ret_val, int32_t err_val,
                     const void *aux, uint32_t aux_len) {
  if (!OrbiRrIsRecord() || g_trace_fd < 0) return;
  atomic_store_explicit(&g_proc_has_vsocks, 1, memory_order_relaxed);
  uint8_t hdr[33];
  uint16_t tid16 = (uint16_t)OrbiRrGetTidSeq();
  uint32_t alen = aux ? aux_len : 0U;
  hdr[0] = TAG_IO;
  memcpy(hdr + 1, &g_proc_key, 4);
  memcpy(hdr + 5, &sub_vsock_id, 4);
  memcpy(hdr + 9, &io_op, 2);
  memcpy(hdr + 11, &tid16, 2);
  memcpy(hdr + 13, &vsock_id, 4);
  memcpy(hdr + 17, &ret_val, 8);
  memcpy(hdr + 25, &err_val, 4);
  memcpy(hdr + 29, &alen, 4);
  AppendTracePair(hdr, sizeof(hdr), aux, alen);
}

static bool IsEagainErr(int32_t err) {
  return err == EAGAIN || err == EWOULDBLOCK || err == 11 || err == 35;
}

int64_t OrbiVsockReplay(int32_t vsock_id, uint16_t io_op, int32_t *out_sub_vsock_id,
                        int32_t *out_err, const uint8_t **out_aux, uint32_t *out_aux_len) {
  if (out_sub_vsock_id) *out_sub_vsock_id = -1;
  if (out_err) *out_err = 0;
  if (out_aux) *out_aux = NULL;
  if (out_aux_len) *out_aux_len = 0;
  if (!OrbiRrIsReplay()) return -1;

  EnsureProcReplayLoaded();
  pthread_mutex_lock(&g_vsock_mu);

  if (io_op == ORBI_IO_SOCKET || io_op == ORBI_IO_SOCKETPAIR) {
    bool is_ext_killed_client = (!g_proc_clean_exit && g_proc_crash_sig == 0 && g_vsock_creates_len > 0);
    while (g_vsock_creates_idx < g_vsock_creates_len) {
      struct OrbiVsockEv *ev = &g_vsock_creates[g_vsock_creates_idx++];
      if (ev->io_op == io_op) {
        if (out_sub_vsock_id) *out_sub_vsock_id = ev->sub_id;
        if (out_err) *out_err = ev->err_val;
        if (out_aux) *out_aux = ev->aux_ptr;
        if (out_aux_len) *out_aux_len = ev->aux_len;
        int64_t r = ev->ret_val;
        pthread_mutex_unlock(&g_vsock_mu);
        if (is_ext_killed_client) {
          if (g_rr_shm && atomic_load_explicit(&g_rr_shm->any_diverged, memory_order_acquire)) _Exit(75);
          usleep(250000); /* Throttle virtual load-generator threads to <0.1% CPU from t=0 */
        }
        return r;
      }
    }
    bool wait_for_ext_kill = (!g_proc_clean_exit && g_proc_crash_sig == 0 && g_vsock_creates_len > 0);
    pthread_mutex_unlock(&g_vsock_mu);
    if (wait_for_ext_kill) {
      /* Yield 200ms slice (~0.1% CPU across 32 threads) while keeping SIGTERM <200ms */
      if (g_rr_shm && atomic_load_explicit(&g_rr_shm->any_diverged, memory_order_acquire)) _Exit(75);
      usleep(200000);
      if (out_err) *out_err = EAGAIN;
      return -1;
    }
    if (io_op == ORBI_IO_SOCKET) {
      int32_t syn = OrbiVsockAllocId();
      if (out_sub_vsock_id) *out_sub_vsock_id = syn;
      return 3;
    }
    if (out_err) *out_err = EAGAIN;
    return -1;
  }

  if (vsock_id < 0 || (uint32_t)vsock_id >= g_vsocks_cap) {
    pthread_mutex_unlock(&g_vsock_mu);
    if (io_op == ORBI_IO_SEND) return 0;
    if (out_err) *out_err = EAGAIN;
    return -1;
  }

  struct OrbiVsockStream *vs = &g_vsocks[vsock_id];
  struct timespec ts_prog;
  clock_gettime(CLOCK_MONOTONIC, &ts_prog);
  atomic_store_explicit(&g_vsock_last_progress_ns,
                        (int64_t)ts_prog.tv_sec * 1000000000LL + ts_prog.tv_nsec,
                        memory_order_relaxed);
  atomic_fetch_add_explicit(&g_vsock_replayed_events, 1U, memory_order_relaxed);
  if (io_op == ORBI_IO_ACCEPT) {
    if (g_orbi_rr_recorded_chaos && g_proc_crash_sig > 0) {
      while (vs->accept_idx < vs->accept_len &&
             vs->accept_q[vs->accept_idx].ret_val < 0 &&
             IsEagainErr(vs->accept_q[vs->accept_idx].err_val) &&
             (vs->accept_idx & 7U) != 0U) {
        vs->accept_idx++;
      }
      if (vs->accept_idx < vs->accept_len &&
          vs->accept_q[vs->accept_idx].ret_val >= 0 &&
          vs->chaos_accept_burst >= 4U) {
        vs->chaos_accept_burst = 0U;
        pthread_mutex_unlock(&g_vsock_mu);
        if (out_err) *out_err = EAGAIN;
        return -1;
      }
    }
    if (vs->accept_idx < vs->accept_len) {
      struct OrbiVsockEv *ev = &vs->accept_q[vs->accept_idx++];
      if (ev->ret_val >= 0) vs->chaos_accept_burst++;
      else vs->chaos_accept_burst = 0U;
      if (out_sub_vsock_id) *out_sub_vsock_id = ev->sub_id;
      if (out_err) *out_err = ev->err_val;
      if (out_aux) *out_aux = ev->aux_ptr;
      if (out_aux_len) *out_aux_len = ev->aux_len;
      int64_t r = ev->ret_val;
      pthread_mutex_unlock(&g_vsock_mu);
      return r;
    }
    pthread_mutex_unlock(&g_vsock_mu);
    if (out_err) *out_err = EAGAIN;
    return -1;
  }

  if (io_op == ORBI_IO_RECV || io_op == ORBI_IO_RECVMSG) {
    if (vs->rx_idx < vs->rx_len) {
      struct OrbiVsockEv *ev = &vs->rx_q[vs->rx_idx++];
      if (ev->ret_val == 0) vs->saw_eof = true;
      if (out_sub_vsock_id) *out_sub_vsock_id = ev->sub_id;
      if (out_err) *out_err = ev->err_val;
      if (out_aux) *out_aux = ev->aux_ptr;
      if (out_aux_len) *out_aux_len = ev->aux_len;
      int64_t r = ev->ret_val;
      pthread_mutex_unlock(&g_vsock_mu);
      return r;
    }
    bool eof = vs->saw_eof;
    pthread_mutex_unlock(&g_vsock_mu);
    if (eof) return 0;
    if (out_err) *out_err = EAGAIN;
    return -1;
  }

  if (io_op == ORBI_IO_SEND) {
    if (vs->tx_idx < vs->tx_len) {
      struct OrbiVsockEv *ev = &vs->tx_q[vs->tx_idx++];
      if (out_err) *out_err = ev->err_val;
      int64_t r = ev->ret_val;
      pthread_mutex_unlock(&g_vsock_mu);
      return r;
    }
    pthread_mutex_unlock(&g_vsock_mu);
    return out_sub_vsock_id && *out_sub_vsock_id > 0 ? *out_sub_vsock_id : 0;
  }

  /* Metadata / control ops: scan forward in meta_q for matching unconsumed io_op */
  for (uint32_t k = vs->meta_idx; k < vs->meta_len; ++k) {
    if (!vs->meta_q[k].consumed && vs->meta_q[k].io_op == io_op) {
      struct OrbiVsockEv ev = vs->meta_q[k];
      vs->meta_q[k].consumed = 1;
      while (vs->meta_idx < vs->meta_len && vs->meta_q[vs->meta_idx].consumed) {
        vs->meta_idx++;
      }
      if (out_err) *out_err = ev.err_val;
      if (out_aux) *out_aux = ev.aux_ptr;
      if (out_aux_len) *out_aux_len = ev.aux_len;
      pthread_mutex_unlock(&g_vsock_mu);
      return ev.ret_val;
    }
  }
  pthread_mutex_unlock(&g_vsock_mu);
  return 0;
}

static bool RewindCrashListenerPassLocked(void) {
  if (g_proc_clean_exit || g_proc_crash_sig <= 0 || !g_orbi_rr_recorded_chaos) return false;
  if (g_vsock_replay_passes >= 64U) return false;
  g_vsock_replay_passes++;
  bool rewound = false;
  for (uint32_t i = 0; i < g_vsocks_cap; ++i) {
    struct OrbiVsockStream *s = &g_vsocks[i];
    if (s->is_listener && s->accept_len > 0) {
      s->accept_idx = 0;
      s->affinity_wait_since_ns = 0;
      rewound = true;
    } else if (!s->is_listener) {
      s->rx_idx = 0;
      s->tx_idx = 0;
      s->meta_idx = 0;
      s->saw_eof = false;
      s->affinity_wait_since_ns = 0;
      for (uint32_t m = 0; m < s->meta_len; ++m) s->meta_q[m].consumed = 0;
    }
  }
  if (rewound) {
    struct timespec ts_p;
    clock_gettime(CLOCK_MONOTONIC, &ts_p);
    atomic_store_explicit(&g_vsock_last_progress_ns,
                          (int64_t)ts_p.tv_sec * 1000000000LL + ts_p.tv_nsec,
                          memory_order_relaxed);
  }
  return rewound;
}

static bool CheckSoftTidAffinityLocked(struct OrbiVsockStream *vs, uint32_t q_idx, uint16_t want_tid) {
  if (g_orbi_rr_recorded_chaos) return true;
  uint32_t my_tid = OrbiRrGetTidSeq();
  if ((my_tid & 0xffffU) == want_tid) {
    vs->affinity_wait_since_ns = 0;
    return true;
  }
  struct timespec ts_now;
  clock_gettime(CLOCK_MONOTONIC, &ts_now);
  int64_t now_ns = (int64_t)ts_now.tv_sec * 1000000000LL + ts_now.tv_nsec;
  if (vs->affinity_wait_since_ns == 0 || vs->affinity_wait_idx != q_idx) {
    vs->affinity_wait_since_ns = now_ns;
    vs->affinity_wait_idx = q_idx;
    return false;
  }
  /* Allow 300 us for the recorded worker thread to claim its socket event before fallback */
  return (now_ns - vs->affinity_wait_since_ns) >= 300000LL;
}

uint32_t OrbiVsockPollEvents(int32_t vsock_id, uint32_t want_epoll_events) {
  if (!OrbiRrIsReplay() || vsock_id < 0) return 0;
  EnsureProcReplayLoaded();
  pthread_mutex_lock(&g_vsock_mu);
  if ((uint32_t)vsock_id >= g_vsocks_cap) {
    pthread_mutex_unlock(&g_vsock_mu);
    return 0;
  }
  struct OrbiVsockStream *vs = &g_vsocks[vsock_id];
  uint32_t rev = 0;
  if (vs->is_listener) {
    while (vs->accept_idx < vs->accept_len &&
           vs->accept_q[vs->accept_idx].ret_val < 0 &&
           IsEagainErr(vs->accept_q[vs->accept_idx].err_val)) {
      vs->accept_idx++;
    }
    if (vs->accept_idx >= vs->accept_len && vs->accept_len > 0) {
      (void)RewindCrashListenerPassLocked();
      while (vs->accept_idx < vs->accept_len &&
             vs->accept_q[vs->accept_idx].ret_val < 0 &&
             IsEagainErr(vs->accept_q[vs->accept_idx].err_val)) {
        vs->accept_idx++;
      }
    }
    if (vs->accept_idx < vs->accept_len &&
        CheckSoftTidAffinityLocked(vs, vs->accept_idx, vs->accept_q[vs->accept_idx].tid_seq)) {
      rev |= (want_epoll_events & 0x001U); /* EPOLLIN */
    }
  } else {
    while (vs->rx_idx < vs->rx_len &&
           vs->rx_q[vs->rx_idx].ret_val < 0 &&
           IsEagainErr(vs->rx_q[vs->rx_idx].err_val)) {
      vs->rx_idx++;
    }
    if (vs->rx_idx < vs->rx_len) {
      if (CheckSoftTidAffinityLocked(vs, vs->rx_idx, vs->rx_q[vs->rx_idx].tid_seq)) {
        int64_t nxt = vs->rx_q[vs->rx_idx].ret_val;
        rev |= (want_epoll_events & 0x001U); /* Deliver EPOLLIN so guest calls recv/recvmsg as recorded */
        if (nxt == 0) {
          rev |= (want_epoll_events & 0x2000U);
        }
      }
    } else if (vs->saw_eof) {
      rev |= (want_epoll_events & 0x001U) | 0x010U | (want_epoll_events & 0x2000U);
    }
    if (want_epoll_events & 0x004U) {
      rev |= 0x004U; /* EPOLLOUT */
    }
  }
  pthread_mutex_unlock(&g_vsock_mu);
  return rev;
}

bool OrbiVsockAnyRemainingWork(void) {
  if (!OrbiRrIsReplay()) return false;
  EnsureProcReplayLoaded();
  bool any_listener_conn = false;
  pthread_mutex_lock(&g_vsock_mu);
  if (g_vsock_creates_idx < g_vsock_creates_len) any_listener_conn = true;
  for (uint32_t i = 0; !any_listener_conn && i < g_vsocks_cap; ++i) {
    struct OrbiVsockStream *vs = &g_vsocks[i];
    if (!vs->is_listener) continue;
    for (uint32_t k = vs->accept_idx; k < vs->accept_len; ++k) {
      if (vs->accept_q[k].ret_val >= 0) {
        any_listener_conn = true;
        break;
      }
    }
  }
  pthread_mutex_unlock(&g_vsock_mu);
  if (any_listener_conn) {
    /* Also guard against a stalled listener that stopped polling for >1.5s */
    struct timespec ts_now;
    clock_gettime(CLOCK_MONOTONIC, &ts_now);
    int64_t now_ns = (int64_t)ts_now.tv_sec * 1000000000LL + ts_now.tv_nsec;
    int64_t last_ns = atomic_load_explicit(&g_vsock_last_progress_ns, memory_order_relaxed);
    if (last_ns == 0 || (now_ns - last_ns) < 1500000000LL) {
      atomic_store_explicit(&g_vsock_exhausted_since_ns, 0, memory_order_relaxed);
      return true;
    }
  }
  return false;
}

void OrbiVsockCheckIdleExhausted(void) {
  if (!OrbiRrIsReplay()) return;
  if (g_rr_shm && atomic_load_explicit(&g_rr_shm->any_diverged, memory_order_acquire)) {
    _Exit(75);
  }
  if (g_proc_clean_exit || g_proc_crash_sig <= 0) return;
  struct timespec ts_now;
  clock_gettime(CLOCK_MONOTONIC, &ts_now);
  int64_t now_ns = (int64_t)ts_now.tv_sec * 1000000000LL + ts_now.tv_nsec;
  if (g_proc_load_mono_ns > 0 && (now_ns - g_proc_load_mono_ns) >= 30000000000LL) {
    char msg[128];
    snprintf(msg, sizeof(msg), ", socket trace timed out before recorded signal %d reproduced",
             g_proc_crash_sig);
    uint32_t ev_cnt = atomic_load_explicit(&g_vsock_replayed_events, memory_order_relaxed);
    AbortReplayDivergence(ev_cnt, 0, OrbiRrGetTidSeq(), msg);
  }
  if (OrbiVsockAnyRemainingWork()) return;
  int64_t exp = 0;
  if (atomic_compare_exchange_strong_explicit(
          &g_vsock_exhausted_since_ns, &exp, now_ns, memory_order_acq_rel, memory_order_acquire)) {
    return;
  }
  if (exp > 0 && (now_ns - exp) >= 500000000LL) {
    char msg[128];
    snprintf(msg, sizeof(msg), ", socket trace exhausted before recorded signal %d reproduced",
             g_proc_crash_sig);
    uint32_t ev_cnt = atomic_load_explicit(&g_vsock_replayed_events, memory_order_relaxed);
    AbortReplayDivergence(ev_cnt, 0, OrbiRrGetTidSeq(), msg);
  }
}

void OrbiVsockNoteSelfBind(int32_t vsock_id, uint16_t port_host_order) {
  if (!OrbiRrIsRecord() || vsock_id < 0 || port_host_order == 0) return;
  pthread_mutex_lock(&g_self_loop_mu);
  if (g_self_binds_cnt < 32) {
    g_self_binds[g_self_binds_cnt].vsock_id = vsock_id;
    g_self_binds[g_self_binds_cnt].port = port_host_order;
    g_self_binds[g_self_binds_cnt].emitted = false;
    g_self_binds_cnt++;
  }
  pthread_mutex_unlock(&g_self_loop_mu);
}

static void EmitSelfLoopTag(int32_t vsid) {
  if (g_trace_fd < 0 || vsid < 0) return;
  uint8_t rec[9];
  rec[0] = TAG_SELF_LOOP;
  memcpy(rec + 1, &g_proc_key, 4);
  memcpy(rec + 5, &vsid, 4);
  AppendTraceBytes(rec, sizeof(rec));
}

bool OrbiVsockCheckSelfConnectRecord(int32_t cli_vsock_id, uint16_t dst_port_host_order) {
  if (!OrbiRrIsRecord() || dst_port_host_order == 0) return false;
  int32_t lvsid = -1;
  bool emit_listener = false;
  pthread_mutex_lock(&g_self_loop_mu);
  for (int i = 0; i < g_self_binds_cnt; ++i) {
    if (g_self_binds[i].port == dst_port_host_order) {
      lvsid = g_self_binds[i].vsock_id;
      if (!g_self_binds[i].emitted) {
        g_self_binds[i].emitted = true;
        emit_listener = true;
      }
      break;
    }
  }
  pthread_mutex_unlock(&g_self_loop_mu);
  if (lvsid < 0) return false;
  if (emit_listener) EmitSelfLoopTag(lvsid);
  EmitSelfLoopTag(cli_vsock_id);
  return true;
}

/* ==================== Shared Per-Container Process Metadata Table ==================== */
#define ORBI_PROC_SLOTS 256

struct OrbiProcSlot {
  _Atomic int32_t pid;
  int32_t ppid;
  _Atomic uint32_t exec_gen;
  _Atomic int32_t exit_pid;
  _Atomic int32_t term_sig;
  int64_t spawn_mono_ns;
  char comm[32];
  char exe[256];
  uint16_t cmdline_len;
  uint16_t environ_len;
  char cmdline[4096];
  char environ_buf[4096];
};

static struct OrbiProcSlot *g_proc_table = NULL;
static char g_proc_shm_path[PATH_MAX] = "";

void OrbiProcShmInitPath(const char *shm_path) {
  if (g_proc_table || !shm_path || !shm_path[0]) return;
  /* Open safely with O_NOFOLLOW inside private 0700 runtime directory (prevents CWE-59 symlink attacks) */
  int fd = open(shm_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
  if (fd < 0) return;
  struct stat lst;
  if (fstat(fd, &lst) != 0 || !S_ISREG(lst.st_mode) || lst.st_uid != getuid()) {
    close(fd);
    return;
  }
  (void)fchmod(fd, 0600);
  if (fcntl(fd, F_GETPATH, g_proc_shm_path) != 0) {
    snprintf(g_proc_shm_path, sizeof(g_proc_shm_path), "%s", shm_path);
  }
  size_t sz = ORBI_PROC_SLOTS * sizeof(struct OrbiProcSlot);
  if ((size_t)lst.st_size < sz) {
    (void)ftruncate(fd, (off_t)sz);
  }
  void *mp = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (mp != MAP_FAILED) {
    g_proc_table = (struct OrbiProcSlot *)mp;
  }
}

const char *OrbiProcShmGetPath(void) {
  return g_proc_shm_path;
}

static void OrbiProcTableWritePid(int32_t target_pid, int32_t ppid_val, bool bump_exec,
                                  const char *guest_exe,
                                  const char *cmdline, size_t cmdline_len,
                                  const char *envbuf, size_t env_len) {
  if (!g_proc_table || target_pid <= 0) return;
  int slot_idx = -1;
  for (int i = 0; i < ORBI_PROC_SLOTS; ++i) {
    int32_t p = atomic_load_explicit(&g_proc_table[i].pid, memory_order_acquire);
    if (p == target_pid) {
      slot_idx = i;
      break;
    }
  }
  if (slot_idx < 0) {
    for (int i = 0; i < ORBI_PROC_SLOTS; ++i) {
      int32_t p = atomic_load_explicit(&g_proc_table[i].pid, memory_order_acquire);
      if (p > 0 && kill((pid_t)p, 0) == -1 && errno == ESRCH) {
        int32_t exp = p;
        atomic_compare_exchange_strong(&g_proc_table[i].pid, &exp, 0);
      }
      int32_t z = 0;
      if (atomic_compare_exchange_strong(&g_proc_table[i].pid, &z, target_pid)) {
        slot_idx = i;
        atomic_store_explicit(&g_proc_table[i].exec_gen, 0U, memory_order_relaxed);
        g_proc_table[i].spawn_mono_ns = HostMonoNs();
        break;
      }
    }
  }
  if (slot_idx < 0) slot_idx = (int)((uint32_t)target_pid % ORBI_PROC_SLOTS);
  struct OrbiProcSlot *s = &g_proc_table[slot_idx];
  s->ppid = ppid_val;
  const char *ex = (guest_exe && guest_exe[0]) ? guest_exe : "/bin/exe";
  snprintf(s->exe, sizeof(s->exe), "%s", ex);
  const char *bn = strrchr(ex, '/');
  bn = bn ? (bn + 1) : ex;
  snprintf(s->comm, sizeof(s->comm), "%s", bn[0] ? bn : "app");
  size_t cl = cmdline_len < sizeof(s->cmdline) ? cmdline_len : sizeof(s->cmdline);
  if (cl > 0 && cmdline) memcpy(s->cmdline, cmdline, cl);
  s->cmdline_len = (uint16_t)cl;
  size_t el = env_len < sizeof(s->environ_buf) ? env_len : sizeof(s->environ_buf);
  if (el > 0 && envbuf) memcpy(s->environ_buf, envbuf, el);
  s->environ_len = (uint16_t)el;
  if (bump_exec) {
    atomic_fetch_add_explicit(&s->exec_gen, 1U, memory_order_release);
  }
  atomic_store_explicit(&s->pid, target_pid, memory_order_release);
}

void OrbiProcTableUpdateSelf(const char *guest_exe,
                             const char *cmdline, size_t cmdline_len,
                             const char *envbuf, size_t env_len) {
  OrbiProcTableWritePid((int32_t)getpid(), (int32_t)getppid(), false,
                        guest_exe, cmdline, cmdline_len, envbuf, env_len);
}

void OrbiProcTableNoteExec(void) {
  if (!g_proc_table) return;
  int32_t me = (int32_t)getpid();
  for (int i = 0; i < ORBI_PROC_SLOTS; ++i) {
    if (atomic_load_explicit(&g_proc_table[i].pid, memory_order_acquire) == me) {
      atomic_fetch_add_explicit(&g_proc_table[i].exec_gen, 1U, memory_order_release);
      break;
    }
  }
}

void OrbiProcTablePreRegisterChild(int32_t child_pid, const char *guest_exe,
                                   const char *cmdline, size_t cmdline_len,
                                   const char *envbuf, size_t env_len) {
  OrbiProcTableWritePid(child_pid, (int32_t)getpid(), false,
                        guest_exe, cmdline, cmdline_len, envbuf, env_len);
}

void OrbiProcTableRecordTermSig(int32_t pid, int lsig) {
  if (!g_proc_table || pid <= 0 || lsig <= 0) return;
  int idx = (int)((uint32_t)pid % ORBI_PROC_SLOTS);
  atomic_store_explicit(&g_proc_table[idx].exit_pid, pid, memory_order_relaxed);
  atomic_store_explicit(&g_proc_table[idx].term_sig, lsig, memory_order_release);
}

int OrbiProcTableConsumeTermSig(int32_t pid) {
  if (!g_proc_table || pid <= 0) return 0;
  int idx = (int)((uint32_t)pid % ORBI_PROC_SLOTS);
  if (atomic_load_explicit(&g_proc_table[idx].exit_pid, memory_order_acquire) == pid) {
    return atomic_exchange_explicit(&g_proc_table[idx].term_sig, 0, memory_order_acq_rel);
  }
  return 0;
}

bool OrbiProcTableLookup(int32_t pid, int32_t *out_ppid,
                         char out_comm[32], char out_exe[256],
                         const char **out_cmd, size_t *out_cmd_len,
                         const char **out_env, size_t *out_env_len) {
  if (!g_proc_table || pid <= 0) return false;
  if (pid != (int32_t)getpid() && kill((pid_t)pid, 0) == -1 && errno == ESRCH) {
    return false;
  }
  for (int i = 0; i < ORBI_PROC_SLOTS; ++i) {
    if (atomic_load_explicit(&g_proc_table[i].pid, memory_order_acquire) == pid) {
      struct OrbiProcSlot *s = &g_proc_table[i];
      /* If caller queries cmdline/exe of a child spawned <35ms ago that hasn't completed
         its initial execve yet (e.g. `sleep 2 & p=$!; cat /proc/$p/cmdline`), give the
         fork-resume child up to 25ms to finish in-place execve! */
      if (pid != (int32_t)getpid() && (out_cmd || out_exe) &&
          atomic_load_explicit(&s->exec_gen, memory_order_acquire) == 0U &&
          (HostMonoNs() - s->spawn_mono_ns) < 35000000LL) {
        for (int w = 0; w < 50; ++w) {
          if (atomic_load_explicit(&s->exec_gen, memory_order_acquire) > 0U) break;
          if (kill((pid_t)pid, 0) == -1 && errno == ESRCH) break;
          usleep(500);
        }
      }
      if (out_ppid) *out_ppid = s->ppid;
      if (out_comm) snprintf(out_comm, 32, "%s", s->comm[0] ? s->comm : "app");
      if (out_exe) snprintf(out_exe, 256, "%s", s->exe[0] ? s->exe : "/bin/exe");
      if (out_cmd) *out_cmd = s->cmdline;
      if (out_cmd_len) *out_cmd_len = s->cmdline_len;
      if (out_env) *out_env = s->environ_buf;
      if (out_env_len) *out_env_len = s->environ_len;
      return true;
    }
  }
  return false;
}

int OrbiProcTableListPids(int32_t *out_pids, int max_pids) {
  if (!out_pids || max_pids <= 0) return 0;
  int n = 0;
  int32_t me = (int32_t)getpid();
  out_pids[n++] = me;
  if (!g_proc_table) return n;
  for (int i = 0; i < ORBI_PROC_SLOTS && n < max_pids; ++i) {
    int32_t p = atomic_load_explicit(&g_proc_table[i].pid, memory_order_acquire);
    if (p <= 0 || p == me) continue;
    if (kill((pid_t)p, 0) == -1 && errno == ESRCH) {
      int32_t exp = p;
      atomic_compare_exchange_strong(&g_proc_table[i].pid, &exp, 0);
      continue;
    }
    bool dup_pid = false;
    for (int k = 0; k < n; ++k) if (out_pids[k] == p) { dup_pid = true; break; }
    if (!dup_pid) out_pids[n++] = p;
  }
  return n;
}

void OrbiVsockNoteSelfClientPort(uint16_t src_port_host_order) {
  if (!OrbiRrIsRecord() || src_port_host_order == 0) return;
  pthread_mutex_lock(&g_self_loop_mu);
  if (g_self_cli_ports_cnt < 128) {
    g_self_cli_ports[g_self_cli_ports_cnt++] = src_port_host_order;
  } else {
    memmove(&g_self_cli_ports[0], &g_self_cli_ports[1], 127 * sizeof(uint16_t));
    g_self_cli_ports[127] = src_port_host_order;
  }
  pthread_mutex_unlock(&g_self_loop_mu);
}

bool OrbiVsockConsumeSelfClientPort(uint16_t peer_port_host_order) {
  if (!OrbiRrIsRecord() || peer_port_host_order == 0) return false;
  bool hit = false;
  pthread_mutex_lock(&g_self_loop_mu);
  for (int i = 0; i < g_self_cli_ports_cnt; ++i) {
    if (g_self_cli_ports[i] == peer_port_host_order) {
      g_self_cli_ports[i] = g_self_cli_ports[--g_self_cli_ports_cnt];
      hit = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_self_loop_mu);
  return hit;
}

bool OrbiVsockIsSelfLoopReplay(int32_t vsock_id) {
  if (!OrbiRrIsReplay() || vsock_id < 0) return false;
  EnsureProcReplayLoaded();
  bool res = false;
  pthread_mutex_lock(&g_vsock_mu);
  if ((uint32_t)vsock_id < g_vsocks_cap) {
    struct OrbiVsockStream *vs = &g_vsocks[vsock_id];
    res = (vs->is_self_loop && !vs->has_ext_io);
  }
  pthread_mutex_unlock(&g_vsock_mu);
  return res;
}

static _Thread_local uint16_t tls_sched_bucket = 0U;

void OrbiRrMarkFutexAddr(uintptr_t addr) {
  if (!g_orbi_rr_enabled || !g_rr_shm) return;
  uint16_t b = (uint16_t)((addr >> 2) & (SCHED_BUCKETS - 1U));
  uint8_t prev = atomic_exchange_explicit(&g_sbuckets[b].is_futex_lock, 1U, memory_order_relaxed);
  if (!prev && g_rr_shm->mode == ORBI_MODE_RECORD && g_trace_fd >= 0 &&
      !atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed)) {
    uint8_t rec[7];
    rec[0] = TAG_FUTEX_BKT;
    memcpy(rec + 1, &g_proc_key, 4);
    memcpy(rec + 5, &b, 2);
    AppendTraceBytes(rec, sizeof(rec));
  }
}

void OrbiRrSchedBeginAddr(const void *addr) {
  if (!g_orbi_sched_rr_enabled || !g_rr_shm) return;
  if (tls_sched_depth++ > 0) return;
  if (atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed) ||
      (atomic_load_explicit(&g_local_next_tid, memory_order_acquire) <= 1U) ||
      (atomic_load_explicit(&g_live_threads, memory_order_acquire) <= 1 &&
       OrbiRrGetTidSeq() == 0U)) {
    tls_sched_locked = false;
    return;
  }

  uint16_t b = (uint16_t)(((uintptr_t)addr >> 2) & (SCHED_BUCKETS - 1U));
  struct OrbiSchedBucket *sb = &g_sbuckets[b];

  if (g_rr_shm->mode == ORBI_MODE_RECORD) {
    SpinLock(&sb->spin);
    tls_sched_bucket = b;
    tls_sched_locked = true;
    return;
  }

  EnsureProcReplayLoaded();
  if (atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed) ||
      atomic_load_explicit(&sb->is_futex_lock, memory_order_relaxed)) {
    tls_sched_locked = false;
    return;
  }

  uint32_t my_tid = OrbiRrGetTidSeq();
  if (sb->ignore_tid0 && my_tid == 0U) {
    tls_sched_locked = false;
    return;
  }
  int wait_iters = 0;
  uint32_t stalled_idx = UINT32_MAX;
  int64_t stall_start_ns = 0;

  for (;;) {
    if (atomic_load_explicit(&g_proc_diverged, memory_order_relaxed)) _Exit(75);
    SpinLock(&sb->spin);
    uint32_t idx = atomic_load_explicit(&sb->idx, memory_order_relaxed);
    if (idx >= sb->tl_len) {
      tls_sched_bucket = b;
      tls_sched_locked = true;
      return;
    }
    struct OrbiTlItem *it = &sb->tl[idx];
    if (it->tid == my_tid) {
      uint32_t ms = atomic_fetch_add_explicit(&g_proc_match_streak, 1U, memory_order_relaxed) + 1U;
      if (ms >= 64U) atomic_store_explicit(&g_proc_skip_streak, 0U, memory_order_relaxed);
      tls_sched_bucket = b;
      tls_sched_locked = true;
      return;
    }
    uint32_t want_tid = it->tid;
    uint32_t want_cnt = it->count;
    SpinUnlock(&sb->spin);

    if (idx != stalled_idx) {
      stalled_idx = idx;
      stall_start_ns = HostMonoNs();
      wait_iters = 0;
    }

    if (++wait_iters < 256) {
      sched_yield();
    } else {
      if ((wait_iters & 31) == 0) {
        int64_t waited_ns = HostMonoNs() - stall_start_ns;
        if (!IsLocalTidNotStartedYet(want_tid) && waited_ns > 30000000LL &&
            want_tid < MAX_LOCAL_TIDS &&
            atomic_load_explicit(&g_local_tid_exited[want_tid], memory_order_acquire)) {
          SpinLock(&sb->spin);
          if (atomic_load_explicit(&sb->idx, memory_order_relaxed) == idx && want_cnt <= 8U) {
            atomic_store_explicit(&sb->idx, idx + 1U, memory_order_relaxed);
            SpinUnlock(&sb->spin);
            continue;
          }
          SpinUnlock(&sb->spin);
        }
        int64_t max_wait_ns = 6000000000LL;
        if (waited_ns > max_wait_ns &&
            atomic_load_explicit(&sb->idx, memory_order_relaxed) == idx) {
          AbortReplayDivergence(idx, want_tid, my_tid, NULL);
        }
      }
      usleep(100);
    }
  }
}

void OrbiRrSchedEndEx(bool committed) {
  if (!g_orbi_sched_rr_enabled || !g_rr_shm) return;
  if (--tls_sched_depth > 0) return;
  if (!tls_sched_locked) return;
  tls_sched_locked = false;
  uint16_t b = tls_sched_bucket;
  struct OrbiSchedBucket *sb = &g_sbuckets[b];
  if (committed && !atomic_load_explicit(&g_proc_has_vsocks, memory_order_relaxed)) {
    uint32_t my_tid = OrbiRrGetTidSeq();
    if (g_rr_shm->mode == ORBI_MODE_RECORD) {
      if (sb->rec_has_cur && sb->rec_cur_tid == my_tid) {
        sb->rec_cur_count++;
      } else {
        FlushBucketSchedHeld(b);
        sb->rec_has_cur = 1;
        sb->rec_cur_tid = my_tid;
        sb->rec_cur_count = 1;
      }
    } else if (g_rr_shm->mode == ORBI_MODE_REPLAY) {
      uint32_t idx = atomic_load_explicit(&sb->idx, memory_order_relaxed);
      if (idx < sb->tl_len && sb->tl[idx].tid == my_tid) {
        if (--sb->tl[idx].count == 0) {
          atomic_store_explicit(&sb->idx, idx + 1U, memory_order_relaxed);
        }
      }
    }
  }
  SpinUnlock(&sb->spin);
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
      atomic_load_explicit(&g_local_next_tid, memory_order_relaxed) < 2U ||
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
    /* Periodically yield before reading external shared location while store buffer is non-empty
       to widen legal TSO Store->Load reordering window without breaking FIFO or locks! */
    static _Thread_local uint32_t sb_yield_cnt = 0;
    if (((++sb_yield_cnt) & 15U) == 0U) {
      sched_yield();
    }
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
