#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "orbi_sandbox.h"
#include "machine.h"

#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <unistd.h>

#ifdef __APPLE__
extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
#endif

uint64_t g_orbi_mem_limit_bytes = 0;
long g_orbi_mem_limit_pages = 0;
atomic_long g_orbi_rss_hwm_pages = 0;
bool g_orbi_chaos = false;
bool g_orbi_gpu_enabled = false;
int g_orbi_pod_shm_fd = -1;
void *g_orbi_pod_shm_ptr = NULL;
atomic_int g_orbi_fv_quiesce = 0;

#include <libgen.h>
#include <pthread.h>
#include <sched.h>

#define ORBI_MAX_LAZY_VMAS 2048
struct OrbiLazyVma {
  int64_t start;
  int64_t end;
  uint64_t key;
};
static pthread_mutex_t g_lazy_vma_mu = PTHREAD_MUTEX_INITIALIZER;
static struct OrbiLazyVma g_lazy_vmas[ORBI_MAX_LAZY_VMAS];
static int g_lazy_vma_cnt = 0;
static int64_t g_sparse_cursor = 0x520000000000LL;

int64_t OrbiAllocSparseAddr(int64_t size) {
  pthread_mutex_lock(&g_lazy_vma_mu);
  int64_t aligned = (size + 0xffffLL) & ~0xffffLL;
  int64_t va = (g_sparse_cursor + 0xffffLL) & ~0xffffLL;
  g_sparse_cursor = (va + aligned + 0x10000LL + 0xffffLL) & ~0xffffLL;
  pthread_mutex_unlock(&g_lazy_vma_mu);
  return va;
}

void OrbiRecordLazyVma(int64_t start, int64_t size, uint64_t pte_key) {
  int64_t s = start & ~4095LL;
  int64_t e = (start + size + 4095LL) & ~4095LL;
  if (e <= s) return;
  pthread_mutex_lock(&g_lazy_vma_mu);
  for (int i = 0; i < g_lazy_vma_cnt; ++i) {
    int64_t vs = g_lazy_vmas[i].start;
    int64_t ve = g_lazy_vmas[i].end;
    if (ve <= s || vs >= e) continue;
    if (vs >= s && ve <= e) {
      memmove(&g_lazy_vmas[i], &g_lazy_vmas[i + 1],
              (size_t)(g_lazy_vma_cnt - i - 1) * sizeof(struct OrbiLazyVma));
      --g_lazy_vma_cnt;
      --i;
    } else if (vs < s && ve > e) {
      uint64_t ok = g_lazy_vmas[i].key;
      g_lazy_vmas[i].end = s;
      if (g_lazy_vma_cnt < ORBI_MAX_LAZY_VMAS) {
        memmove(&g_lazy_vmas[i + 2], &g_lazy_vmas[i + 1],
                (size_t)(g_lazy_vma_cnt - i - 1) * sizeof(struct OrbiLazyVma));
        g_lazy_vmas[i + 1] = (struct OrbiLazyVma){e, ve, ok};
        ++g_lazy_vma_cnt;
        ++i;
      }
    } else if (vs < s) {
      g_lazy_vmas[i].end = s;
    } else {
      g_lazy_vmas[i].start = e;
    }
  }
  if (pte_key != UINT64_MAX) {
    for (int i = 0; i < g_lazy_vma_cnt; ++i) {
      if (g_lazy_vmas[i].key != pte_key) continue;
      if (g_lazy_vmas[i].end == s) { g_lazy_vmas[i].end = e; pthread_mutex_unlock(&g_lazy_vma_mu); return; }
      if (g_lazy_vmas[i].start == e) { g_lazy_vmas[i].start = s; pthread_mutex_unlock(&g_lazy_vma_mu); return; }
    }
    if (g_lazy_vma_cnt >= ORBI_MAX_LAZY_VMAS) {
      memmove(&g_lazy_vmas[0], &g_lazy_vmas[1],
              (ORBI_MAX_LAZY_VMAS - 1) * sizeof(struct OrbiLazyVma));
      g_lazy_vma_cnt = ORBI_MAX_LAZY_VMAS - 1;
    }
    g_lazy_vmas[g_lazy_vma_cnt++] = (struct OrbiLazyVma){s, e, pte_key};
  }
  pthread_mutex_unlock(&g_lazy_vma_mu);
}

bool OrbiLookupLazyVma(uint64_t page, uint64_t *out_key) {
  int64_t vp = (int64_t)page;
  bool found = false;
  pthread_mutex_lock(&g_lazy_vma_mu);
  for (int i = g_lazy_vma_cnt - 1; i >= 0; --i) {
    if (vp >= g_lazy_vmas[i].start && vp < g_lazy_vmas[i].end) {
      if (g_lazy_vmas[i].key != UINT64_MAX) {
        *out_key = g_lazy_vmas[i].key;
        found = true;
      }
      break;
    }
  }
  pthread_mutex_unlock(&g_lazy_vma_mu);
  return found;
}

bool OrbiHasLazyVmaOverlap(int64_t start, int64_t size) {
  int64_t s = start & ~4095LL;
  int64_t e = (start + size + 4095LL) & ~4095LL;
  bool hit = false;
  pthread_mutex_lock(&g_lazy_vma_mu);
  for (int i = 0; i < g_lazy_vma_cnt; ++i) {
    if (s < g_lazy_vmas[i].end && e > g_lazy_vmas[i].start) {
      hit = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_lazy_vma_mu);
  return hit;
}

void OrbiClearLazyVmasOnExec(void) {
  pthread_mutex_lock(&g_lazy_vma_mu);
  if (HasLinearMapping()) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps < 4096) ps = 4096;
    for (int i = 0; i < g_lazy_vma_cnt; ++i) {
      int64_t a = (g_lazy_vmas[i].start + ps - 1) & ~(ps - 1);
      int64_t b = g_lazy_vmas[i].end & ~(ps - 1);
      if (a < b) (void)munmap(ToHost(a), (size_t)(b - a));
    }
  }
  g_lazy_vma_cnt = 0;
  g_sparse_cursor = 0x520000000000LL;
  pthread_mutex_unlock(&g_lazy_vma_mu);
}

void OrbiOnSocketChaosReplayActive(bool enable) {
  g_orbi_chaos = enable;
}

void OrbiChaosPoint(void) {
  if (g_orbi_weak_memory) OrbiWeakFlushIfPending();
  if (!g_orbi_chaos && !OrbiRrShouldReplayChaos()) return;
  /* Probabilistic Concurrency Testing (PCT) scheduler perturbation:
     fast xorshift PRNG injects rare 60-200 us thread delays at C++ atomic/futex points
     while sibling threads run unthrottled, opening narrow UAF/reload race windows. */
  static _Thread_local uint32_t rng = 0;
  if (!rng) {
    if (g_orbi_rr_enabled) {
      rng = (OrbiRrGetTidSeq() + 1U) * 0x9e3779b9U;
    } else {
      rng = (uint32_t)(uintptr_t)&rng ^ 0x9e3779b9U;
    }
    if (!rng) rng = 0x9e3779b9U;
  }
  rng ^= rng << 13;
  rng ^= rng >> 17;
  rng ^= rng << 5;
  bool delayed = false;
  if ((rng & 0x7ffU) == 0) {
    delayed = true;
    /* Multi-ms stall (~4ms) spans full SSL_CTX / allocator reload windows */
    usleep(3500 + (rng & 0xfffU));
  } else if ((rng & 0x3ffU) == 1) {
    delayed = true;
    usleep(50 + (rng & 0x7fU));
  } else if ((rng & 0x3fU) == 2) {
    delayed = true;
    sched_yield();
  }
  OrbiChaosNoteSite(g_machine ? g_machine->ip : 0ULL, delayed);
}

static void AppendResolvedFileRule(char *dst, size_t cap, size_t *pos, const char *p, bool rw) {
  if (!p || !p[0]) return;
  char rp[PATH_MAX];
  if (!realpath(p, rp)) {
    char dcopy[PATH_MAX], bcopy[PATH_MAX], rdir[PATH_MAX];
    snprintf(dcopy, sizeof(dcopy), "%s", p);
    snprintf(bcopy, sizeof(bcopy), "%s", p);
    if (realpath(dirname(dcopy), rdir)) {
      snprintf(rp, sizeof(rp), "%s/%s", rdir, basename(bcopy));
    } else {
      snprintf(rp, sizeof(rp), "%s", p);
    }
  }
  *pos += (size_t)snprintf(dst + *pos, cap - *pos,
                           rw ? "(allow file-read* file-write* (literal \"%s\"))\n"
                              : "(allow file-read* (literal \"%s\"))\n",
                           rp);
}

void OrbiInitLimitsFromEnv(void) {
  struct rlimit nofile_rl;
  if (getrlimit(RLIMIT_NOFILE, &nofile_rl) == 0) {
    int maxfiles = 61440;
    size_t mlen = sizeof(maxfiles);
    (void)sysctlbyname("kern.maxfilesperproc", &maxfiles, &mlen, NULL, 0);
    rlim_t target = (maxfiles > 0 && (rlim_t)maxfiles < nofile_rl.rlim_max)
                        ? (rlim_t)maxfiles
                        : (nofile_rl.rlim_max < 61440 ? nofile_rl.rlim_max : 61440);
    if (nofile_rl.rlim_cur < target) {
      nofile_rl.rlim_cur = target;
      (void)setrlimit(RLIMIT_NOFILE, &nofile_rl);
    }
  }
  OrbiRrInit();
  const char *chaos_str = getenv("ORBI_CHAOS");
  if (chaos_str && strcmp(chaos_str, "1") == 0) {
    if (!OrbiRrIsReplay()) {
      g_orbi_chaos = true;
      OrbiRrNoteChaosEnabled();
    }
    unsetenv("ORBI_CHAOS");
  }
  const char *gpu_str = getenv("ORBI_GPU");
  if (gpu_str && strcmp(gpu_str, "1") == 0) {
    g_orbi_gpu_enabled = true;
  }
  const char *pod_str = getenv("ORBI_POD_SHM");
  if (pod_str && pod_str[0] && g_orbi_pod_shm_fd < 0) {
    int pfd = open(pod_str, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (pfd >= 0) {
      (void)fchmod(pfd, 0600);
      const size_t pod_bytes = 16ULL * 1024ULL * 1024ULL;
      (void)ftruncate(pfd, (off_t)pod_bytes);
      void *pm = mmap(ToHost(0x2d0000000LL), pod_bytes, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_FIXED, pfd, 0);
      if (pm == MAP_FAILED) {
        pm = mmap(NULL, pod_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, pfd, 0);
      }
      if (pm != MAP_FAILED) {
        g_orbi_pod_shm_ptr = pm;
      }
      g_orbi_pod_shm_fd = pfd;
    }
  }
  const char *mem_mb_str = getenv("ORBI_MEM_MB");
  if (mem_mb_str && mem_mb_str[0]) {
    double mb = strtod(mem_mb_str, NULL);
    if (mb > 0.0) {
      g_orbi_mem_limit_bytes = (uint64_t)(mb * 1024.0 * 1024.0);
      g_orbi_mem_limit_pages = (long)(g_orbi_mem_limit_bytes / 4096ULL);
      if (g_orbi_mem_limit_pages < 1) g_orbi_mem_limit_pages = 1;
    }
  }
}

void OrbiEnterSandboxIfConfigured(const char *rootfs_prefix) {
  OrbiInitLimitsFromEnv();
#ifdef __APPLE__
  const char *enable = getenv("ORBI_SANDBOX");
  if (!enable || strcmp(enable, "0") == 0) {
    unsetenv("ORBI_MEM_MB");
    return;
  }
  if (!rootfs_prefix || !rootfs_prefix[0]) {
    fprintf(stderr, "[orbi] error: ORBI_SANDBOX=1 requires a container rootfs (-C / BLINK_PREFIX)\n");
    _exit(98);
  }

  char real_root[PATH_MAX];
  if (!realpath(rootfs_prefix, real_root)) {
    fprintf(stderr, "[orbi] error: failed to resolve container rootfs '%s'\n", rootfs_prefix);
    _exit(98);
  }

  const char *allow_net = getenv("ORBI_ALLOW_NET");
  const char *allow_port = getenv("ORBI_PORT");
  const char *mem_mb_str = getenv("ORBI_MEM_MB");

  if (mem_mb_str && atoi(mem_mb_str) > 0) {
    struct rlimit rl;
    rlim_t bytes = (rlim_t)atol(mem_mb_str) * 1024ULL * 1024ULL;
    rl.rlim_cur = bytes;
    rl.rlim_max = bytes;
    setrlimit(RLIMIT_DATA, &rl);
  }

  char net_rules[1024];
  if (allow_net && strcmp(allow_net, "1") == 0) {
    snprintf(net_rules, sizeof(net_rules),
             "(allow network-bind)\n"
             "(allow network-inbound)\n"
             "(allow network-outbound)\n");
  } else if (allow_port && atoi(allow_port) > 0) {
    int port = atoi(allow_port);
    snprintf(net_rules, sizeof(net_rules),
             "(allow network-bind (local ip \"*:%d\"))\n"
             "(allow network-inbound (local ip \"*:%d\"))\n"
             "(allow network-bind (local ip \"localhost:*\"))\n"
             "(allow network-inbound (local ip \"localhost:*\"))\n"
             "(allow network-outbound (remote ip \"localhost:*\"))\n"
             "(allow network-outbound (remote unix-socket))\n",
             port, port);
  } else {
    // Loopback-only inside container; zero external network access
    snprintf(net_rules, sizeof(net_rules),
             "(allow network-bind (local ip \"localhost:*\"))\n"
             "(allow network-inbound (local ip \"localhost:*\"))\n"
             "(allow network-outbound (remote ip \"localhost:*\"))\n");
  }

  char vol_rules[4096] = "";
  const char *vols_env = getenv("ORBI_VOLUMES");
  if (vols_env && vols_env[0]) {
    size_t vpos = 0;
    char *vcopy = strdup(vols_env);
    char *save_l = NULL;
    for (char *line = strtok_r(vcopy, "\n", &save_l); line;
         line = strtok_r(NULL, "\n", &save_l)) {
      char *s1 = strchr(line, '|');
      char *s2 = s1 ? strchr(s1 + 1, '|') : NULL;
      if (!s1 || !s2) continue;
      *s1 = '\0';
      *s2 = '\0';
      const char *hpath = line;
      const char *vmode = s2 + 1;
      char real_vol[PATH_MAX];
      if (!realpath(hpath, real_vol)) continue;
      if (strcmp(vmode, "rw") == 0) {
        vpos += (size_t)snprintf(vol_rules + vpos, sizeof(vol_rules) - vpos,
                                 "(allow file-read* file-write* (subpath \"%s\"))\n",
                                 real_vol);
      } else {
        vpos += (size_t)snprintf(vol_rules + vpos, sizeof(vol_rules) - vpos,
                                 "(allow file-read* (subpath \"%s\"))\n",
                                 real_vol);
      }
      if (vpos + 256 >= sizeof(vol_rules)) break;
    }
    free(vcopy);
  }
  size_t rr_pos = strlen(vol_rules);
  AppendResolvedFileRule(vol_rules, sizeof(vol_rules), &rr_pos, getenv("ORBI_WARP_SHM"), true);
  AppendResolvedFileRule(vol_rules, sizeof(vol_rules), &rr_pos, getenv("ORBI_PROC_SHM"), true);
  AppendResolvedFileRule(vol_rules, sizeof(vol_rules), &rr_pos, getenv("ORBI_POD_SHM"), true);
  AppendResolvedFileRule(vol_rules, sizeof(vol_rules), &rr_pos, getenv("ORBI_RECORD"), true);
  AppendResolvedFileRule(vol_rules, sizeof(vol_rules), &rr_pos, getenv("ORBI_REPLAY"), false);

  char gpu_rules[1024] = "";
  if (g_orbi_gpu_enabled) {
    extern int OrbiMetalInit(void);
    (void)OrbiMetalInit();
    snprintf(gpu_rules, sizeof(gpu_rules),
             "(allow iokit-open)\n"
             "(allow iokit-get-properties)\n"
             "(allow mach-lookup)\n"
             "(allow file-read* file-map-executable\n"
             "  (subpath \"/usr/lib\")\n"
             "  (subpath \"/System/Library\")\n"
             "  (subpath \"/System/Cryptexes\")\n"
             "  (subpath \"/System/Volumes/Preboot\"))\n");
  }

  char root_fs_rule[PATH_MAX * 2 + 256];
  const char *upper_env = getenv("ORBI_UPPER_DIR");
  char real_upper[PATH_MAX] = "";
  if (upper_env && upper_env[0] && realpath(upper_env, real_upper)) {
    snprintf(root_fs_rule, sizeof(root_fs_rule),
             "(allow file-read* (subpath \"%s\"))\n"
             "(allow file-read* file-write* (subpath \"%s\"))\n",
             real_root, real_upper);
  } else {
    snprintf(root_fs_rule, sizeof(root_fs_rule),
             "(allow file-read* file-write* (subpath \"%s\"))\n",
             real_root);
  }

  char profile[12288];
  snprintf(profile, sizeof(profile),
      "(version 1)\n"
      "(deny default)\n"
      "(allow dynamic-code-generation)\n"
      "(allow process-fork)\n"
      "(allow process-info*)\n"
      "(allow sysctl-read)\n"
      "(allow signal (target self))\n"
      "(allow signal (target children))\n"
      "%s"
      "(allow file-read-metadata (literal \"/\") (literal \"/private\") (literal \"/dev\"))\n"
      "%s"
      "%s"
      "(allow file-read* file-write*\n"
      "  (literal \"/dev/null\")\n"
      "  (literal \"/dev/zero\")\n"
      "  (literal \"/dev/random\")\n"
      "  (literal \"/dev/urandom\")\n"
      "  (literal \"/dev/tty\"))\n"
      "%s",
      gpu_rules, root_fs_rule, vol_rules, net_rules);

  // Scrub ORBI_* control vars before handing off to guest environment
  unsetenv("ORBI_SANDBOX");
  unsetenv("ORBI_UPPER_DIR");
  unsetenv("ORBI_ALLOW_NET");
  unsetenv("ORBI_PORT");
  unsetenv("ORBI_MEM_MB");
  unsetenv("ORBI_VOLUMES");
  unsetenv("ORBI_WORKDIR");
  unsetenv("ORBI_GPU");
  unsetenv("ORBI_POD_SHM");
  unsetenv("ORBI_TIME_WARP");
  unsetenv("ORBI_RECORD");
  unsetenv("ORBI_REPLAY");
  unsetenv("ORBI_WEAK_MEMORY");
  unsetenv("ORBI_PROC_SHM");

  char *err = NULL;
  if (sandbox_init(profile, 0, &err) != 0) {
    fprintf(stderr, "[orbi] XNU Sandbox.kext initialization failed: %s\n",
            err ? err : "unknown");
    if (err) sandbox_free_error(err);
    _exit(99);
  }
#else
  (void)rootfs_prefix;
#endif
}
