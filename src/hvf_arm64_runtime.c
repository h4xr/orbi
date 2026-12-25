/*
 * Orbi HVF Process-Ring Runtime for Linux ARM64 (orbi-linux-arm64)
 * State-of-the-Art Non-VM Container Engine on Apple Silicon:
 *  - CPU: 100% Native Apple M-series EL0 execution via Hypervisor.framework (1 pthread = 1 hv_vcpu_t)
 *  - MMU: Hardware 4 KB Stage-1 Page Tables (TCR_EL1.TG0=4KB) over 16 KB Stage-2 Unified Memory
 *  - Sync: Direct XNU Kernel __ulock_wait / __ulock_wake futexes on shared physical frames
 *  - I/O: Direct Host APFS Unified Page Cache + XNU kqueue() epoll (Zero VirtioFS / Zero VirtIO-Net)
 *  - Security: Hardware Stage-2 IPA ring + macOS Seatbelt (sandbox_init default-deny) + --mem OOM
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <Hypervisor/Hypervisor.h>
#include <libkern/OSCacheControl.h>
#include <limits.h>
#include <mach/vm_inherit.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <libgen.h>
#include "orbi_metal_bridge.h"
#include "orbi_rr.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* XNU private ulock kernel syscalls for zero-allocation hardware futexes */
#define UL_COMPARE_AND_WAIT 1
#define ULF_WAKE_ALL        0x00000100
#define ULF_NO_ERRNO        0x01000000
extern int __ulock_wait(uint32_t operation, void *addr, uint64_t value, uint32_t timeout_us);
extern int __ulock_wake(uint32_t operation, void *addr, uint64_t wake_value);

extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
extern int clonefile(const char *src, const char *dst, int flags);

/* ==================== Guest Physical & Virtual Layout ==================== */
#define IPA_BASE          0x0000000100000000ULL /* 4 GB Stage-2 IPA start     */
#define DEFAULT_RAM_MB    2048ULL               /* 2 GiB default lazy arena   */
#define SLAB_STEP_BYTES   (16ULL * 1024ULL * 1024ULL)
#define PT_POOL_OFFSET    0x00010000ULL         /* 64 KB .. 8 MB: 4KB PT pool */
#define DATA_POOL_OFFSET  0x00800000ULL         /* 8 MB+: 4KB Guest RAM frames */

#define VBAR_VA           0xffffffffffff0000ULL /* EL1-only vectors in TTBR1_EL1 */
#define PIE_LOAD_BASE     0x0000aaaaab000000ULL /* Linux arm64 48-bit PIE base   */
#define INTERP_LOAD_BASE  0x0000fffff7f00000ULL /* Linux arm64 48-bit ld.so base */
#define VDSO_TRAMP_VA     0x0000fffff7ff0000ULL /* EL0 rt_sigreturn trampoline   */
#define MMAP_AUTO_BASE    0x0000400000000000ULL /* Linux arm64 48-bit mmap arena */
#define GUEST_STACK_TOP   0x0000ffffff000000ULL /* Linux arm64 48-bit stack top  */
#define TASK_SIZE_48      0x0001000000000000ULL /* 48-bit user VA ceiling        */
#define GUEST_STACK_SIZE  (8ULL * 1024ULL * 1024ULL)
#define GUEST_STACK_INIT  (256ULL * 1024ULL)

/* ==================== Globals ==================== */
static uint8_t *g_ram = NULL;
static size_t g_ram_size = 0;
static size_t g_stage2_mapped = 0;
static char g_self_bin[PATH_MAX];
static uint64_t g_l0_ipa = 0;
static uint64_t g_k_l0_ipa = 0;

struct VolMount {
  char host[PATH_MAX];
  char guest[PATH_MAX];
  bool ro;
};
static struct VolMount g_vols[16];
static int g_nvols = 0;
static pthread_mutex_t g_mmu_mu = PTHREAD_MUTEX_INITIALIZER;

static uint64_t g_pt_cursor = PT_POOL_OFFSET;
static uint64_t g_frame_cursor = DATA_POOL_OFFSET;
static atomic_long g_rss_pages = 0;
static atomic_long g_hwm_pages = 0;
static long g_mem_limit_pages = 0;

struct FreeFrame {
  uint64_t ipa;
  struct FreeFrame *next;
};
static struct FreeFrame *g_free_frames = NULL;

static uint64_t g_brk_base = 0x0000aaaad0000000ULL;
static uint64_t g_brk_cur = 0x0000aaaad0000000ULL;
static uint64_t g_mmap_cur = MMAP_AUTO_BASE;

static char g_rootfs[PATH_MAX];
static char g_upper_dir[PATH_MAX];
static char g_cwd[PATH_MAX] = "/";
static char g_exe_guest_path[PATH_MAX] = "/bin/exe";
static char g_cmdline_buf[16384];
static size_t g_cmdline_len = 0;
static char g_environ_buf[65536];
static size_t g_environ_len = 0;
static atomic_int g_next_tid = 200000;
static bool g_is_forked_child = false;
static bool g_gpu_enabled = false;
static bool g_weak_memory = false;
static bool g_hvf_chaos = false;
static bool g_hvf_strace = false;

static void HvfChaosPoint(uint64_t pc) {
  if (!g_hvf_chaos && !OrbiRrShouldReplayChaos()) return;
  static _Thread_local uint32_t rng = 0;
  if (!rng) rng = (uint32_t)(uintptr_t)&rng ^ 0x9e3779b9U;
  if (!rng) rng = 0x9e3779b9U;
  rng ^= rng << 13;
  rng ^= rng >> 17;
  rng ^= rng << 5;
  bool delayed = false;
  if ((rng & 0x1ffU) == 0) {
    delayed = true;
    usleep(1200 + (rng & 0x7ffU));
  } else if ((rng & 0x3fU) == 1) {
    delayed = true;
    usleep(40 + (rng & 0x3fU));
  } else if ((rng & 0x7U) == 2) {
    delayed = true;
    sched_yield();
  }
  OrbiChaosNoteSite(pc, delayed);
}
static atomic_int g_hw_tso = 0;
static int g_broker_sock = -1;
static pthread_mutex_t g_broker_mu = PTHREAD_MUTEX_INITIALIZER;

/* Cross-OS Polyglot Pod Shared Unified Memory */
#define POD_SHM_IPA       (IPA_BASE + 0x40000000ULL)
#define POD_SHM_BYTES     65536ULL
static uint8_t *g_pod_shm = NULL;

/* Sparse Demand-Paged VMAs (supports Go 64MB PROT_NONE arenas, 16-20 TiB ASan shadows,
 * and O(1) demand-paged MAP_PRIVATE shared libraries like 115MB libLLVM.so!) */
#define MAX_LAZY_VMAS  2048
#define MAX_LAZY_FILES 64
struct HvfLazyFile {
  char host_path[512];
  size_t file_size;
};
static struct HvfLazyFile g_lazy_files[MAX_LAZY_FILES];
static const uint8_t *g_lazy_file_maps[MAX_LAZY_FILES];
static int g_lazy_file_cnt = 0;

struct HvfLazyVma {
  uint64_t start;
  uint64_t end;
  int prot;           /* PROT_* (0 = PROT_NONE reservation) */
  int file_idx;       /* -1 = anonymous zero-fill; >= 0 = g_lazy_files index */
  uint64_t file_off;  /* byte offset inside file at `start` */
  uint64_t valid_end; /* guest VA end of file-backed bytes (>= valid_end zero-filled) */
};
static struct HvfLazyVma g_hvf_lazy_vmas[MAX_LAZY_VMAS];
static int g_hvf_lazy_cnt = 0;
static uint64_t g_hvf_sparse_cur = 0x0000200000000000ULL; /* 32 TiB+ 48-bit sparse arena */

static int HvfRegisterLazyFileLocked(const char *host_path, size_t file_size) {
  if (!host_path || !host_path[0] || file_size == 0) return -1;
  for (int i = 0; i < g_lazy_file_cnt; ++i) {
    if (g_lazy_files[i].file_size == file_size &&
        strcmp(g_lazy_files[i].host_path, host_path) == 0) {
      return i;
    }
  }
  if (g_lazy_file_cnt >= MAX_LAZY_FILES) return -1;
  int idx = g_lazy_file_cnt++;
  snprintf(g_lazy_files[idx].host_path, sizeof(g_lazy_files[idx].host_path), "%s", host_path);
  g_lazy_files[idx].file_size = file_size;
  g_lazy_file_maps[idx] = NULL;
  return idx;
}

static const uint8_t *HvfGetLazyFileMapLocked(int idx) {
  if (idx < 0 || idx >= g_lazy_file_cnt) return NULL;
  if (g_lazy_file_maps[idx]) return g_lazy_file_maps[idx];
  int fd = open(g_lazy_files[idx].host_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  void *m = mmap(NULL, g_lazy_files[idx].file_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (m == MAP_FAILED) return NULL;
  g_lazy_file_maps[idx] = (const uint8_t *)m;
  return g_lazy_file_maps[idx];
}

static void HvfResetLazyFilesLocked(void) {
  for (int i = 0; i < g_lazy_file_cnt; ++i) {
    if (g_lazy_file_maps[i]) {
      munmap((void *)g_lazy_file_maps[i], g_lazy_files[i].file_size);
      g_lazy_file_maps[i] = NULL;
    }
  }
  g_lazy_file_cnt = 0;
}

struct HvfNamedVma {
  uint64_t start;
  uint64_t end;
  char path[256];
};
static struct HvfNamedVma g_named_vmas[256];
static int g_named_vma_cnt = 0;

static void HvfRecordNamedVmaLocked(uint64_t start, size_t len, const char *gpath) {
  if (!gpath || !gpath[0] || len == 0) return;
  uint64_t s = start & ~0xfffULL;
  uint64_t e = (start + len + 0xfffULL) & ~0xfffULL;
  for (int i = g_named_vma_cnt - 1; i >= 0; --i) {
    if (g_named_vmas[i].end == s && strcmp(g_named_vmas[i].path, gpath) == 0) {
      g_named_vmas[i].end = e;
      return;
    }
  }
  if (g_named_vma_cnt >= 256) {
    memmove(&g_named_vmas[0], &g_named_vmas[1], 255 * sizeof(struct HvfNamedVma));
    g_named_vma_cnt = 255;
  }
  g_named_vmas[g_named_vma_cnt].start = s;
  g_named_vmas[g_named_vma_cnt].end = e;
  snprintf(g_named_vmas[g_named_vma_cnt].path, sizeof(g_named_vmas[0].path), "%s", gpath);
  ++g_named_vma_cnt;
}

static const char *HvfLookupNamedVmaLocked(uint64_t start, uint64_t end) {
  for (int i = g_named_vma_cnt - 1; i >= 0; --i) {
    if (start < g_named_vmas[i].end && end > g_named_vmas[i].start) {
      return g_named_vmas[i].path;
    }
  }
  if (start >= g_brk_base && end <= g_brk_cur && g_brk_cur > g_brk_base) return "[heap]";
  if (end == GUEST_STACK_TOP && start >= GUEST_STACK_TOP - GUEST_STACK_SIZE) return "[stack]";
  return NULL;
}

/* Carve [s, e) out of existing LazyVMAs (prot < 0 removes; prot >= 0 inserts/coalesces). */
static void HvfRecordLazyVmaExLocked(uint64_t start, size_t len, int prot,
                                     int file_idx, uint64_t file_off, uint64_t valid_end) {
  uint64_t s = start & ~0xfffULL;
  uint64_t e = (start + len + 0xfffULL) & ~0xfffULL;
  if (e <= s) return;

  for (int i = 0; i < g_hvf_lazy_cnt; ++i) {
    uint64_t vs = g_hvf_lazy_vmas[i].start;
    uint64_t ve = g_hvf_lazy_vmas[i].end;
    if (ve <= s || vs >= e) continue;
    if (vs >= s && ve <= e) {
      memmove(&g_hvf_lazy_vmas[i], &g_hvf_lazy_vmas[i + 1],
              (size_t)(g_hvf_lazy_cnt - i - 1) * sizeof(struct HvfLazyVma));
      --g_hvf_lazy_cnt;
      --i;
    } else if (vs < s && ve > e) {
      struct HvfLazyVma orig = g_hvf_lazy_vmas[i];
      g_hvf_lazy_vmas[i].end = s;
      if (g_hvf_lazy_vmas[i].valid_end > s) g_hvf_lazy_vmas[i].valid_end = s;
      if (g_hvf_lazy_cnt < MAX_LAZY_VMAS) {
        memmove(&g_hvf_lazy_vmas[i + 2], &g_hvf_lazy_vmas[i + 1],
                (size_t)(g_hvf_lazy_cnt - i - 1) * sizeof(struct HvfLazyVma));
        g_hvf_lazy_vmas[i + 1] = (struct HvfLazyVma){
            e, ve, orig.prot, orig.file_idx,
            orig.file_idx >= 0 ? orig.file_off + (e - vs) : 0,
            orig.valid_end};
        ++g_hvf_lazy_cnt;
        ++i;
      }
    } else if (vs < s) {
      g_hvf_lazy_vmas[i].end = s;
      if (g_hvf_lazy_vmas[i].valid_end > s) g_hvf_lazy_vmas[i].valid_end = s;
    } else {
      if (g_hvf_lazy_vmas[i].file_idx >= 0) {
        g_hvf_lazy_vmas[i].file_off += (e - vs);
      }
      g_hvf_lazy_vmas[i].start = e;
    }
  }

  if (prot < 0) return;

  /* Coalesce adjacent anonymous LazyVMAs with identical protection */
  if (file_idx < 0) {
    for (int i = 0; i < g_hvf_lazy_cnt; ++i) {
      if (g_hvf_lazy_vmas[i].prot != prot || g_hvf_lazy_vmas[i].file_idx >= 0) continue;
      if (g_hvf_lazy_vmas[i].end == s) {
        g_hvf_lazy_vmas[i].end = e;
        return;
      }
      if (g_hvf_lazy_vmas[i].start == e) {
        g_hvf_lazy_vmas[i].start = s;
        return;
      }
    }
  }

  if (g_hvf_lazy_cnt >= MAX_LAZY_VMAS) {
    memmove(&g_hvf_lazy_vmas[0], &g_hvf_lazy_vmas[1],
            (MAX_LAZY_VMAS - 1) * sizeof(struct HvfLazyVma));
    g_hvf_lazy_cnt = MAX_LAZY_VMAS - 1;
  }
  g_hvf_lazy_vmas[g_hvf_lazy_cnt++] =
      (struct HvfLazyVma){s, e, prot, file_idx, file_off, valid_end};
}

static void HvfRecordLazyVmaLocked(uint64_t start, size_t len, int prot) {
  HvfRecordLazyVmaExLocked(start, len, prot, -1, 0, 0);
}

/* Update permissions across [start, start+len) while preserving file backing on split slices! */
static void HvfChprotLazyVmaLocked(uint64_t start, size_t len, int new_prot) {
  uint64_t s = start & ~0xfffULL;
  uint64_t e = (start + len + 0xfffULL) & ~0xfffULL;
  if (e <= s) return;
  bool any_hit = false;
  for (int i = 0; i < g_hvf_lazy_cnt; ++i) {
    uint64_t vs = g_hvf_lazy_vmas[i].start;
    uint64_t ve = g_hvf_lazy_vmas[i].end;
    if (ve <= s || vs >= e || g_hvf_lazy_vmas[i].prot < 0) continue;
    any_hit = true;
    if (vs >= s && ve <= e) {
      g_hvf_lazy_vmas[i].prot = new_prot;
    } else if (vs < s && ve > e) {
      struct HvfLazyVma orig = g_hvf_lazy_vmas[i];
      g_hvf_lazy_vmas[i].end = s;
      if (g_hvf_lazy_vmas[i].valid_end > s) g_hvf_lazy_vmas[i].valid_end = s;
      if (g_hvf_lazy_cnt + 2 <= MAX_LAZY_VMAS) {
        memmove(&g_hvf_lazy_vmas[i + 3], &g_hvf_lazy_vmas[i + 1],
                (size_t)(g_hvf_lazy_cnt - i - 1) * sizeof(struct HvfLazyVma));
        g_hvf_lazy_vmas[i + 1] = (struct HvfLazyVma){
            s, e, new_prot, orig.file_idx,
            orig.file_idx >= 0 ? orig.file_off + (s - vs) : 0,
            orig.valid_end < e ? orig.valid_end : e};
        g_hvf_lazy_vmas[i + 2] = (struct HvfLazyVma){
            e, ve, orig.prot, orig.file_idx,
            orig.file_idx >= 0 ? orig.file_off + (e - vs) : 0,
            orig.valid_end};
        g_hvf_lazy_cnt += 2;
        i += 2;
      }
    } else if (vs < s) {
      struct HvfLazyVma orig = g_hvf_lazy_vmas[i];
      g_hvf_lazy_vmas[i].end = s;
      if (g_hvf_lazy_vmas[i].valid_end > s) g_hvf_lazy_vmas[i].valid_end = s;
      if (g_hvf_lazy_cnt < MAX_LAZY_VMAS) {
        memmove(&g_hvf_lazy_vmas[i + 2], &g_hvf_lazy_vmas[i + 1],
                (size_t)(g_hvf_lazy_cnt - i - 1) * sizeof(struct HvfLazyVma));
        g_hvf_lazy_vmas[i + 1] = (struct HvfLazyVma){
            s, ve, new_prot, orig.file_idx,
            orig.file_idx >= 0 ? orig.file_off + (s - vs) : 0,
            orig.valid_end};
        ++g_hvf_lazy_cnt;
        ++i;
      }
    } else {
      struct HvfLazyVma orig = g_hvf_lazy_vmas[i];
      g_hvf_lazy_vmas[i].start = e;
      if (g_hvf_lazy_vmas[i].file_idx >= 0) g_hvf_lazy_vmas[i].file_off += (e - vs);
      if (g_hvf_lazy_cnt < MAX_LAZY_VMAS) {
        memmove(&g_hvf_lazy_vmas[i + 1], &g_hvf_lazy_vmas[i],
                (size_t)(g_hvf_lazy_cnt - i) * sizeof(struct HvfLazyVma));
        g_hvf_lazy_vmas[i] = (struct HvfLazyVma){
            vs, e, new_prot, orig.file_idx, orig.file_off,
            orig.valid_end < e ? orig.valid_end : e};
        ++g_hvf_lazy_cnt;
        ++i;
      }
    }
  }
  if (!any_hit && (e - s) >= (256ULL << 20)) {
    HvfRecordLazyVmaLocked(s, (size_t)(e - s), new_prot);
  }
}

static bool HvfLookupLazyVmaLocked(uint64_t va_page, int *out_prot) {
  for (int i = g_hvf_lazy_cnt - 1; i >= 0; --i) {
    if (va_page >= g_hvf_lazy_vmas[i].start && va_page < g_hvf_lazy_vmas[i].end) {
      if (g_hvf_lazy_vmas[i].prot < 0) return false;
      *out_prot = g_hvf_lazy_vmas[i].prot;
      return true;
    }
  }
  return false;
}

static const struct HvfLazyVma *HvfFindLazyVmaLocked(uint64_t va_page) {
  for (int i = g_hvf_lazy_cnt - 1; i >= 0; --i) {
    if (va_page >= g_hvf_lazy_vmas[i].start && va_page < g_hvf_lazy_vmas[i].end) {
      return g_hvf_lazy_vmas[i].prot >= 0 ? &g_hvf_lazy_vmas[i] : NULL;
    }
  }
  return NULL;
}

/* Linux inotify -> macOS kqueue(EVFILT_VNODE) Watch Table */
struct InotifyWatch {
  int wd;
  int vnode_fd;
  char name[128];
};
struct InotifyCtx {
  bool active;
  int kq;
  int next_wd;
  struct InotifyWatch watches[64];
};
static struct InotifyCtx g_inotify[64];
static pthread_mutex_t g_ino_mu = PTHREAD_MUTEX_INITIALIZER;

/* SysV Shared Memory & Semaphores */
struct SysvShm {
  bool used;
  int key;
  size_t len;
  uint64_t base_ipa;
};
static struct SysvShm g_sysv_shm[32];
static atomic_int g_sysv_sem[32][16];

#define HVF_MAX_GUEST_FD 65536
#define HVF_NOFILE_SOFT  57344
#define ORBI_METAL_FD    59990
#define ORBI_CTL_FD      59991
#define ORBI_POD_SHM_FD  59992

#define ORBI_IOC_FORKIVERSE             0x4F5201UL
#define ORBI_IOC_FORKIVERSE_EX          0x4F5202UL
#define ORBI_IOC_FORKIVERSE_CALLER_ONLY 0x4F5203UL

struct OrbiForkiverseReq {
  uint32_t num_branches;
  int32_t  winning_branch;
  uint64_t out_branch_id;   /* 0..N-1 in child universes; UINT64_MAX in parent coordinator */
  uint64_t out_elapsed_ns;
};

struct OrbiForkiverseExReq {
  struct OrbiForkiverseReq base;
  int32_t exit_codes[128];  /* Per-branch exit code (or 128+sig, or -1 if unrun) */
};

/* ==================== 4 KB Stage-1 Hardware MMU ==================== */
static void ShutdownHvfProcess(hv_vcpu_t vcpu, bool has_vcpu);

static uint64_t AllocPtTableLocked(void) {
  if (g_pt_cursor + 4096 > DATA_POOL_OFFSET) {
    fprintf(stderr, "[orbi-hvf] out of Stage-1 page table space\n");
    ShutdownHvfProcess(0, false);
    _exit(1);
  }
  uint64_t off = g_pt_cursor;
  g_pt_cursor += 4096;
  memset(g_ram + off, 0, 4096);
  return IPA_BASE + off;
}

static uint64_t AllocDataFrameLocked(void) {
  long cur = atomic_fetch_add_explicit(&g_rss_pages, 1, memory_order_relaxed) + 1;
  long hwm = atomic_load_explicit(&g_hwm_pages, memory_order_relaxed);
  while (cur > hwm && !atomic_compare_exchange_weak_explicit(
      &g_hwm_pages, &hwm, cur, memory_order_relaxed, memory_order_relaxed)) {}

  if (g_mem_limit_pages > 0 && cur > g_mem_limit_pages) {
    fprintf(stderr, "ORBI_OOM_KILLED=1 [orbi-hvf] cgroup-oom: container exceeded --mem limit\n");
    ShutdownHvfProcess(0, false);
    kill(getpid(), SIGKILL);
    _Exit(137);
  }

  if (g_free_frames) {
    struct FreeFrame *f = g_free_frames;
    g_free_frames = f->next;
    uint64_t ipa = f->ipa;
    free(f);
    memset(g_ram + (ipa - IPA_BASE), 0, 4096);
    return ipa;
  }
  if (g_frame_cursor + 4096 > g_ram_size) {
    fprintf(stderr, "ORBI_OOM_KILLED=1 [orbi-hvf] physical arena exhausted\n");
    kill(getpid(), SIGKILL);
    _Exit(137);
  }
  if (g_frame_cursor + 4096 > g_stage2_mapped) {
    size_t add = SLAB_STEP_BYTES;
    if (g_stage2_mapped + add > g_ram_size) add = g_ram_size - g_stage2_mapped;
    if (hv_vm_map(g_ram + g_stage2_mapped, IPA_BASE + g_stage2_mapped, add,
                  HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
      fprintf(stderr, "[orbi-hvf] hv_vm_map slab grow failed\n");
      _Exit(1);
    }
    g_stage2_mapped += add;
  }
  uint64_t off = g_frame_cursor;
  g_frame_cursor += 4096;
  return IPA_BASE + off; /* MAP_ANON pages are already kernel-zeroed! */
}

static void FreeDataFrameLocked(uint64_t ipa) {
  if (ipa < IPA_BASE + DATA_POOL_OFFSET || ipa >= IPA_BASE + g_ram_size) return;
  atomic_fetch_sub_explicit(&g_rss_pages, 1, memory_order_relaxed);
  struct FreeFrame *f = (struct FreeFrame *)malloc(sizeof(*f));
  if (f) {
    f->ipa = ipa;
    f->next = g_free_frames;
    g_free_frames = f;
  }
}

static uint64_t *GetL3SlotLocked(uint64_t va, bool create) {
  uint64_t root_ipa = g_l0_ipa;
  if ((va >> 48) == 0xffffULL) {
    root_ipa = g_k_l0_ipa;
    if (!root_ipa) return NULL;
  } else {
    va &= 0x0000ffffffffffffULL; /* AArch64 TBI0: ignore top byte [63:56] */
  }
  uint64_t *l0 = (uint64_t *)(g_ram + (root_ipa - IPA_BASE));
  uint64_t i0 = (va >> 39) & 0x1ff;
  uint64_t i1 = (va >> 30) & 0x1ff;
  uint64_t i2 = (va >> 21) & 0x1ff;
  uint64_t i3 = (va >> 12) & 0x1ff;

  if (!(atomic_load_explicit((_Atomic uint64_t *)&l0[i0], memory_order_acquire) & 1)) {
    if (!create) return NULL;
    uint64_t npt = AllocPtTableLocked() | 3ULL;
    atomic_store_explicit((_Atomic uint64_t *)&l0[i0], npt, memory_order_release);
  }
  uint64_t *l1 = (uint64_t *)(g_ram + ((l0[i0] & 0xfffffffff000ULL) - IPA_BASE));
  if (!(atomic_load_explicit((_Atomic uint64_t *)&l1[i1], memory_order_acquire) & 1)) {
    if (!create) return NULL;
    uint64_t npt = AllocPtTableLocked() | 3ULL;
    atomic_store_explicit((_Atomic uint64_t *)&l1[i1], npt, memory_order_release);
  }
  uint64_t *l2 = (uint64_t *)(g_ram + ((l1[i1] & 0xfffffffff000ULL) - IPA_BASE));
  if (!(atomic_load_explicit((_Atomic uint64_t *)&l2[i2], memory_order_acquire) & 1)) {
    if (!create) return NULL;
    uint64_t npt = AllocPtTableLocked() | 3ULL;
    atomic_store_explicit((_Atomic uint64_t *)&l2[i2], npt, memory_order_release);
  }
  uint64_t *l3 = (uint64_t *)(g_ram + ((l2[i2] & 0xfffffffff000ULL) - IPA_BASE));
  return &l3[i3];
}

static uint64_t MakePte(uint64_t pa, bool el0, int prot) {
  uint64_t pte = (pa & 0xfffffffff000ULL) | 3ULL | (3ULL << 8) | (1ULL << 10);
  if (el0) {
    if (prot == 0) {
      /* PROT_NONE: keep frame tracked in upper software bit 55, mark invalid bit 0=0 */
      return (pa & 0xfffffffff000ULL) | (1ULL << 55);
    }
    pte |= (1ULL << 6); /* AP[1]=1 (EL0 access) */
    if (!(prot & PROT_WRITE)) pte |= (1ULL << 7); /* AP[2]=1 (RO) */
    pte |= (1ULL << 53); /* PXN=1 */
    if (!(prot & PROT_EXEC)) pte |= (1ULL << 54); /* UXN=1 */
  } else {
    pte |= (1ULL << 54); /* UXN=1 */
    if (!(prot & PROT_EXEC)) pte |= (1ULL << 53);
  }
  return pte;
}

static void MapGuestRangeLocked(uint64_t va_start, size_t len, int prot) {
  uint64_t va = va_start & ~0xfffULL;
  uint64_t end = (va_start + len + 0xfffULL) & ~0xfffULL;
  /* For >=64 KB allocations (e.g. GPU tensors), allocate physically contiguous Stage-2 frames
     from g_frame_cursor so MTLBuffer(bytesNoCopy:) maps guest VA spans with 0-byte copy! */
  bool want_contig = (end - va) >= 65536ULL;
  struct FreeFrame *saved_free = NULL;
  if (want_contig) {
    saved_free = g_free_frames;
    g_free_frames = NULL;
    g_frame_cursor = (g_frame_cursor + 0x3fffULL) & ~0x3fffULL; /* 16KB host page align for MPSGraph! */
  }
  for (; va < end; va += 4096) {
    uint64_t *slot = GetL3SlotLocked(va, true);
    uint64_t old = *slot;
    uint64_t ipa = 0;
    if (!want_contig && ((old & 1) || (old & (1ULL << 55)))) {
      ipa = old & 0xfffffffff000ULL;
      memset(g_ram + (ipa - IPA_BASE), 0, 4096);
    } else {
      if ((old & 1) || (old & (1ULL << 55))) {
        FreeDataFrameLocked(old & 0xfffffffff000ULL);
      }
      ipa = AllocDataFrameLocked();
    }
    atomic_store_explicit((_Atomic uint64_t *)slot, MakePte(ipa, true, prot), memory_order_release);
  }
  if (want_contig && saved_free) {
    struct FreeFrame **tail = &g_free_frames;
    while (*tail) tail = &(*tail)->next;
    *tail = saved_free;
  }
}

static int GuestContigSlabOffset(uint64_t va, size_t byte_len, size_t *out_off) {
  if (byte_len == 0) { *out_off = 0; return 0; }
  pthread_mutex_lock(&g_mmu_mu);
  uint64_t first_va = va & ~0xfffULL;
  uint64_t *s0 = GetL3SlotLocked(first_va, false);
  if (!s0 || !(*s0 & 1)) {
    pthread_mutex_unlock(&g_mmu_mu);
    return -EFAULT;
  }
  uint64_t base_ipa = *s0 & 0xfffffffff000ULL;
  uint64_t end_va = (va + byte_len + 0xfffULL) & ~0xfffULL;
  for (uint64_t p = first_va + 4096; p < end_va; p += 4096) {
    uint64_t *sp = GetL3SlotLocked(p, false);
    if (!sp || !(*sp & 1) || ((*sp & 0xfffffffff000ULL) != base_ipa + (p - first_va))) {
      pthread_mutex_unlock(&g_mmu_mu);
      return -EINVAL;
    }
  }
  *out_off = (size_t)(base_ipa - IPA_BASE) + (size_t)(va & 0xfffULL);
  pthread_mutex_unlock(&g_mmu_mu);
  return 0;
}

static void UnmapGuestRangeLocked(uint64_t va_start, size_t len) {
  va_start &= 0x0000ffffffffffffULL;
  uint64_t va = va_start & ~0xfffULL;
  uint64_t end = (va_start + len + 0xfffULL) & ~0xfffULL;
  uint64_t *l0 = (uint64_t *)(g_ram + (g_l0_ipa - IPA_BASE));
  while (va < end) {
    uint64_t i0 = (va >> 39) & 0x1ff;
    if (!(l0[i0] & 1)) {
      uint64_t next = ((va >> 39) + 1ULL) << 39;
      if (next <= va) break;
      va = next;
      continue;
    }
    uint64_t *l1 = (uint64_t *)(g_ram + ((l0[i0] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i1 = (va >> 30) & 0x1ff;
    if (!(l1[i1] & 1)) {
      uint64_t next = ((va >> 30) + 1ULL) << 30;
      if (next <= va) break;
      va = next;
      continue;
    }
    uint64_t *l2 = (uint64_t *)(g_ram + ((l1[i1] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i2 = (va >> 21) & 0x1ff;
    if (!(l2[i2] & 1)) {
      uint64_t next = ((va >> 21) + 1ULL) << 21;
      if (next <= va) break;
      va = next;
      continue;
    }
    uint64_t *l3 = (uint64_t *)(g_ram + ((l2[i2] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i3 = (va >> 12) & 0x1ff;
    uint64_t *slot = &l3[i3];
    if ((*slot & 1) || (*slot & (1ULL << 55))) {
      uint64_t ipa = *slot & 0xfffffffff000ULL;
      *slot = 0;
      FreeDataFrameLocked(ipa);
    }
    va += 4096;
  }
}

static void ProtectGuestRangeLocked(uint64_t va_start, size_t len, int prot) {
  va_start &= 0x0000ffffffffffffULL;
  uint64_t va = va_start & ~0xfffULL;
  uint64_t end = (va_start + len + 0xfffULL) & ~0xfffULL;
  uint64_t *l0 = (uint64_t *)(g_ram + (g_l0_ipa - IPA_BASE));
  while (va < end) {
    uint64_t i0 = (va >> 39) & 0x1ff;
    if (!(l0[i0] & 1)) {
      uint64_t next = ((va >> 39) + 1ULL) << 39;
      if (next <= va) break;
      va = next;
      continue;
    }
    uint64_t *l1 = (uint64_t *)(g_ram + ((l0[i0] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i1 = (va >> 30) & 0x1ff;
    if (!(l1[i1] & 1)) {
      uint64_t next = ((va >> 30) + 1ULL) << 30;
      if (next <= va) break;
      va = next;
      continue;
    }
    uint64_t *l2 = (uint64_t *)(g_ram + ((l1[i1] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i2 = (va >> 21) & 0x1ff;
    if (!(l2[i2] & 1)) {
      uint64_t next = ((va >> 21) + 1ULL) << 21;
      if (next <= va) break;
      va = next;
      continue;
    }
    uint64_t *l3 = (uint64_t *)(g_ram + ((l2[i2] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i3 = (va >> 12) & 0x1ff;
    uint64_t *slot = &l3[i3];
    if ((*slot & 1) || (*slot & (1ULL << 55))) {
      uint64_t ipa = *slot & 0xfffffffff000ULL;
      *slot = MakePte(ipa, true, prot);
    }
    va += 4096;
  }
}

/* Returns 0 if [va_start, va_start + len) is completely unmapped; otherwise returns
 * the page-aligned end of the first conflicting mapping/reservation to skip past. */
static uint64_t FirstGuestConflictEndLocked(uint64_t va_start, size_t len) {
  uint64_t s = va_start & ~0xfffULL;
  uint64_t e = (s + len + 0xfffULL) & ~0xfffULL;
  if (s < 0x10000ULL) return 0x10000ULL;
  if (s >= TASK_SIZE_48 || len > TASK_SIZE_48 - s || e <= s) return TASK_SIZE_48;

  /* Reserved stack, vDSO, and brk heap growth window */
  uint64_t stk_lo = GUEST_STACK_TOP - GUEST_STACK_SIZE;
  if (s < GUEST_STACK_TOP && e > stk_lo) return GUEST_STACK_TOP;
  if (s < VDSO_TRAMP_VA + 0x10000ULL && e > VDSO_TRAMP_VA) return VDSO_TRAMP_VA + 0x10000ULL;
  uint64_t brk_hi = g_brk_cur + (64ULL << 20);
  if (s < brk_hi && e > g_brk_base) return brk_hi;

  for (int i = 0; i < g_hvf_lazy_cnt; ++i) {
    if (g_hvf_lazy_vmas[i].prot < 0) continue;
    if (s < g_hvf_lazy_vmas[i].end && e > g_hvf_lazy_vmas[i].start) {
      return g_hvf_lazy_vmas[i].end;
    }
  }

  uint64_t *l0 = (uint64_t *)(g_ram + (g_l0_ipa - IPA_BASE));
  uint64_t va = s;
  while (va < e) {
    uint64_t i0 = (va >> 39) & 0x1ff;
    if (!(l0[i0] & 1)) {
      uint64_t nxt = ((va >> 39) + 1ULL) << 39;
      if (nxt <= va) break;
      va = nxt;
      continue;
    }
    uint64_t *l1 = (uint64_t *)(g_ram + ((l0[i0] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i1 = (va >> 30) & 0x1ff;
    if (!(l1[i1] & 1)) {
      uint64_t nxt = ((va >> 30) + 1ULL) << 30;
      if (nxt <= va) break;
      va = nxt;
      continue;
    }
    uint64_t *l2 = (uint64_t *)(g_ram + ((l1[i1] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i2 = (va >> 21) & 0x1ff;
    if (!(l2[i2] & 1)) {
      uint64_t nxt = ((va >> 21) + 1ULL) << 21;
      if (nxt <= va) break;
      va = nxt;
      continue;
    }
    uint64_t *l3 = (uint64_t *)(g_ram + ((l2[i2] & 0xfffffffff000ULL) - IPA_BASE));
    uint64_t i3 = (va >> 12) & 0x1ff;
    if ((l3[i3] & 1) || (l3[i3] & (1ULL << 55))) {
      return va + 4096ULL;
    }
    va += 4096ULL;
  }
  return 0;
}

static uint64_t FindUnmappedAreaLocked(uint64_t hint_va, size_t alen) {
  if (hint_va >= 0x10000ULL) {
    uint64_t hva = hint_va & ~0xfffULL;
    if (FirstGuestConflictEndLocked(hva, alen) == 0) {
      return hva;
    }
  }
  uint64_t align_mask = (alen >= 65536ULL) ? 0xffffULL : 0xfffULL;
  uint64_t cand = (MMAP_AUTO_BASE + align_mask) & ~align_mask;
  while (cand < PIE_LOAD_BASE && alen <= PIE_LOAD_BASE - cand) {
    uint64_t conflict_end = FirstGuestConflictEndLocked(cand, alen);
    if (conflict_end == 0) return cand;
    cand = (conflict_end + align_mask) & ~align_mask;
  }
  g_hvf_sparse_cur = (g_hvf_sparse_cur + align_mask) & ~align_mask;
  uint64_t res = g_hvf_sparse_cur;
  g_hvf_sparse_cur += alen + 0x10000ULL;
  return res;
}

static bool HvfFaultInLazyClusterLocked(uint64_t va_page, int max_pages) {
  const struct HvfLazyVma *lv = HvfFindLazyVmaLocked(va_page);
  if (!lv || lv->prot <= 0) return false;
  struct HvfLazyVma v = *lv;
  const uint8_t *fmap = (v.file_idx >= 0) ? HvfGetLazyFileMapLocked(v.file_idx) : NULL;
  size_t fsz = (v.file_idx >= 0 && v.file_idx < g_lazy_file_cnt)
                   ? g_lazy_files[v.file_idx].file_size
                   : 0;
  uint64_t c_end = va_page + (uint64_t)max_pages * 4096ULL;
  if (c_end > v.end) c_end = v.end;

  for (uint64_t pva = va_page; pva < c_end; pva += 4096ULL) {
    uint64_t *slot = GetL3SlotLocked(pva, true);
    uint64_t cur_pte = atomic_load_explicit((_Atomic uint64_t *)slot, memory_order_acquire);
    if ((cur_pte & 1) || (cur_pte & (1ULL << 55))) {
      if (pva == va_page) return true;
      break;
    }
    /* CRITICAL: Allocate & populate private frame + broadcast inner-shareable I-cache
     * invalidation BEFORE publishing a valid L3 PTE, so sibling vCPU threads on other
     * M-series cores can NEVER execute zero/partial bytes or stale I-cache lines! */
    uint64_t ipa = AllocDataFrameLocked();
    uint8_t *hp = g_ram + (ipa - IPA_BASE);
    if (fmap && pva < v.valid_end) {
      uint64_t foff = v.file_off + (pva - v.start);
      if (foff < fsz) {
        size_t avail_v = (size_t)(v.valid_end - pva);
        size_t copy_n = avail_v < 4096 ? avail_v : 4096;
        if (copy_n > fsz - foff) copy_n = (size_t)(fsz - foff);
        memcpy(hp, fmap + foff, copy_n);
      }
    }
    if (v.prot & PROT_EXEC) {
      sys_icache_invalidate(hp, 4096);
    }
    atomic_store_explicit((_Atomic uint64_t *)slot, MakePte(ipa, true, v.prot), memory_order_release);
  }
  return true;
}

static uint8_t *GuestVaToHost(uint64_t va) {
  va &= 0x0000ffffffffffffULL;
  pthread_mutex_lock(&g_mmu_mu);
  uint64_t *slot = GetL3SlotLocked(va & ~0xfffULL, false);
  if ((!slot || !(*slot & 1)) && !((slot && (*slot & (1ULL << 55))))) {
    if ((va >= GUEST_STACK_TOP - GUEST_STACK_SIZE && va < GUEST_STACK_TOP)) {
      MapGuestRangeLocked(va & ~0xfffULL, 4096, PROT_READ | PROT_WRITE);
      slot = GetL3SlotLocked(va & ~0xfffULL, false);
    } else if (HvfFaultInLazyClusterLocked(va & ~0xfffULL, 1)) {
      slot = GetL3SlotLocked(va & ~0xfffULL, false);
    }
  }
  uint8_t *res = NULL;
  if (slot && (*slot & 1)) {
    uint64_t ipa = *slot & 0xfffffffff000ULL;
    if (g_pod_shm && ipa >= POD_SHM_IPA && ipa < POD_SHM_IPA + POD_SHM_BYTES) {
      res = g_pod_shm + (ipa - POD_SHM_IPA) + (va & 0xfffULL);
    } else if (ipa >= IPA_BASE && ipa < IPA_BASE + g_ram_size) {
      res = g_ram + (ipa - IPA_BASE) + (va & 0xfffULL);
    }
  }
  pthread_mutex_unlock(&g_mmu_mu);
  return res;
}

static int CopyFromGuest(void *dst, uint64_t va, size_t len) {
  uint8_t *out = (uint8_t *)dst;
  while (len > 0) {
    size_t chunk = 4096 - (va & 0xfffULL);
    if (chunk > len) chunk = len;
    uint8_t *hp = GuestVaToHost(va);
    if (!hp) return -EFAULT;
    memcpy(out, hp, chunk);
    out += chunk;
    va += chunk;
    len -= chunk;
  }
  return 0;
}

static int CopyToGuest(uint64_t va, const void *src, size_t len) {
  const uint8_t *in = (const uint8_t *)src;
  while (len > 0) {
    size_t chunk = 4096 - (va & 0xfffULL);
    if (chunk > len) chunk = len;
    uint8_t *hp = GuestVaToHost(va);
    if (!hp) return -EFAULT;
    memcpy(hp, in, chunk);
    sys_icache_invalidate(hp, chunk);
    in += chunk;
    va += chunk;
    len -= chunk;
  }
  return 0;
}

static int ReadGuestStr(uint64_t va, char *out, size_t cap) {
  size_t i = 0;
  while (i + 1 < cap) {
    uint8_t *hp = GuestVaToHost(va + i);
    if (!hp) return -EFAULT;
    out[i] = (char)*hp;
    if (out[i] == '\0') return 0;
    ++i;
  }
  out[cap - 1] = '\0';
  return 0;
}

static void FlushGuestTlbOnVcpu(hv_vcpu_t vcpu, uint64_t resume_el0_pc, uint64_t saved_spsr) {
  /* Execute EL1 `dsb ishst; tlbi vmalle1is; dsb ish; isb; hvc #0x44` at VBAR_VA + 0x800.
   * Zero X0 before HVC so Apple HVF SMCCC fast-call handling never intercepts X0, and
   * loop across any concurrent HV_EXIT_REASON_CANCELED signal wakeup! */
  uint64_t saved_x0 = 0, cur_pc = 0;
  hv_vcpu_get_reg(vcpu, HV_REG_X0, &saved_x0);
  hv_vcpu_set_reg(vcpu, HV_REG_X0, 0ULL);
  hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ULL); /* EL1h, DAIF masked */
  hv_vcpu_set_reg(vcpu, HV_REG_PC, VBAR_VA + 0x800ULL);
  do {
    hv_vcpu_run(vcpu);
    hv_vcpu_get_reg(vcpu, HV_REG_PC, &cur_pc);
  } while (cur_pc >= VBAR_VA + 0x800ULL && cur_pc <= VBAR_VA + 0x810ULL);
  hv_vcpu_set_reg(vcpu, HV_REG_X0, saved_x0);
  /* Resume directly in EL0t at resume_el0_pc with preserved NZCV flags */
  hv_vcpu_set_reg(vcpu, HV_REG_CPSR, saved_spsr & 0xf0000000ULL);
  hv_vcpu_set_reg(vcpu, HV_REG_PC, resume_el0_pc);
}

/* ==================== VFS Path & Linux Struct Translation ==================== */
static const char *HostPathToGuestSub(const char *hp) {
  if (g_upper_dir[0]) {
    size_t ulen = strlen(g_upper_dir);
    if (strncmp(hp, g_upper_dir, ulen) == 0 && (hp[ulen] == '\0' || hp[ulen] == '/')) {
      return hp[ulen] ? (hp + ulen) : "/";
    }
  }
  size_t rlen = strlen(g_rootfs);
  if (strncmp(hp, g_rootfs, rlen) == 0 && (hp[rlen] == '\0' || hp[rlen] == '/')) {
    return hp[rlen] ? (hp + rlen) : "/";
  }
  return NULL;
}

static void HvfOverlayMkdirParents(const char *fullpath, size_t prefixlen) {
  char tmp[PATH_MAX];
  size_t len = strlen(fullpath);
  if (len >= sizeof(tmp)) return;
  memcpy(tmp, fullpath, len + 1);
  for (size_t i = prefixlen + 1; i < len; ++i) {
    if (tmp[i] == '/') {
      tmp[i] = '\0';
      (void)mkdir(tmp, 0755);
      tmp[i] = '/';
    }
  }
}

static bool HvfOverlayWhiteoutPath(const char *norm_guest, char wh[PATH_MAX]) {
  if (!g_upper_dir[0] || !norm_guest || !norm_guest[0] || strcmp(norm_guest, "/") == 0)
    return false;
  const char *slash = strrchr(norm_guest, '/');
  if (!slash || !slash[1]) return false;
  size_t dirlen = (size_t)(slash - norm_guest);
  int n = snprintf(wh, PATH_MAX, "%s%.*s/.wh.%s",
                   g_upper_dir, (int)dirlen, norm_guest, slash + 1);
  return n > 0 && n < PATH_MAX;
}

/* Returns true if lower `g_rootfs` path `norm_guest` (or its directory contents when
 * `check_self_opq` is true) is hidden by a `.wh.<seg>` whiteout or `.wh..wh..opq` opaque dir. */
static bool HvfIsLowerHidden(const char *norm_guest, bool check_self_opq) {
  if (!g_upper_dir[0] || !norm_guest || !norm_guest[0]) return false;
  if (strcmp(norm_guest, "/") == 0) {
    if (!check_self_opq) return false;
    char ropq[PATH_MAX];
    struct stat st;
    snprintf(ropq, sizeof(ropq), "%s/.wh..wh..opq", g_upper_dir);
    return lstat(ropq, &st) == 0;
  }
  size_t len = strlen(norm_guest);
  char pref[PATH_MAX];
  if (len >= sizeof(pref)) return false;
  for (size_t i = 1; i <= len; ++i) {
    if (norm_guest[i] == '/' || norm_guest[i] == '\0') {
      bool is_self = (norm_guest[i] == '\0');
      memcpy(pref, norm_guest, i);
      pref[i] = '\0';
      char up[PATH_MAX], wh[PATH_MAX], opq[PATH_MAX];
      struct stat ust, whst, opqst;
      snprintf(up, sizeof(up), "%s%s", g_upper_dir, pref);
      bool up_exists = (lstat(up, &ust) == 0);
      if (!up_exists && HvfOverlayWhiteoutPath(pref, wh) && lstat(wh, &whst) == 0) {
        return true;
      }
      if ((!is_self || check_self_opq) && up_exists && S_ISDIR(ust.st_mode)) {
        snprintf(opq, sizeof(opq), "%s/.wh..wh..opq", up);
        if (lstat(opq, &opqst) == 0) return true;
      }
    }
  }
  return false;
}

static bool HvfIsMergedDirEmpty(const char *norm_guest) {
  const char *rsub = (strcmp(norm_guest, "/") == 0) ? "" : norm_guest;
  char upath[PATH_MAX], lpath[PATH_MAX];
  snprintf(upath, sizeof(upath), "%s%s", g_upper_dir, rsub);
  snprintf(lpath, sizeof(lpath), "%s%s", g_rootfs, rsub);

  DIR *ud = opendir(upath);
  if (ud) {
    struct dirent *de;
    while ((de = readdir(ud)) != NULL) {
      if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
      if (strncmp(de->d_name, ".wh.", 4) == 0) continue;
      closedir(ud);
      return false;
    }
    closedir(ud);
  }
  if (!HvfIsLowerHidden(norm_guest, true)) {
    DIR *ld = opendir(lpath);
    if (ld) {
      struct dirent *de;
      while ((de = readdir(ld)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char whc[PATH_MAX];
        struct stat st;
        snprintf(whc, sizeof(whc), "%s%s/.wh.%s", g_upper_dir, rsub, de->d_name);
        if (lstat(whc, &st) != 0) {
          closedir(ld);
          return false;
        }
      }
      closedir(ld);
    }
  }
  return true;
}

static void HvfCleanWhInUpperDir(const char *upath) {
  DIR *ud = opendir(upath);
  if (!ud) return;
  struct dirent *de;
  while ((de = readdir(ud)) != NULL) {
    if (strncmp(de->d_name, ".wh.", 4) == 0) {
      char fp[PATH_MAX];
      snprintf(fp, sizeof(fp), "%s/%s", upath, de->d_name);
      (void)unlink(fp);
    }
  }
  closedir(ud);
}

static void HvfOverlayCopyFile(const char *src, const char *dst, mode_t mode) {
  if (clonefile(src, dst, 0) == 0) return;
  struct stat st;
  if (lstat(src, &st) == 0 && S_ISLNK(st.st_mode)) {
    char lbuf[PATH_MAX];
    ssize_t ln = readlink(src, lbuf, sizeof(lbuf) - 1);
    if (ln >= 0) { lbuf[ln] = '\0'; (void)symlink(lbuf, dst); }
    return;
  }
  int sfd = open(src, O_RDONLY);
  if (sfd < 0) return;
  int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode & 07777);
  if (dfd >= 0) {
    char buf[32768];
    ssize_t r;
    while ((r = read(sfd, buf, sizeof(buf))) > 0) (void)!write(dfd, buf, (size_t)r);
    close(dfd);
  }
  close(sfd);
}

static int XlatErrnoToLinux(int err);

/* mode: 0 = read-only, 1 = write/copy-up existing, 2 = create/overwrite (clear whiteout, no copy-up) */
static int ResolvePathMode(int dirfd, const char *gpath, char *hout, size_t hcap,
                           bool follow_last, int mode, char *out_norm_guest) {
  if (!gpath || !gpath[0]) return -ENOENT;
  size_t raw_gplen = strlen(gpath);
  bool trailing_slash = (raw_gplen > 1 && gpath[raw_gplen - 1] == '/');
  if (trailing_slash && mode == 0) {
    /* POSIX: trailing slash forces symlink dereference and requires directory! */
    follow_last = true;
  }
  if (strcmp(gpath, "/dev/null") == 0 || strcmp(gpath, "/dev/zero") == 0 ||
      strcmp(gpath, "/dev/urandom") == 0 || strcmp(gpath, "/dev/random") == 0) {
    snprintf(hout, hcap, "%s", gpath);
    if (out_norm_guest) snprintf(out_norm_guest, PATH_MAX, "%s", gpath);
    return 0;
  }
  char logical[PATH_MAX];
  if (gpath[0] == '/') {
    snprintf(logical, sizeof(logical), "%s", gpath);
  } else if (dirfd == -100 /* AT_FDCWD */) {
    if (strcmp(g_cwd, "/") == 0) snprintf(logical, sizeof(logical), "/%s", gpath);
    else snprintf(logical, sizeof(logical), "%s/%s", g_cwd, gpath);
  } else {
    char base_host[PATH_MAX];
    if (fcntl(dirfd, F_GETPATH, base_host) == -1) return -EBADF;
    const char *sub = HostPathToGuestSub(base_host);
    if (!sub) {
      for (int v = 0; v < g_nvols; ++v) {
        size_t hl = strlen(g_vols[v].host);
        if (strncmp(base_host, g_vols[v].host, hl) == 0 &&
            (base_host[hl] == '\0' || base_host[hl] == '/')) {
          snprintf(logical, sizeof(logical), "%s%s/%s",
                   g_vols[v].guest, base_host + hl, gpath);
          goto have_logical;
        }
      }
      sub = "/";
    }
    snprintf(logical, sizeof(logical), "%s/%s", strcmp(sub, "/") == 0 ? "" : sub, gpath);
  }
have_logical:

  for (int hop = 0; hop < 16; ++hop) {
    char *segs[128];
    int nseg = 0;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", logical);
    char *save = NULL;
    for (char *tok = strtok_r(tmp, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
      if (strcmp(tok, ".") == 0) continue;
      if (strcmp(tok, "..") == 0) { if (nseg > 0) --nseg; }
      else if (nseg < 128) segs[nseg++] = tok;
    }

    size_t pos = 0;
    char norm_guest[PATH_MAX] = "";
    bool restarted = false;

    for (int i = 0; i < nseg && pos + 2 < sizeof(norm_guest); ++i) {
      size_t prev_pos = pos;
      pos += (size_t)snprintf(norm_guest + pos, sizeof(norm_guest) - pos, "/%s", segs[i]);

      bool in_vol = false;
      for (int v = 0; v < g_nvols; ++v) {
        size_t glen = strlen(g_vols[v].guest);
        if (strncmp(norm_guest, g_vols[v].guest, glen) == 0 &&
            (norm_guest[glen] == '\0' || norm_guest[glen] == '/')) {
          in_vol = true;
          break;
        }
      }
      if (in_vol) continue;

      if (i == nseg - 1 && !follow_last) break;

      char hcand[PATH_MAX], ltarget[PATH_MAX];
      ssize_t ln = -1;
      if (g_upper_dir[0]) {
        struct stat ust;
        snprintf(hcand, sizeof(hcand), "%s%s", g_upper_dir, norm_guest);
        if (lstat(hcand, &ust) == 0) {
          ln = readlink(hcand, ltarget, sizeof(ltarget) - 1);
        } else if (!HvfIsLowerHidden(norm_guest, false)) {
          snprintf(hcand, sizeof(hcand), "%s%s", g_rootfs, norm_guest);
          ln = readlink(hcand, ltarget, sizeof(ltarget) - 1);
        }
      } else {
        snprintf(hcand, sizeof(hcand), "%s%s", g_rootfs, norm_guest);
        ln = readlink(hcand, ltarget, sizeof(ltarget) - 1);
      }
      if (ln > 0) {
        ltarget[ln] = '\0';
        char tail[PATH_MAX] = "";
        size_t tpos = 0;
        for (int j = i + 1; j < nseg && tpos + 2 < sizeof(tail); ++j) {
          tpos += (size_t)snprintf(tail + tpos, sizeof(tail) - tpos, "/%s", segs[j]);
        }
        if (ltarget[0] == '/') {
          snprintf(logical, sizeof(logical), "%s%s", ltarget, tail);
        } else {
          norm_guest[prev_pos] = '\0';
          snprintf(logical, sizeof(logical), "%s/%s%s", norm_guest, ltarget, tail);
        }
        restarted = true;
        break;
      }
    }
    if (restarted) continue;

    if (!norm_guest[0]) strcpy(norm_guest, "/");
    if (out_norm_guest) snprintf(out_norm_guest, PATH_MAX, "%s", norm_guest);
    for (int v = 0; v < g_nvols; ++v) {
      size_t glen = strlen(g_vols[v].guest);
      if (strncmp(norm_guest, g_vols[v].guest, glen) == 0 &&
          (norm_guest[glen] == '\0' || norm_guest[glen] == '/')) {
        snprintf(hout, hcap, "%s%s", g_vols[v].host, norm_guest + glen);
        return g_vols[v].ro ? 1 : 0;
      }
    }
    const char *rsub = (strcmp(norm_guest, "/") == 0) ? "" : norm_guest;
    if (!g_upper_dir[0]) {
      snprintf(hout, hcap, "%s%s", g_rootfs, rsub);
      if (trailing_slash && mode == 0) {
        struct stat tst;
        if (stat(hout, &tst) < 0) return -XlatErrnoToLinux(errno);
        if (!S_ISDIR(tst.st_mode)) return -20 /* -ENOTDIR */;
      }
      return 0;
    }

    char upath[PATH_MAX], lpath[PATH_MAX], wh[PATH_MAX];
    struct stat ust, lst, whst;
    snprintf(upath, sizeof(upath), "%s%s", g_upper_dir, rsub);
    snprintf(lpath, sizeof(lpath), "%s%s", g_rootfs, rsub);
    bool has_wh = HvfOverlayWhiteoutPath(norm_guest, wh) && lstat(wh, &whst) == 0;
    bool lower_hidden = HvfIsLowerHidden(norm_guest, false);
    bool has_up = (lstat(upath, &ust) == 0);

    if (mode == 0) {
      if (has_up || lower_hidden) {
        snprintf(hout, hcap, "%s", upath);
      } else {
        snprintf(hout, hcap, "%s", lpath);
      }
      if (trailing_slash) {
        struct stat tst;
        if (stat(hout, &tst) < 0) return -XlatErrnoToLinux(errno);
        if (!S_ISDIR(tst.st_mode)) return -20 /* -ENOTDIR */;
      }
      return 0;
    }

    HvfOverlayMkdirParents(upath, strlen(g_upper_dir));
    if (!has_up && !lower_hidden && mode == 1 && lstat(lpath, &lst) == 0) {
      if (S_ISDIR(lst.st_mode)) (void)mkdir(upath, lst.st_mode & 07777);
      else HvfOverlayCopyFile(lpath, upath, lst.st_mode);
    }
    if (has_wh && mode == 2) {
      (void)unlink(wh);
    }
    snprintf(hout, hcap, "%s", upath);
    return 0;
  }
  return -40; /* Linux ELOOP */
}

static int ResolvePathEx(int dirfd, const char *gpath, char *hout, size_t hcap, bool follow_last) {
  return ResolvePathMode(dirfd, gpath, hout, hcap, follow_last, 0, NULL);
}

static int CheckGuestFileAccess(const char *hp, int mode) {
  struct stat st;
  if (stat(hp, &st) < 0) return -1;
  if ((mode & X_OK) && !(st.st_mode & 0111)) {
    errno = EACCES;
    return -1;
  }
  return 0;
}

static int ResolvePath(int dirfd, const char *gpath, char *hout, size_t hcap) {
  return ResolvePathEx(dirfd, gpath, hout, hcap, true);
}

/* ==================== Chromium-Style Two-Process SCM_RIGHTS VFS Broker ==================== */
enum {
  BROKER_OP_OPEN = 1,
  BROKER_OP_STAT = 2,
  BROKER_OP_LSTAT = 3,
  BROKER_OP_ACCESS = 4,
  BROKER_OP_UNLINK = 5,
  BROKER_OP_RMDIR = 6,
  BROKER_OP_MKDIR = 7,
  BROKER_OP_READLINK = 8,
};

struct BrokerReq {
  int op;
  int flags;
  int mode;
  char gpath[PATH_MAX];
};

struct BrokerResp {
  int rc;
  int err;
  struct stat st;
  char link_buf[PATH_MAX];
};

static void FormatGuestRelFromDirfd(int dirfd, const char *gpath, char *out, size_t cap) {
  if (gpath[0] == '/') {
    snprintf(out, cap, "%s", gpath);
  } else if (dirfd == -100) {
    if (strcmp(g_cwd, "/") == 0) snprintf(out, cap, "/%s", gpath);
    else snprintf(out, cap, "%s/%s", g_cwd, gpath);
  } else {
    char bh[PATH_MAX];
    if (fcntl(dirfd, F_GETPATH, bh) == 0) {
      const char *sub = HostPathToGuestSub(bh);
      if (!sub) sub = "/";
      snprintf(out, cap, "%s/%s", strcmp(sub, "/") == 0 ? "" : sub, gpath);
    } else {
      snprintf(out, cap, "/%s", gpath);
    }
  }
}

static int BrokerCall(int op, int dirfd, const char *gpath, int flags, int mode,
                      struct stat *out_st, char *out_link, size_t link_cap) {
  struct BrokerReq req;
  memset(&req, 0, sizeof(req));
  req.op = op;
  req.flags = flags;
  req.mode = mode;
  FormatGuestRelFromDirfd(dirfd, gpath, req.gpath, sizeof(req.gpath));

  struct BrokerResp resp;
  memset(&resp, 0, sizeof(resp));
  int recv_fd = -1;

  pthread_mutex_lock(&g_broker_mu);
  if (send(g_broker_sock, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
    pthread_mutex_unlock(&g_broker_mu);
    return -EIO;
  }

  struct iovec iov = {.iov_base = &resp, .iov_len = sizeof(resp)};
  char cbuf[CMSG_SPACE(sizeof(int))];
  memset(cbuf, 0, sizeof(cbuf));
  struct msghdr msg = {
      .msg_iov = &iov,
      .msg_iovlen = 1,
      .msg_control = cbuf,
      .msg_controllen = sizeof(cbuf),
  };
  ssize_t nr = recvmsg(g_broker_sock, &msg, 0);
  pthread_mutex_unlock(&g_broker_mu);
  if (nr <= 0) return -EIO;

  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  if (cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
    memcpy(&recv_fd, CMSG_DATA(cm), sizeof(int));
  }

  if (resp.rc < 0) {
    if (recv_fd >= 0) close(recv_fd);
    return -resp.err;
  }
  if (op == BROKER_OP_OPEN) {
    if (recv_fd >= 0 && (flags & O_CLOEXEC)) fcntl(recv_fd, F_SETFD, FD_CLOEXEC);
    return recv_fd >= 0 ? recv_fd : -EIO;
  }
  if (out_st) *out_st = resp.st;
  if (out_link && link_cap > 0) {
    size_t l = (size_t)resp.rc < link_cap ? (size_t)resp.rc : link_cap;
    memcpy(out_link, resp.link_buf, l);
    return (int)l;
  }
  return resp.rc;
}

static void RunVfsBrokerLoop(int sock, const char *vol_rules) {
  /* Lock Broker into VFS-only Seatbelt: ONLY container rootfs (+ upper) + volumes, ZERO HVF, ZERO network! */
  char root_rules[PATH_MAX * 2 + 256];
  if (g_upper_dir[0]) {
    snprintf(root_rules, sizeof(root_rules),
             "(allow file-read* (subpath \"%s\"))\n"
             "(allow file-read* file-write* (subpath \"%s\"))\n",
             g_rootfs, g_upper_dir);
  } else {
    snprintf(root_rules, sizeof(root_rules),
             "(allow file-read* file-write* (subpath \"%s\"))\n", g_rootfs);
  }
  char bprof[8192];
  snprintf(bprof, sizeof(bprof),
      "(version 1)\n(deny default)\n"
      "(allow process-info*)\n(allow sysctl-read)\n"
      "(allow file-read-metadata (literal \"/\") (literal \"/private\"))\n"
      "%s"
      "%s"
      "(allow file-read* file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\"))\n",
      root_rules, vol_rules ? vol_rules : "");
  char *serr = NULL;
  if (sandbox_init(bprof, 0, &serr) != 0) {
    fprintf(stderr, "[orbi-broker] Seatbelt init failed: %s\n", serr ? serr : "unknown");
    _Exit(98);
  }

  for (;;) {
    struct BrokerReq req;
    ssize_t n = recv(sock, &req, sizeof(req), MSG_WAITALL);
    if (n <= 0) _Exit(0);

    struct BrokerResp resp;
    memset(&resp, 0, sizeof(resp));
    int send_fd = -1;
    char hp[PATH_MAX], ng[PATH_MAX];
    bool follow = (req.op != BROKER_OP_LSTAT && req.op != BROKER_OP_UNLINK &&
                   req.op != BROKER_OP_RMDIR && req.op != BROKER_OP_READLINK);
    bool is_wr_open = (req.op == BROKER_OP_OPEN &&
                       (req.flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0);
    int rmode = (req.op == BROKER_OP_MKDIR) ? 2
                : (is_wr_open ? ((req.flags & O_CREAT) ? 2 : 1) : 0);
    if (is_wr_open && !(req.flags & O_TRUNC)) {
      /* Copy-up existing file if present, and clear whiteout if O_CREAT */
      (void)ResolvePathMode(-100, req.gpath, hp, sizeof(hp), follow, 1, ng);
    }
    int rres = ResolvePathMode(-100, req.gpath, hp, sizeof(hp), follow, rmode, ng);
    if (rres < 0) {
      resp.rc = -1;
      resp.err = 13 /* EACCES */;
    } else if (rres == 1 && (req.op == BROKER_OP_UNLINK || req.op == BROKER_OP_RMDIR ||
                             req.op == BROKER_OP_MKDIR ||
                             (req.op == BROKER_OP_OPEN &&
                              (req.flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))))) {
      resp.rc = -1;
      resp.err = 30 /* EROFS */;
    } else {
      switch (req.op) {
        case BROKER_OP_OPEN:
          send_fd = open(hp, req.flags & ~O_CLOEXEC, (mode_t)req.mode);
          resp.rc = send_fd < 0 ? -1 : 0;
          if (send_fd < 0) resp.err = errno;
          break;
        case BROKER_OP_STAT:
          resp.rc = stat(hp, &resp.st);
          if (resp.rc < 0) resp.err = errno;
          break;
        case BROKER_OP_LSTAT:
          resp.rc = lstat(hp, &resp.st);
          if (resp.rc < 0) resp.err = errno;
          break;
        case BROKER_OP_ACCESS:
          resp.rc = CheckGuestFileAccess(hp, req.mode);
          if (resp.rc < 0) resp.err = errno;
          break;
        case BROKER_OP_UNLINK:
          resp.rc = unlink(hp);
          if (resp.rc < 0) resp.err = errno;
          break;
        case BROKER_OP_RMDIR:
          resp.rc = rmdir(hp);
          if (resp.rc < 0) resp.err = errno;
          break;
        case BROKER_OP_MKDIR:
          resp.rc = mkdir(hp, (mode_t)req.mode);
          if (resp.rc < 0) resp.err = errno;
          break;
        case BROKER_OP_READLINK: {
          ssize_t rl = readlink(hp, resp.link_buf, sizeof(resp.link_buf));
          resp.rc = (int)rl;
          if (rl < 0) resp.err = errno;
          break;
        }
        default:
          resp.rc = -1;
          resp.err = ENOSYS;
          break;
      }
    }

    struct iovec iov = {.iov_base = &resp, .iov_len = sizeof(resp)};
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (send_fd >= 0) {
      msg.msg_control = cbuf;
      msg.msg_controllen = sizeof(cbuf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
    }
    (void)sendmsg(sock, &msg, 0);
    if (send_fd >= 0) close(send_fd);
  }
}

static int XlatOpenFlagsArm64(int lflags) {
  int h = lflags & 3;
  if (lflags & 00000100) h |= O_CREAT;
  if (lflags & 00000200) h |= O_EXCL;
  if (lflags & 00001000) h |= O_TRUNC;
  if (lflags & 00002000) h |= O_APPEND;
  if (lflags & 00004000) h |= O_NONBLOCK;
  if (lflags & 00200000) h |= O_DIRECTORY;  /* ARM64 O_DIRECTORY = 040000 -> wait: 0x4000! */
  if (lflags & 0x0004000) h |= O_DIRECTORY; /* AArch64 O_DIRECTORY = 040000 (0x4000), O_NOFOLLOW = 0100000 (0x8000) */
  if (lflags & 0x0008000) h |= O_NOFOLLOW;
  if (lflags & 02000000) h |= O_CLOEXEC;
  return h;
}

/* Note exact AArch64 O_* constants:
   O_CREAT=0100(0x40), O_EXCL=0200(0x80), O_TRUNC=01000(0x200), O_APPEND=02000(0x400),
   O_NONBLOCK=04000(0x800), O_DIRECTORY=040000(0x4000), O_NOFOLLOW=0100000(0x8000), O_CLOEXEC=02000000(0x80000) */
static int XlatOpenFlagsExact(int lf) {
  int hf = lf & 3;
  if (lf & 0x00040) hf |= O_CREAT;
  if (lf & 0x00080) hf |= O_EXCL;
  if (lf & 0x00200) hf |= O_TRUNC;
  if (lf & 0x00400) hf |= O_APPEND;
  if (lf & 0x00800) hf |= O_NONBLOCK;
  if (lf & 0x04000) hf |= O_DIRECTORY;
  if (lf & 0x08000) hf |= O_NOFOLLOW;
  if (lf & 0x80000) hf |= O_CLOEXEC;
  return hf;
}

/* Linux AArch64 struct stat is 128 bytes */
static void FillStatArm64(uint8_t out[128], const struct stat *st) {
  memset(out, 0, 128);
  *(uint64_t *)(out + 0)   = (uint64_t)st->st_dev;
  *(uint64_t *)(out + 8)   = (uint64_t)st->st_ino;
  *(uint32_t *)(out + 16)  = (uint32_t)st->st_mode;
  *(uint32_t *)(out + 20)  = (uint32_t)st->st_nlink;
  *(uint32_t *)(out + 24)  = (uint32_t)st->st_uid;
  *(uint32_t *)(out + 28)  = (uint32_t)st->st_gid;
  *(uint64_t *)(out + 32)  = (uint64_t)st->st_rdev;
  *(int64_t  *)(out + 48)  = (int64_t)st->st_size;
  *(int32_t  *)(out + 56)  = (int32_t)st->st_blksize;
  *(int64_t  *)(out + 64)  = (int64_t)st->st_blocks;
  *(int64_t  *)(out + 72)  = (int64_t)st->st_atimespec.tv_sec;
  *(int64_t  *)(out + 80)  = (int64_t)st->st_atimespec.tv_nsec;
  *(int64_t  *)(out + 88)  = (int64_t)st->st_mtimespec.tv_sec;
  *(int64_t  *)(out + 96)  = (int64_t)st->st_mtimespec.tv_nsec;
  *(int64_t  *)(out + 104) = (int64_t)st->st_ctimespec.tv_sec;
  *(int64_t  *)(out + 112) = (int64_t)st->st_ctimespec.tv_nsec;
}

static int XlatErrnoToLinux(int err) {
  switch (err) {
    case EAGAIN: return 11;
    case EDEADLK: return 35;
    case ENAMETOOLONG: return 36;
    case ENOLCK: return 37;
    case ENOSYS: return 38;
    case ENOTEMPTY: return 39;
    case ELOOP: return 40;
    case ENOMSG: return 42;
    case EIDRM: return 43;
    case ENOSTR: return 60;
    case ENODATA: return 61;
    case ETIME: return 62;
    case ENOSR: return 63;
    case EREMOTE: return 66;
    case ENOLINK: return 67;
    case EPROTO: return 71;
    case EMULTIHOP: return 72;
    case EBADMSG: return 74;
    case EOVERFLOW: return 75;
    case EILSEQ: return 84;
    case EUSERS: return 87;
    case ENOTSOCK: return 88;
    case EDESTADDRREQ: return 89;
    case EMSGSIZE: return 90;
    case EPROTOTYPE: return 91;
    case ENOPROTOOPT: return 92;
    case EPROTONOSUPPORT: return 93;
    case ESOCKTNOSUPPORT: return 94;
    case ENOTSUP:
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
    case EOPNOTSUPP:
#endif
    case ENOPOLICY: return 95;
    case EPFNOSUPPORT: return 96;
    case EAFNOSUPPORT: return 97;
    case EADDRINUSE: return 98;
    case EADDRNOTAVAIL: return 99;
    case ENETDOWN: return 100;
    case ENETUNREACH: return 101;
    case ENETRESET: return 102;
    case ECONNABORTED: return 103;
    case ECONNRESET: return 104;
    case ENOBUFS: return 105;
    case EISCONN: return 106;
    case ENOTCONN: return 107;
    case ESHUTDOWN: return 108;
    case ETOOMANYREFS: return 109;
    case ETIMEDOUT: return 110;
    case ECONNREFUSED: return 111;
    case EHOSTDOWN: return 112;
    case EHOSTUNREACH: return 113;
    case EALREADY: return 114;
    case EINPROGRESS: return 115;
    case ESTALE: return 116;
    case EDQUOT: return 122;
    case ECANCELED: return 125;
    case EOWNERDEAD: return 130;
    case ENOTRECOVERABLE: return 131;
    default: return (err > 34) ? 22 /* EINVAL fallback */ : err;
  }
}

/* ==================== kqueue-Backed epoll for AArch64 (16-byte struct epoll_event!) ==================== */
struct EpollEventArm64 {
  uint32_t events;
  uint32_t _pad;
  uint64_t data;
};

struct HvfEpollSlot {
  bool active;
  uint32_t events;
  uint64_t data;
};

struct HvfEpoll {
  bool in_use;
  pid_t owner_pid;
  int kqfd;
  int max_bound;
  struct HvfEpollSlot fds[HVF_MAX_GUEST_FD];
};

static pthread_mutex_t g_ep_mu = PTHREAD_MUTEX_INITIALIZER;
static struct HvfEpoll g_hvf_epolls[32];
static DIR *g_dir_cache[HVF_MAX_GUEST_FD];
static DIR *g_dir_lower_cache[HVF_MAX_GUEST_FD];
static char *g_dir_overlay_sub[HVF_MAX_GUEST_FD];
static uint8_t g_dir_phase[HVF_MAX_GUEST_FD];
static int g_eventfd_wfd[HVF_MAX_GUEST_FD];

static struct HvfEpoll *GetHvfEpollLocked(int kqfd) {
  pid_t me = getpid();
  for (int i = 0; i < 32; ++i) {
    if (g_hvf_epolls[i].in_use && g_hvf_epolls[i].kqfd == kqfd) {
      if (__builtin_expect(g_hvf_epolls[i].owner_pid != me, 0)) {
        int nkq = kqueue();
        if (nkq >= 0) {
          if (nkq != kqfd) {
            (void)dup2(nkq, kqfd);
            close(nkq);
          }
          g_hvf_epolls[i].owner_pid = me;
          struct timespec zts = {0, 0};
          for (int fd = 0; fd < g_hvf_epolls[i].max_bound; ++fd) {
            if (!g_hvf_epolls[i].fds[fd].active) continue;
            uint16_t extra = (g_hvf_epolls[i].fds[fd].events & 0x80000000u) ? EV_CLEAR : 0;
            struct kevent chg[2];
            int n = 0;
            EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)fd);
            if (g_hvf_epolls[i].fds[fd].events & 0x004) {
              EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)fd);
            }
            for (int k = 0; k < n; ++k) (void)kevent(kqfd, &chg[k], 1, NULL, 0, &zts);
          }
        }
      }
      return &g_hvf_epolls[i];
    }
  }
  return NULL;
}

static void HvfEpollOnClose(int fd) {
  if (fd < 0 || fd >= HVF_MAX_GUEST_FD) return;
  pthread_mutex_lock(&g_ep_mu);
  for (int i = 0; i < 32; ++i) {
    if (!g_hvf_epolls[i].in_use) continue;
    if (g_hvf_epolls[i].kqfd == fd) {
      memset(&g_hvf_epolls[i], 0, sizeof(g_hvf_epolls[i]));
    } else if (g_hvf_epolls[i].fds[fd].active) {
      g_hvf_epolls[i].fds[fd].active = false;
    }
  }
  pthread_mutex_unlock(&g_ep_mu);
  if (g_dir_cache[fd]) {
    closedir(g_dir_cache[fd]);
    g_dir_cache[fd] = NULL;
  }
  if (g_dir_lower_cache[fd]) {
    closedir(g_dir_lower_cache[fd]);
    g_dir_lower_cache[fd] = NULL;
  }
  if (g_dir_overlay_sub[fd]) {
    free(g_dir_overlay_sub[fd]);
    g_dir_overlay_sub[fd] = NULL;
  }
  g_dir_phase[fd] = 0;
  if (g_eventfd_wfd[fd] > 0) {
    close(g_eventfd_wfd[fd]);
    g_eventfd_wfd[fd] = 0;
  }
}

/* ==================== Sockaddr Translation ==================== */
static int GuestToHostSockaddr(uint64_t addr_va, socklen_t glen, struct sockaddr_storage *hss, socklen_t *hlen) {
  memset(hss, 0, sizeof(*hss));
  if (glen < 2 || glen > sizeof(*hss)) return -EINVAL;
  uint8_t raw[128] = {0};
  if (CopyFromGuest(raw, addr_va, glen) < 0) return -EFAULT;
  uint16_t fam = *(uint16_t *)raw;
  if (fam == 2 /* AF_INET */) {
    struct sockaddr_in *sin = (struct sockaddr_in *)hss;
    sin->sin_len = sizeof(*sin);
    sin->sin_family = AF_INET;
    memcpy(&sin->sin_port, raw + 2, 2);
    memcpy(&sin->sin_addr, raw + 4, 4);
    *hlen = sizeof(*sin);
    return 0;
  } else if (fam == 10 /* Linux AF_INET6 */) {
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)hss;
    s6->sin6_len = sizeof(*s6);
    s6->sin6_family = AF_INET6;
    memcpy(&s6->sin6_port, raw + 2, 2);
    memcpy(&s6->sin6_flowinfo, raw + 4, 4);
    memcpy(&s6->sin6_addr, raw + 8, 16);
    *hlen = sizeof(*s6);
    return 0;
  } else if (fam == 1 /* AF_UNIX */) {
    struct sockaddr_un *su = (struct sockaddr_un *)hss;
    su->sun_family = AF_UNIX;
    char gsun[108] = {0};
    memcpy(gsun, raw + 2, glen - 2 < 107 ? glen - 2 : 107);
    char hpath[PATH_MAX];
    if (ResolvePath(-100, gsun, hpath, sizeof(hpath)) < 0) return -ENOENT;
    snprintf(su->sun_path, sizeof(su->sun_path), "%s", hpath);
    su->sun_len = (uint8_t)(2 + strlen(su->sun_path) + 1);
    *hlen = sizeof(*su);
    return 0;
  }
  return -97; /* Linux EAFNOSUPPORT */
}

static void HostToGuestSockaddr(const struct sockaddr_storage *hss, uint64_t addr_va, uint64_t len_va) {
  if (!addr_va || !len_va) return;
  uint32_t max_len = 0;
  CopyFromGuest(&max_len, len_va, 4);
  uint8_t out[128] = {0};
  uint32_t olen = 0;
  if (hss->ss_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)hss;
    *(uint16_t *)(out + 0) = 2;
    memcpy(out + 2, &sin->sin_port, 2);
    memcpy(out + 4, &sin->sin_addr, 4);
    olen = 16;
  } else if (hss->ss_family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)hss;
    *(uint16_t *)(out + 0) = 10;
    memcpy(out + 2, &s6->sin6_port, 2);
    memcpy(out + 8, &s6->sin6_addr, 16);
    olen = 28;
  }
  if (olen > 0) {
    CopyToGuest(addr_va, out, olen < max_len ? olen : max_len);
    CopyToGuest(len_va, &olen, 4);
  }
}

/* ==================== Synthetic /proc Support ==================== */
static uint8_t g_proc_task_fd[HVF_MAX_GUEST_FD]; /* 1=task, 2=task EOF, 3=/proc, 4=/proc EOF, 5=/proc/fd, 6=/proc/fd EOF */
static int g_proc_fd_cursor[HVF_MAX_GUEST_FD];

static bool RewriteGuestProcExe(const char *gp, char out_gp[PATH_MAX]) {
  char self_exe[64];
  snprintf(self_exe, sizeof(self_exe), "/proc/%d/exe", getpid());
  if (strcmp(gp, "/proc/self/exe") == 0 || strcmp(gp, self_exe) == 0) {
    snprintf(out_gp, PATH_MAX, "%s", g_exe_guest_path[0] ? g_exe_guest_path : "/bin/exe");
    return true;
  }
  int pid = 0;
  char tail[32] = "";
  if (sscanf(gp, "/proc/%d/%31s", &pid, tail) == 2 && pid > 0 && strcmp(tail, "exe") == 0) {
    char oexe[256];
    if (OrbiProcTableLookup(pid, NULL, NULL, oexe, NULL, NULL, NULL, NULL)) {
      snprintf(out_gp, PATH_MAX, "%s", oexe);
      return true;
    }
  }
  return false;
}

static bool StatSyntheticProc(const char *raw_gpath, bool follow_links, struct stat *st) {
  if (strncmp(raw_gpath, "/proc", 5) != 0 && strncmp(raw_gpath, "/sys/", 5) != 0) return false;
  char gpath[256];
  snprintf(gpath, sizeof(gpath), "%s", raw_gpath);
  size_t gplen = strlen(gpath);
  while (gplen > 1 && gpath[gplen - 1] == '/') gpath[--gplen] = '\0';

  memset(st, 0, sizeof(*st));
  st->st_uid = getuid();
  st->st_gid = getgid();
  st->st_blksize = 4096;
  st->st_ino = 100;
  clock_gettime(CLOCK_REALTIME, &st->st_mtimespec);
  st->st_atimespec = st->st_ctimespec = st->st_mtimespec;

  if (strcmp(gpath, "/proc") == 0 || strcmp(gpath, "/proc/sys") == 0 ||
      strcmp(gpath, "/proc/sys/vm") == 0 || strcmp(gpath, "/proc/sys/net") == 0 ||
      strcmp(gpath, "/proc/sys/net/core") == 0 || strcmp(gpath, "/sys") == 0 ||
      strcmp(gpath, "/sys/kernel") == 0 || strcmp(gpath, "/sys/kernel/mm") == 0 ||
      strcmp(gpath, "/sys/kernel/mm/transparent_hugepage") == 0) {
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
    return true;
  }
  if (strcmp(gpath, "/proc/self") == 0) {
    st->st_mode = follow_links ? (S_IFDIR | 0555) : (S_IFLNK | 0777);
    st->st_nlink = follow_links ? 2 : 1;
    return true;
  }
  if (strcmp(gpath, "/proc/cpuinfo") == 0 || strcmp(gpath, "/proc/meminfo") == 0 ||
      strcmp(gpath, "/proc/loadavg") == 0 || strcmp(gpath, "/proc/uptime") == 0 ||
      strcmp(gpath, "/proc/sys/net/core/somaxconn") == 0 ||
      strcmp(gpath, "/proc/sys/vm/overcommit_memory") == 0 ||
      strcmp(gpath, "/sys/kernel/mm/transparent_hugepage/enabled") == 0) {
    st->st_mode = S_IFREG | 0444;
    st->st_nlink = 1;
    return true;
  }

  int pid = -1;
  const char *sub = NULL;
  if (strncmp(gpath, "/proc/self", 10) == 0 && (gpath[10] == '\0' || gpath[10] == '/')) {
    pid = (int)getpid();
    sub = gpath[10] ? (gpath + 11) : "";
  } else if (strncmp(gpath, "/proc/", 6) == 0) {
    char *endp = NULL;
    long pv = strtol(gpath + 6, &endp, 10);
    if (pv > 0 && endp && (*endp == '\0' || *endp == '/')) {
      pid = (int)pv;
      sub = (*endp == '/') ? (endp + 1) : "";
    }
  }
  if (pid <= 0) return false;
  if (pid != (int)getpid() && kill((pid_t)pid, 0) == -1 && errno == ESRCH) return false;

  if (!sub || sub[0] == '\0' || strcmp(sub, "task") == 0 || strcmp(sub, "fd") == 0) {
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
    return true;
  }
  if (strncmp(sub, "task/", 5) == 0) {
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
    return true;
  }
  if (strncmp(sub, "fd/", 3) == 0) {
    char *endfd = NULL;
    long tfd = strtol(sub + 3, &endfd, 10);
    if (endfd && *endfd == '\0' && tfd >= 0 && tfd < HVF_NOFILE_SOFT) {
      if (pid == (int)getpid()) {
        if (fcntl((int)tfd, F_GETFD) == -1) return false;
        if (follow_links) return fstat((int)tfd, st) == 0;
      }
      st->st_mode = S_IFLNK | 0700;
      st->st_nlink = 1;
      return true;
    }
    return false;
  }
  if (strcmp(sub, "exe") == 0 || strcmp(sub, "cwd") == 0 || strcmp(sub, "root") == 0) {
    st->st_mode = follow_links ? (S_IFREG | 0755) : (S_IFLNK | 0777);
    st->st_nlink = 1;
    return true;
  }
  if (strcmp(sub, "maps") == 0 || strcmp(sub, "smaps") == 0 || strcmp(sub, "status") == 0 ||
      strcmp(sub, "stat") == 0 || strcmp(sub, "statm") == 0 || strcmp(sub, "cmdline") == 0 ||
      strcmp(sub, "environ") == 0) {
    st->st_mode = S_IFREG | 0444;
    st->st_nlink = 1;
    return true;
  }
  return false;
}

static int MakeSyntheticReadFd(const void *data, size_t len) {
  if (len <= 12288) {
    int pfds[2];
    if (pipe(pfds) != 0) return -1;
    if (len > 0) (void)write(pfds[1], data, len);
    close(pfds[1]);
    return pfds[0];
  }
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
  int buf_sz = 1048576;
  setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
  setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
  size_t off = 0;
  while (off < len) {
    ssize_t w = send(sv[1], (const uint8_t *)data + off, len - off, MSG_DONTWAIT);
    if (w <= 0) break;
    off += (size_t)w;
  }
  close(sv[1]);
  return sv[0];
}

static size_t EmitGuestMapLineLocked(char *buf, size_t pos, size_t cap,
                                     uint64_t start, uint64_t end, int prot, bool smaps) {
  if (pos + 320 >= cap) return pos;
  unsigned long kb = (unsigned long)((end - start) / 1024ULL);
  bool wr = (prot & PROT_WRITE) != 0;
  const char *vname = HvfLookupNamedVmaLocked(start, end);
  if (vname && vname[0]) {
    pos += (size_t)snprintf(buf + pos, cap - pos,
        "%012llx-%012llx %c%c%cp 00000000 00:00 0          %s\n",
        (unsigned long long)start, (unsigned long long)end,
        'r', wr ? 'w' : '-', (prot & PROT_EXEC) ? 'x' : '-', vname);
  } else {
    pos += (size_t)snprintf(buf + pos, cap - pos,
        "%012llx-%012llx %c%c%cp 00000000 00:00 0\n",
        (unsigned long long)start, (unsigned long long)end,
        'r', wr ? 'w' : '-', (prot & PROT_EXEC) ? 'x' : '-');
  }
  if (smaps && pos + 256 < cap) {
    unsigned long sh_d = (g_is_forked_child && wr) ? kb : 0;
    unsigned long pr_d = (!g_is_forked_child && wr) ? kb : 0;
    pos += (size_t)snprintf(buf + pos, cap - pos,
        "Size:           %8lu kB\nRss:            %8lu kB\n"
        "Shared_Clean:   %8lu kB\nShared_Dirty:   %8lu kB\n"
        "Private_Clean:  %8lu kB\nPrivate_Dirty:  %8lu kB\n",
        kb, kb, (!wr && g_is_forked_child) ? kb : 0UL, sh_d,
        (!wr && !g_is_forked_child) ? kb : 0UL, pr_d);
  }
  return pos;
}

static size_t FormatGuestMaps(char *buf, size_t cap, bool smaps) {
  size_t pos = 0;
  pthread_mutex_lock(&g_mmu_mu);
  uint64_t *l0 = (uint64_t *)(g_ram + (g_l0_ipa - IPA_BASE));
  uint64_t cur_start = 0, cur_end = 0;
  int cur_prot = -1;
  const char *cur_name = NULL;

  for (uint64_t i0 = 0; i0 < 512; ++i0) { /* Full 48-bit EL0 user space 0..0xffffffffffff */
    if (!(l0[i0] & 1)) continue;
    uint64_t *l1 = (uint64_t *)(g_ram + ((l0[i0] & 0xfffffffff000ULL) - IPA_BASE));
    for (uint64_t i1 = 0; i1 < 512; ++i1) {
      if (!(l1[i1] & 1)) continue;
      uint64_t *l2 = (uint64_t *)(g_ram + ((l1[i1] & 0xfffffffff000ULL) - IPA_BASE));
      for (uint64_t i2 = 0; i2 < 512; ++i2) {
        if (!(l2[i2] & 1)) continue;
        uint64_t *l3 = (uint64_t *)(g_ram + ((l2[i2] & 0xfffffffff000ULL) - IPA_BASE));
        for (uint64_t i3 = 0; i3 < 512; ++i3) {
          uint64_t pte = l3[i3];
          if (!(pte & 1) || !(pte & (1ULL << 6))) continue; /* skip unmapped or EL1-only */
          uint64_t va = (i0 << 39) | (i1 << 30) | (i2 << 21) | (i3 << 12);
          if (cur_prot != -1 && va < cur_end) continue;
          int prot = PROT_READ | ((pte & (1ULL << 7)) ? 0 : PROT_WRITE) |
                     ((pte & (1ULL << 54)) ? 0 : PROT_EXEC);
          const char *p_name = HvfLookupNamedVmaLocked(va, va + 4096);
          bool same_name = (cur_name == p_name) || (cur_name && p_name && strcmp(cur_name, p_name) == 0);
          uint64_t span_end = va + 4096;
          const struct HvfLazyVma *flv = HvfFindLazyVmaLocked(va);
          if (flv && flv->file_idx >= 0 && flv->prot == prot && flv->end > span_end) {
            span_end = flv->end;
          }
          if (cur_prot == prot && va == cur_end && same_name) {
            cur_end = span_end;
          } else {
            if (cur_prot != -1) {
              pos = EmitGuestMapLineLocked(buf, pos, cap, cur_start, cur_end, cur_prot, smaps);
            }
            cur_start = va;
            cur_end = span_end;
            cur_prot = prot;
            cur_name = p_name;
          }
        }
      }
    }
  }
  if (cur_prot != -1) {
    pos = EmitGuestMapLineLocked(buf, pos, cap, cur_start, cur_end, cur_prot, smaps);
  }
  pthread_mutex_unlock(&g_mmu_mu);
  return pos;
}

static int OpenSyntheticProc(const char *raw_gpath) {
  char gpath[256];
  snprintf(gpath, sizeof(gpath), "%s", raw_gpath);
  size_t gplen = strlen(gpath);
  while (gplen > 1 && gpath[gplen - 1] == '/') gpath[--gplen] = '\0';

  if (strcmp(gpath, "/proc") == 0) {
    int fd = open("/dev/null", O_RDONLY);
    if (fd >= 0 && fd < HVF_MAX_GUEST_FD) g_proc_task_fd[fd] = 3;
    return fd;
  }

  /* Parse /proc/self/<leaf> or /proc/<pid>/<leaf> */
  int tpid = -1;
  const char *leaf = NULL;
  if (strncmp(gpath, "/proc/self/", 11) == 0) {
    tpid = (int)getpid();
    leaf = gpath + 11;
  } else if (strncmp(gpath, "/proc/", 6) == 0) {
    char *endp = NULL;
    long pv = strtol(gpath + 6, &endp, 10);
    if (pv > 0 && endp && *endp == '/') {
      tpid = (int)pv;
      leaf = endp + 1;
    }
  }

  if (tpid > 0 && leaf) {
    if (tpid != (int)getpid() && kill((pid_t)tpid, 0) == -1 && errno == ESRCH) {
      return -1;
    }
    if (strcmp(leaf, "task") == 0) {
      int fd = open("/dev/null", O_RDONLY);
      if (fd >= 0 && fd < HVF_MAX_GUEST_FD) g_proc_task_fd[fd] = 1;
      return fd;
    }
    if (strcmp(leaf, "fd") == 0) {
      int fd = open("/dev/null", O_RDONLY);
      if (fd >= 0 && fd < HVF_MAX_GUEST_FD) {
        g_proc_task_fd[fd] = 5;
        g_proc_fd_cursor[fd] = -2;
      }
      return fd;
    }
    if (tpid == (int)getpid() && strncmp(leaf, "fd/", 3) == 0) {
      char *endfd = NULL;
      long tfd = strtol(leaf + 3, &endfd, 10);
      if (endfd && *endfd == '\0' && tfd >= 0 && tfd < HVF_NOFILE_SOFT) {
        return dup((int)tfd);
      }
    }
    if (strcmp(leaf, "environ") == 0) {
      if (tpid == (int)getpid()) return MakeSyntheticReadFd(g_environ_buf, g_environ_len);
      const char *oenv = NULL;
      size_t oelen = 0;
      if (OrbiProcTableLookup(tpid, NULL, NULL, NULL, NULL, NULL, &oenv, &oelen) && oenv) {
        return MakeSyntheticReadFd(oenv, oelen);
      }
      return MakeSyntheticReadFd("", 0);
    }
    if (strcmp(leaf, "cmdline") == 0) {
      if (tpid == (int)getpid()) return MakeSyntheticReadFd(g_cmdline_buf, g_cmdline_len);
      const char *ocmd = NULL;
      size_t oclen = 0;
      if (OrbiProcTableLookup(tpid, NULL, NULL, NULL, &ocmd, &oclen, NULL, NULL) && ocmd) {
        return MakeSyntheticReadFd(ocmd, oclen);
      }
      return MakeSyntheticReadFd("", 0);
    }
    if (tpid == (int)getpid() && (strcmp(leaf, "maps") == 0 || strcmp(leaf, "smaps") == 0)) {
      bool smaps = (strcmp(leaf, "smaps") == 0);
      size_t cap = 262144;
      char *mbuf = malloc(cap);
      if (!mbuf) return -1;
      size_t mlen = FormatGuestMaps(mbuf, cap, smaps);
      int rfd = MakeSyntheticReadFd(mbuf, mlen);
      free(mbuf);
      return rfd;
    }
    if (strcmp(leaf, "status") == 0) {
      char comm_nm[32] = "app";
      int32_t ppid_v = (int32_t)getppid();
      const char *bn = strrchr(g_exe_guest_path, '/');
      snprintf(comm_nm, sizeof(comm_nm), "%s", (bn && bn[1]) ? (bn + 1) : g_exe_guest_path);
      if (tpid != (int)getpid()) {
        (void)OrbiProcTableLookup(tpid, &ppid_v, comm_nm, NULL, NULL, NULL, NULL, NULL);
      }
      long rss_kb = atomic_load_explicit(&g_rss_pages, memory_order_relaxed) * 4L;
      long hwm_kb = atomic_load_explicit(&g_hwm_pages, memory_order_relaxed) * 4L;
      char sbuf[2048];
      int slen = snprintf(sbuf, sizeof(sbuf),
          "Name:\t%s\nState:\tR (running)\nPid:\t%d\nPPid:\t%d\n"
          "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n"
          "VmHWM:\t%8ld kB\nVmRSS:\t%8ld kB\nVmData:\t%8ld kB\nThreads:\t1\n"
          "OrbiBroker:\t%s\nOrbiHwTSO:\t%d\nOrbiWeakMemory:\t%d\nOrbiMetalGPU:\t%d\n"
          "OrbiChaosHits:\t%llu\nOrbiChaosDelays:\t%llu\nOrbiChaosSites:\t%llu\n",
          comm_nm, tpid, (int)ppid_v,
          getuid(), geteuid(), getuid(), geteuid(),
          getgid(), getegid(), getgid(), getegid(),
          hwm_kb, rss_kb, rss_kb,
          g_broker_sock >= 0 ? "scm_rights_enforced" : "direct",
          atomic_load(&g_hw_tso), g_weak_memory ? 1 : 0, g_gpu_enabled ? 1 : 0,
          (unsigned long long)atomic_load_explicit(&g_orbi_chaos_hits, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_orbi_chaos_delays, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_orbi_chaos_sites, memory_order_relaxed));
      return MakeSyntheticReadFd(sbuf, slen > 0 ? (size_t)slen : 0);
    }
    if (strcmp(leaf, "stat") == 0) {
      char comm_nm[32] = "app";
      int32_t ppid_v = (int32_t)getppid();
      const char *bn = strrchr(g_exe_guest_path, '/');
      snprintf(comm_nm, sizeof(comm_nm), "%s", (bn && bn[1]) ? (bn + 1) : g_exe_guest_path);
      if (tpid != (int)getpid()) {
        (void)OrbiProcTableLookup(tpid, &ppid_v, comm_nm, NULL, NULL, NULL, NULL, NULL);
      }
      struct rusage ru = {0};
      getrusage(RUSAGE_SELF, &ru);
      unsigned long uticks = (unsigned long)(ru.ru_utime.tv_sec * 100 + ru.ru_utime.tv_usec / 10000);
      unsigned long sticks = (unsigned long)(ru.ru_stime.tv_sec * 100 + ru.ru_stime.tv_usec / 10000);
      long rss_pg = atomic_load_explicit(&g_rss_pages, memory_order_relaxed);
      char stbuf[1024];
      int stlen = snprintf(stbuf, sizeof(stbuf),
          "%d (%s) R %d %d %d 0 -1 4194304 0 0 0 0 %lu %lu 0 0 20 0 1 0 100 %lu %ld "
          "18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
          tpid, comm_nm, (int)ppid_v, (int)getpgrp(), (int)getsid(0), uticks, sticks,
          (unsigned long)(rss_pg * 4096UL), rss_pg);
      return MakeSyntheticReadFd(stbuf, stlen > 0 ? (size_t)stlen : 0);
    }
  }

  char content[16384];
  int len = -1;
  if (strcmp(gpath, "/proc/cpuinfo") == 0) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    if (ncpu > 32) ncpu = 32;
    size_t pos = 0;
    for (long i = 0; i < ncpu; ++i) {
      int n = snprintf(content + pos, sizeof(content) - pos,
          "processor\t: %ld\nBogoMIPS\t: 48.00\n"
          "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp lrcpc dcpop uscat%s\n"
          "CPU implementer\t: 0x61\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0x000\n"
          "model name\t: Apple Silicon HVF 4KB-Ring\n\n",
          i, atomic_load(&g_hw_tso) ? " apple_hw_tso" : "");
      if (n <= 0 || (size_t)n >= sizeof(content) - pos) break;
      pos += (size_t)n;
    }
    len = (int)pos;
  } else if (strcmp(gpath, "/proc/loadavg") == 0) {
    double avg[3] = {0.0, 0.0, 0.0};
    (void)getloadavg(avg, 3);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    len = snprintf(content, sizeof(content), "%.2f %.2f %.2f 1/%ld %d\n",
                   avg[0], avg[1], avg[2], ncpu, (int)getpid());
  } else if (strcmp(gpath, "/proc/uptime") == 0) {
    struct timespec uts;
    OrbiRrClockGettime(ORBI_CLK_MONOTONIC, CLOCK_UPTIME_RAW, &uts);
    double up = (double)uts.tv_sec + (double)uts.tv_nsec / 1e9;
    len = snprintf(content, sizeof(content), "%.2f %.2f\n", up, up * 0.5);
  } else if (strcmp(gpath, "/proc/meminfo") == 0) {
    long tot_kb = (long)(g_ram_size / 1024);
    long used_kb = atomic_load_explicit(&g_rss_pages, memory_order_relaxed) * 4L;
    len = snprintf(content, sizeof(content),
        "MemTotal:       %8ld kB\nMemFree:        %8ld kB\nMemAvailable:   %8ld kB\n",
        tot_kb, tot_kb - used_kb, tot_kb - used_kb);
  } else if (strcmp(gpath, "/proc/sys/net/core/somaxconn") == 0) {
    len = snprintf(content, sizeof(content), "4096\n");
  } else if (strcmp(gpath, "/proc/sys/vm/overcommit_memory") == 0) {
    len = snprintf(content, sizeof(content), "1\n");
  } else if (strcmp(gpath, "/sys/kernel/mm/transparent_hugepage/enabled") == 0) {
    len = snprintf(content, sizeof(content), "always [madvise] never\n");
  }
  if (len < 0) return -1;
  return MakeSyntheticReadFd(content, (size_t)len);
}

/* ==================== Per-Thread vCPU Execution Context ==================== */
struct HvfSigAction {
  uint64_t handler;  /* 0=SIG_DFL, 1=SIG_IGN, else guest VA */
  uint64_t flags;
  uint64_t restorer;
  uint64_t mask;
};

static pthread_mutex_t g_sig_mu = PTHREAD_MUTEX_INITIALIZER;
static struct HvfSigAction g_sigactions[65];
static _Atomic uint64_t g_proc_sigpending = 0;
static _Atomic uint32_t g_sig_ulock_seq = 0;

struct VcpuThreadArgs {
  uint64_t regs[31];
  hv_simd_fp_uchar16_t simd[32];
  uint64_t fpcr;
  uint64_t fpsr;
  uint64_t entry_pc;
  uint64_t sp_el0;
  uint64_t tls_el0;
  uint64_t clear_tid_va;
  uint64_t altstack[3]; /* Linux stack_t: ss_sp, ss_flags, ss_size */
  uint64_t sigmask;
  _Atomic uint64_t pending_sigs;
  bool has_simd;
  bool is_vm_tracer;
  bool lazy_fv_wait;
  int tid;
};

static void ConfigureVcpuMmu(hv_vcpu_t vcpu) {
  uint64_t mmfr0 = 0;
  hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ID_AA64MMFR0_EL1, &mmfr0);
  uint64_t ips = mmfr0 & 0x7ULL;
  if (ips > 2ULL) ips = 2ULL; /* Clamp to 40-bit PA (1 TB) <= hardware PARange on M1..M4 */
  /* 48-bit EL0 TTBR0 (T0SZ=16, TG0=4KB, TBI0=1) + 48-bit EL1 TTBR1 (T1SZ=16, TG1=0b10 4KB) */
  uint64_t tcr = 16ULL | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) |
                 (16ULL << 16) | (1ULL << 24) | (1ULL << 26) | (3ULL << 28) | (2ULL << 30) |
                 (ips << 32) | (1ULL << 37);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_MAIR_EL1, 0x00ffULL);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TCR_EL1, tcr);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TTBR0_EL1, g_l0_ipa);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TTBR1_EL1, g_k_l0_ipa);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_VBAR_EL1, VBAR_VA);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CPACR_EL1, 3ULL << 20);
  /* Trap EL0 CNTVCT_EL0 reads into EC=0x18 ONLY when time-warp or record/replay is active! */
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTKCTL_EL1,
                      (g_orbi_warp_enabled || g_orbi_rr_enabled) ? 0ULL : 3ULL);

  uint64_t sctlr = 0;
  hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SCTLR_EL1, &sctlr);
  sctlr |= (1ULL << 0) | (1ULL << 2) | (1ULL << 12) | (1ULL << 15) | (1ULL << 26);
  sctlr &= ~((1ULL << 1) | (1ULL << 3) | (1ULL << 4));
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SCTLR_EL1, sctlr);

  /* Enable Apple Silicon Hardware TSO inside HVF EL1 unless --weak-memory was requested */
  if (!g_weak_memory) {
    uint64_t actlr = 0;
    if (hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr) == HV_SUCCESS) {
      if (hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, actlr | (1ULL << 1)) == HV_SUCCESS) {
        uint64_t verify_actlr = 0;
        if (hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &verify_actlr) == HV_SUCCESS &&
            (verify_actlr & (1ULL << 1))) {
          atomic_store(&g_hw_tso, 1);
        }
      }
    }
  } else {
    atomic_store(&g_hw_tso, 0);
  }
}

struct HvfSharedFileMap {
  bool in_use;
  uint64_t va;
  size_t len;
  int fd;
  off_t off;
};
static struct HvfSharedFileMap g_shared_fmaps[32];
static pthread_mutex_t g_shfmap_mu = PTHREAD_MUTEX_INITIALIZER;

static void HvfFlushSharedFileMaps(uint64_t va, size_t len, bool unmap_match) {
  pthread_mutex_lock(&g_shfmap_mu);
  for (int i = 0; i < 32; ++i) {
    if (!g_shared_fmaps[i].in_use) continue;
    uint64_t ms = g_shared_fmaps[i].va;
    uint64_t me = ms + g_shared_fmaps[i].len;
    if (len > 0 && (va + len <= ms || va >= me)) continue;
    uint8_t *tmp = malloc(g_shared_fmaps[i].len ? g_shared_fmaps[i].len : 1);
    if (tmp) {
      if (CopyFromGuest(tmp, ms, g_shared_fmaps[i].len) == 0) {
        (void)pwrite(g_shared_fmaps[i].fd, tmp, g_shared_fmaps[i].len, g_shared_fmaps[i].off);
      }
      free(tmp);
    }
    if (unmap_match && (len == 0 || (va <= ms && va + len >= me))) {
      close(g_shared_fmaps[i].fd);
      g_shared_fmaps[i].in_use = false;
    }
  }
  pthread_mutex_unlock(&g_shfmap_mu);
}

static _Atomic int g_shutting_down = 0;

static void ShutdownHvfProcess(hv_vcpu_t vcpu, bool has_vcpu) {
  (void)vcpu;
  (void)has_vcpu;
  if (atomic_exchange(&g_shutting_down, 1)) return;
  HvfFlushSharedFileMaps(0, 0, true);
  OrbiRrFlush();
  /* Do NOT call hv_vm_unmap / hv_vm_destroy while sibling vCPU pthreads may still be
   * mid-hv_vcpu_create or hv_vcpu_run; XNU atomically halts all threads and reclaims
   * the HVF VM cleanly on _Exit(). */
}

/* Active vCPU thread registry for multi-thread Fork-iverse snapshots & LSan ptrace */
struct ActiveVcpuEntry {
  _Atomic int in_use;
  int tid;
  bool is_tracer;
  pthread_t host_pthread;
  _Atomic int wake_only;
  hv_vcpu_t vcpu;
  struct VcpuThreadArgs *targ_ptr;
  _Atomic int in_syscall;
  _Atomic int paused;
  _Atomic int ptrace_stop_req;
  _Atomic int ptrace_stopped;
  _Atomic int wait_stop_pending;
  uint64_t orig_x0;
  uint64_t spsr_el1;
  struct VcpuThreadArgs snap;
};
static struct ActiveVcpuEntry g_active_vcpus[64];
static _Atomic int g_fv_pause_req = 0;
static _Atomic int g_fv_release_siblings = 1;
static _Atomic int g_vm_tracer_tid = 0;
static uint32_t g_vm_tracer_done = 0; /* 0 = none/running, 1 = exited */
static int g_vm_tracer_status = 0;
static void *VcpuWorkerLoop(void *arg);

static int RegisterActiveVcpu(int tid, hv_vcpu_t vcpu, struct VcpuThreadArgs *init_t) {
  for (int i = 0; i < 64; ++i) {
    int exp = 0;
    if (atomic_compare_exchange_strong(&g_active_vcpus[i].in_use, &exp, 1)) {
      g_active_vcpus[i].tid = tid;
      g_active_vcpus[i].is_tracer = init_t->is_vm_tracer;
      g_active_vcpus[i].host_pthread = pthread_self();
      atomic_store(&g_active_vcpus[i].wake_only, 0);
      g_active_vcpus[i].vcpu = vcpu;
      g_active_vcpus[i].targ_ptr = init_t;
      g_active_vcpus[i].snap = *init_t;
      g_active_vcpus[i].orig_x0 = init_t->regs[0];
      g_active_vcpus[i].spsr_el1 = 0;
      atomic_store(&g_active_vcpus[i].in_syscall, 0);
      atomic_store(&g_active_vcpus[i].paused, 0);
      atomic_store(&g_active_vcpus[i].ptrace_stop_req, 0);
      atomic_store(&g_active_vcpus[i].ptrace_stopped, 0);
      atomic_store(&g_active_vcpus[i].wait_stop_pending, 0);
      return i;
    }
  }
  return -1;
}

static void UnregisterActiveVcpu(int slot) {
  if (slot >= 0 && slot < 64) {
    atomic_store(&g_active_vcpus[slot].in_use, 0);
  }
}

static void LoadElfImage(const char *host_path, const char *guest_vma_name, uint64_t load_bias_if_pie,
                         uint64_t *out_base, uint64_t *out_entry,
                         uint64_t *out_phdr, uint16_t *out_phent, uint16_t *out_phnum,
                         char *out_interp, size_t interp_cap);

extern char **environ;

#define ORBI_RAM_BACKING_FD 59993
static int g_ram_backing_fd = -1;

struct ForkSnapshotHdr {
  struct VcpuThreadArgs targ;
  uint32_t num_extra_threads;
  struct VcpuThreadArgs extra_threads[32];
  size_t ram_size;
  size_t stage2_mapped;
  uint64_t l0_ipa;
  uint64_t k_l0_ipa;
  uint64_t pt_cursor;
  uint64_t frame_cursor;
  long rss_pages;
  long hwm_pages;
  long mem_limit_pages;
  uint64_t brk_base;
  uint64_t brk_cur;
  uint64_t mmap_cur;
  uint64_t sparse_cur;
  int lazy_cnt;
  struct HvfLazyVma lazy_vmas[MAX_LAZY_VMAS];
  int lazy_file_cnt;
  struct HvfLazyFile lazy_files[MAX_LAZY_FILES];
  int named_vma_cnt;
  struct HvfNamedVma named_vmas[256];
  char rootfs[PATH_MAX];
  char upper_dir[PATH_MAX];
  char cwd[PATH_MAX];
  char self_bin[PATH_MAX];
  char exe_guest_path[PATH_MAX];
  char proc_shm_path[PATH_MAX];
  struct HvfSigAction sigactions[65];
  size_t cmdline_len;
  char cmdline_buf[16384];
  size_t environ_len;
  char environ_buf[65536];
  struct VolMount vols[16];
  int nvols;
  pid_t feeder_pid;
  uint32_t rr_proc_key;
  uint64_t cloexec_bits[16];
  int num_epolls;
  struct {
    int kqfd;
    int num_ents;
    struct {
      int fd;
      uint32_t events;
      uint64_t data;
    } ents[64];
  } epolls[8];
};

static _Atomic int32_t g_hvf_vsock_p1[HVF_MAX_GUEST_FD]; /* 0 = none, >0 = vsock_id + 1 */

static inline int32_t GetHvfVsockId(int fd) {
  if (fd < 0 || fd >= HVF_MAX_GUEST_FD) return -1;
  return atomic_load(&g_hvf_vsock_p1[fd]) - 1;
}

static inline void SetHvfVsockId(int fd, int32_t vsid) {
  if (fd >= 0 && fd < HVF_MAX_GUEST_FD) {
    atomic_store(&g_hvf_vsock_p1[fd], vsid >= 0 ? (vsid + 1) : 0);
  }
}

static int HvfAllocReplayFd(int want_fd, int32_t vsid, uint64_t fl) {
  int nfd = open("/dev/null", O_RDWR);
  if (nfd < 0) return -EIO;
  if (want_fd >= 0 && want_fd < HVF_MAX_GUEST_FD && nfd != want_fd) {
    if (fcntl(want_fd, F_GETFD) < 0 && dup2(nfd, want_fd) >= 0) {
      close(nfd);
      nfd = want_fd;
    }
  }
  if (fl & 0x800) fcntl(nfd, F_SETFL, O_NONBLOCK);
  if (fl & 0x80000) fcntl(nfd, F_SETFD, FD_CLOEXEC);
  SetHvfVsockId(nfd, vsid);
  return nfd;
}

static int WriteFull(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len > (1 << 20) ? (1 << 20) : len);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int ReadFull(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len > (1 << 20) ? (1 << 20) : len);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

/* ==================== Linux AArch64 Signal Subsystem ==================== */
static int XlatSigLinuxToHost(int lsig) {
  switch (lsig) {
    case 7 /* SIGBUS */: return SIGBUS;
    case 10 /* SIGUSR1 */: return SIGUSR1;
    case 12 /* SIGUSR2 */: return SIGUSR2;
    case 17 /* SIGCHLD */: return SIGCHLD;
    case 18 /* SIGCONT */: return SIGCONT;
    case 19 /* SIGSTOP */: return SIGSTOP;
    case 20 /* SIGTSTP */: return SIGTSTP;
    case 23 /* SIGURG */: return SIGURG;
    default: return (lsig >= 1 && lsig <= 31) ? lsig : 0;
  }
}

static int XlatSigHostToLinux(int hsig) {
  switch (hsig) {
    case SIGBUS: return 7;
    case SIGUSR1: return 10;
    case SIGUSR2: return 12;
    case SIGCHLD: return 17;
    case SIGCONT: return 18;
    case SIGSTOP: return 19;
    case SIGTSTP: return 20;
    case SIGURG: return 23;
    default: return (hsig >= 1 && hsig <= 31) ? hsig : 0;
  }
}

static bool IsLinuxSigDefaultIgnore(int lsig) {
  return lsig == 17 /* SIGCHLD */ || lsig == 18 /* SIGCONT */ ||
         lsig == 23 /* SIGURG */ || lsig == 28 /* SIGWINCH */;
}

static void WakeGuestSignalWaiters(void) {
  atomic_fetch_add_explicit(&g_sig_ulock_seq, 1U, memory_order_release);
  __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, &g_sig_ulock_seq, 0);
  for (int i = 0; i < 64; ++i) {
    if (atomic_load_explicit(&g_active_vcpus[i].in_use, memory_order_relaxed) &&
        !g_active_vcpus[i].is_tracer &&
        !atomic_load_explicit(&g_active_vcpus[i].in_syscall, memory_order_relaxed)) {
      hv_vcpus_exit(&g_active_vcpus[i].vcpu, 1);
      break;
    }
  }
}

static void OnHostSignal(int hsig) {
  int saved_errno = errno;
  if (hsig == SIGURG) {
    pthread_t me = pthread_self();
    for (int i = 0; i < 64; ++i) {
      if (atomic_load_explicit(&g_active_vcpus[i].in_use, memory_order_relaxed) &&
          pthread_equal(g_active_vcpus[i].host_pthread, me) &&
          atomic_exchange_explicit(&g_active_vcpus[i].wake_only, 0, memory_order_acq_rel) != 0) {
        errno = saved_errno;
        return;
      }
    }
  }
  int lsig = XlatSigHostToLinux(hsig);
  if (lsig >= 1 && lsig <= 64) {
    atomic_fetch_or_explicit(&g_proc_sigpending, 1ULL << (lsig - 1), memory_order_release);
    WakeGuestSignalWaiters();
  }
  errno = saved_errno;
}

static void InstallHostSignalBridges(void) {
  const int hsigs[] = {SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2,
                       SIGALRM, SIGVTALRM, SIGPROF, SIGURG, SIGWINCH};
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = OnHostSignal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0; /* No SA_RESTART so blocking host syscalls wake with EINTR for prompt guest delivery! */
  for (size_t i = 0; i < sizeof(hsigs) / sizeof(hsigs[0]); ++i) {
    (void)sigaction(hsigs[i], &sa, NULL);
  }
}

static void MapVdsoTrampolineLocked(void) {
  MapGuestRangeLocked(VDSO_TRAMP_VA, 4096, PROT_READ | PROT_WRITE);
  HvfRecordNamedVmaLocked(VDSO_TRAMP_VA, 4096, "[vdso]");
  uint64_t *slot = GetL3SlotLocked(VDSO_TRAMP_VA, false);
  if (slot && (*slot & 1)) {
    uint32_t *tp = (uint32_t *)(g_ram + ((*slot & 0xfffffffff000ULL) - IPA_BASE));
    tp[0] = 0xd2801168U; /* mov x8, #139 (SYS_rt_sigreturn) */
    tp[1] = 0xd4000001U; /* svc #0                          */
    sys_icache_invalidate(tp, 8);
  }
  ProtectGuestRangeLocked(VDSO_TRAMP_VA, 4096, PROT_READ | PROT_EXEC);
}

/* Byte-exact Linux AArch64 struct rt_sigframe (arch/arm64/kernel/signal.c):
 *   +0    (128B) : siginfo_t
 *   +128  (4560B): struct ucontext (uc_mcontext 16B-aligned at uc+176, __reserved at uc+464)
 *   +4688 (16B)  : struct frame_record { u64 fp; u64 lr; } */
struct HvfRtSigFrame {
  uint8_t siginfo[128];
  uint64_t uc_flags;
  uint64_t uc_link;
  uint64_t uc_stack[3];
  uint64_t uc_sigmask;
  uint8_t uc_sigmask_pad[120];
  uint64_t __uc_pad;
  uint64_t fault_address;
  uint64_t regs[31];
  uint64_t sp;
  uint64_t pc;
  uint64_t pstate;
  uint64_t __mc_pad;
  uint32_t fpsimd_magic;
  uint32_t fpsimd_size;
  uint32_t fpsr;
  uint32_t fpcr;
  hv_simd_fp_uchar16_t simd[32];
  uint32_t end_magic;
  uint32_t end_size;
  uint8_t reserved_tail[3560];
  uint64_t next_fp;
  uint64_t next_lr;
};
_Static_assert(offsetof(struct HvfRtSigFrame, fault_address) == 128 + 176, "uc_mcontext offset");
_Static_assert(offsetof(struct HvfRtSigFrame, regs) == 128 + 184, "mc.regs offset");
_Static_assert(offsetof(struct HvfRtSigFrame, sp) == 128 + 432, "mc.sp offset");
_Static_assert(offsetof(struct HvfRtSigFrame, pc) == 128 + 440, "mc.pc offset");
_Static_assert(offsetof(struct HvfRtSigFrame, pstate) == 128 + 448, "mc.pstate offset");
_Static_assert(offsetof(struct HvfRtSigFrame, fpsimd_magic) == 128 + 464, "mc.__reserved offset");
_Static_assert(offsetof(struct HvfRtSigFrame, next_fp) == 128 + 4560, "sizeof(ucontext_t)");
_Static_assert((sizeof(struct HvfRtSigFrame) & 15) == 0, "rt_sigframe 16B aligned");

static inline uint64_t PendingDeliverableMask(struct VcpuThreadArgs *targ, uint64_t eff_sigmask) {
  uint64_t pend = atomic_load_explicit(&targ->pending_sigs, memory_order_acquire) |
                  atomic_load_explicit(&g_proc_sigpending, memory_order_acquire);
  uint64_t cant_block = (1ULL << (9 - 1)) | (1ULL << (19 - 1));
  return pend & ~(eff_sigmask & ~cant_block);
}

static bool HasActionablePendingSignal(struct VcpuThreadArgs *targ) {
  uint64_t avail = PendingDeliverableMask(targ, targ->sigmask);
  while (avail) {
    int lsig = __builtin_ctzll(avail) + 1;
    uint64_t bit = 1ULL << (lsig - 1);
    pthread_mutex_lock(&g_sig_mu);
    uint64_t h = g_sigactions[lsig].handler;
    pthread_mutex_unlock(&g_sig_mu);
    if (h == 1ULL /* SIG_IGN */ || (h == 0ULL && IsLinuxSigDefaultIgnore(lsig))) {
      atomic_fetch_and_explicit(&targ->pending_sigs, ~bit, memory_order_acq_rel);
      atomic_fetch_and_explicit(&g_proc_sigpending, ~bit, memory_order_acq_rel);
      avail &= ~bit;
      continue;
    }
    return true;
  }
  return false;
}

static bool DeliverPendingSignalToVcpu(hv_vcpu_t vcpu, struct VcpuThreadArgs *targ,
                                       uint64_t *io_elr, uint64_t *io_spsr,
                                       bool use_saved_mask, uint64_t saved_mask,
                                       bool restartable_eintr, uint64_t orig_x0) {
  for (;;) {
    uint64_t avail = PendingDeliverableMask(targ, targ->sigmask);
    if (!avail) return false;
    int lsig = __builtin_ctzll(avail) + 1;
    uint64_t bit = 1ULL << (lsig - 1);
    uint64_t old_t = atomic_fetch_and_explicit(&targ->pending_sigs, ~bit, memory_order_acq_rel);
    uint64_t old_p = 0;
    if (!(old_t & bit)) {
      old_p = atomic_fetch_and_explicit(&g_proc_sigpending, ~bit, memory_order_acq_rel);
      if (!(old_p & bit)) continue;
    }

    pthread_mutex_lock(&g_sig_mu);
    struct HvfSigAction act = g_sigactions[lsig];
    if (act.handler >= 0x1000ULL && (act.flags & 0x80000000ULL /* SA_RESETHAND */)) {
      g_sigactions[lsig].handler = 0;
    }
    pthread_mutex_unlock(&g_sig_mu);

    if (act.handler == 1ULL /* SIG_IGN */) continue;
    if (act.handler == 0ULL /* SIG_DFL */) {
      if (IsLinuxSigDefaultIgnore(lsig)) continue;
      OrbiRrRecordExit(-lsig);
      OrbiProcTableRecordTermSig(getpid(), lsig);
      ShutdownHvfProcess(vcpu, true);
      _Exit(128 + lsig);
    }

    /* Build Linux AArch64 rt_sigframe on guest stack (or sigaltstack if SA_ONSTACK) */
    struct HvfRtSigFrame frame;
    memset(&frame, 0, sizeof(frame));
    *(int32_t *)(frame.siginfo + 0) = lsig;
    if (lsig == 14 /* SIGALRM */ || lsig == 26 /* SIGVTALRM */ || lsig == 27 /* SIGPROF */) {
      *(int32_t *)(frame.siginfo + 8) = 0x80 /* SI_KERNEL */;
    } else {
      *(int32_t *)(frame.siginfo + 16) = (int32_t)getpid();
      *(uint32_t *)(frame.siginfo + 20) = (uint32_t)getuid();
    }
    frame.uc_stack[0] = targ->altstack[0];
    frame.uc_stack[1] = targ->altstack[1];
    frame.uc_stack[2] = targ->altstack[2];
    frame.uc_sigmask = use_saved_mask ? saved_mask : targ->sigmask;

    for (int r = 0; r < 31; ++r) {
      hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), &frame.regs[r]);
    }
    for (int q = 0; q < 32; ++q) {
      hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), &frame.simd[q]);
    }
    uint64_t raw_fpcr = 0, raw_fpsr = 0;
    hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &raw_fpcr);
    hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &raw_fpsr);
    frame.fpsimd_magic = 0x46508001U; /* FPSIMD_MAGIC */
    frame.fpsimd_size = 528U;         /* sizeof(struct fpsimd_context) */
    frame.fpsr = (uint32_t)raw_fpsr;
    frame.fpcr = (uint32_t)raw_fpcr;
    uint64_t cur_sp = 0;
    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &cur_sp);
    frame.sp = cur_sp;
    frame.pc = *io_elr;
    frame.pstate = *io_spsr;

    /* SA_RESTART: rewind PC to re-execute `svc #0` with original X0 after handler returns! */
    if (restartable_eintr && (act.flags & 0x10000000ULL /* SA_RESTART */)) {
      frame.regs[0] = orig_x0;
      frame.pc -= 4ULL;
    }
    frame.next_fp = frame.regs[29];
    frame.next_lr = frame.regs[30];

    uint64_t frame_top = cur_sp - 128ULL; /* preserve 128B redzone if any */
    if ((act.flags & 0x08000000ULL /* SA_ONSTACK */) &&
        !(targ->altstack[1] & 2ULL /* SS_DISABLE */) &&
        targ->altstack[0] != 0 && targ->altstack[2] > sizeof(frame)) {
      uint64_t as_lo = targ->altstack[0];
      uint64_t as_hi = as_lo + targ->altstack[2];
      if (!(cur_sp >= as_lo && cur_sp < as_hi)) {
        frame_top = as_hi;
      }
    }
    uint64_t frame_va = (frame_top - sizeof(frame)) & ~15ULL;
    if (CopyToGuest(frame_va, &frame, sizeof(frame)) < 0) {
      ShutdownHvfProcess(vcpu, true);
      _Exit(139);
    }

    uint64_t restorer = ((act.flags & 0x04000000ULL /* SA_RESTORER */) && act.restorer)
                            ? act.restorer
                            : VDSO_TRAMP_VA;
    uint64_t cant_block = (1ULL << (9 - 1)) | (1ULL << (19 - 1));
    uint64_t base_mask = use_saved_mask ? saved_mask : targ->sigmask;
    uint64_t next_mask = base_mask | act.mask;
    if (!(act.flags & 0x40000000ULL /* SA_NODEFER */)) next_mask |= bit;
    targ->sigmask = next_mask & ~cant_block;

    hv_vcpu_set_reg(vcpu, HV_REG_X0, (uint64_t)lsig);
    hv_vcpu_set_reg(vcpu, HV_REG_X1, (act.flags & 4ULL /* SA_SIGINFO */) ? frame_va : 0ULL);
    hv_vcpu_set_reg(vcpu, HV_REG_X2, (act.flags & 4ULL /* SA_SIGINFO */) ? (frame_va + 128ULL) : 0ULL);
    hv_vcpu_set_reg(vcpu, HV_REG_X29, frame_va + offsetof(struct HvfRtSigFrame, next_fp));
    hv_vcpu_set_reg(vcpu, HV_REG_X30, restorer);
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, frame_va);
    *io_elr = act.handler;
    *io_spsr = 0ULL;
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, act.handler);
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, 0ULL);
    return true;
  }
}

static bool DeliverSyncFaultSignal(hv_vcpu_t vcpu, struct VcpuThreadArgs *targ,
                                   int lsig, int si_code, uint64_t fault_va,
                                   uint64_t *io_elr, uint64_t *io_spsr) {
  if (lsig < 1 || lsig > 64) return false;
  uint64_t bit = 1ULL << (lsig - 1);
  if (targ->sigmask & bit) return false;

  pthread_mutex_lock(&g_sig_mu);
  struct HvfSigAction act = g_sigactions[lsig];
  if (act.handler >= 0x1000ULL && (act.flags & 0x80000000ULL /* SA_RESETHAND */)) {
    g_sigactions[lsig].handler = 0;
  }
  pthread_mutex_unlock(&g_sig_mu);

  if (act.handler < 0x1000ULL) return false;

  struct HvfRtSigFrame frame;
  memset(&frame, 0, sizeof(frame));
  *(int32_t *)(frame.siginfo + 0) = lsig;
  *(int32_t *)(frame.siginfo + 8) = si_code;
  *(uint64_t *)(frame.siginfo + 16) = fault_va; /* si_addr */
  frame.uc_stack[0] = targ->altstack[0];
  frame.uc_stack[1] = targ->altstack[1];
  frame.uc_stack[2] = targ->altstack[2];
  frame.uc_sigmask = targ->sigmask;
  frame.fault_address = fault_va;

  for (int r = 0; r < 31; ++r) {
    hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), &frame.regs[r]);
  }
  for (int q = 0; q < 32; ++q) {
    hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), &frame.simd[q]);
  }
  uint64_t raw_fpcr = 0, raw_fpsr = 0;
  hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &raw_fpcr);
  hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &raw_fpsr);
  frame.fpsimd_magic = 0x46508001U;
  frame.fpsimd_size = 528U;
  frame.fpsr = (uint32_t)raw_fpsr;
  frame.fpcr = (uint32_t)raw_fpcr;
  uint64_t cur_sp = 0;
  hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &cur_sp);
  frame.sp = cur_sp;
  frame.pc = *io_elr;
  frame.pstate = *io_spsr;
  frame.next_fp = frame.regs[29];
  frame.next_lr = frame.regs[30];

  uint64_t frame_top = cur_sp - 128ULL;
  if ((act.flags & 0x08000000ULL /* SA_ONSTACK */) &&
      !(targ->altstack[1] & 2ULL /* SS_DISABLE */) &&
      targ->altstack[0] != 0 && targ->altstack[2] > sizeof(frame)) {
    uint64_t as_lo = targ->altstack[0];
    uint64_t as_hi = as_lo + targ->altstack[2];
    if (!(cur_sp >= as_lo && cur_sp < as_hi)) {
      frame_top = as_hi;
    }
  }
  uint64_t frame_va = (frame_top - sizeof(frame)) & ~15ULL;
  if (CopyToGuest(frame_va, &frame, sizeof(frame)) < 0) {
    return false;
  }

  uint64_t restorer = ((act.flags & 0x04000000ULL /* SA_RESTORER */) && act.restorer)
                          ? act.restorer
                          : VDSO_TRAMP_VA;
  uint64_t cant_block = (1ULL << (9 - 1)) | (1ULL << (19 - 1));
  uint64_t next_mask = targ->sigmask | act.mask;
  if (!(act.flags & 0x40000000ULL /* SA_NODEFER */)) next_mask |= bit;
  targ->sigmask = next_mask & ~cant_block;

  hv_vcpu_set_reg(vcpu, HV_REG_X0, (uint64_t)lsig);
  hv_vcpu_set_reg(vcpu, HV_REG_X1, (act.flags & 4ULL /* SA_SIGINFO */) ? frame_va : 0ULL);
  hv_vcpu_set_reg(vcpu, HV_REG_X2, (act.flags & 4ULL /* SA_SIGINFO */) ? (frame_va + 128ULL) : 0ULL);
  hv_vcpu_set_reg(vcpu, HV_REG_X29, frame_va + offsetof(struct HvfRtSigFrame, next_fp));
  hv_vcpu_set_reg(vcpu, HV_REG_X30, restorer);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, frame_va);
  *io_elr = act.handler;
  *io_spsr = 0ULL;
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, act.handler);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, 0ULL);
  return true;
}

static void *VcpuWorkerLoop(void *);

/* Host CPU-time profiler thread for ITIMER_VIRTUAL (1 -> SIGVTALRM=26) & ITIMER_PROF (2 -> SIGPROF=27).
 * Avoids arming XNU's Mach AST_BSD thread prof timer directly on HVF vCPU threads, which stalls hv_vcpu_run,
 * while delivering exact CPU-time-gated signals via cross-thread hv_vcpus_exit(). */
static pthread_mutex_t g_cpu_itim_mu = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_cpu_itim_pid = 0;
static int64_t g_cpu_itim_rem_us[3];
static int64_t g_cpu_itim_int_us[3];
static int64_t g_cpu_itim_last_us[3];

static int64_t HvfReadCpuTimeUs(int which) {
  struct rusage ru = {0};
  getrusage(RUSAGE_SELF, &ru);
  int64_t u = (int64_t)ru.ru_utime.tv_sec * 1000000LL + (int64_t)ru.ru_utime.tv_usec;
  if (which == 2 /* ITIMER_PROF */) {
    u += (int64_t)ru.ru_stime.tv_sec * 1000000LL + (int64_t)ru.ru_stime.tv_usec;
  }
  return u;
}

static void *HvfCpuItimerLoop(void *arg) {
  (void)arg;
  for (;;) {
    bool any_active = false;
    pthread_mutex_lock(&g_cpu_itim_mu);
    for (int w = 1; w <= 2; ++w) {
      if (g_cpu_itim_rem_us[w] <= 0) continue;
      any_active = true;
      int64_t now_us = HvfReadCpuTimeUs(w);
      int64_t delta = now_us - g_cpu_itim_last_us[w];
      if (delta < 0) delta = 0;
      g_cpu_itim_last_us[w] = now_us;
      g_cpu_itim_rem_us[w] -= delta;
      if (g_cpu_itim_rem_us[w] <= 0) {
        int lsig = (w == 1) ? 26 /* SIGVTALRM */ : 27 /* SIGPROF */;
        g_cpu_itim_rem_us[w] = (g_cpu_itim_int_us[w] > 0) ? g_cpu_itim_int_us[w] : 0;
        pthread_mutex_unlock(&g_cpu_itim_mu);
        atomic_fetch_or_explicit(&g_proc_sigpending, 1ULL << (lsig - 1), memory_order_release);
        WakeGuestSignalWaiters();
        pthread_mutex_lock(&g_cpu_itim_mu);
      }
    }
    pthread_mutex_unlock(&g_cpu_itim_mu);
    usleep(any_active ? 1000 : 10000);
  }
  return NULL;
}

static void EnsureCpuItimerThreadLocked(void) {
  pid_t me = getpid();
  if (g_cpu_itim_pid != me) {
    g_cpu_itim_pid = me;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, HvfCpuItimerLoop, NULL) != 0) {
      g_cpu_itim_pid = 0;
    }
    pthread_attr_destroy(&attr);
  }
}

static int64_t DispatchArm64LinuxSyscall(hv_vcpu_t vcpu, struct VcpuThreadArgs *targ,
                                         uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                         uint64_t a3, uint64_t a4, uint64_t a5, bool *need_tlb_flush) {
  static int trace_mode = -1;
  if (trace_mode < 0) trace_mode = getenv("ORBI_TRACE_HVF") ? 1 : 0;
  if (trace_mode) {
    fprintf(stderr, "[hvf tid=%d] -> nr=%llu (0x%llx, 0x%llx, 0x%llx, 0x%llx)\n",
            targ->tid, (unsigned long long)nr, (unsigned long long)a0,
            (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a3);
  }
  switch (nr) {
    case 17: { /* getcwd(buf, size) */
      size_t l = strlen(g_cwd) + 1;
      if (a1 < l) return -ERANGE;
      if (CopyToGuest(a0, g_cwd, l) < 0) return -EFAULT;
      return (int64_t)l;
    }
    case 19: { /* eventfd2(initval, flags) */
      int pfds[2];
      if (pipe(pfds) < 0) return -XlatErrnoToLinux(errno);
      pfds[1] = OrbiMoveToHighFd(pfds[1], 58600);
      if (a1 & 0x800 /* EFD_NONBLOCK */) fcntl(pfds[0], F_SETFL, O_NONBLOCK);
      fcntl(pfds[1], F_SETFL, O_NONBLOCK);
      if (a1 & 0x80000 /* EFD_CLOEXEC */) {
        fcntl(pfds[0], F_SETFD, FD_CLOEXEC);
        fcntl(pfds[1], F_SETFD, FD_CLOEXEC);
      }
      if (pfds[0] >= 0 && pfds[0] < HVF_MAX_GUEST_FD) {
        g_eventfd_wfd[pfds[0]] = pfds[1];
      }
      if (a0 > 0) { uint64_t v = a0; (void)write(pfds[1], &v, 8); }
      return pfds[0];
    }
    case 20: { /* epoll_create1(flags) */
      int kq = kqueue();
      if (kq < 0) return -XlatErrnoToLinux(errno);
      if (a0 & 0x80000) fcntl(kq, F_SETFD, FD_CLOEXEC);
      pthread_mutex_lock(&g_ep_mu);
      for (int i = 0; i < 32; ++i) {
        if (!g_hvf_epolls[i].in_use) {
          memset(&g_hvf_epolls[i], 0, sizeof(g_hvf_epolls[i]));
          g_hvf_epolls[i].in_use = true;
          g_hvf_epolls[i].owner_pid = getpid();
          g_hvf_epolls[i].kqfd = kq;
          break;
        }
      }
      pthread_mutex_unlock(&g_ep_mu);
      return kq;
    }
    case 21: { /* epoll_ctl(epfd, op, fd, event) */
      int epfd = (int)a0, op = (int)a1, fd = (int)a2;
      if (fd < 0 || fd >= HVF_MAX_GUEST_FD) return -EBADF;
      struct EpollEventArm64 gev = {0};
      if (op == 1 || op == 3) {
        if (CopyFromGuest(&gev, a3, sizeof(gev)) < 0) return -EFAULT;
      }
      bool is_vsock_replay = (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay() && GetHvfVsockId(fd) >= 0);
      pthread_mutex_lock(&g_ep_mu);
      struct HvfEpoll *ep = GetHvfEpollLocked(epfd);
      if (!ep) {
        pthread_mutex_unlock(&g_ep_mu);
        return -EBADF;
      }
      struct kevent chg[2];
      int n = 0;
      struct timespec zts = {0, 0};
      uint16_t extra = (gev.events & 0x80000000u) ? EV_CLEAR : 0;
      if (op == 1 || op == 3) {
        if (!is_vsock_replay) {
          EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)fd);
          if (gev.events & 0x004) {
            EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE | extra, 0, 0, (void *)(intptr_t)fd);
          } else if (ep->fds[fd].active && (ep->fds[fd].events & 0x004)) {
            EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
          }
          for (int k = 0; k < n; ++k) (void)kevent(epfd, &chg[k], 1, NULL, 0, &zts);
        }
        ep->fds[fd].active = true;
        ep->fds[fd].events = gev.events;
        ep->fds[fd].data = gev.data;
        if (fd + 1 > ep->max_bound) ep->max_bound = fd + 1;
        if (is_vsock_replay) {
          struct kevent ukev[2];
          EV_SET(&ukev[0], 0xfffffffeUL, EVFILT_USER, EV_ADD | EV_ONESHOT, 0, 0, (void *)(intptr_t)-1);
          EV_SET(&ukev[1], 0xfffffffeUL, EVFILT_USER, 0, NOTE_TRIGGER, 0, (void *)(intptr_t)-1);
          (void)kevent(epfd, ukev, 2, NULL, 0, &zts);
        }
      } else if (op == 2) {
        if (!is_vsock_replay) {
          EV_SET(&chg[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
          EV_SET(&chg[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
          (void)kevent(epfd, chg, 2, NULL, 0, &zts);
        }
        ep->fds[fd].active = false;
      }
      pthread_mutex_unlock(&g_ep_mu);
      return 0;
    }
    case 22:    /* epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask, sigsetsize) */
    case 441: { /* epoll_pwait2(epfd, events, maxevents, timeout_ts, sigmask, sigsetsize) */
      int epfd = (int)a0, maxev = (int)a2;
      int tms = -1;
      if (nr == 22) {
        tms = (int)a3;
      } else if (a3) {
        int64_t ets[2] = {0, 0};
        if (CopyFromGuest(ets, a3, 16) < 0) return -14 /* -EFAULT */;
        int64_t ns = ets[0] * 1000000000LL + ets[1];
        tms = ns <= 0 ? 0 : (int)((ns + 999999LL) / 1000000LL);
      }
      if (maxev <= 0) return -EINVAL;
      pthread_mutex_lock(&g_ep_mu);
      bool valid_ep = (GetHvfEpollLocked(epfd) != NULL);
      pthread_mutex_unlock(&g_ep_mu);
      if (!valid_ep) return -EBADF;
      int cap = maxev > 128 ? 128 : maxev;
      struct EpollEventArm64 out[128];
      int out_fds[128];
      int cnt = 0;
      int waited_ms = 0;

      for (;;) {
        bool has_vsock = false;
        if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
          pthread_mutex_lock(&g_ep_mu);
          struct HvfEpoll *epv = GetHvfEpollLocked(epfd);
          if (epv) {
            for (int fd = 0; fd < epv->max_bound && cnt < cap; ++fd) {
              if (!epv->fds[fd].active) continue;
              int32_t vsid = GetHvfVsockId(fd);
              if (vsid < 0) continue;
              has_vsock = true;
              uint32_t lev = OrbiVsockPollEvents(vsid, epv->fds[fd].events);
              if (!lev) continue;
              out_fds[cnt] = fd;
              out[cnt].events = lev;
              out[cnt]._pad = 0;
              out[cnt].data = epv->fds[fd].data;
              ++cnt;
            }
          }
          pthread_mutex_unlock(&g_ep_mu);
          if (cnt > 0) {
            CopyToGuest(a1, out, (size_t)cnt * sizeof(out[0]));
            return cnt;
          }
        }

        struct kevent kevs[256];
        int n = 0;
        if (has_vsock) {
          if (!OrbiVsockAnyRemainingWork()) OrbiVsockCheckIdleExhausted();
          struct timespec ts = {0, tms == 0 ? 0 : 1000000L};
          n = kevent(epfd, NULL, 0, kevs, cap * 2, &ts);
          waited_ms += 1;
        } else if (__builtin_expect(g_orbi_warp_enabled, 0) && tms != 0) {
          int64_t target_v = (tms > 0) ? (OrbiRrNowVirtMonoNs() + (int64_t)tms * 1000000LL) : 0;
          OrbiRrEnterBlocking(target_v);
          for (;;) {
            struct timespec ts = {0, 1500000L}, *tsp = (tms < 0) ? NULL : &ts;
            if (target_v > 0) {
              int64_t rv = target_v - OrbiRrNowVirtMonoNs();
              if (rv <= 0) { n = 0; break; }
              if (rv < 1500000LL) ts.tv_nsec = (long)rv;
            }
            n = kevent(epfd, NULL, 0, kevs, cap * 2, tsp);
            if (n != 0 || tms < 0) break;
            if (OrbiRrIdleTick(target_v)) break;
          }
          OrbiRrLeaveBlocking();
        } else {
          struct timespec ts, *tsp = NULL;
          if (tms >= 0) {
            ts.tv_sec = tms / 1000;
            ts.tv_nsec = (tms % 1000) * 1000000L;
            tsp = &ts;
          }
          n = kevent(epfd, NULL, 0, kevs, cap * 2, tsp);
        }
        if (n < 0) {
          return -((errno == EINTR) ? 4 : XlatErrnoToLinux(errno));
        }
        pthread_mutex_lock(&g_ep_mu);
        struct HvfEpoll *ep = GetHvfEpollLocked(epfd);
        if (ep) {
          for (int i = 0; i < n; ++i) {
            int fd = (int)(intptr_t)kevs[i].udata;
            if (fd < 0 || fd >= HVF_MAX_GUEST_FD || !ep->fds[fd].active) continue;
            uint32_t lev = 0;
            if (kevs[i].filter == EVFILT_READ && (ep->fds[fd].events & 1)) lev |= 1;
            if (kevs[i].filter == EVFILT_WRITE && (ep->fds[fd].events & 4)) lev |= 4;
            if (kevs[i].flags & EV_EOF) lev |= 0x10 | ((ep->fds[fd].events & 0x2000) ? 0x2000 : 0);
            if (!lev) continue;
            int m_idx = -1;
            for (int j = 0; j < cnt; ++j) if (out_fds[j] == fd) { m_idx = j; break; }
            if (m_idx >= 0) out[m_idx].events |= lev;
            else if (cnt < cap) {
              out_fds[cnt] = fd;
              out[cnt].events = lev;
              out[cnt]._pad = 0;
              out[cnt].data = ep->fds[fd].data;
              ++cnt;
            }
          }
        }
        pthread_mutex_unlock(&g_ep_mu);
        if (cnt > 0 || !has_vsock || tms == 0 || (tms > 0 && waited_ms >= tms)) break;
      }
      if (cnt > 0) CopyToGuest(a1, out, (size_t)cnt * sizeof(out[0]));
      return cnt;
    }
    case 23: { int r = dup((int)a0); return r < 0 ? -XlatErrnoToLinux(errno) : r; }
    case 24: {
      if (a0 == a1) return -EINVAL;
      HvfEpollOnClose((int)a1);
      int r = dup2((int)a0, (int)a1);
      if (r >= 0 && (a2 & 0x80000)) fcntl(r, F_SETFD, FD_CLOEXEC);
      return r < 0 ? -XlatErrnoToLinux(errno) : r;
    }
    case 25: { /* fcntl */
      int fd = (int)a0, cmd = (int)a1;
      if (cmd == 0 /* F_DUPFD */) { int r = fcntl(fd, F_DUPFD, (int)a2); return r < 0 ? -XlatErrnoToLinux(errno) : r; }
      if (cmd == 1030 /* F_DUPFD_CLOEXEC */) {
        int r = fcntl(fd, F_DUPFD_CLOEXEC, (int)a2);
        return r < 0 ? -XlatErrnoToLinux(errno) : r;
      }
      if (cmd == 1 /* F_GETFD */) { int r = fcntl(fd, F_GETFD); return r < 0 ? -XlatErrnoToLinux(errno) : r; }
      if (cmd == 2 /* F_SETFD */) { int r = fcntl(fd, F_SETFD, (int)a2); return r < 0 ? -XlatErrnoToLinux(errno) : r; }
      if (cmd == 3 /* F_GETFL */) {
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0) return -XlatErrnoToLinux(errno);
        int lfl = fl & 3;
        if (fl & O_NONBLOCK) lfl |= 0x800;
        if (fl & O_APPEND) lfl |= 0x400;
        return lfl;
      }
      if (cmd == 4 /* F_SETFL */) {
        int hfl = ((a2 & 0x800) ? O_NONBLOCK : 0) | ((a2 & 0x400) ? O_APPEND : 0);
        return fcntl(fd, F_SETFL, hfl) < 0 ? -XlatErrnoToLinux(errno) : 0;
      }
      return 0;
    }
    case 26: { /* inotify_init1(flags) -> backed by macOS kqueue EVFILT_VNODE! */
      int kq = kqueue();
      if (kq < 0) return -XlatErrnoToLinux(errno);
      if (a0 & 0x800 /* IN_NONBLOCK */) fcntl(kq, F_SETFL, O_NONBLOCK);
      if (a0 & 0x80000 /* IN_CLOEXEC */) fcntl(kq, F_SETFD, FD_CLOEXEC);
      pthread_mutex_lock(&g_ino_mu);
      for (int i = 0; i < 64; ++i) {
        if (!g_inotify[i].active) {
          memset(&g_inotify[i], 0, sizeof(g_inotify[i]));
          g_inotify[i].active = true;
          g_inotify[i].kq = kq;
          g_inotify[i].next_wd = 1;
          break;
        }
      }
      pthread_mutex_unlock(&g_ino_mu);
      return kq;
    }
    case 27: { /* inotify_add_watch(fd, pathname, mask) */
      char gp[PATH_MAX], hp[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      int vfd = -1;
      if (g_broker_sock >= 0) vfd = BrokerCall(BROKER_OP_OPEN, -100, gp, O_EVTONLY, 0, NULL, NULL, 0);
      else if (ResolvePath(-100, gp, hp, sizeof(hp)) >= 0) vfd = open(hp, O_EVTONLY);
      if (vfd < 0) return -ENOENT;
      int wd = -ENOSPC;
      pthread_mutex_lock(&g_ino_mu);
      for (int i = 0; i < 64; ++i) {
        if (g_inotify[i].active && g_inotify[i].kq == (int)a0) {
          for (int w = 0; w < 64; ++w) {
            if (g_inotify[i].watches[w].wd == 0) {
              wd = g_inotify[i].next_wd++;
              g_inotify[i].watches[w].wd = wd;
              g_inotify[i].watches[w].vnode_fd = vfd;
              const char *bn = strrchr(gp, '/');
              snprintf(g_inotify[i].watches[w].name, sizeof(g_inotify[i].watches[w].name), "%s", bn ? bn + 1 : gp);
              struct kevent kev;
              EV_SET(&kev, (uintptr_t)vfd, EVFILT_VNODE, EV_ADD | EV_ENABLE | EV_CLEAR,
                     NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE | NOTE_RENAME, 0, (void *)(intptr_t)wd);
              kevent((int)a0, &kev, 1, NULL, 0, NULL);
              break;
            }
          }
          break;
        }
      }
      pthread_mutex_unlock(&g_ino_mu);
      if (wd < 0) close(vfd);
      return wd;
    }
    case 28: { /* inotify_rm_watch(fd, wd) */
      pthread_mutex_lock(&g_ino_mu);
      for (int i = 0; i < 64; ++i) {
        if (g_inotify[i].active && g_inotify[i].kq == (int)a0) {
          for (int w = 0; w < 64; ++w) {
            if (g_inotify[i].watches[w].wd == (int)a1) {
              close(g_inotify[i].watches[w].vnode_fd);
              g_inotify[i].watches[w].wd = 0;
              break;
            }
          }
        }
      }
      pthread_mutex_unlock(&g_ino_mu);
      return 0;
    }
    case 29: { /* ioctl */
      if ((int)a0 == ORBI_CTL_FD &&
          (a1 == ORBI_IOC_FORKIVERSE || a1 == ORBI_IOC_FORKIVERSE_EX || a1 == ORBI_IOC_FORKIVERSE_CALLER_ONLY)) {
        /* Capability 1: Zero-Disk-Write Copy-on-Write Fork-iverse Engine! */
        struct OrbiForkiverseReq freq;
        if (CopyFromGuest(&freq, a2, sizeof(freq)) < 0) return -EFAULT;
        uint32_t nb = freq.num_branches;
        if (nb == 0 || nb > 128) return -EINVAL;
        bool caller_only = (a1 == ORBI_IOC_FORKIVERSE_CALLER_ONLY);

        uint64_t t_start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);

        /* Quiesce any sibling vCPU threads so parent MAP_SHARED RAM is frozen cleanly during CoW run */
        atomic_store(&g_fv_pause_req, 1);
        for (int s = 0; s < 64; ++s) {
          if (!atomic_load(&g_active_vcpus[s].in_use) || g_active_vcpus[s].tid == targ->tid) continue;
          if (!atomic_load(&g_active_vcpus[s].in_syscall)) {
            hv_vcpus_exit(&g_active_vcpus[s].vcpu, 1);
            for (int w = 0; w < 2000 && !atomic_load(&g_active_vcpus[s].paused) &&
                            !atomic_load(&g_active_vcpus[s].in_syscall); ++w) {
              usleep(10);
            }
          }
        }

        struct VcpuThreadArgs snap_t = {0};
        for (int r = 0; r < 31; ++r) hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), &snap_t.regs[r]);
        for (int q = 0; q < 32; ++q) hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), &snap_t.simd[q]);
        hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &snap_t.fpcr);
        hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &snap_t.fpsr);
        snap_t.has_simd = true;
        snap_t.regs[0] = 0; /* ioctl returns 0 inside each branch universe */
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &snap_t.entry_pc);
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &snap_t.sp_el0);
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL0, &snap_t.tls_el0);

        char snap_file[PATH_MAX];
        snprintf(snap_file, sizeof(snap_file), "%s/tmp/.orbi_fv_%d_XXXXXX",
                 g_upper_dir[0] ? g_upper_dir : g_rootfs, getpid());
        int sfd = mkstemp(snap_file);
        if (sfd < 0) {
          atomic_store(&g_fv_pause_req, 0);
          return -EIO;
        }
        struct ForkSnapshotHdr *hdr = calloc(1, sizeof(*hdr));
        hdr->targ = snap_t;
        if (!caller_only) {
          for (int s = 0; s < 64; ++s) {
            if (atomic_load(&g_active_vcpus[s].in_use) && !g_active_vcpus[s].is_tracer &&
                g_active_vcpus[s].tid != targ->tid && hdr->num_extra_threads < 32) {
              hdr->extra_threads[hdr->num_extra_threads++] = g_active_vcpus[s].snap;
            }
          }
        }
        hdr->ram_size = g_ram_size;
        hdr->stage2_mapped = g_stage2_mapped;
        hdr->l0_ipa = g_l0_ipa;
        hdr->k_l0_ipa = g_k_l0_ipa;
        hdr->pt_cursor = g_pt_cursor;
        hdr->frame_cursor = g_frame_cursor;
        hdr->rss_pages = atomic_load(&g_rss_pages);
        hdr->hwm_pages = atomic_load(&g_hwm_pages);
        hdr->mem_limit_pages = g_mem_limit_pages;
        hdr->brk_base = g_brk_base;
        hdr->brk_cur = g_brk_cur;
        hdr->mmap_cur = g_mmap_cur;
        hdr->sparse_cur = g_hvf_sparse_cur;
        hdr->lazy_cnt = g_hvf_lazy_cnt;
        memcpy(hdr->lazy_vmas, g_hvf_lazy_vmas, sizeof(g_hvf_lazy_vmas));
        hdr->lazy_file_cnt = g_lazy_file_cnt;
        memcpy(hdr->lazy_files, g_lazy_files, sizeof(g_lazy_files));
        hdr->named_vma_cnt = g_named_vma_cnt;
        memcpy(hdr->named_vmas, g_named_vmas, sizeof(g_named_vmas));
        memcpy(hdr->rootfs, g_rootfs, sizeof(hdr->rootfs));
        memcpy(hdr->upper_dir, g_upper_dir, sizeof(hdr->upper_dir));
        memcpy(hdr->cwd, g_cwd, sizeof(hdr->cwd));
        memcpy(hdr->self_bin, g_self_bin, sizeof(hdr->self_bin));
        memcpy(hdr->exe_guest_path, g_exe_guest_path, sizeof(hdr->exe_guest_path));
        snprintf(hdr->proc_shm_path, sizeof(hdr->proc_shm_path), "%s", OrbiProcShmGetPath());
        pthread_mutex_lock(&g_sig_mu);
        memcpy(hdr->sigactions, g_sigactions, sizeof(g_sigactions));
        pthread_mutex_unlock(&g_sig_mu);
        hdr->cmdline_len = g_cmdline_len;
        memcpy(hdr->cmdline_buf, g_cmdline_buf, g_cmdline_len);
        hdr->environ_len = g_environ_len;
        memcpy(hdr->environ_buf, g_environ_buf, g_environ_len);
        memcpy(hdr->vols, g_vols, sizeof(hdr->vols));
        hdr->nvols = g_nvols;
        uint32_t num_extra = hdr->num_extra_threads;
        (void)WriteFull(sfd, hdr, sizeof(*hdr));
        free(hdr);
        close(sfd);

        /* Sliding concurrency window (<= 24 concurrent HVF VM instances across M-series cores)
         * so 64-128 multi-vCPU branches never trip macOS HVF's system-wide vCPU cap! */
        const uint32_t kMaxInflight = 64;
        pid_t pids[128] = {0};
        int32_t exit_codes[128];
        for (int ec = 0; ec < 128; ++ec) exit_codes[ec] = -1;
        uint32_t next_b = 0, inflight = 0;
        int winner = -1;
        while (next_b < nb || inflight > 0) {
          while (next_b < nb && inflight < kMaxInflight) {
            char b_str[16], va_str[32], rfd_str[16];
            snprintf(b_str, sizeof(b_str), "%u", next_b);
            snprintf(va_str, sizeof(va_str), "%llu", (unsigned long long)a2);
            snprintf(rfd_str, sizeof(rfd_str), "%d", g_ram_backing_fd);
            char *bargv[] = {g_self_bin, "--forkiverse-branch", snap_file, rfd_str, b_str, va_str, g_rootfs, NULL};
            if (posix_spawn(&pids[next_b], g_self_bin, NULL, NULL, bargv, environ) == 0 && pids[next_b] > 0) {
              inflight++;
            }
            next_b++;
          }
          if (inflight > 0) {
            int st = 0;
            pid_t done = waitpid(-1, &st, 0);
            if (done > 0) {
              for (uint32_t k = 0; k < next_b; ++k) {
                if (pids[k] == done) {
                  pids[k] = 0;
                  inflight--;
                  if (WIFEXITED(st)) {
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
        unlink(snap_file);
        atomic_store(&g_fv_pause_req, 0);
        if (num_extra > 0) usleep(300);

        freq.winning_branch = winner;
        freq.out_branch_id = UINT64_MAX;
        freq.out_elapsed_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t_start;
        CopyToGuest(a2, &freq, sizeof(freq));
        if (a1 == ORBI_IOC_FORKIVERSE_EX) {
          CopyToGuest(a2 + sizeof(freq), exit_codes, sizeof(exit_codes));
        }
        return 0;
      }
      if ((int)a0 == ORBI_METAL_FD) {
        if (!g_gpu_enabled) return -EACCES;
        if (a1 == ORBI_METAL_IOC_INFO) {
          struct OrbiMetalInfo info;
          if (OrbiMetalGetInfo(&info) != 0) return -ENODEV;
          CopyToGuest(a2, &info, sizeof(info));
          return 0;
        }
        if (a1 == ORBI_METAL_IOC_DISPATCH) {
          struct OrbiMetalDispatchReq req;
          if (CopyFromGuest(&req, a2, sizeof(req)) < 0) return -EFAULT;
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
          size_t off_a = 0, off_b = 0, off_c = 0;
          if (GuestContigSlabOffset(req.va_a, len_a, &off_a) < 0 ||
              GuestContigSlabOffset(req.va_b, len_b, &off_b) < 0 ||
              GuestContigSlabOffset(req.va_c, len_c, &off_c) < 0) {
            return -EFAULT;
          }
          char msl_buf[8192] = "", ent_buf[128] = "";
          if (req.op == ORBI_METAL_OP_CUSTOM_MSL) {
            ReadGuestStr(req.va_msl_src, msl_buf, sizeof(msl_buf));
            ReadGuestStr(req.va_entry_name, ent_buf, sizeof(ent_buf));
          }
          uint64_t gpu_ns = 0;
          uint32_t zc = 0;
          int mrc = OrbiMetalExecuteSlab(g_ram, g_stage2_mapped,
                                           off_a, len_a, off_b, len_b, off_c, len_c,
                                           req.op, req.M, req.N, req.K, req.alpha,
                                           msl_buf[0] ? msl_buf : NULL,
                                           ent_buf[0] ? ent_buf : NULL,
                                           &gpu_ns, &zc);
          req.out_gpu_ns = gpu_ns;
          req.out_zero_copy = zc;
          req.out_status = mrc;
          CopyToGuest(a2, &req, sizeof(req));
          return mrc == 0 ? 0 : -EIO;
        }
        return -EINVAL;
      }
      if (a1 == 0x5413 /* TIOCGWINSZ */) {
        if (!isatty((int)a0)) return -ENOTTY;
        uint16_t ws[4] = {24, 80, 0, 0};
        CopyToGuest(a2, ws, 8);
        return 0;
      }
      if (a1 == 0x5421 /* FIONBIO */) {
        int nb = 0; CopyFromGuest(&nb, a2, 4);
        int fl = fcntl((int)a0, F_GETFL);
        return fcntl((int)a0, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
      }
      return isatty((int)a0) ? 0 : -ENOTTY;
    }
    case 32: { /* flock(fd, operation) */
      int r = flock((int)a0, (int)a1);
      return r < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 34: { /* mkdirat */
      char gp[PATH_MAX], hp[PATH_MAX], ng[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      size_t gpl = strlen(gp);
      while (gpl > 1 && gp[gpl - 1] == '/') gp[--gpl] = '\0';
      if (g_broker_sock >= 0) {
        int r = BrokerCall(BROKER_OP_MKDIR, (int)a0, gp, 0, (int)a2, NULL, NULL, 0);
        return r < 0 ? -XlatErrnoToLinux(-r) : 0;
      }
      if (g_upper_dir[0]) {
        struct stat est;
        if (ResolvePathMode((int)a0, gp, hp, sizeof(hp), false, 0, ng) >= 0 && lstat(hp, &est) == 0)
          return -17 /* -EEXIST */;
      }
      int rres = ResolvePathMode((int)a0, gp, hp, sizeof(hp), false, 2, ng);
      if (rres < 0) return -EACCES;
      if (rres == 1) return -EROFS;
      if (mkdir(hp, (mode_t)a2) < 0) return -XlatErrnoToLinux(errno);
      if (g_upper_dir[0]) {
        /* If lower has a directory at `ng`, mark new upper dir opaque (.wh..wh..opq)
         * so previously deleted lower children never reappear! */
        char lcand[PATH_MAX];
        struct stat lst;
        snprintf(lcand, sizeof(lcand), "%s%s", g_rootfs, strcmp(ng, "/") == 0 ? "" : ng);
        if (lstat(lcand, &lst) == 0 && S_ISDIR(lst.st_mode)) {
          char opq[PATH_MAX];
          snprintf(opq, sizeof(opq), "%s/.wh..wh..opq", hp);
          int ofd = open(opq, O_CREAT | O_WRONLY | O_TRUNC, 0600);
          if (ofd >= 0) close(ofd);
        }
      }
      return 0;
    }
    case 35: { /* unlinkat */
      char gp[PATH_MAX], hp[PATH_MAX], ng[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      bool rmdir_mode = (a2 & 0x200 /* AT_REMOVEDIR */) != 0;
      if (rmdir_mode) {
        size_t gpl = strlen(gp);
        while (gpl > 1 && gp[gpl - 1] == '/') gp[--gpl] = '\0';
      }
      if (g_broker_sock >= 0) {
        int r = BrokerCall(rmdir_mode ? BROKER_OP_RMDIR : BROKER_OP_UNLINK, (int)a0, gp, 0, 0, NULL, NULL, 0);
        return r < 0 ? -XlatErrnoToLinux(-r) : 0;
      }
      int rres = ResolvePathMode((int)a0, gp, hp, sizeof(hp), false, 0, ng);
      if (rres < 0) return rres;
      if (rres == 1) return -EROFS;
      if (g_upper_dir[0] &&
          (strncmp(hp, g_upper_dir, strlen(g_upper_dir)) == 0 ||
           strncmp(hp, g_rootfs, strlen(g_rootfs)) == 0)) {
        struct stat mst;
        if (lstat(hp, &mst) < 0) return -XlatErrnoToLinux(errno);
        if (rmdir_mode) {
          if (!S_ISDIR(mst.st_mode)) return -20 /* -ENOTDIR */;
          if (strcmp(ng, "/") == 0) return -16 /* -EBUSY */;
          if (!HvfIsMergedDirEmpty(ng)) return -39 /* -ENOTEMPTY */;
          char upath[PATH_MAX], lcand[PATH_MAX], wh[PATH_MAX];
          struct stat ust, lst;
          snprintf(upath, sizeof(upath), "%s%s", g_upper_dir, ng);
          snprintf(lcand, sizeof(lcand), "%s%s", g_rootfs, ng);
          if (lstat(upath, &ust) == 0 && S_ISDIR(ust.st_mode)) {
            HvfCleanWhInUpperDir(upath);
            if (rmdir(upath) < 0) return -XlatErrnoToLinux(errno);
          }
          if (lstat(lcand, &lst) == 0 && HvfOverlayWhiteoutPath(ng, wh)) {
            HvfOverlayMkdirParents(wh, strlen(g_upper_dir));
            int wfd = open(wh, O_CREAT | O_WRONLY | O_TRUNC, 0600);
            if (wfd >= 0) close(wfd);
          }
          return 0;
        } else {
          if (S_ISDIR(mst.st_mode)) return -21 /* -EISDIR */;
          char upath[PATH_MAX], lcand[PATH_MAX], wh[PATH_MAX];
          struct stat ust, lst;
          snprintf(upath, sizeof(upath), "%s%s", g_upper_dir, ng);
          snprintf(lcand, sizeof(lcand), "%s%s", g_rootfs, ng);
          if (lstat(upath, &ust) == 0) {
            if (unlink(upath) < 0) return -XlatErrnoToLinux(errno);
          }
          if (lstat(lcand, &lst) == 0 && HvfOverlayWhiteoutPath(ng, wh)) {
            HvfOverlayMkdirParents(wh, strlen(g_upper_dir));
            int wfd = open(wh, O_CREAT | O_WRONLY | O_TRUNC, 0600);
            if (wfd >= 0) close(wfd);
          }
          return 0;
        }
      }
      int r = rmdir_mode ? rmdir(hp) : unlink(hp);
      return r < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 36: { /* symlinkat */
      char target[PATH_MAX], gp[PATH_MAX], hp[PATH_MAX];
      if (ReadGuestStr(a0, target, sizeof(target)) < 0 || ReadGuestStr(a2, gp, sizeof(gp)) < 0) return -EFAULT;
      if (g_upper_dir[0]) {
        struct stat est;
        if (ResolvePathMode((int)a1, gp, hp, sizeof(hp), false, 0, NULL) >= 0 && lstat(hp, &est) == 0)
          return -17 /* -EEXIST */;
      }
      int rres = ResolvePathMode((int)a1, gp, hp, sizeof(hp), false, 2, NULL);
      if (rres < 0) return -EACCES;
      if (rres == 1) return -EROFS;
      return symlink(target, hp) < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 37: { /* linkat(olddirfd, oldpath, newdirfd, newpath, flags) */
      char gp1[PATH_MAX], gp2[PATH_MAX], hp1[PATH_MAX], hp2[PATH_MAX];
      if (ReadGuestStr(a1, gp1, sizeof(gp1)) < 0 || ReadGuestStr(a3, gp2, sizeof(gp2)) < 0) return -EFAULT;
      bool follow = (a4 & 0x400 /* AT_SYMLINK_FOLLOW */) != 0;
      if (g_upper_dir[0]) {
        struct stat est;
        if (ResolvePathMode((int)a0, gp1, hp1, sizeof(hp1), follow, 0, NULL) < 0 || lstat(hp1, &est) < 0)
          return -XlatErrnoToLinux(errno);
        if (ResolvePathMode((int)a2, gp2, hp2, sizeof(hp2), false, 0, NULL) >= 0 && lstat(hp2, &est) == 0)
          return -17 /* -EEXIST */;
      }
      int r1 = ResolvePathMode((int)a0, gp1, hp1, sizeof(hp1), follow, 1, NULL);
      int r2 = ResolvePathMode((int)a2, gp2, hp2, sizeof(hp2), false, 2, NULL);
      if (r1 < 0 || r2 < 0) return -ENOENT;
      if (r2 == 1) return -EROFS;
      int lrc = linkat(AT_FDCWD, hp1, AT_FDCWD, hp2, follow ? AT_SYMLINK_FOLLOW : 0);
      return lrc < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 38:   /* renameat */
    case 276: { /* renameat2 */
      char gp1[PATH_MAX], gp2[PATH_MAX], hp1[PATH_MAX], hp2[PATH_MAX], ng1[PATH_MAX];
      if (ReadGuestStr(a1, gp1, sizeof(gp1)) < 0 || ReadGuestStr(a3, gp2, sizeof(gp2)) < 0) return -EFAULT;
      size_t l1 = strlen(gp1), l2 = strlen(gp2);
      while (l1 > 1 && gp1[l1 - 1] == '/') gp1[--l1] = '\0';
      while (l2 > 1 && gp2[l2 - 1] == '/') gp2[--l2] = '\0';
      if (g_upper_dir[0]) {
        char ro_hp1[PATH_MAX];
        struct stat st1, lst1;
        if (ResolvePathMode((int)a0, gp1, ro_hp1, sizeof(ro_hp1), false, 0, ng1) < 0 ||
            lstat(ro_hp1, &st1) < 0) {
          return -2 /* -ENOENT */;
        }
        if (S_ISDIR(st1.st_mode) && !HvfIsLowerHidden(ng1, true)) {
          char lcand[PATH_MAX];
          snprintf(lcand, sizeof(lcand), "%s%s", g_rootfs, strcmp(ng1, "/") == 0 ? "" : ng1);
          if (lstat(lcand, &lst1) == 0 && S_ISDIR(lst1.st_mode)) {
            /* Match Linux overlayfs: refuse moving a non-opaque lower directory with EXDEV
             * so `mv` falls back to recursive copy + remove without losing children! */
            return -18 /* -EXDEV */;
          }
        }
      }
      if (ResolvePathMode((int)a0, gp1, hp1, sizeof(hp1), false, 1, ng1) < 0 ||
          ResolvePathMode((int)a2, gp2, hp2, sizeof(hp2), false, 2, NULL) < 0) return -EACCES;
      if (rename(hp1, hp2) < 0) return -XlatErrnoToLinux(errno);
      if (g_upper_dir[0]) {
        char lcand[PATH_MAX], wh[PATH_MAX];
        struct stat lst;
        snprintf(lcand, sizeof(lcand), "%s%s", g_rootfs, strcmp(ng1, "/") == 0 ? "" : ng1);
        if (lstat(lcand, &lst) == 0 && HvfOverlayWhiteoutPath(ng1, wh)) {
          HvfOverlayMkdirParents(wh, strlen(g_upper_dir));
          int wfd = open(wh, O_CREAT | O_WRONLY | O_TRUNC, 0600);
          if (wfd >= 0) close(wfd);
        }
      }
      return 0;
    }
    case 43:
    case 44: { /* statfs / fstatfs */
      uint64_t sfs[15] = {0};
      sfs[0] = 0xef53; /* EXT4_SUPER_MAGIC */
      sfs[1] = 4096; sfs[2] = 10000000; sfs[3] = 8000000; sfs[4] = 8000000;
      sfs[5] = 1000000; sfs[6] = 900000; sfs[8] = 255; sfs[9] = 4096;
      CopyToGuest(nr == 43 ? a1 : a1, sfs, sizeof(sfs));
      return 0;
    }
    case 45: { /* truncate(path, length) */
      char gp[PATH_MAX], hp[PATH_MAX];
      if (ReadGuestStr(a0, gp, sizeof(gp)) < 0) return -EFAULT;
      struct stat est;
      if (ResolvePathMode(-100, gp, hp, sizeof(hp), true, 0, NULL) < 0 || stat(hp, &est) < 0)
        return -XlatErrnoToLinux(errno);
      int rres = ResolvePathMode(-100, gp, hp, sizeof(hp), true, 1, NULL);
      if (rres < 0) return rres;
      if (rres == 1) return -EROFS;
      return truncate(hp, (off_t)a1) < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 46: return ftruncate((int)a0, (off_t)a1) < 0 ? -XlatErrnoToLinux(errno) : 0;
    case 47: { /* fallocate */
      struct stat st;
      if (fstat((int)a0, &st) < 0) return -XlatErrnoToLinux(errno);
      if (a1 == 0 && (off_t)(a2 + a3) > st.st_size) {
        if (ftruncate((int)a0, (off_t)(a2 + a3)) < 0) return -XlatErrnoToLinux(errno);
      }
      return 0;
    }
    case 48:
    case 439: { /* faccessat / faccessat2 */
      char gp[PATH_MAX], hp[PATH_MAX], rew[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      if (RewriteGuestProcExe(gp, rew)) snprintf(gp, sizeof(gp), "%s", rew);
      struct stat st_s;
      if (StatSyntheticProc(gp, !(a3 & 0x100), &st_s)) return 0;
      if (g_broker_sock >= 0) {
        int r = BrokerCall(BROKER_OP_ACCESS, (int)a0, gp, 0, (int)a2, NULL, NULL, 0);
        return r < 0 ? -XlatErrnoToLinux(-r) : 0;
      }
      if (ResolvePath((int)a0, gp, hp, sizeof(hp)) < 0) return -ENOENT;
      return CheckGuestFileAccess(hp, (int)a2) < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 49: { /* chdir */
      char gp[PATH_MAX], hp[PATH_MAX];
      if (ReadGuestStr(a0, gp, sizeof(gp)) < 0) return -EFAULT;
      if (ResolvePath(-100, gp, hp, sizeof(hp)) < 0) return -ENOENT;
      struct stat st;
      if (stat(hp, &st) < 0) return -XlatErrnoToLinux(errno);
      if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
      const char *sub = HostPathToGuestSub(hp);
      if (!sub) sub = "/";
      snprintf(g_cwd, sizeof(g_cwd), "%s", sub[0] ? sub : "/");
      return 0;
    }
    case 50: { /* fchdir */
      char hp[PATH_MAX];
      if (fcntl((int)a0, F_GETPATH, hp) < 0) return -EBADF;
      struct stat st;
      if (fstat((int)a0, &st) < 0) return -XlatErrnoToLinux(errno);
      if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
      const char *sub = HostPathToGuestSub(hp);
      if (!sub) sub = "/";
      snprintf(g_cwd, sizeof(g_cwd), "%s", sub[0] ? sub : "/");
      return 0;
    }
    case 52: return fchmod((int)a0, (mode_t)a1) < 0 ? -XlatErrnoToLinux(errno) : 0;
    case 53:
    case 452: { /* fchmodat / fchmodat2 */
      char gp[PATH_MAX], hp[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      int rres = ResolvePathMode((int)a0, gp, hp, sizeof(hp), true, 1, NULL);
      if (rres < 0) return -ENOENT;
      if (rres == 1) return -EROFS;
      return chmod(hp, (mode_t)a2) < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 54:
    case 55: return 0; /* fchownat / fchown no-op inside unprivileged container */
    case 56: { /* openat(dirfd, pathname, flags, mode) */
      char gp[PATH_MAX], hp[PATH_MAX], rew[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      if (RewriteGuestProcExe(gp, rew)) {
        snprintf(gp, sizeof(gp), "%s", rew);
      } else if (strncmp(gp, "/proc", 5) == 0 || strncmp(gp, "/sys/", 5) == 0) {
        int pfd = OpenSyntheticProc(gp);
        if (pfd >= 0) return pfd;
      }
      if (strcmp(gp, "/dev/orbi-metal") == 0) {
        return g_gpu_enabled ? ORBI_METAL_FD : -EACCES;
      }
      if (strcmp(gp, "/dev/orbi-ctl") == 0) {
        return ORBI_CTL_FD;
      }
      if (strcmp(gp, "/dev/orbi-pod-shm") == 0) {
        return g_pod_shm ? ORBI_POD_SHM_FD : -ENOENT;
      }
      int hflags = XlatOpenFlagsExact((int)a2);
      if (g_broker_sock >= 0 && strcmp(gp, "/dev/null") != 0 &&
          strcmp(gp, "/dev/zero") != 0 && strcmp(gp, "/dev/urandom") != 0 &&
          strcmp(gp, "/dev/random") != 0) {
        int fd = BrokerCall(BROKER_OP_OPEN, (int)a0, gp, hflags, (int)a3, NULL, NULL, 0);
        return fd < 0 ? -XlatErrnoToLinux(-fd) : fd;
      }
      bool is_wr = (hflags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0;
      if ((hflags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) && g_upper_dir[0]) {
        struct stat est;
        if (ResolvePathMode((int)a0, gp, hp, sizeof(hp), false, 0, NULL) >= 0 && lstat(hp, &est) == 0) {
          return -17 /* -EEXIST */;
        }
      }
      if (is_wr && !(hflags & O_TRUNC)) {
        (void)ResolvePathMode((int)a0, gp, hp, sizeof(hp), true, 1, NULL);
      }
      int rres = ResolvePathMode((int)a0, gp, hp, sizeof(hp), true,
                                 is_wr ? ((hflags & O_CREAT) ? 2 : 1) : 0, NULL);
      if (rres < 0) return rres;
      if (rres == 1 && is_wr) {
        return -EROFS;
      }
      int fd = open(hp, hflags, (mode_t)a3);
      return fd < 0 ? -XlatErrnoToLinux(errno) : fd;
    }
    case 57: { /* close */
      if ((int)a0 < 0) return -EBADF;
      if ((int)a0 == ORBI_METAL_FD || (int)a0 == ORBI_CTL_FD ||
          (int)a0 == ORBI_POD_SHM_FD || (int)a0 == g_ram_backing_fd) return 0;
      if ((int)a0 == g_broker_sock) return 0;
      if ((int)a0 >= 0 && (int)a0 < HVF_MAX_GUEST_FD) {
        g_proc_task_fd[(int)a0] = 0;
        g_proc_fd_cursor[(int)a0] = 0;
      }
      pthread_mutex_lock(&g_ino_mu);
      for (int i = 0; i < 64; ++i) {
        if (g_inotify[i].active && g_inotify[i].kq == (int)a0) {
          for (int w = 0; w < 64; ++w)
            if (g_inotify[i].watches[w].wd) close(g_inotify[i].watches[w].vnode_fd);
          g_inotify[i].active = false;
        }
      }
      pthread_mutex_unlock(&g_ino_mu);
      SetHvfVsockId((int)a0, -1);
      HvfEpollOnClose((int)a0);
      int crc = close((int)a0);
      return crc < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 59: { /* pipe2 */
      int pfds[2];
      if (pipe(pfds) < 0) return -XlatErrnoToLinux(errno);
      if (a1 & 0x800) { fcntl(pfds[0], F_SETFL, O_NONBLOCK); fcntl(pfds[1], F_SETFL, O_NONBLOCK); }
      if (a1 & 0x80000) { fcntl(pfds[0], F_SETFD, FD_CLOEXEC); fcntl(pfds[1], F_SETFD, FD_CLOEXEC); }
      CopyToGuest(a0, pfds, 8);
      return 0;
    }
    case 61: { /* getdents64(fd, dirp, count) */
      int fd = (int)a0;
      if (fd >= 0 && fd < HVF_MAX_GUEST_FD && g_proc_task_fd[fd]) {
        if (g_proc_task_fd[fd] == 2 || g_proc_task_fd[fd] == 4 || g_proc_task_fd[fd] == 6) return 0;
        uint8_t *kbuf = (uint8_t *)calloc(1, a2 ? (size_t)a2 : 1);
        if (!kbuf) return -ENOMEM;
        size_t pos = 0;
        if (g_proc_task_fd[fd] == 5) {
          int cur = g_proc_fd_cursor[fd];
          while (cur < HVF_NOFILE_SOFT) {
            char fname[32];
            uint8_t dtype = DT_LNK;
            uint64_t ino = 1;
            if (cur == -2) {
              strcpy(fname, ".");
              dtype = DT_DIR;
              ino = 100;
            } else if (cur == -1) {
              strcpy(fname, "..");
              dtype = DT_DIR;
              ino = 1;
            } else {
              if (fcntl(cur, F_GETFD) == -1) {
                ++cur;
                continue;
              }
              snprintf(fname, sizeof(fname), "%d", cur);
              ino = 1024ULL + (uint64_t)cur;
            }
            size_t nlen = strlen(fname) + 1;
            size_t reclen = (19 + nlen + 7) & ~7ULL;
            if (pos + reclen > a2) break;
            *(uint64_t *)(kbuf + pos + 0) = ino;
            *(int64_t  *)(kbuf + pos + 8) = (int64_t)(pos + reclen);
            *(uint16_t *)(kbuf + pos + 16) = (uint16_t)reclen;
            kbuf[pos + 18] = dtype;
            memcpy(kbuf + pos + 19, fname, nlen);
            pos += reclen;
            ++cur;
          }
          g_proc_fd_cursor[fd] = cur;
          if (cur >= HVF_NOFILE_SOFT) g_proc_task_fd[fd] = 6;
          if (pos > 0) CopyToGuest(a1, kbuf, pos);
          free(kbuf);
          return (int64_t)pos;
        }
        bool is_proc_root = (g_proc_task_fd[fd] == 3);
        const char *dots[7] = {".", "..", "self", "cpuinfo", "meminfo", "loadavg", "uptime"};
        int ndots = is_proc_root ? 7 : 2;
        for (int d = 0; d < ndots; ++d) {
          size_t nlen = strlen(dots[d]) + 1;
          size_t reclen = (19 + nlen + 7) & ~7ULL;
          if (pos + reclen > a2) break;
          *(uint64_t *)(kbuf + pos + 0) = (uint64_t)(d + 1);
          *(int64_t  *)(kbuf + pos + 8) = (int64_t)(pos + reclen);
          *(uint16_t *)(kbuf + pos + 16) = (uint16_t)reclen;
          kbuf[pos + 18] = (d < 2) ? DT_DIR : (d == 2 ? DT_LNK : DT_REG);
          memcpy(kbuf + pos + 19, dots[d], nlen);
          pos += reclen;
        }
        if (is_proc_root) {
          int32_t pids[256];
          int np = OrbiProcTableListPids(pids, 256);
          for (int k = 0; k < np; ++k) {
            char pname[32];
            snprintf(pname, sizeof(pname), "%d", (int)pids[k]);
            size_t nlen = strlen(pname) + 1;
            size_t reclen = (19 + nlen + 7) & ~7ULL;
            if (pos + reclen > a2) break;
            *(uint64_t *)(kbuf + pos + 0) = (uint64_t)pids[k];
            *(int64_t  *)(kbuf + pos + 8) = (int64_t)(pos + reclen);
            *(uint16_t *)(kbuf + pos + 16) = (uint16_t)reclen;
            kbuf[pos + 18] = DT_DIR;
            memcpy(kbuf + pos + 19, pname, nlen);
            pos += reclen;
          }
          g_proc_task_fd[fd] = 4;
        } else {
          for (int s = 0; s < 64; ++s) {
            if (!atomic_load(&g_active_vcpus[s].in_use) || g_active_vcpus[s].is_tracer) continue;
            char tname[32];
            snprintf(tname, sizeof(tname), "%d", g_active_vcpus[s].tid);
            size_t nlen = strlen(tname) + 1;
            size_t reclen = (19 + nlen + 7) & ~7ULL;
            if (pos + reclen > a2) break;
            *(uint64_t *)(kbuf + pos + 0) = (uint64_t)g_active_vcpus[s].tid;
            *(int64_t  *)(kbuf + pos + 8) = (int64_t)(pos + reclen);
            *(uint16_t *)(kbuf + pos + 16) = (uint16_t)reclen;
            kbuf[pos + 18] = DT_DIR;
            memcpy(kbuf + pos + 19, tname, nlen);
            pos += reclen;
          }
          g_proc_task_fd[fd] = 2;
        }
        if (pos > 0) CopyToGuest(a1, kbuf, pos);
        free(kbuf);
        return (int64_t)pos;
      }
      if (fd < 0 || fd >= HVF_MAX_GUEST_FD) return -EBADF;
      if (!g_dir_cache[fd] && g_dir_phase[fd] == 0) {
        int dup_fd = dup(fd);
        if (dup_fd < 0) return -EBADF;
        g_dir_cache[fd] = fdopendir(dup_fd);
        if (!g_dir_cache[fd]) { close(dup_fd); return -ENOTDIR; }
        g_dir_phase[fd] = 1;
        if (g_upper_dir[0]) {
          char dpath[PATH_MAX];
          size_t ulen = strlen(g_upper_dir);
          if (fcntl(fd, F_GETPATH, dpath) == 0 &&
              strncmp(dpath, g_upper_dir, ulen) == 0 &&
              (dpath[ulen] == '\0' || dpath[ulen] == '/')) {
            const char *rsub = dpath + ulen;
            if (!HvfIsLowerHidden(rsub[0] ? rsub : "/", true)) {
              char ldir[PATH_MAX];
              snprintf(ldir, sizeof(ldir), "%s%s", g_rootfs, rsub);
              struct stat lst;
              if (stat(ldir, &lst) == 0 && S_ISDIR(lst.st_mode)) {
                g_dir_lower_cache[fd] = opendir(ldir);
                g_dir_overlay_sub[fd] = strdup(rsub);
              }
            }
          }
        }
      }
      uint8_t *kbuf = (uint8_t *)malloc(a2);
      if (!kbuf) return -ENOMEM;
      size_t pos = 0;
      struct dirent *de;
      while (g_dir_phase[fd] == 1 && g_dir_cache[fd] &&
             (de = readdir(g_dir_cache[fd])) != NULL) {
        if (strncmp(de->d_name, ".wh.", 4) == 0) continue;
        size_t nlen = strlen(de->d_name) + 1;
        size_t reclen = (19 + nlen + 7) & ~7ULL;
        if (pos + reclen > a2) break;
        *(uint64_t *)(kbuf + pos + 0) = de->d_ino ? de->d_ino : 1;
        *(int64_t  *)(kbuf + pos + 8) = (int64_t)(pos + reclen);
        *(uint16_t *)(kbuf + pos + 16) = (uint16_t)reclen;
        kbuf[pos + 18] = de->d_type;
        memcpy(kbuf + pos + 19, de->d_name, nlen);
        pos += reclen;
      }
      if (g_dir_phase[fd] == 1 && (!g_dir_cache[fd] || pos == 0)) {
        if (g_dir_lower_cache[fd]) g_dir_phase[fd] = 2;
      }
      while (g_dir_phase[fd] == 2 && g_dir_lower_cache[fd] &&
             (de = readdir(g_dir_lower_cache[fd])) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (strncmp(de->d_name, ".wh.", 4) == 0) continue;
        if (g_dir_overlay_sub[fd]) {
          char ucand[PATH_MAX], whcand[PATH_MAX];
          struct stat st;
          snprintf(ucand, sizeof(ucand), "%s%s/%s", g_upper_dir, g_dir_overlay_sub[fd], de->d_name);
          snprintf(whcand, sizeof(whcand), "%s%s/.wh.%s", g_upper_dir, g_dir_overlay_sub[fd], de->d_name);
          if (lstat(ucand, &st) == 0 || lstat(whcand, &st) == 0) continue;
        }
        size_t nlen = strlen(de->d_name) + 1;
        size_t reclen = (19 + nlen + 7) & ~7ULL;
        if (pos + reclen > a2) break;
        *(uint64_t *)(kbuf + pos + 0) = de->d_ino ? de->d_ino : 1;
        *(int64_t  *)(kbuf + pos + 8) = (int64_t)(pos + reclen);
        *(uint16_t *)(kbuf + pos + 16) = (uint16_t)reclen;
        kbuf[pos + 18] = de->d_type;
        memcpy(kbuf + pos + 19, de->d_name, nlen);
        pos += reclen;
      }
      if (pos > 0) CopyToGuest(a1, kbuf, pos);
      free(kbuf);
      return (int64_t)pos;
    }
    case 62: { off_t r = lseek((int)a0, (off_t)a1, (int)a2); return r < 0 ? -XlatErrnoToLinux(errno) : r; }
    case 63: { /* read — handles inotify kqueue events + direct zero-copy Unified Memory! */
      if (a2 == 0) return 0;
      pthread_mutex_lock(&g_ino_mu);
      int ino_idx = -1;
      for (int i = 0; i < 64; ++i) if (g_inotify[i].active && g_inotify[i].kq == (int)a0) { ino_idx = i; break; }
      pthread_mutex_unlock(&g_ino_mu);
      if (ino_idx >= 0) {
        struct kevent kev;
        int nonblock = (fcntl((int)a0, F_GETFL) & O_NONBLOCK);
        struct timespec zts = {0, 0};
        int n = kevent((int)a0, NULL, 0, &kev, 1, nonblock ? &zts : NULL);
        if (n < 0) return -XlatErrnoToLinux(errno);
        if (n == 0) return -11 /* -EAGAIN */;
        uint8_t evbuf[256] = {0};
        int wd = (int)(intptr_t)kev.udata;
        uint32_t mask = 0;
        if (kev.fflags & (NOTE_WRITE | NOTE_EXTEND)) mask |= 0x00000002U /* IN_MODIFY */;
        if (kev.fflags & NOTE_ATTRIB) mask |= 0x00000004U /* IN_ATTRIB */;
        if (kev.fflags & NOTE_DELETE) mask |= 0x00000200U /* IN_DELETE_SELF */;
        if (kev.fflags & NOTE_RENAME) mask |= 0x00000800U /* IN_MOVE_SELF */;
        *(int32_t *)(evbuf + 0) = wd;
        *(uint32_t *)(evbuf + 4) = mask ? mask : 2U;
        *(uint32_t *)(evbuf + 8) = 0;
        *(uint32_t *)(evbuf + 12) = 0;
        if (a2 < 16) return -EINVAL;
        CopyToGuest(a1, evbuf, 16);
        return 16;
      }
      int32_t rvsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (rvsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(rvsid, ORBI_IO_RECV, NULL, &rerr, &aux, &alen);
        if (rret < 0) return -rerr;
        if (rret > 0 && aux && alen > 0) {
          size_t doff = (alen >= sizeof(struct sockaddr_storage) && (size_t)rret + sizeof(struct sockaddr_storage) == alen)
                            ? sizeof(struct sockaddr_storage)
                            : 0U;
          size_t avail = alen > doff ? (alen - doff) : 0U;
          size_t cn = (size_t)rret < a2 ? (size_t)rret : (size_t)a2;
          if (cn > avail) cn = avail;
          if (cn > 0) CopyToGuest(a1, aux + doff, cn);
        }
        return rret;
      }
      void *tmp = malloc((size_t)a2);
      ssize_t n;
      do {
        n = read((int)a0, tmp, (size_t)a2);
      } while (n < 0 && errno == EINTR && !HasActionablePendingSignal(targ));
      if (rvsid >= 0 && OrbiRrIsRecord()) {
        OrbiVsockRecord(rvsid, ORBI_IO_RECV, 0, n, n < 0 ? XlatErrnoToLinux(errno) : 0,
                        n > 0 ? tmp : NULL, n > 0 ? (uint32_t)n : 0U);
      }
      if (n > 0) CopyToGuest(a1, tmp, (size_t)n);
      free(tmp);
      return n < 0 ? -XlatErrnoToLinux(errno) : n;
    }
    case 64: { /* write — direct zero-copy from Unified Memory when within single 4KB page! */
      if (a2 == 0) return 0;
      int32_t wvsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (wvsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0, req_l = (int32_t)(a2 < 0x7fffffffULL ? a2 : 0x7fffffffULL);
        int64_t rret = OrbiVsockReplay(wvsid, ORBI_IO_SEND, &req_l, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : rret;
      }
      void *tmp = malloc((size_t)a2);
      if (CopyFromGuest(tmp, a1, (size_t)a2) < 0) { free(tmp); return -EFAULT; }
      int w_host_fd = ((int)a0 >= 0 && (int)a0 < HVF_MAX_GUEST_FD && g_eventfd_wfd[(int)a0] > 0)
                          ? g_eventfd_wfd[(int)a0]
                          : (int)a0;
      ssize_t n = write(w_host_fd, tmp, (size_t)a2);
      int w_err = (n < 0) ? errno : 0;
      if (wvsid >= 0 && OrbiRrIsRecord()) {
        OrbiVsockRecord(wvsid, ORBI_IO_SEND, 0, n, n < 0 ? XlatErrnoToLinux(w_err) : 0, NULL, 0);
      }
      free(tmp);
      if (n < 0 && w_err == EPIPE) {
        atomic_fetch_or_explicit(&targ->pending_sigs, 1ULL << (13 - 1), memory_order_release);
      }
      return n < 0 ? -XlatErrnoToLinux(w_err) : n;
    }
    case 65:
    case 66: { /* readv / writev */
      int iovcnt = (int)a2;
      if (iovcnt < 0 || iovcnt > 1024) return -EINVAL;
      ssize_t total = 0;
      for (int i = 0; i < iovcnt; ++i) {
        uint64_t gi[2];
        if (CopyFromGuest(gi, a1 + (uint64_t)i * 16, 16) < 0) return -EFAULT;
        if (gi[1] == 0) continue;
        int64_t sub = DispatchArm64LinuxSyscall(vcpu, targ, nr == 65 ? 63 : 64, a0, gi[0], gi[1], 0, 0, 0, need_tlb_flush);
        if (sub < 0) return total > 0 ? total : sub;
        total += sub;
        if ((uint64_t)sub < gi[1]) break;
      }
      return total;
    }
    case 67: { /* pread64 */
      void *tmp = malloc(a2 ? (size_t)a2 : 1);
      ssize_t n = pread((int)a0, tmp, (size_t)a2, (off_t)a3);
      if (n > 0) CopyToGuest(a1, tmp, (size_t)n);
      free(tmp);
      return n < 0 ? -XlatErrnoToLinux(errno) : n;
    }
    case 68: { /* pwrite64 */
      void *tmp = malloc(a2 ? (size_t)a2 : 1);
      if (a2 && CopyFromGuest(tmp, a1, (size_t)a2) < 0) { free(tmp); return -EFAULT; }
      ssize_t n = pwrite((int)a0, tmp, (size_t)a2, (off_t)a3);
      free(tmp);
      return n < 0 ? -XlatErrnoToLinux(errno) : n;
    }
    case 72: { /* pselect6(nfds, readfds, writefds, exceptfds, timeout_ts, sigmask) */
      int nfds = (int)a0;
      if (nfds < 0 || nfds > FD_SETSIZE) return -EINVAL;
      fd_set rfds, wfds, efds;
      FD_ZERO(&rfds); FD_ZERO(&wfds); FD_ZERO(&efds);
      size_t bytes = (size_t)((nfds + 63) / 64) * 8;
      if (a1 && bytes) CopyFromGuest(&rfds, a1, bytes);
      if (a2 && bytes) CopyFromGuest(&wfds, a2, bytes);
      if (a3 && bytes) CopyFromGuest(&efds, a3, bytes);
      struct timeval tv, *tvp = NULL;
      int64_t orig_ns = 0;
      if (a4) {
        int64_t ts[2] = {0};
        CopyFromGuest(ts, a4, 16);
        orig_ns = ts[0] * 1000000000LL + ts[1];
        if (nfds == 0 && orig_ns > 0) {
          return OrbiRrSleepNs(orig_ns, NULL) == 0 ? 0 : -4;
        }
        tv.tv_sec = (time_t)ts[0];
        tv.tv_usec = (suseconds_t)(ts[1] / 1000LL);
        tvp = &tv;
      }
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
        fd_set r_out, w_out;
        FD_ZERO(&r_out); FD_ZERO(&w_out);
        int vrc = 0;
        bool any_vs = false;
        for (int fd_i = 0; fd_i < nfds; ++fd_i) {
          bool wr = a1 && FD_ISSET(fd_i, &rfds);
          bool ww = a2 && FD_ISSET(fd_i, &wfds);
          if (!wr && !ww) continue;
          int32_t vsid = GetHvfVsockId(fd_i);
          if (vsid < 0) continue;
          any_vs = true;
          uint32_t rev_ep = OrbiVsockPollEvents(vsid, (wr ? 0x001U : 0U) | (ww ? 0x004U : 0U));
          if (wr && (rev_ep & (0x001U | 0x008U | 0x010U))) { FD_SET(fd_i, &r_out); ++vrc; }
          if (ww && (rev_ep & (0x004U | 0x008U))) { FD_SET(fd_i, &w_out); ++vrc; }
        }
        if (any_vs) {
          FD_ZERO(&efds);
          if (a1 && bytes) CopyToGuest(a1, &r_out, bytes);
          if (a2 && bytes) CopyToGuest(a2, &w_out, bytes);
          if (a3 && bytes) CopyToGuest(a3, &efds, bytes);
          return vrc;
        }
      }
      if (!a4 && nfds == 0) {
        for (;;) {
          if (HasActionablePendingSignal(targ)) break;
          uint32_t seq = atomic_load_explicit(&g_sig_ulock_seq, memory_order_acquire);
          if (HasActionablePendingSignal(targ)) break;
          (void)__ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &g_sig_ulock_seq, seq, 5000);
        }
        return -4 /* -EINTR */;
      }
      int r = 0;
      if (__builtin_expect(g_orbi_warp_enabled, 0) && (!a4 || orig_ns > 0)) {
        int64_t target_v = a4 ? (OrbiRrNowVirtMonoNs() + orig_ns) : 0;
        OrbiRrEnterBlocking(target_v);
        for (;;) {
          fd_set tr = rfds, tw = wfds, te = efds;
          struct timeval stv = {0, 1500};
          r = select(nfds, a1 ? &tr : NULL, a2 ? &tw : NULL, a3 ? &te : NULL, a4 ? &stv : NULL);
          if (r != 0 || !a4) { rfds = tr; wfds = tw; efds = te; break; }
          if (OrbiRrIdleTick(target_v)) { FD_ZERO(&rfds); FD_ZERO(&wfds); FD_ZERO(&efds); break; }
        }
        OrbiRrLeaveBlocking();
      } else {
        r = select(nfds, a1 ? &rfds : NULL, a2 ? &wfds : NULL, a3 ? &efds : NULL, tvp);
      }
      if (r < 0) return -XlatErrnoToLinux(errno);
      if (a1 && bytes) CopyToGuest(a1, &rfds, bytes);
      if (a2 && bytes) CopyToGuest(a2, &wfds, bytes);
      if (a3 && bytes) CopyToGuest(a3, &efds, bytes);
      return r;
    }
    case 73: { /* ppoll(fds, nfds, tmo_p, sigmask, sigsetsize) */
      nfds_t nfds = (nfds_t)a1;
      if (nfds > 4096) return -EINVAL;
      struct pollfd *pfds = calloc(nfds ? nfds : 1, sizeof(struct pollfd));
      CopyFromGuest(pfds, a0, nfds * sizeof(struct pollfd));
      int wait_ms = -1;
      int64_t orig_ns = 0;
      if (a2) {
        int64_t ts[2] = {0};
        CopyFromGuest(ts, a2, 16);
        orig_ns = ts[0] * 1000000000LL + ts[1];
        if (nfds == 0 && orig_ns > 0) {
          free(pfds);
          return OrbiRrSleepNs(orig_ns, NULL) == 0 ? 0 : -4;
        }
        wait_ms = (int)(orig_ns / 1000000LL);
        if (wait_ms == 0 && orig_ns > 0) wait_ms = 1;
      }
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
        int vrc = 0;
        bool any_vs = false;
        for (nfds_t i = 0; i < nfds; ++i) {
          int32_t vsid = GetHvfVsockId(pfds[i].fd);
          if (vsid < 0) continue;
          any_vs = true;
          uint32_t want_ep = ((pfds[i].events & (POLLIN | 0x0040)) ? 0x001U : 0U) |
                             ((pfds[i].events & (POLLOUT | 0x0100)) ? 0x004U : 0U);
          uint32_t rev_ep = OrbiVsockPollEvents(vsid, want_ep);
          short out_ev = 0;
          if (rev_ep & 0x001U) out_ev |= POLLIN;
          if (rev_ep & 0x004U) out_ev |= POLLOUT;
          if (rev_ep & 0x008U) out_ev |= POLLERR;
          if (rev_ep & 0x010U) out_ev |= POLLHUP;
          pfds[i].revents = out_ev;
          if (out_ev) ++vrc;
        }
        if (any_vs) {
          CopyToGuest(a0, pfds, nfds * sizeof(struct pollfd));
          free(pfds);
          return vrc;
        }
      }
      if (!a2 && nfds == 0) {
        free(pfds);
        for (;;) {
          if (HasActionablePendingSignal(targ)) break;
          uint32_t seq = atomic_load_explicit(&g_sig_ulock_seq, memory_order_acquire);
          if (HasActionablePendingSignal(targ)) break;
          (void)__ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &g_sig_ulock_seq, seq, 5000);
        }
        return -4 /* -EINTR */;
      }
      int r = 0;
      if (__builtin_expect(g_orbi_warp_enabled, 0) && wait_ms != 0) {
        int64_t target_v = (wait_ms > 0) ? (OrbiRrNowVirtMonoNs() + orig_ns) : 0;
        OrbiRrEnterBlocking(target_v);
        for (;;) {
          r = poll(pfds, nfds, (wait_ms < 0) ? -1 : 2);
          if (r != 0 || wait_ms < 0) break;
          if (OrbiRrIdleTick(target_v)) break;
        }
        OrbiRrLeaveBlocking();
      } else {
        r = poll(pfds, nfds, wait_ms);
      }
      if (r >= 0 && nfds > 0) CopyToGuest(a0, pfds, nfds * sizeof(struct pollfd));
      free(pfds);
      return r < 0 ? -XlatErrnoToLinux(errno) : r;
    }
    case 74: { /* signalfd4(ufd, user_mask, sizemask, flags) */
      int sfd = (int)a0;
      if (sfd == -1) {
        int pf[2];
        if (pipe(pf) < 0) return -XlatErrnoToLinux(errno);
        if (a3 & 0x800) fcntl(pf[0], F_SETFL, O_NONBLOCK);
        if (a3 & 0x80000) fcntl(pf[0], F_SETFD, FD_CLOEXEC);
        close(pf[1]);
        sfd = pf[0];
      }
      return sfd;
    }
    case 78: { /* readlinkat */
      char gp[PATH_MAX], hp[PATH_MAX], lbuf[PATH_MAX], rew[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      if (strcmp(gp, "/proc/self") == 0) {
        char spid[32];
        int sl = snprintf(spid, sizeof(spid), "%d", getpid());
        size_t l = (size_t)sl < a3 ? (size_t)sl : a3;
        CopyToGuest(a2, spid, l);
        return (int64_t)l;
      }
      if (RewriteGuestProcExe(gp, rew)) {
        size_t l = strlen(rew) < a3 ? strlen(rew) : a3;
        CopyToGuest(a2, rew, l);
        return (int64_t)l;
      }
      if (strcmp(gp, "/proc/self/cwd") == 0) {
        size_t l = strlen(g_cwd) < a3 ? strlen(g_cwd) : a3;
        CopyToGuest(a2, g_cwd, l);
        return (int64_t)l;
      }
      if (strcmp(gp, "/proc/self/root") == 0) {
        size_t l = 1 < a3 ? 1 : a3;
        CopyToGuest(a2, "/", l);
        return (int64_t)l;
      }
      {
        const char *fd_tail = NULL;
        if (strncmp(gp, "/proc/self/fd/", 14) == 0) {
          fd_tail = gp + 14;
        } else if (strncmp(gp, "/proc/", 6) == 0) {
          char *endp = NULL;
          long pv = strtol(gp + 6, &endp, 10);
          if (pv == (long)getpid() && endp && strncmp(endp, "/fd/", 4) == 0) {
            fd_tail = endp + 4;
          }
        }
        if (fd_tail) {
          char *endfd = NULL;
          long tfd = strtol(fd_tail, &endfd, 10);
          if (!endfd || *endfd != '\0' || tfd < 0 || tfd >= HVF_NOFILE_SOFT ||
              fcntl((int)tfd, F_GETFD) == -1) {
            return -ENOENT;
          }
          char fpath[PATH_MAX];
          if (fcntl((int)tfd, F_GETPATH, fpath) == 0 && fpath[0]) {
            size_t rlen = strlen(g_rootfs);
            const char *grel = (strncmp(fpath, g_rootfs, rlen) == 0 &&
                                (fpath[rlen] == '/' || fpath[rlen] == '\0'))
                                   ? (fpath[rlen] ? fpath + rlen : "/")
                                   : fpath;
            size_t l = strlen(grel) < a3 ? strlen(grel) : a3;
            CopyToGuest(a2, grel, l);
            return (int64_t)l;
          }
          struct stat fst;
          char anon[64];
          if (fstat((int)tfd, &fst) == 0 && S_ISSOCK(fst.st_mode)) {
            snprintf(anon, sizeof(anon), "socket:[%llu]", (unsigned long long)fst.st_ino);
          } else if (fstat((int)tfd, &fst) == 0 && S_ISFIFO(fst.st_mode)) {
            snprintf(anon, sizeof(anon), "pipe:[%llu]", (unsigned long long)fst.st_ino);
          } else {
            snprintf(anon, sizeof(anon), "anon_inode:[fd:%ld]", tfd);
          }
          size_t l = strlen(anon) < a3 ? strlen(anon) : a3;
          CopyToGuest(a2, anon, l);
          return (int64_t)l;
        }
      }
      if (g_broker_sock >= 0) {
        int n = BrokerCall(BROKER_OP_READLINK, (int)a0, gp, 0, 0, NULL, lbuf, sizeof(lbuf));
        if (n < 0) return -XlatErrnoToLinux(-n);
        if ((size_t)n > a3) n = (int)a3;
        CopyToGuest(a2, lbuf, (size_t)n);
        return n;
      }
      if (ResolvePathEx((int)a0, gp, hp, sizeof(hp), false) < 0) return -ENOENT;
      ssize_t n = readlink(hp, lbuf, sizeof(lbuf));
      if (n < 0) return -XlatErrnoToLinux(errno);
      if ((size_t)n > a3) n = (ssize_t)a3;
      CopyToGuest(a2, lbuf, (size_t)n);
      return n;
    }
    case 79: { /* newfstatat(dirfd, pathname, statbuf, flag) */
      char gp[PATH_MAX], hp[PATH_MAX], rew[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -EFAULT;
      struct stat st;
      int r;
      bool follow = !(a3 & 0x100 /* AT_SYMLINK_NOFOLLOW */);
      if ((a3 & 0x1000 /* AT_EMPTY_PATH */) && gp[0] == '\0') {
        r = fstat((int)a0, &st);
        if (r < 0) return -XlatErrnoToLinux(errno);
        if ((int)a0 >= 0 && (int)a0 < HVF_MAX_GUEST_FD && g_proc_task_fd[(int)a0]) st.st_mode = S_IFDIR | 0555;
      } else if (follow && RewriteGuestProcExe(gp, rew)) {
        if (g_broker_sock >= 0) {
          int br = BrokerCall(BROKER_OP_STAT, -100, rew, 0, 0, &st, NULL, 0);
          if (br < 0) return -XlatErrnoToLinux(-br);
        } else {
          if (ResolvePathEx(-100, rew, hp, sizeof(hp), true) < 0) return -ENOENT;
          if (stat(hp, &st) < 0) return -XlatErrnoToLinux(errno);
        }
      } else if (StatSyntheticProc(gp, follow, &st)) {
        /* Filled synthetic /proc or /sys stat */
      } else if (g_broker_sock >= 0) {
        int br = BrokerCall(follow ? BROKER_OP_STAT : BROKER_OP_LSTAT, (int)a0, gp, 0, 0, &st, NULL, 0);
        if (br < 0) return -XlatErrnoToLinux(-br);
      } else {
        int rres = ResolvePathEx((int)a0, gp, hp, sizeof(hp), follow);
        if (rres < 0) return rres;
        r = follow ? stat(hp, &st) : lstat(hp, &st);
        if (r < 0) return -XlatErrnoToLinux(errno);
      }
      uint8_t sb[128];
      FillStatArm64(sb, &st);
      CopyToGuest(a2, sb, 128);
      return 0;
    }
    case 80: { /* fstat */
      struct stat st;
      if (fstat((int)a0, &st) < 0) return -XlatErrnoToLinux(errno);
      if ((int)a0 >= 0 && (int)a0 < HVF_MAX_GUEST_FD && g_proc_task_fd[(int)a0]) st.st_mode = S_IFDIR | 0555;
      uint8_t sb[128];
      FillStatArm64(sb, &st);
      CopyToGuest(a1, sb, 128);
      return 0;
    }
    case 82:
    case 83: return fsync((int)a0) < 0 ? -XlatErrnoToLinux(errno) : 0;
    case 88: { /* utimensat(dirfd, pathname, times, flags) */
      struct timespec ts[2];
      const struct timespec *tsp = NULL;
      if (a2 != 0) {
        int64_t gts[4] = {0};
        if (CopyFromGuest(gts, a2, sizeof(gts)) < 0) return -14 /* -EFAULT */;
        for (int k = 0; k < 2; ++k) {
          ts[k].tv_sec = (time_t)gts[k * 2];
          if (gts[k * 2 + 1] == 0x3fffffffLL) ts[k].tv_nsec = UTIME_NOW;
          else if (gts[k * 2 + 1] == 0x3ffffffeLL) ts[k].tv_nsec = UTIME_OMIT;
          else ts[k].tv_nsec = (long)gts[k * 2 + 1];
        }
        tsp = ts;
      }
      if (a1 == 0) {
        return futimens((int)a0, tsp) < 0 ? -XlatErrnoToLinux(errno) : 0;
      }
      char gp[PATH_MAX], hp[PATH_MAX];
      if (ReadGuestStr(a1, gp, sizeof(gp)) < 0) return -14 /* -EFAULT */;
      bool follow = !(a3 & 0x100 /* AT_SYMLINK_NOFOLLOW */);
      struct stat est;
      if (ResolvePathMode((int)a0, gp, hp, sizeof(hp), follow, 0, NULL) < 0 ||
          (follow ? stat(hp, &est) : lstat(hp, &est)) < 0) {
        return -XlatErrnoToLinux(errno);
      }
      int rres = ResolvePathMode((int)a0, gp, hp, sizeof(hp), follow, 1, NULL);
      if (rres < 0) return rres;
      if (rres == 1) return -EROFS;
      int urc = utimensat(AT_FDCWD, hp, tsp, follow ? 0 : AT_SYMLINK_NOFOLLOW);
      return urc < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 90: { /* capget(hdrp, datap) */
      if (a0) {
        uint32_t ver = 0x20080522U;
        CopyToGuest(a0, &ver, 4);
      }
      if (a1) {
        uint32_t caps[6] = {0xffffffffU, 0xffffffffU, 0, 0xffffffffU, 0xffffffffU, 0};
        CopyToGuest(a1, caps, sizeof(caps));
      }
      return 0;
    }
    case 91: return 0; /* capset */
    case 95: { /* waitid(which, upid, infop, options, ru) */
      int which = (int)a0;
      pid_t wpid = (which == 0 /* P_ALL */) ? -1 : (which == 2 /* P_PGID */ ? -(pid_t)a1 : (pid_t)a1);
      int hopt = ((a3 & 1) ? WNOHANG : 0);
      int status = 0;
      pid_t r;
      do {
        r = waitpid(wpid, &status, hopt);
      } while (r < 0 && errno == EINTR && !HasActionablePendingSignal(targ));
      if (r < 0) return -XlatErrnoToLinux(errno);
      if (a2) {
        uint8_t si[128] = {0};
        if (r > 0) {
          int rec_sig = OrbiProcTableConsumeTermSig((int)r);
          *(int32_t *)(si + 0) = 17 /* SIGCHLD */;
          *(int32_t *)(si + 16) = (int32_t)r;
          *(uint32_t *)(si + 20) = (uint32_t)getuid();
          if (rec_sig > 0) {
            *(int32_t *)(si + 8) = 2 /* CLD_KILLED */;
            *(int32_t *)(si + 24) = rec_sig;
          } else if (WIFSIGNALED(status)) {
            *(int32_t *)(si + 8) = 2 /* CLD_KILLED */;
            *(int32_t *)(si + 24) = XlatSigHostToLinux(WTERMSIG(status));
          } else {
            *(int32_t *)(si + 8) = 1 /* CLD_EXITED */;
            *(int32_t *)(si + 24) = WEXITSTATUS(status);
          }
        }
        CopyToGuest(a2, si, sizeof(si));
      }
      return 0;
    }
    case 93:   /* exit (thread) */
    case 94: { /* exit_group */
      if (targ->is_vm_tracer) {
        for (int s = 0; s < 64; ++s) {
          atomic_store(&g_active_vcpus[s].ptrace_stop_req, 0);
          atomic_store(&g_active_vcpus[s].ptrace_stopped, 0);
        }
        g_vm_tracer_status = ((int)a0 & 0xff) << 8;
        __atomic_store_n(&g_vm_tracer_done, 1U, __ATOMIC_SEQ_CST);
        __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, &g_vm_tracer_done, 0);
        for (int s = 0; s < 64; ++s) {
          if (atomic_load(&g_active_vcpus[s].in_use) && g_active_vcpus[s].tid == targ->tid) {
            UnregisterActiveVcpu(s);
            break;
          }
        }
        OrbiRrUnregisterThread();
        hv_vcpu_destroy(vcpu);
        pthread_exit(NULL);
      }
      if (nr == 93) {
        if (targ->clear_tid_va) {
          uint32_t *hp = (uint32_t *)GuestVaToHost(targ->clear_tid_va);
          if (hp) {
            __atomic_store_n(hp, 0, __ATOMIC_SEQ_CST);
            __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, hp, 0);
          }
        }
        if (targ->tid == getpid()) {
          OrbiRrRecordExit((int)a0);
          ShutdownHvfProcess(vcpu, true);
          _Exit((int)a0);
        }
        for (int s = 0; s < 64; ++s) {
          if (atomic_load(&g_active_vcpus[s].in_use) && g_active_vcpus[s].tid == targ->tid) {
            UnregisterActiveVcpu(s);
            break;
          }
        }
        OrbiRrUnregisterThread();
        hv_vcpu_destroy(vcpu);
        pthread_exit(NULL);
      }
      OrbiRrRecordExit((int)a0);
      ShutdownHvfProcess(vcpu, true);
      _Exit((int)a0);
    }
    case 96: /* set_tid_address */
      targ->clear_tid_va = a0;
      return targ->tid;
    case 98: { /* futex — Direct XNU __ulock_wait / __ulock_wake on shared physical memory! */
      uint32_t *hp = (uint32_t *)GuestVaToHost(a0);
      if (!hp) return -EFAULT;
      if (__builtin_expect(g_orbi_sched_rr_enabled, 0)) {
        OrbiRrSchedBeginAddr(hp);
        OrbiRrSchedEnd();
      }
      int op = (int)(a1 & ~128);
      if (op == 0 /* FUTEX_WAIT */ || op == 9 || op == (9 | 256)) {
        if (__atomic_load_n(hp, __ATOMIC_SEQ_CST) != (uint32_t)a2) return -11 /* -EAGAIN */;
        uint32_t t_us = 0;
        int64_t orig_ns = 0;
        if (a3) {
          int64_t ts[2] = {0};
          CopyFromGuest(ts, a3, 16);
          if ((op & 0x7f) == 9) {
            struct timespec now;
            OrbiRrClockGettime((op & 256) ? ORBI_CLK_REALTIME : ORBI_CLK_MONOTONIC,
                               (op & 256) ? CLOCK_REALTIME : CLOCK_UPTIME_RAW, &now);
            orig_ns = (ts[0] - now.tv_sec) * 1000000000LL + (ts[1] - now.tv_nsec);
            if (orig_ns <= 0) return -110 /* -ETIMEDOUT */;
          } else {
            orig_ns = ts[0] * 1000000000LL + ts[1];
            if (orig_ns <= 0 && ts[0] == 0 && ts[1] == 0) return -110;
          }
          int64_t us = orig_ns / 1000LL;
          t_us = us > UINT32_MAX ? UINT32_MAX : (us == 0 ? 1 : (uint32_t)us);
        }
        if (__builtin_expect(g_orbi_warp_enabled, 0)) {
          int64_t target_v = a3 ? (OrbiRrNowVirtMonoNs() + orig_ns) : 0;
          OrbiRrEnterBlocking(target_v);
          int rc_f = 0;
          for (;;) {
            if (__atomic_load_n(hp, __ATOMIC_SEQ_CST) != (uint32_t)a2) { rc_f = 0; break; }
            if (!a3) {
              int r = __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, hp, (uint32_t)a2, 0);
              if (r < 0 && -r == ETIMEDOUT) rc_f = -110;
              break;
            }
            int64_t rv = target_v - OrbiRrNowVirtMonoNs();
            if (rv <= 0) { rc_f = -110; break; }
            uint32_t sl_us = (rv < 1500000LL) ? (uint32_t)((rv / 1000LL) ? (rv / 1000LL) : 1) : 1500U;
            int r = __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, hp, (uint32_t)a2, sl_us);
            if (r == 0 || __atomic_load_n(hp, __ATOMIC_SEQ_CST) != (uint32_t)a2) { rc_f = 0; break; }
            if (OrbiRrIdleTick(target_v)) { rc_f = -110; break; }
          }
          OrbiRrLeaveBlocking();
          return rc_f;
        }
        int r = __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, hp, (uint32_t)a2, t_us);
        if (r < 0 && -r == ETIMEDOUT) return -110;
        return 0;
      } else if (op == 1 /* FUTEX_WAKE */ || op == 10 /* FUTEX_WAKE_BITSET */ || op == 3 || op == 4) {
        if (op == 4 && __atomic_load_n(hp, __ATOMIC_SEQ_CST) != (uint32_t)a5) return -11;
        __ulock_wake(UL_COMPARE_AND_WAIT | (a2 > 1 || op >= 3 ? ULF_WAKE_ALL : 0) | ULF_NO_ERRNO, hp, 0);
        return 1;
      }
      return 0;
    }
    case 99: return 0; /* set_robust_list */
    case 102: { /* getitimer */
      int which = (int)a0;
      if (which == 1 || which == 2) {
        pthread_mutex_lock(&g_cpu_itim_mu);
        int64_t rem = g_cpu_itim_rem_us[which] > 0 ? g_cpu_itim_rem_us[which] : 0;
        int64_t iv = g_cpu_itim_int_us[which] > 0 ? g_cpu_itim_int_us[which] : 0;
        pthread_mutex_unlock(&g_cpu_itim_mu);
        int64_t out[4] = {iv / 1000000LL, iv % 1000000LL, rem / 1000000LL, rem % 1000000LL};
        if (a1) CopyToGuest(a1, out, sizeof(out));
        return 0;
      }
      struct itimerval it = {{0, 0}, {0, 0}};
      if (getitimer(which, &it) < 0) return -XlatErrnoToLinux(errno);
      int64_t out[4] = {it.it_interval.tv_sec, it.it_interval.tv_usec,
                        it.it_value.tv_sec, it.it_value.tv_usec};
      if (a1) CopyToGuest(a1, out, sizeof(out));
      return 0;
    }
    case 103: { /* setitimer */
      int which = (int)a0;
      if (which < 0 || which > 2) return -22 /* -EINVAL */;
      int64_t in[4] = {0};
      if (a1 && CopyFromGuest(in, a1, sizeof(in)) < 0) return -14;
      if (which == 1 || which == 2) {
        if (in[1] < 0 || in[1] >= 1000000LL || in[3] < 0 || in[3] >= 1000000LL) return -22;
        pthread_mutex_lock(&g_cpu_itim_mu);
        int64_t old_rem = g_cpu_itim_rem_us[which] > 0 ? g_cpu_itim_rem_us[which] : 0;
        int64_t old_iv = g_cpu_itim_int_us[which] > 0 ? g_cpu_itim_int_us[which] : 0;
        if (a1) {
          g_cpu_itim_int_us[which] = in[0] * 1000000LL + in[1];
          g_cpu_itim_rem_us[which] = in[2] * 1000000LL + in[3];
          g_cpu_itim_last_us[which] = HvfReadCpuTimeUs(which);
          if (g_cpu_itim_rem_us[which] > 0) EnsureCpuItimerThreadLocked();
        }
        pthread_mutex_unlock(&g_cpu_itim_mu);
        if (a2) {
          int64_t out[4] = {old_iv / 1000000LL, old_iv % 1000000LL,
                            old_rem / 1000000LL, old_rem % 1000000LL};
          CopyToGuest(a2, out, sizeof(out));
        }
        return 0;
      }
      struct itimerval nit = {{0, 0}, {0, 0}}, oit = {{0, 0}, {0, 0}};
      if (a1) {
        nit.it_interval.tv_sec = (time_t)in[0];
        nit.it_interval.tv_usec = (suseconds_t)in[1];
        nit.it_value.tv_sec = (time_t)in[2];
        nit.it_value.tv_usec = (suseconds_t)in[3];
      }
      if (setitimer(which, a1 ? &nit : NULL, &oit) < 0) return -XlatErrnoToLinux(errno);
      if (a2) {
        int64_t out[4] = {oit.it_interval.tv_sec, oit.it_interval.tv_usec,
                          oit.it_value.tv_sec, oit.it_value.tv_usec};
        CopyToGuest(a2, out, sizeof(out));
      }
      return 0;
    }
    case 101:
    case 115: { /* nanosleep / clock_nanosleep — supports Virtual Time-Warp & TIMER_ABSTIME! */
      int64_t ts[2] = {0};
      uint64_t req_va = (nr == 101) ? a0 : a2;
      uint64_t rem_va = (nr == 101) ? a1 : a3;
      CopyFromGuest(ts, req_va, 16);
      int64_t req_ns = 0;
      if (nr == 115 && (a1 & 1 /* TIMER_ABSTIME */)) {
        struct timespec cur;
        OrbiRrClockGettime((a0 == 0) ? ORBI_CLK_REALTIME : ORBI_CLK_MONOTONIC,
                           (a0 == 0) ? CLOCK_REALTIME : CLOCK_UPTIME_RAW, &cur);
        req_ns = (ts[0] - cur.tv_sec) * 1000000000LL + (ts[1] - cur.tv_nsec);
      } else {
        req_ns = ts[0] * 1000000000LL + ts[1];
      }
      int64_t rem_ns = 0;
      if (req_ns > 0 && OrbiRrSleepNs(req_ns, &rem_ns) != 0) {
        if (rem_va && !(nr == 115 && (a1 & 1))) {
          int64_t r2[2] = {rem_ns / 1000000000LL, rem_ns % 1000000000LL};
          CopyToGuest(rem_va, r2, 16);
        }
        return -4; /* -EINTR */
      }
      return 0;
    }
    case 113: { /* clock_gettime — supports Virtual Time-Warp + Deterministic Record/Replay! */
      struct timespec ts = {0, 0};
      int kind = (a0 == 0 || a0 == 5) ? ORBI_CLK_REALTIME : ORBI_CLK_MONOTONIC;
      clockid_t clk = (a0 == 0 || a0 == 5) ? CLOCK_REALTIME : CLOCK_UPTIME_RAW;
      OrbiRrClockGettime(kind, clk, &ts);
      int64_t out[2] = {(int64_t)ts.tv_sec, (int64_t)ts.tv_nsec};
      CopyToGuest(a1, out, 16);
      return 0;
    }
    case 114: { /* clock_getres */
      if (a1) { int64_t out[2] = {0, 1}; CopyToGuest(a1, out, 16); }
      return 0;
    }
    case 117: { /* ptrace(request, pid, addr, data) — LeakSanitizer StopTheWorld support */
      uint64_t req = a0;
      int tpid = (int)a1;
      int slot = -1;
      for (int s = 0; s < 64; ++s) {
        if (atomic_load(&g_active_vcpus[s].in_use) && g_active_vcpus[s].tid == tpid) {
          slot = s;
          break;
        }
      }
      if (slot < 0) return -3 /* -ESRCH */;
      if (req == 16 /* PTRACE_ATTACH */ || req == 0x4206 /* PTRACE_SEIZE */) {
        atomic_store(&g_active_vcpus[slot].ptrace_stop_req, 1);
        if (!atomic_load(&g_active_vcpus[slot].in_syscall)) {
          hv_vcpus_exit(&g_active_vcpus[slot].vcpu, 1);
          for (int w = 0; w < 5000 &&
               !atomic_load(&g_active_vcpus[slot].ptrace_stopped) &&
               !atomic_load(&g_active_vcpus[slot].in_syscall); ++w) {
            usleep(10);
          }
        }
        if (req == 16) atomic_store(&g_active_vcpus[slot].wait_stop_pending, 1);
        return 0;
      }
      if (req == 0x4207 /* PTRACE_INTERRUPT */) {
        atomic_store(&g_active_vcpus[slot].wait_stop_pending, 1);
        return 0;
      }
      if (req == 17 /* PTRACE_DETACH */ || req == 7 /* PTRACE_CONT */) {
        atomic_store(&g_active_vcpus[slot].ptrace_stop_req, 0);
        atomic_store(&g_active_vcpus[slot].ptrace_stopped, 0);
        return 0;
      }
      if (req == 0x4204 /* PTRACE_GETREGSET */) {
        uint64_t iov[2] = {0, 0};
        if (CopyFromGuest(iov, a3, 16) < 0) return -14 /* -EFAULT */;
        if (a2 == 1 /* NT_PRSTATUS */) {
          /* Linux AArch64 struct user_pt_regs: u64 regs[31], sp, pc, pstate (272 bytes) */
          uint64_t pt[34] = {0};
          pt[0] = g_active_vcpus[slot].orig_x0;
          for (int r = 1; r < 31; ++r) pt[r] = g_active_vcpus[slot].snap.regs[r];
          pt[31] = g_active_vcpus[slot].snap.sp_el0;
          pt[32] = g_active_vcpus[slot].snap.entry_pc;
          pt[33] = g_active_vcpus[slot].spsr_el1;
          size_t clen = iov[1] < sizeof(pt) ? (size_t)iov[1] : sizeof(pt);
          if (clen > 0 && CopyToGuest(iov[0], pt, clen) < 0) return -14;
          iov[1] = clen;
          CopyToGuest(a3, iov, 16);
          return 0;
        }
        return -22 /* -EINVAL */;
      }
      if (req == 1 /* PTRACE_PEEKTEXT */ || req == 2 /* PTRACE_PEEKDATA */) {
        uint64_t val = 0;
        if (CopyFromGuest(&val, a2, 8) < 0) return -14;
        if (a3 && CopyToGuest(a3, &val, 8) < 0) return -14;
        return 0;
      }
      return 0;
    }
    case 122: return 0; /* sched_setaffinity */
    case 123: { /* sched_getaffinity */
      uint64_t mask = 0x3ffULL;
      size_t sz = a1 < 8 ? (size_t)a1 : 8;
      CopyToGuest(a2, &mask, sz);
      return (int64_t)sz;
    }
    case 124: sched_yield(); return 0;
    case 129:
    case 130:
    case 131:
    case 138:
    case 240: { /* kill / tkill / tgkill / rt_sigqueueinfo / rt_tgsigqueueinfo */
      int lsig = (int)((nr == 131 || nr == 240) ? a2 : a1);
      int target_pid = (int)a0;
      int target_tid = (nr == 131 || nr == 240) ? (int)a1 : (int)a0;
      if (lsig < 0 || lsig > 64) return -22 /* -EINVAL */;
      if (lsig == 0) {
        if (target_pid == getpid() || target_pid == targ->tid) return 0;
        return (kill((pid_t)target_pid, 0) == 0 || errno == EPERM) ? 0 : -XlatErrnoToLinux(errno);
      }
      if (nr == 130 || nr == 131 || nr == 240) {
        for (int s = 0; s < 64; ++s) {
          if (atomic_load(&g_active_vcpus[s].in_use) && g_active_vcpus[s].tid == target_tid &&
              g_active_vcpus[s].targ_ptr) {
            atomic_fetch_or_explicit(&g_active_vcpus[s].targ_ptr->pending_sigs,
                                     1ULL << (lsig - 1), memory_order_release);
            if (target_tid != targ->tid) {
              if (!atomic_load(&g_active_vcpus[s].in_syscall)) {
                hv_vcpus_exit(&g_active_vcpus[s].vcpu, 1);
              } else {
                atomic_store_explicit(&g_active_vcpus[s].wake_only, 1, memory_order_release);
                (void)pthread_kill(g_active_vcpus[s].host_pthread, SIGURG);
              }
            }
            WakeGuestSignalWaiters();
            return 0;
          }
        }
        return -3 /* -ESRCH */;
      }
      if (target_pid == getpid() || target_pid == 0) {
        atomic_fetch_or_explicit(&g_proc_sigpending, 1ULL << (lsig - 1), memory_order_release);
        for (int s = 0; s < 64; ++s) {
          if (atomic_load(&g_active_vcpus[s].in_use) && !g_active_vcpus[s].is_tracer &&
              g_active_vcpus[s].tid != targ->tid && atomic_load(&g_active_vcpus[s].in_syscall)) {
            atomic_store_explicit(&g_active_vcpus[s].wake_only, 1, memory_order_release);
            (void)pthread_kill(g_active_vcpus[s].host_pthread, SIGURG);
            break;
          }
        }
        WakeGuestSignalWaiters();
        return 0;
      }
      int hsig = XlatSigLinuxToHost(lsig);
      if (hsig <= 0) return 0;
      return kill((pid_t)target_pid, hsig) < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 132: { /* sigaltstack(ss, old_ss) — 24-byte Linux AArch64 stack_t */
      if (targ->altstack[0] == 0 && targ->altstack[1] == 0 && targ->altstack[2] == 0) {
        targ->altstack[1] = 2; /* SS_DISABLE */
      }
      if (a1) {
        if (CopyToGuest(a1, targ->altstack, 24) < 0) return -14 /* -EFAULT */;
      }
      if (a0) {
        uint64_t nss[3] = {0, 0, 0};
        if (CopyFromGuest(nss, a0, 24) < 0) return -14 /* -EFAULT */;
        if ((int)nss[1] & 2 /* SS_DISABLE */) {
          targ->altstack[0] = 0;
          targ->altstack[1] = 2;
          targ->altstack[2] = 0;
        } else {
          targ->altstack[0] = nss[0];
          targ->altstack[1] = 0;
          targ->altstack[2] = nss[2];
        }
      }
      return 0;
    }
    case 133: { /* rt_sigsuspend(mask_va, sigsetsize) */
      if (a1 != 8) return -22 /* -EINVAL */;
      uint64_t tmp_mask = 0;
      if (CopyFromGuest(&tmp_mask, a0, 8) < 0) return -14 /* -EFAULT */;
      uint64_t cant_block = (1ULL << (9 - 1)) | (1ULL << (19 - 1));
      uint64_t saved_mask = targ->sigmask;
      targ->sigmask = tmp_mask & ~cant_block;

      for (;;) {
        if (PendingDeliverableMask(targ, targ->sigmask) != 0) break;
        uint32_t seq = atomic_load_explicit(&g_sig_ulock_seq, memory_order_acquire);
        if (PendingDeliverableMask(targ, targ->sigmask) != 0) break;
        (void)__ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &g_sig_ulock_seq, seq, 5000);
      }

      uint64_t elr_s = 0, spsr_s = 0;
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &elr_s);
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, &spsr_s);
      /* rt_sigsuspend always returns -EINTR (-4) after handler returns */
      hv_vcpu_set_reg(vcpu, HV_REG_X0, (uint64_t)(int64_t)-4);
      if (DeliverPendingSignalToVcpu(vcpu, targ, &elr_s, &spsr_s, true, saved_mask, false, 0)) {
        hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_s & 0xf0000000ULL);
        hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_s);
        return INT64_MIN;
      }
      targ->sigmask = saved_mask;
      return -4 /* -EINTR */;
    }
    case 134: { /* rt_sigaction(sig, act_va, oact_va, sigsetsize) */
      int lsig = (int)a0;
      if (lsig < 1 || lsig > 64 || lsig == 9 /* SIGKILL */ || lsig == 19 /* SIGSTOP */) {
        return -22 /* -EINVAL */;
      }
      if (a3 != 8) return -22 /* -EINVAL */;
      pthread_mutex_lock(&g_sig_mu);
      struct HvfSigAction old_a = g_sigactions[lsig];
      if (a1) {
        uint64_t in_a[4] = {0, 0, 0, 0};
        if (CopyFromGuest(in_a, a1, 32) < 0) {
          pthread_mutex_unlock(&g_sig_mu);
          return -14 /* -EFAULT */;
        }
        g_sigactions[lsig].handler = in_a[0];
        g_sigactions[lsig].flags = in_a[1];
        g_sigactions[lsig].restorer = (in_a[1] & 0x04000000ULL /* SA_RESTORER */) ? in_a[2] : 0ULL;
        g_sigactions[lsig].mask = in_a[3];
      }
      pthread_mutex_unlock(&g_sig_mu);
      if (a2) {
        uint64_t out_a[4] = {old_a.handler, old_a.flags, old_a.restorer, old_a.mask};
        if (CopyToGuest(a2, out_a, 32) < 0) return -14 /* -EFAULT */;
      }
      return 0;
    }
    case 135: { /* rt_sigprocmask(how, set_va, oset_va, sigsetsize) */
      if (a3 != 8) return -22 /* -EINVAL */;
      uint64_t old_m = targ->sigmask;
      if (a1) {
        uint64_t set_m = 0;
        if (CopyFromGuest(&set_m, a1, 8) < 0) return -14 /* -EFAULT */;
        uint64_t cant_block = (1ULL << (9 - 1)) | (1ULL << (19 - 1));
        if (a0 == 0 /* SIG_BLOCK */) targ->sigmask = (targ->sigmask | set_m) & ~cant_block;
        else if (a0 == 1 /* SIG_UNBLOCK */) targ->sigmask &= ~set_m;
        else if (a0 == 2 /* SIG_SETMASK */) targ->sigmask = set_m & ~cant_block;
        else return -22 /* -EINVAL */;
      }
      if (a2) {
        if (CopyToGuest(a2, &old_m, 8) < 0) return -14 /* -EFAULT */;
      }
      return 0;
    }
    case 136: { /* rt_sigpending(set_va, sigsetsize) */
      if (a1 != 8) return -22 /* -EINVAL */;
      uint64_t pend = (atomic_load_explicit(&targ->pending_sigs, memory_order_acquire) |
                       atomic_load_explicit(&g_proc_sigpending, memory_order_acquire)) &
                      targ->sigmask;
      if (CopyToGuest(a0, &pend, 8) < 0) return -14 /* -EFAULT */;
      return 0;
    }
    case 137: { /* rt_sigtimedwait(uthese_va, uinfo_va, uts_va, sigsetsize) */
      if (a3 != 8) return -22 /* -EINVAL */;
      uint64_t want = 0;
      if (CopyFromGuest(&want, a0, 8) < 0) return -14 /* -EFAULT */;
      int64_t rem_ns = -1;
      if (a2) {
        int64_t ts[2] = {0, 0};
        if (CopyFromGuest(ts, a2, 16) < 0) return -14 /* -EFAULT */;
        rem_ns = ts[0] * 1000000000LL + ts[1];
      }
      for (;;) {
        uint64_t pend = (atomic_load_explicit(&targ->pending_sigs, memory_order_acquire) |
                         atomic_load_explicit(&g_proc_sigpending, memory_order_acquire)) & want;
        if (pend) {
          int lsig = __builtin_ctzll(pend) + 1;
          uint64_t bit = 1ULL << (lsig - 1);
          uint64_t ot = atomic_fetch_and_explicit(&targ->pending_sigs, ~bit, memory_order_acq_rel);
          if (!(ot & bit)) {
            uint64_t op = atomic_fetch_and_explicit(&g_proc_sigpending, ~bit, memory_order_acq_rel);
            if (!(op & bit)) continue;
          }
          if (a1) {
            uint8_t si[128] = {0};
            *(int32_t *)(si + 0) = lsig;
            CopyToGuest(a1, si, sizeof(si));
          }
          return lsig;
        }
        if (rem_ns == 0) return -11 /* -EAGAIN */;
        uint32_t seq = atomic_load_explicit(&g_sig_ulock_seq, memory_order_acquire);
        uint32_t sl_us = (rem_ns > 0 && rem_ns < 5000000LL) ? (uint32_t)(rem_ns / 1000LL + 1) : 5000U;
        (void)__ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &g_sig_ulock_seq, seq, sl_us);
        if (rem_ns > 0) {
          rem_ns -= (int64_t)sl_us * 1000LL;
          if (rem_ns < 0) rem_ns = 0;
        }
      }
    }
    case 139: { /* rt_sigreturn */
      uint64_t cur_sp = 0;
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &cur_sp);
      struct HvfRtSigFrame frame;
      size_t active_prefix = offsetof(struct HvfRtSigFrame, reserved_tail);
      if (CopyFromGuest(&frame, cur_sp, active_prefix) < 0) {
        ShutdownHvfProcess(vcpu, true);
        _Exit(139);
      }
      uint64_t cant_block = (1ULL << (9 - 1)) | (1ULL << (19 - 1));
      targ->sigmask = frame.uc_sigmask & ~cant_block;
      for (int r = 0; r < 31; ++r) {
        hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), frame.regs[r]);
      }
      if (frame.fpsimd_magic == 0x46508001U) {
        for (int q = 0; q < 32; ++q) {
          hv_vcpu_set_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), frame.simd[q]);
        }
        hv_vcpu_set_reg(vcpu, HV_REG_FPCR, (uint64_t)frame.fpcr);
        hv_vcpu_set_reg(vcpu, HV_REG_FPSR, (uint64_t)frame.fpsr);
      }
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, frame.sp);
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, frame.pc);
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, frame.pstate);
      /* Deliver any newly unmasked signal before returning to EL0 */
      uint64_t r_elr = frame.pc, r_spsr = frame.pstate;
      (void)DeliverPendingSignalToVcpu(vcpu, targ, &r_elr, &r_spsr, false, 0, false, 0);
      hv_vcpu_set_reg(vcpu, HV_REG_CPSR, r_spsr & 0xf0000000ULL);
      hv_vcpu_set_reg(vcpu, HV_REG_PC, r_elr);
      return INT64_MIN;
    }
    case 140: return 0;  /* setpriority */
    case 141: return 20; /* getpriority */
    case 143: /* setregid */
    case 144: /* setgid */
    case 145: /* setreuid */
    case 146: /* setuid */
    case 147: /* setresuid */
    case 149: /* setresgid */
    case 159: /* setgroups */
      return 0;
    case 148: { /* getresuid */
      uint32_t u = (uint32_t)getuid(), eu = (uint32_t)geteuid();
      if (a0) CopyToGuest(a0, &u, 4);
      if (a1) CopyToGuest(a1, &eu, 4);
      if (a2) CopyToGuest(a2, &eu, 4);
      return 0;
    }
    case 150: { /* getresgid */
      uint32_t g = (uint32_t)getgid(), eg = (uint32_t)getegid();
      if (a0) CopyToGuest(a0, &g, 4);
      if (a1) CopyToGuest(a1, &eg, 4);
      if (a2) CopyToGuest(a2, &eg, 4);
      return 0;
    }
    case 151: return (int64_t)geteuid(); /* setfsuid */
    case 152: return (int64_t)getegid(); /* setfsgid */
    case 153: { /* times */
      struct tms ht = {0};
      clock_t c = times(&ht);
      if (a0) {
        int64_t gt[4] = {ht.tms_utime, ht.tms_stime, ht.tms_cutime, ht.tms_cstime};
        CopyToGuest(a0, gt, sizeof(gt));
      }
      return c == (clock_t)-1 ? 0 : (int64_t)c;
    }
    case 154: { /* setpgid */
      int r = setpgid((pid_t)a0, (pid_t)a1);
      return r < 0 ? -XlatErrnoToLinux(errno) : 0;
    }
    case 155: { /* getpgid */
      pid_t r = getpgid((pid_t)a0);
      return r < 0 ? -XlatErrnoToLinux(errno) : (int64_t)r;
    }
    case 156: { /* getsid */
      pid_t r = getsid((pid_t)a0);
      return r < 0 ? -XlatErrnoToLinux(errno) : (int64_t)r;
    }
    case 157: { /* setsid */
      pid_t r = setsid();
      return r < 0 ? -XlatErrnoToLinux(errno) : (int64_t)r;
    }
    case 158: { /* getgroups */
      gid_t g = getgid();
      if ((int)a0 > 0 && a1) {
        uint32_t g32 = (uint32_t)g;
        CopyToGuest(a1, &g32, 4);
      }
      return 1;
    }
    case 160: { /* uname */
      char u[6][65] = {0};
      strcpy(u[0], "Linux");
      strcpy(u[1], "orbi-hvf");
      strcpy(u[2], "6.6.0-orbi-hvf");
      strcpy(u[3], "#1 SMP PREEMPT_DYNAMIC Apple M4 HVF");
      strcpy(u[4], "aarch64");
      strcpy(u[5], "localdomain");
      CopyToGuest(a0, u, sizeof(u));
      return 0;
    }
    case 163:
    case 261: { /* getrlimit / prlimit64 */
      uint64_t out_va = (nr == 163) ? a1 : a3;
      int res = (int)(nr == 163 ? a0 : a1);
      if (out_va) {
        uint64_t rl[2] = {0xffffffffffffffffULL, 0xffffffffffffffffULL};
        if (res == 7 /* RLIMIT_NOFILE */) { rl[0] = HVF_NOFILE_SOFT; rl[1] = HVF_NOFILE_SOFT; }
        else if (res == 3 /* RLIMIT_STACK */) { rl[0] = GUEST_STACK_SIZE; rl[1] = GUEST_STACK_SIZE; }
        CopyToGuest(out_va, rl, 16);
      }
      return 0;
    }
    case 164: return 0; /* setrlimit */
    case 165: { /* getrusage */
      struct rusage hr = {0};
      getrusage(a0 == 0 ? RUSAGE_SELF : RUSAGE_CHILDREN, &hr);
      int64_t gl[18] = {0};
      gl[0] = hr.ru_utime.tv_sec; gl[1] = hr.ru_utime.tv_usec;
      gl[2] = hr.ru_stime.tv_sec; gl[3] = hr.ru_stime.tv_usec;
      long hwm = atomic_load_explicit(&g_hwm_pages, memory_order_relaxed);
      gl[4] = (hwm > 0 ? hwm : 1) * 4L; /* KiB */
      CopyToGuest(a1, gl, sizeof(gl));
      return 0;
    }
    case 166: return umask((mode_t)a0);
    case 167: return 0; /* prctl */
    case 168: { /* getcpu */
      size_t cid = 0;
      pthread_cpu_number_np(&cid);
      uint32_t c32 = (uint32_t)cid, z = 0;
      if (a0) CopyToGuest(a0, &c32, 4);
      if (a1) CopyToGuest(a1, &z, 4);
      return 0;
    }
    case 169: { /* gettimeofday */
      struct timespec ts = {0, 0};
      OrbiRrClockGettime(ORBI_CLK_GETTIMEOFDAY, CLOCK_REALTIME, &ts);
      int64_t out[2] = {(int64_t)ts.tv_sec, (int64_t)(ts.tv_nsec / 1000)};
      if (a0) CopyToGuest(a0, out, 16);
      return 0;
    }
    case 172: return targ->is_vm_tracer ? targ->tid : getpid();
    case 173: return targ->is_vm_tracer ? getpid() : getppid();
    case 174: return getuid();
    case 175: return geteuid();
    case 176: return getgid();
    case 177: return getegid();
    case 178: return targ->tid;
    case 179: { /* sysinfo */
      uint64_t si[14] = {0};
      double lavg[3] = {0.0, 0.0, 0.0};
      if (getloadavg(lavg, 3) == 3) {
        si[1] = (uint64_t)(lavg[0] * 65536.0);
        si[2] = (uint64_t)(lavg[1] * 65536.0);
        si[3] = (uint64_t)(lavg[2] * 65536.0);
      }
      si[0] = 3600;
      si[4] = g_ram_size;
      si[5] = g_ram_size - (uint64_t)atomic_load(&g_rss_pages) * 4096ULL;
      *(uint32_t *)((uint8_t *)si + 104) = 1; /* mem_unit */
      CopyToGuest(a0, si, 112);
      return 0;
    }
    /* ---- SysV IPC: Semaphores & Shared Memory (Postgres / Nginx / IPC Workers) ---- */
    case 190: { /* semget(key, nsems, semflg) */
      return (int)(a0 == 0 ? 1 : (a0 & 31));
    }
    case 191: { /* semctl(semid, semnum, cmd, val) */
      int sid = (int)(a0 & 31), snum = (int)(a1 & 15), cmd = (int)a2;
      if (cmd == 16 /* SETVAL */) { atomic_store(&g_sysv_sem[sid][snum], (int)a3); return 0; }
      if (cmd == 12 /* GETVAL */) return atomic_load(&g_sysv_sem[sid][snum]);
      return 0;
    }
    case 193: { /* semop(semid, sops, nsops) */
      int sid = (int)(a0 & 31);
      for (size_t i = 0; i < (size_t)a2 && i < 16; ++i) {
        int16_t sop[3] = {0};
        CopyFromGuest(sop, a1 + i * 6, 6);
        int snum = sop[0] & 15, op = sop[1];
        if (op > 0) {
          atomic_fetch_add(&g_sysv_sem[sid][snum], op);
          __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, &g_sysv_sem[sid][snum], 0);
        } else if (op < 0) {
          int need = -op;
          for (;;) {
            int cur = atomic_load(&g_sysv_sem[sid][snum]);
            if (cur >= need) {
              if (atomic_compare_exchange_weak(&g_sysv_sem[sid][snum], &cur, cur - need)) break;
            } else {
              if (sop[2] & 0x800 /* IPC_NOWAIT */) return -11;
              __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &g_sysv_sem[sid][snum], (uint64_t)cur, 10000);
            }
          }
        }
      }
      return 0;
    }
    case 194: { /* shmget(key, size, shmflg) */
      size_t alen = ((size_t)a1 + 0xfffULL) & ~0xfffULL;
      if (alen == 0) alen = 4096;
      pthread_mutex_lock(&g_mmu_mu);
      for (int i = 1; i < 32; ++i) {
        if (g_sysv_shm[i].used && a0 != 0 && g_sysv_shm[i].key == (int)a0) {
          pthread_mutex_unlock(&g_mmu_mu);
          return i;
        }
      }
      for (int i = 1; i < 32; ++i) {
        if (!g_sysv_shm[i].used) {
          g_sysv_shm[i].used = true;
          g_sysv_shm[i].key = (int)a0;
          g_sysv_shm[i].len = alen;
          uint64_t base_ipa = 0;
          for (size_t off = 0; off < alen; off += 4096) {
            uint64_t f = AllocDataFrameLocked();
            if (off == 0) base_ipa = f;
          }
          g_sysv_shm[i].base_ipa = base_ipa;
          pthread_mutex_unlock(&g_mmu_mu);
          return i;
        }
      }
      pthread_mutex_unlock(&g_mmu_mu);
      return -ENOSPC;
    }
    case 195: return 0; /* shmctl */
    case 196: { /* shmat(shmid, shmaddr, shmflg) */
      int id = (int)a0;
      if (id <= 0 || id >= 32 || !g_sysv_shm[id].used) return -EINVAL;
      pthread_mutex_lock(&g_mmu_mu);
      uint64_t va = a1 ? (a1 & ~0xfffULL) : g_mmap_cur;
      if (!a1) g_mmap_cur += g_sysv_shm[id].len + 0x1000ULL;
      for (size_t off = 0; off < g_sysv_shm[id].len; off += 4096) {
        uint64_t *slot = GetL3SlotLocked(va + off, true);
        *slot = MakePte(g_sysv_shm[id].base_ipa + off, true, PROT_READ | PROT_WRITE);
      }
      pthread_mutex_unlock(&g_mmu_mu);
      *need_tlb_flush = true;
      return (int64_t)va;
    }
    case 197: return 0; /* shmdt */
    case 198: { /* socket */
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
        int32_t vsid = -1, rerr = 0;
        int64_t rret = OrbiVsockReplay(-1, ORBI_IO_SOCKET, &vsid, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : HvfAllocReplayFd((int)rret, vsid, a1);
      }
      if (a0 == 16 /* AF_NETLINK */) {
        int pf[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pf) < 0) return -97 /* -EAFNOSUPPORT */;
        close(pf[1]);
        int32_t vsid = OrbiRrIsRecord() ? OrbiVsockAllocId() : -1;
        SetHvfVsockId(pf[0], vsid);
        if (OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SOCKET, vsid, pf[0], 0, NULL, 0);
        return pf[0];
      }
      int dom = (a0 == 1) ? AF_UNIX : (a0 == 2 ? AF_INET : (a0 == 10 ? AF_INET6 : -1));
      if (dom < 0) return -97 /* -EAFNOSUPPORT */;
      int type = (int)(a1 & 0xf);
      int s = socket(dom, type, (int)a2);
      if (s < 0) {
        int le = XlatErrnoToLinux(errno);
        if (OrbiRrIsRecord()) OrbiVsockRecord(-1, ORBI_IO_SOCKET, -1, -1, le, NULL, 0);
        return -le;
      }
      if (a1 & 0x800) fcntl(s, F_SETFL, O_NONBLOCK);
      if (a1 & 0x80000) fcntl(s, F_SETFD, FD_CLOEXEC);
      int32_t vsid = OrbiRrIsRecord() ? OrbiVsockAllocId() : -1;
      SetHvfVsockId(s, vsid);
      if (OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SOCKET, vsid, s, 0, NULL, 0);
      return s;
    }
    case 199: { /* socketpair */
      if (__builtin_expect(g_orbi_rr_enabled, 0) && OrbiRrIsReplay()) {
        int32_t vs1 = -1, rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(-1, ORBI_IO_SOCKETPAIR, &vs1, &rerr, &aux, &alen);
        if (rret < 0 || alen < 12 || !aux) return -rerr;
        int sv[2];
        int32_t vs0 = 0;
        memcpy(sv, aux, 8);
        memcpy(&vs0, aux + 8, 4);
        sv[0] = HvfAllocReplayFd(sv[0], vs0, a1);
        sv[1] = HvfAllocReplayFd(sv[1], vs1, a1);
        CopyToGuest(a3, sv, 8);
        return 0;
      }
      int sv[2];
      if (socketpair(AF_UNIX, (int)(a1 & 0xf), 0, sv) < 0) {
        int le = XlatErrnoToLinux(errno);
        if (OrbiRrIsRecord()) OrbiVsockRecord(-1, ORBI_IO_SOCKETPAIR, -1, -1, le, NULL, 0);
        return -le;
      }
      if (a1 & 0x800) { fcntl(sv[0], F_SETFL, O_NONBLOCK); fcntl(sv[1], F_SETFL, O_NONBLOCK); }
      if (a1 & 0x80000) { fcntl(sv[0], F_SETFD, FD_CLOEXEC); fcntl(sv[1], F_SETFD, FD_CLOEXEC); }
      int32_t vs0 = OrbiRrIsRecord() ? OrbiVsockAllocId() : -1;
      int32_t vs1 = OrbiRrIsRecord() ? OrbiVsockAllocId() : -1;
      SetHvfVsockId(sv[0], vs0);
      SetHvfVsockId(sv[1], vs1);
      if (OrbiRrIsRecord()) {
        uint8_t sp_aux[12];
        memcpy(sp_aux, sv, 8);
        memcpy(sp_aux + 8, &vs0, 4);
        OrbiVsockRecord(vs0, ORBI_IO_SOCKETPAIR, vs1, 0, 0, sp_aux, 12);
      }
      CopyToGuest(a3, sv, 8);
      return 0;
    }
    case 200: { /* bind */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_BIND, NULL, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : 0;
      }
      struct sockaddr_storage hss; socklen_t hlen = 0;
      int rc = GuestToHostSockaddr(a1, (socklen_t)a2, &hss, &hlen);
      if (rc < 0) return rc;
      int brc = bind((int)a0, (struct sockaddr *)&hss, hlen) < 0 ? -XlatErrnoToLinux(errno) : 0;
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_BIND, 0, brc < 0 ? -1 : 0, brc < 0 ? -brc : 0, NULL, 0);
      return brc;
    }
    case 201: {
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_LISTEN, NULL, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : 0;
      }
      int lrc = listen((int)a0, (int)a1) < 0 ? -XlatErrnoToLinux(errno) : 0;
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_LISTEN, 0, lrc < 0 ? -1 : 0, lrc < 0 ? -lrc : 0, NULL, 0);
      return lrc;
    }
    case 202:
    case 242: { /* accept / accept4 */
      uint64_t fl = (nr == 242) ? a3 : 0;
      int32_t lvsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (lvsid >= 0 && OrbiRrIsReplay()) {
        int32_t cvsid = -1, rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(lvsid, ORBI_IO_ACCEPT, &cvsid, &rerr, &aux, &alen);
        if (rret < 0) return -rerr;
        int cfd = HvfAllocReplayFd((int)rret, cvsid, fl);
        if (alen >= sizeof(struct sockaddr_storage) && aux && a1) {
          struct sockaddr_storage hss = {0};
          memcpy(&hss, aux, sizeof(hss));
          HostToGuestSockaddr(&hss, a1, a2);
        }
        return cfd;
      }
      struct sockaddr_storage hss = {0};
      socklen_t hlen = sizeof(hss);
      int s = accept((int)a0, (struct sockaddr *)&hss, &hlen);
      if (s < 0) {
        int le = XlatErrnoToLinux(errno);
        if (lvsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(lvsid, ORBI_IO_ACCEPT, -1, -1, le, NULL, 0);
        return -le;
      }
      if (fl & 0x800) fcntl(s, F_SETFL, O_NONBLOCK);
      if (fl & 0x80000) fcntl(s, F_SETFD, FD_CLOEXEC);
      int32_t cvsid = (lvsid >= 0 && OrbiRrIsRecord()) ? OrbiVsockAllocId() : -1;
      SetHvfVsockId(s, cvsid);
      if (lvsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(lvsid, ORBI_IO_ACCEPT, cvsid, s, 0, &hss, sizeof(hss));
      HostToGuestSockaddr(&hss, a1, a2);
      return s;
    }
    case 203: { /* connect */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_CONNECT, NULL, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : 0;
      }
      struct sockaddr_storage hss; socklen_t hlen = 0;
      int rc = GuestToHostSockaddr(a1, (socklen_t)a2, &hss, &hlen);
      if (rc < 0) return rc;
      int raw_c = connect((int)a0, (struct sockaddr *)&hss, hlen);
      if (raw_c < 0 && errno == EADDRNOTAVAIL &&
          (hss.ss_family == AF_INET || hss.ss_family == AF_INET6)) {
        bool is_v4_loop = false, is_v6_v4map_loop = false, is_v6_loop = false;
        uint16_t dport_net = 0;
        if (hss.ss_family == AF_INET) {
          const struct sockaddr_in *d4 = (const struct sockaddr_in *)&hss;
          is_v4_loop = ((ntohl(d4->sin_addr.s_addr) >> 24) == 127U);
          dport_net = d4->sin_port;
        } else {
          const struct sockaddr_in6 *d6 = (const struct sockaddr_in6 *)&hss;
          const uint8_t *b = d6->sin6_addr.s6_addr;
          static const uint8_t v4m[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
          static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
          if (memcmp(b, v4m, 12) == 0 && b[12] == 127) is_v6_v4map_loop = true;
          else if (memcmp(b, lo6, 16) == 0) is_v6_loop = true;
          dport_net = d6->sin6_port;
        }
        struct sockaddr_storage loc_ss = {0};
        socklen_t llen = sizeof(loc_ss);
        uint16_t lport = 1;
        if (getsockname((int)a0, (struct sockaddr *)&loc_ss, &llen) == 0) {
          lport = (loc_ss.ss_family == AF_INET6)
                      ? ((struct sockaddr_in6 *)&loc_ss)->sin6_port
                      : ((struct sockaddr_in *)&loc_ss)->sin_port;
        }
        if ((is_v4_loop || is_v6_v4map_loop || is_v6_loop) && lport == 0) {
          static atomic_uint g_eph_cur = 0;
          uint32_t exp0 = 0;
          uint32_t init_seed = (((uint32_t)getpid() * 2654435761U) % 38000U) + 1U;
          atomic_compare_exchange_strong(&g_eph_cur, &exp0, init_seed);
          int one = 1;
          (void)setsockopt((int)a0, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
          (void)setsockopt((int)a0, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
          for (int tr = 0; tr < 4096; ++tr) {
            uint32_t idx = atomic_fetch_add_explicit(&g_eph_cur, 1U, memory_order_relaxed) % 38000U;
            uint16_t p = (uint16_t)(10240U + idx);
            if (htons(p) == dport_net) continue;
            int brc = -1;
            if (hss.ss_family == AF_INET) {
              struct sockaddr_in b4 = {0};
              b4.sin_len = sizeof(b4);
              b4.sin_family = AF_INET;
              b4.sin_addr.s_addr = ((const struct sockaddr_in *)&hss)->sin_addr.s_addr;
              b4.sin_port = htons(p);
              brc = bind((int)a0, (struct sockaddr *)&b4, sizeof(b4));
            } else {
              struct sockaddr_in6 b6 = {0};
              b6.sin6_len = sizeof(b6);
              b6.sin6_family = AF_INET6;
              b6.sin6_addr = ((const struct sockaddr_in6 *)&hss)->sin6_addr;
              b6.sin6_port = htons(p);
              brc = bind((int)a0, (struct sockaddr *)&b6, sizeof(b6));
            }
            if (brc == 0) {
              raw_c = connect((int)a0, (struct sockaddr *)&hss, hlen);
              break;
            }
          }
        }
      }
      int crc = raw_c < 0 ? -XlatErrnoToLinux(errno) : 0;
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_CONNECT, 0, crc < 0 ? -1 : 0, crc < 0 ? -crc : 0, NULL, 0);
      return crc;
    }
    case 204:
    case 205: { /* getsockname / getpeername */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SOCKNAME, NULL, &rerr, &aux, &alen);
        if (rret < 0) return -rerr;
        if (alen >= sizeof(struct sockaddr_storage) && aux) {
          struct sockaddr_storage hss = {0};
          memcpy(&hss, aux, sizeof(hss));
          HostToGuestSockaddr(&hss, a1, a2);
        }
        return 0;
      }
      struct sockaddr_storage hss = {0}; socklen_t hlen = sizeof(hss);
      int grc = (nr == 204 ? getsockname((int)a0, (struct sockaddr *)&hss, &hlen)
                           : getpeername((int)a0, (struct sockaddr *)&hss, &hlen));
      if (grc < 0) {
        int le = XlatErrnoToLinux(errno);
        if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SOCKNAME, 0, -1, le, NULL, 0);
        return -le;
      }
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SOCKNAME, 0, 0, 0, &hss, sizeof(hss));
      HostToGuestSockaddr(&hss, a1, a2);
      return 0;
    }
    case 206: { /* sendto */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0, req_l = (int32_t)(a2 < 0x7fffffffULL ? a2 : 0x7fffffffULL);
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SEND, &req_l, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : rret;
      }
      void *tmp = malloc(a2 ? (size_t)a2 : 1);
      if (a2 && CopyFromGuest(tmp, a1, (size_t)a2) < 0) { free(tmp); return -EFAULT; }
      ssize_t n;
      if (a4 && a5) {
        struct sockaddr_storage hss; socklen_t hlen = 0;
        int rc = GuestToHostSockaddr(a4, (socklen_t)a5, &hss, &hlen);
        if (rc < 0) { free(tmp); return rc; }
        n = sendto((int)a0, tmp, (size_t)a2, (a3 & 0x40) ? MSG_DONTWAIT : 0, (struct sockaddr *)&hss, hlen);
      } else {
        n = send((int)a0, tmp, (size_t)a2, (a3 & 0x40) ? MSG_DONTWAIT : 0);
      }
      int s_err = (n < 0) ? errno : 0;
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SEND, 0, n, n < 0 ? XlatErrnoToLinux(s_err) : 0, NULL, 0);
      free(tmp);
      if (n < 0 && s_err == EPIPE && !(a3 & 0x4000 /* MSG_NOSIGNAL */)) {
        atomic_fetch_or_explicit(&targ->pending_sigs, 1ULL << (13 - 1), memory_order_release);
      }
      return n < 0 ? -XlatErrnoToLinux(s_err) : n;
    }
    case 207: { /* recvfrom */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_RECV, NULL, &rerr, &aux, &alen);
        if (rret < 0) return -rerr;
        if (rret >= 0 && aux) {
          if (alen >= sizeof(struct sockaddr_storage) && (size_t)rret + sizeof(struct sockaddr_storage) == alen) {
            if (a4) {
              struct sockaddr_storage hss = {0};
              memcpy(&hss, aux, sizeof(hss));
              HostToGuestSockaddr(&hss, a4, a5);
            }
            size_t doff = sizeof(struct sockaddr_storage);
            if (rret > 0 && alen > doff) {
              size_t cn = (size_t)rret < (alen - doff) ? (size_t)rret : (alen - doff);
              CopyToGuest(a1, aux + doff, cn);
            }
          } else if (rret > 0 && alen > 0) {
            size_t cn = (size_t)rret < alen ? (size_t)rret : alen;
            CopyToGuest(a1, aux, cn);
          }
        }
        return rret;
      }
      struct sockaddr_storage hss = {0}; socklen_t hlen = sizeof(hss);
      size_t tot_b = sizeof(hss) + (size_t)a2;
      uint8_t *abuf = calloc(1, tot_b ? tot_b : 1);
      ssize_t n = recvfrom((int)a0, abuf + sizeof(hss), (size_t)a2, (a3 & 0x40) ? MSG_DONTWAIT : 0,
                           a4 ? (struct sockaddr *)&hss : NULL, a4 ? &hlen : NULL);
      if (n >= 0) memcpy(abuf, &hss, sizeof(hss));
      if (vsid >= 0 && OrbiRrIsRecord()) {
        OrbiVsockRecord(vsid, ORBI_IO_RECV, 0, n, n < 0 ? XlatErrnoToLinux(errno) : 0,
                        n >= 0 ? abuf : NULL, n >= 0 ? (uint32_t)(sizeof(hss) + (size_t)n) : 0U);
      }
      if (n > 0) CopyToGuest(a1, abuf + sizeof(hss), (size_t)n);
      if (n >= 0 && a4) HostToGuestSockaddr(&hss, a4, a5);
      free(abuf);
      return n < 0 ? -XlatErrnoToLinux(errno) : n;
    }
    case 208: { /* setsockopt */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SETSOCKOPT, NULL, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : 0;
      }
      int val = 0;
      if (a4 >= 4) CopyFromGuest(&val, a3, 4);
      if (a1 == 1 /* SOL_SOCKET */) {
        int hopt = (a2 == 2) ? SO_REUSEADDR : (a2 == 15 ? SO_REUSEPORT : (a2 == 9 ? SO_KEEPALIVE : -1));
        if (hopt > 0) setsockopt((int)a0, SOL_SOCKET, hopt, &val, 4);
      } else if (a1 == 6 /* IPPROTO_TCP */) {
        if (a2 == 1) setsockopt((int)a0, IPPROTO_TCP, TCP_NODELAY, &val, 4);
      }
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SETSOCKOPT, 0, 0, 0, NULL, 0);
      return 0;
    }
    case 209: { /* getsockopt */
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_GETSOCKOPT, NULL, &rerr, &aux, &alen);
        if (rret < 0) return -rerr;
        if (a3 && alen >= 4 && aux) CopyToGuest(a3, aux, 4);
        if (a4) { uint32_t four = 4; CopyToGuest(a4, &four, 4); }
        return 0;
      }
      int val = 0; socklen_t vlen = 4;
      if (a1 == 1 && a2 == 4 /* SO_ERROR */) {
        getsockopt((int)a0, SOL_SOCKET, SO_ERROR, &val, &vlen);
        val = XlatErrnoToLinux(val);
      }
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_GETSOCKOPT, 0, 0, 0, &val, 4);
      if (a3) CopyToGuest(a3, &val, 4);
      if (a4) { uint32_t four = 4; CopyToGuest(a4, &four, 4); }
      return 0;
    }
    case 210: {
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SHUTDOWN, NULL, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : 0;
      }
      int src = shutdown((int)a0, (int)a1) < 0 ? -XlatErrnoToLinux(errno) : 0;
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SHUTDOWN, 0, src < 0 ? -1 : 0, src < 0 ? -src : 0, NULL, 0);
      return src;
    }
    case 211: { /* sendmsg(fd, msg, flags) */
      uint64_t mh[7] = {0};
      if (CopyFromGuest(mh, a1, 56) < 0) return -EFAULT;
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0, req_l = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_SEND, &req_l, &rerr, NULL, NULL);
        return rret < 0 ? -rerr : rret;
      }
      ssize_t tot = 0;
      int last_err = 0;
      for (size_t i = 0; i < mh[3] && i < 64; ++i) {
        uint64_t gi[2] = {0};
        CopyFromGuest(gi, mh[2] + i * 16, 16);
        if (!gi[1]) continue;
        void *tmp = malloc((size_t)gi[1]);
        CopyFromGuest(tmp, gi[0], (size_t)gi[1]);
        ssize_t n = send((int)a0, tmp, (size_t)gi[1], (a2 & 0x40) ? MSG_DONTWAIT : 0);
        if (n < 0) {
          if (errno == EPIPE && !(a2 & 0x4000 /* MSG_NOSIGNAL */)) {
            atomic_fetch_or_explicit(&targ->pending_sigs, 1ULL << (13 - 1), memory_order_release);
          }
          last_err = XlatErrnoToLinux(errno);
        }
        free(tmp);
        if (n < 0) { if (tot == 0) tot = -1; break; }
        tot += n;
      }
      if (vsid >= 0 && OrbiRrIsRecord()) OrbiVsockRecord(vsid, ORBI_IO_SEND, 0, tot, tot < 0 ? last_err : 0, NULL, 0);
      return tot < 0 ? -last_err : tot;
    }
    case 212: { /* recvmsg(fd, msg, flags) */
      uint64_t mh[7] = {0};
      if (CopyFromGuest(mh, a1, 56) < 0) return -EFAULT;
      int32_t vsid = __builtin_expect(g_orbi_rr_enabled, 0) ? GetHvfVsockId((int)a0) : -1;
      if (vsid >= 0 && OrbiRrIsReplay()) {
        int32_t rerr = 0;
        const uint8_t *aux = NULL;
        uint32_t alen = 0;
        int64_t rret = OrbiVsockReplay(vsid, ORBI_IO_RECVMSG, NULL, &rerr, &aux, &alen);
        if (rret < 0) return -rerr;
        size_t rem = (size_t)rret < alen ? (size_t)rret : alen;
        size_t off = 0;
        for (size_t i = 0; i < mh[3] && i < 64 && off < rem; ++i) {
          uint64_t gi[2] = {0};
          CopyFromGuest(gi, mh[2] + i * 16, 16);
          size_t ch = (rem - off) < gi[1] ? (rem - off) : (size_t)gi[1];
          if (ch > 0) CopyToGuest(gi[0], aux + off, ch);
          off += ch;
        }
        return rret;
      }
      size_t max_tot = 0;
      for (size_t i = 0; i < mh[3] && i < 64; ++i) {
        uint64_t gi[2] = {0};
        CopyFromGuest(gi, mh[2] + i * 16, 16);
        max_tot += (size_t)gi[1];
      }
      uint8_t *flat = malloc(max_tot ? max_tot : 1);
      ssize_t tot = 0;
      int last_err = 0;
      for (size_t i = 0; i < mh[3] && i < 64; ++i) {
        uint64_t gi[2] = {0};
        CopyFromGuest(gi, mh[2] + i * 16, 16);
        if (!gi[1]) continue;
        ssize_t n = recv((int)a0, flat + tot, (size_t)gi[1], (a2 & 0x40) ? MSG_DONTWAIT : 0);
        if (n < 0) last_err = XlatErrnoToLinux(errno);
        if (n > 0) CopyToGuest(gi[0], flat + tot, (size_t)n);
        if (n < 0) { if (tot == 0) tot = -1; break; }
        tot += n;
        if ((size_t)n < gi[1]) break;
      }
      if (vsid >= 0 && OrbiRrIsRecord()) {
        OrbiVsockRecord(vsid, ORBI_IO_RECVMSG, 0, tot, tot < 0 ? last_err : 0,
                        tot > 0 ? flat : NULL, tot > 0 ? (uint32_t)tot : 0U);
      }
      free(flat);
      return tot < 0 ? -last_err : tot;
    }
    case 214: { /* brk */
      pthread_mutex_lock(&g_mmu_mu);
      if (a0 >= g_brk_base) {
        if (a0 > g_brk_cur) {
          MapGuestRangeLocked(g_brk_cur, (size_t)(a0 - g_brk_cur), PROT_READ | PROT_WRITE);
        }
        g_brk_cur = (a0 + 0xfffULL) & ~0xfffULL;
      }
      uint64_t ret = g_brk_cur;
      pthread_mutex_unlock(&g_mmu_mu);
      return (int64_t)ret;
    }
    case 215: { /* munmap */
      HvfFlushSharedFileMaps(a0 & ~0xfffULL, ((size_t)a1 + 0xfffULL) & ~0xfffULL, true);
      pthread_mutex_lock(&g_mmu_mu);
      HvfRecordLazyVmaLocked(a0 & ~0xfffULL, ((size_t)a1 + 0xfffULL) & ~0xfffULL, -1);
      UnmapGuestRangeLocked(a0, (size_t)a1);
      pthread_mutex_unlock(&g_mmu_mu);
      *need_tlb_flush = true;
      return 0;
    }
    case 216: { /* mremap(old_addr, old_size, new_size, flags, new_addr) */
      uint64_t old_va = a0 & ~0xfffULL;
      size_t old_sz = ((size_t)a1 + 0xfffULL) & ~0xfffULL;
      size_t new_sz = ((size_t)a2 + 0xfffULL) & ~0xfffULL;
      if (new_sz == 0) return -22 /* -EINVAL */;
      if (new_sz <= old_sz && !(a3 & 2 /* MREMAP_FIXED */)) {
        if (new_sz < old_sz) {
          pthread_mutex_lock(&g_mmu_mu);
          UnmapGuestRangeLocked(old_va + new_sz, old_sz - new_sz);
          pthread_mutex_unlock(&g_mmu_mu);
          *need_tlb_flush = true;
        }
        return (int64_t)old_va;
      }
      if (!(a3 & 1 /* MREMAP_MAYMOVE */)) return -12 /* -ENOMEM */;
      pthread_mutex_lock(&g_mmu_mu);
      uint64_t nva = (a3 & 2 /* MREMAP_FIXED */) ? (a4 & ~0xfffULL) : g_mmap_cur;
      if (!(a3 & 2)) g_mmap_cur += new_sz + 0x1000ULL;
      MapGuestRangeLocked(nva, new_sz, PROT_READ | PROT_WRITE);
      pthread_mutex_unlock(&g_mmu_mu);
      size_t copy_sz = old_sz < new_sz ? old_sz : new_sz;
      void *tbuf = malloc(copy_sz ? copy_sz : 1);
      if (tbuf) {
        if (copy_sz > 0 && CopyFromGuest(tbuf, old_va, copy_sz) == 0) {
          CopyToGuest(nva, tbuf, copy_sz);
        }
        free(tbuf);
      }
      pthread_mutex_lock(&g_mmu_mu);
      UnmapGuestRangeLocked(old_va, old_sz);
      pthread_mutex_unlock(&g_mmu_mu);
      *need_tlb_flush = true;
      return (int64_t)nva;
    }
    case 220: { /* clone(flags, stack, ptid, tls, ctid) — note AArch64 order: tls=a3, ctid=a4! */
      /* Snapshot parent vCPU architectural state BEFORE spawning thread or fork()! */
      struct VcpuThreadArgs *nt = calloc(1, sizeof(*nt));
      for (int r = 0; r < 31; ++r) {
        hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), &nt->regs[r]);
      }
      for (int q = 0; q < 32; ++q) {
        hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), &nt->simd[q]);
      }
      hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &nt->fpcr);
      hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &nt->fpsr);
      nt->has_simd = true;
      nt->regs[0] = 0; /* child sees clone()/fork() == 0 */

      uint64_t elr = 0, sp0 = 0, tpidr = 0;
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &elr);
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &sp0);
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL0, &tpidr);
      nt->entry_pc = elr;
      nt->sp_el0 = a1 ? a1 : sp0;
      nt->tls_el0 = (a0 & 0x00080000 /* CLONE_SETTLS */) ? a3 : tpidr;
      nt->sigmask = targ->sigmask;
      atomic_store(&nt->pending_sigs, 0ULL);

      if (a0 & 0x00010000 /* CLONE_THREAD */) {
        nt->tid = atomic_fetch_add(&g_next_tid, 1);
        nt->clear_tid_va = (a0 & 0x00200000 /* CLONE_CHILD_CLEARTID */) ? a4 : 0;
        if (a0 & 0x00100000 /* CLONE_PARENT_SETTID */) CopyToGuest(a2, &nt->tid, 4);
        if (a0 & 0x01000000 /* CLONE_CHILD_SETTID */) CopyToGuest(a4, &nt->tid, 4);
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, VcpuWorkerLoop, nt);
        pthread_attr_destroy(&attr);
        return nt->tid;
      }

      /* In-process CLONE_VM helper task (e.g. LeakSanitizer StopTheWorld tracer, non-vfork):
         shares guest Unified Memory & FDs directly without fork/posix_spawn! */
      if ((a0 & 0x00000100 /* CLONE_VM */) && !(a0 & 0x00004000 /* CLONE_VFORK */)) {
        nt->tid = atomic_fetch_add(&g_next_tid, 1);
        nt->is_vm_tracer = true;
        nt->clear_tid_va = (a0 & 0x00200000 /* CLONE_CHILD_CLEARTID */) ? a4 : 0;
        __atomic_store_n(&g_vm_tracer_done, 0U, __ATOMIC_SEQ_CST);
        g_vm_tracer_status = 0;
        atomic_store(&g_vm_tracer_tid, nt->tid);
        if (a0 & 0x00100000 /* CLONE_PARENT_SETTID */) CopyToGuest(a2, &nt->tid, 4);
        if (a0 & 0x01000000 /* CLONE_CHILD_SETTID */) CopyToGuest(a4, &nt->tid, 4);
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, VcpuWorkerLoop, nt);
        pthread_attr_destroy(&attr);
        return nt->tid;
      }

      /* Process fork/vfork: 100% fork-free via posix_spawn(--fork-resume) + unlinked snapshot file!
         XNU vm_map_fork is NEVER called on Stage-2 mapped memory (g_ram also has VM_INHERIT_NONE). */
      char snap_path[PATH_MAX];
      snprintf(snap_path, sizeof(snap_path), "%s/tmp/.mb_fork_XXXXXX",
               g_upper_dir[0] ? g_upper_dir : g_rootfs);
      int sfd = mkstemp(snap_path);
      if (sfd < 0) {
        free(nt);
        return -XlatErrnoToLinux(errno);
      }
      unlink(snap_path);

      uint64_t clo_bits[16] = {0};
      for (int fd = 3; fd < 1024; ++fd) {
        if (fd == sfd) continue;
        int fl = fcntl(fd, F_GETFD);
        if (fl >= 0 && (fl & FD_CLOEXEC)) {
          clo_bits[fd >> 6] |= (1ULL << (fd & 63));
          fcntl(fd, F_SETFD, fl & ~FD_CLOEXEC);
        }
      }

      struct ForkSnapshotHdr *hdr = calloc(1, sizeof(*hdr));
      hdr->targ = *nt;
      hdr->ram_size = g_ram_size;
      hdr->stage2_mapped = g_stage2_mapped;
      hdr->l0_ipa = g_l0_ipa;
      hdr->k_l0_ipa = g_k_l0_ipa;
      hdr->pt_cursor = g_pt_cursor;
      hdr->frame_cursor = g_frame_cursor;
      hdr->rss_pages = atomic_load(&g_rss_pages);
      hdr->hwm_pages = atomic_load(&g_hwm_pages);
      hdr->mem_limit_pages = g_mem_limit_pages;
      hdr->brk_base = g_brk_base;
      hdr->brk_cur = g_brk_cur;
      hdr->mmap_cur = g_mmap_cur;
      hdr->sparse_cur = g_hvf_sparse_cur;
      hdr->lazy_cnt = g_hvf_lazy_cnt;
      memcpy(hdr->lazy_vmas, g_hvf_lazy_vmas, sizeof(g_hvf_lazy_vmas));
      hdr->lazy_file_cnt = g_lazy_file_cnt;
      memcpy(hdr->lazy_files, g_lazy_files, sizeof(g_lazy_files));
      hdr->named_vma_cnt = g_named_vma_cnt;
      memcpy(hdr->named_vmas, g_named_vmas, sizeof(g_named_vmas));
      memcpy(hdr->rootfs, g_rootfs, sizeof(g_rootfs));
      memcpy(hdr->upper_dir, g_upper_dir, sizeof(g_upper_dir));
      memcpy(hdr->cwd, g_cwd, sizeof(g_cwd));
      memcpy(hdr->self_bin, g_self_bin, sizeof(g_self_bin));
      memcpy(hdr->exe_guest_path, g_exe_guest_path, sizeof(g_exe_guest_path));
      snprintf(hdr->proc_shm_path, sizeof(hdr->proc_shm_path), "%s", OrbiProcShmGetPath());
      pthread_mutex_lock(&g_sig_mu);
      memcpy(hdr->sigactions, g_sigactions, sizeof(g_sigactions));
      pthread_mutex_unlock(&g_sig_mu);
      hdr->cmdline_len = g_cmdline_len;
      memcpy(hdr->cmdline_buf, g_cmdline_buf, g_cmdline_len);
      hdr->environ_len = g_environ_len;
      memcpy(hdr->environ_buf, g_environ_buf, g_environ_len);
      memcpy(hdr->vols, g_vols, sizeof(g_vols));
      hdr->nvols = g_nvols;
      hdr->feeder_pid = 0;
      hdr->rr_proc_key = OrbiRrNextChildProcKey();
      memcpy(hdr->cloexec_bits, clo_bits, sizeof(clo_bits));
      pthread_mutex_lock(&g_ep_mu);
      for (int i = 0; i < 32 && hdr->num_epolls < 8; ++i) {
        if (!g_hvf_epolls[i].in_use) continue;
        int ei = hdr->num_epolls++;
        hdr->epolls[ei].kqfd = g_hvf_epolls[i].kqfd;
        for (int fd = 0; fd < g_hvf_epolls[i].max_bound && hdr->epolls[ei].num_ents < 64; ++fd) {
          if (!g_hvf_epolls[i].fds[fd].active) continue;
          int k = hdr->epolls[ei].num_ents++;
          hdr->epolls[ei].ents[k].fd = fd;
          hdr->epolls[ei].ents[k].events = g_hvf_epolls[i].fds[fd].events;
          hdr->epolls[ei].ents[k].data = g_hvf_epolls[i].fds[fd].data;
        }
      }
      pthread_mutex_unlock(&g_ep_mu);

      int werr = WriteFull(sfd, hdr, sizeof(*hdr));
      if (werr == 0) werr = WriteFull(sfd, g_ram, g_pt_cursor);
      if (werr == 0 && g_frame_cursor > DATA_POOL_OFFSET) {
        werr = WriteFull(sfd, g_ram + DATA_POOL_OFFSET, g_frame_cursor - DATA_POOL_OFFSET);
      }
      free(hdr);
      lseek(sfd, 0, SEEK_SET);
      fcntl(sfd, F_SETFD, 0);

      pid_t cpid = -1;
      int sp_rc = EIO;
      if (werr == 0) {
        char fd_arg[32];
        snprintf(fd_arg, sizeof(fd_arg), "%d", sfd);
        char *rargv[] = {g_self_bin, "--fork-resume", fd_arg, NULL};
        sp_rc = posix_spawn(&cpid, g_self_bin, NULL, NULL, rargv, environ);
      }
      close(sfd);
      for (int fd = 3; fd < 1024; ++fd) {
        if (clo_bits[fd >> 6] & (1ULL << (fd & 63))) {
          int fl = fcntl(fd, F_GETFD);
          if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        }
      }
      free(nt);
      if (sp_rc != 0) return -XlatErrnoToLinux(sp_rc);
      OrbiProcTablePreRegisterChild((int32_t)cpid, g_exe_guest_path,
                                    g_cmdline_buf, g_cmdline_len,
                                    g_environ_buf, g_environ_len);
      if (a0 & 0x00100000 /* CLONE_PARENT_SETTID */) CopyToGuest(a2, &cpid, 4);
      return cpid;
    }
    case 221:   /* execve(filename, argv, envp) */
    case 281: { /* execveat(dirfd, pathname, argv, envp, flags) */
      uint64_t path_va = (nr == 281) ? a1 : a0;
      uint64_t argv_va = (nr == 281) ? a2 : a1;
      uint64_t envp_va = (nr == 281) ? a3 : a2;
      int dirfd_ex = (nr == 281) ? (int)a0 : -100;
      char gprog[PATH_MAX], hprog[PATH_MAX], rew[PATH_MAX];
      if ((nr == 281) && (a4 & 0x1000 /* AT_EMPTY_PATH */)) {
        char fhp[PATH_MAX];
        if (fcntl(dirfd_ex, F_GETPATH, fhp) < 0) return -9 /* -EBADF */;
        size_t rl = strlen(g_rootfs);
        snprintf(gprog, sizeof(gprog), "%s", (strncmp(fhp, g_rootfs, rl) == 0) ? (fhp + rl) : fhp);
      } else {
        if (ReadGuestStr(path_va, gprog, sizeof(gprog)) < 0) return -EFAULT;
        if (RewriteGuestProcExe(gprog, rew)) snprintf(gprog, sizeof(gprog), "%s", rew);
      }
      if (g_broker_sock >= 0) {
        if (BrokerCall(BROKER_OP_ACCESS, dirfd_ex, gprog, 0, X_OK, NULL, NULL, 0) < 0) {
          return -ENOENT;
        }
        snprintf(hprog, sizeof(hprog), "%s", gprog);
      } else if (ResolvePath(dirfd_ex, gprog, hprog, sizeof(hprog)) < 0 || CheckGuestFileAccess(hprog, X_OK) != 0) {
        return -ENOENT;
      }
      /* Follow symlinks inside rootfs (e.g. /bin/sh -> dash/busybox!) */
      if (g_broker_sock < 0) {
        for (int hop = 0; hop < 8; ++hop) {
          char lt[PATH_MAX];
          ssize_t ln = readlink(hprog, lt, sizeof(lt) - 1);
          if (ln <= 0) break;
          lt[ln] = '\0';
          if (lt[0] == '/') ResolvePath(-100, lt, hprog, sizeof(hprog));
          else {
            char *sl = strrchr(hprog, '/');
            if (sl) {
              *sl = '\0';
              char rel[PATH_MAX];
              snprintf(rel, sizeof(rel), "%s/%s", hprog + strlen(g_rootfs), lt);
              ResolvePath(-100, rel, hprog, sizeof(hprog));
            }
          }
        }
      }

      char *saved_argv[256];
      int na = 0;
      for (int i = 0; i < 255 && argv_va; ++i) {
        uint64_t ap = 0;
        if (CopyFromGuest(&ap, argv_va + (uint64_t)i * 8, 8) < 0 || ap == 0) break;
        char abuf[1024];
        ReadGuestStr(ap, abuf, sizeof(abuf));
        saved_argv[na++] = strdup(abuf);
      }

      saved_argv[na] = NULL;

      char *saved_envp[256];
      int ne = 0;
      for (int i = 0; i < 255 && envp_va; ++i) {
        uint64_t ep = 0;
        if (CopyFromGuest(&ep, envp_va + (uint64_t)i * 8, 8) < 0 || ep == 0) break;
        char ebuf[2048];
        ReadGuestStr(ep, ebuf, sizeof(ebuf));
        saved_envp[ne++] = strdup(ebuf);
      }

      /* Close FD_CLOEXEC descriptors on guest execve */
      OrbiRrOnExecArgs(hprog, saved_argv);
      for (int fd = 3; fd < 1024; ++fd) {
        int fl = fcntl(fd, F_GETFD);
        if (fl >= 0 && (fl & FD_CLOEXEC)) {
          HvfEpollOnClose(fd);
          close(fd);
        }
      }

      /* Reset Stage-1 page tables & physical frame allocator in-place (Stage-2 slab stays intact!) */
      pthread_mutex_lock(&g_mmu_mu);
      while (g_free_frames) {
        struct FreeFrame *f = g_free_frames;
        g_free_frames = f->next;
        free(f);
      }
      memset(g_ram + PT_POOL_OFFSET, 0, (size_t)(g_pt_cursor - PT_POOL_OFFSET));
      if (g_frame_cursor > DATA_POOL_OFFSET) {
        memset(g_ram + DATA_POOL_OFFSET, 0, (size_t)(g_frame_cursor - DATA_POOL_OFFSET));
      }
      g_pt_cursor = PT_POOL_OFFSET;
      g_frame_cursor = DATA_POOL_OFFSET;
      atomic_store(&g_rss_pages, 0);
      g_mmap_cur = MMAP_AUTO_BASE;
      g_hvf_sparse_cur = 0x0000200000000000ULL;
      g_hvf_lazy_cnt = 0;
      HvfResetLazyFilesLocked();
      g_named_vma_cnt = 0;
      g_l0_ipa = AllocPtTableLocked();
      g_k_l0_ipa = AllocPtTableLocked();
      uint64_t *vbar_pte = GetL3SlotLocked(VBAR_VA, true);
      *vbar_pte = MakePte(IPA_BASE + 0x0000ULL, false, PROT_READ | PROT_EXEC);
      pthread_mutex_unlock(&g_mmu_mu);

      snprintf(g_exe_guest_path, sizeof(g_exe_guest_path), "%s",
               (strncmp(hprog, g_rootfs, strlen(g_rootfs)) == 0) ? (hprog + strlen(g_rootfs)) : gprog);
      g_cmdline_len = 0;
      for (int i = 0; i < na; ++i) {
        size_t l = strlen(saved_argv[i]) + 1;
        if (g_cmdline_len + l <= sizeof(g_cmdline_buf)) {
          memcpy(g_cmdline_buf + g_cmdline_len, saved_argv[i], l);
          g_cmdline_len += l;
        }
      }
      g_environ_len = 0;
      for (int i = 0; i < ne; ++i) {
        size_t l = strlen(saved_envp[i]) + 1;
        if (g_environ_len + l <= sizeof(g_environ_buf)) {
          memcpy(g_environ_buf + g_environ_len, saved_envp[i], l);
          g_environ_len += l;
        }
      }

      uint64_t elf_base = 0, elf_entry = 0, elf_phdr = 0;
      uint16_t elf_phent = 0, elf_phnum = 0;
      char interp_rel[PATH_MAX] = "";
      LoadElfImage(hprog, g_exe_guest_path, PIE_LOAD_BASE, &elf_base, &elf_entry,
                   &elf_phdr, &elf_phent, &elf_phnum, interp_rel, sizeof(interp_rel));

      uint64_t start_pc = elf_entry;
      uint64_t interp_base = 0;
      if (interp_rel[0]) {
        char interp_host[PATH_MAX];
        if (g_broker_sock >= 0) snprintf(interp_host, sizeof(interp_host), "%s", interp_rel);
        else ResolvePath(-100, interp_rel, interp_host, sizeof(interp_host));
        uint64_t i_entry = 0, i_phdr = 0;
        uint16_t i_phent = 0, i_phnum = 0;
        LoadElfImage(interp_host, interp_rel, INTERP_LOAD_BASE, &interp_base, &i_entry,
                     &i_phdr, &i_phent, &i_phnum, NULL, 0);
        start_pc = i_entry;
      }

      pthread_mutex_lock(&g_mmu_mu);
      MapGuestRangeLocked(GUEST_STACK_TOP - GUEST_STACK_INIT, GUEST_STACK_INIT, PROT_READ | PROT_WRITE);
      MapVdsoTrampolineLocked();
      pthread_mutex_unlock(&g_mmu_mu);

      /* POSIX execve signal semantics: caught handlers reset to SIG_DFL; SIG_IGN is preserved */
      pthread_mutex_lock(&g_sig_mu);
      for (int s = 1; s <= 64; ++s) {
        if (g_sigactions[s].handler > 1ULL) {
          memset(&g_sigactions[s], 0, sizeof(g_sigactions[s]));
        }
      }
      pthread_mutex_unlock(&g_sig_mu);
      OrbiProcTableUpdateSelf(g_exe_guest_path, g_cmdline_buf, g_cmdline_len,
                              g_environ_buf, g_environ_len);
      OrbiProcTableNoteExec();

      uint64_t str_cur = GUEST_STACK_TOP - 0x10000ULL;
      uint64_t rand_va = str_cur;
      uint8_t rbytes[16];
      if (!OrbiRrRandom(rbytes, 16)) (void)getentropy(rbytes, 16);
      CopyToGuest(rand_va, rbytes, 16);
      str_cur += 16;

      uint64_t argv_ptrs[256];
      for (int i = 0; i < na; ++i) {
        size_t l = strlen(saved_argv[i]) + 1;
        CopyToGuest(str_cur, saved_argv[i], l);
        argv_ptrs[i] = str_cur;
        str_cur += l;
        free(saved_argv[i]);
      }
      uint64_t env_ptrs[256];
      for (int i = 0; i < ne; ++i) {
        size_t l = strlen(saved_envp[i]) + 1;
        CopyToGuest(str_cur, saved_envp[i], l);
        env_ptrs[i] = str_cur;
        str_cur += l;
        free(saved_envp[i]);
      }

      uint64_t auxv[][2] = {
          {6, 4096}, {3, elf_phdr}, {4, elf_phent}, {5, elf_phnum},
          {7, interp_base}, {9, elf_entry}, {11, getuid()}, {12, geteuid()},
          {13, getgid()}, {14, getegid()}, {16, 0x3ffULL}, {17, 100},
          {23, 0}, {25, rand_va}, {0, 0},
      };
      size_t n_aux = sizeof(auxv) / sizeof(auxv[0]);
      size_t frame_words = 1 + (size_t)na + 1 + (size_t)ne + 1 + n_aux * 2;
      uint64_t sp = ((GUEST_STACK_TOP - 0x10000ULL) - frame_words * 8ULL) & ~15ULL;

      uint64_t cur = sp, v64 = (uint64_t)na;
      CopyToGuest(cur, &v64, 8); cur += 8;
      for (int i = 0; i < na; ++i) { CopyToGuest(cur, &argv_ptrs[i], 8); cur += 8; }
      v64 = 0; CopyToGuest(cur, &v64, 8); cur += 8;
      for (int i = 0; i < ne; ++i) { CopyToGuest(cur, &env_ptrs[i], 8); cur += 8; }
      v64 = 0; CopyToGuest(cur, &v64, 8); cur += 8;
      CopyToGuest(cur, auxv, sizeof(auxv));

      targ->clear_tid_va = 0;
      targ->altstack[0] = 0;
      targ->altstack[1] = 2;
      targ->altstack[2] = 0;
      g_is_forked_child = false;
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TTBR0_EL1, g_l0_ipa);
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TTBR1_EL1, g_k_l0_ipa);
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL0, 0);
      hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, sp);
      for (int r = 0; r < 31; ++r) {
        hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), 0);
      }
      FlushGuestTlbOnVcpu(vcpu, start_pc, 0);
      *need_tlb_flush = false;
      return INT64_MIN; /* sentinel: execve reloaded ELR_EL1/X0=0 in-place! */
    }
    case 260: { /* wait4(pid, wstatus, options, rusage) */
      int req_pid = (int)a0;
      int hopt = ((a2 & 1) ? WNOHANG : 0);
      /* 1. Check ptrace stop notifications from attached guest threads (LSan StopTheWorld) */
      if (targ->is_vm_tracer) {
        for (int s = 0; s < 64; ++s) {
          if (!atomic_load(&g_active_vcpus[s].in_use)) continue;
          if (req_pid > 0 && g_active_vcpus[s].tid != req_pid) continue;
          int exp = 1;
          if (atomic_compare_exchange_strong(&g_active_vcpus[s].wait_stop_pending, &exp, 0)) {
            int lstat = (19 /* SIGSTOP */ << 8) | 0x7f;
            if (a1) CopyToGuest(a1, &lstat, 4);
            return g_active_vcpus[s].tid;
          }
        }
        if (hopt & WNOHANG) return 0;
      }
      /* 2. Check in-process CLONE_VM tracer completion */
      int tr_tid = atomic_load(&g_vm_tracer_tid);
      if (tr_tid > 0 && (req_pid == tr_tid || req_pid == -1)) {
        if (hopt & WNOHANG) {
          if (__atomic_load_n(&g_vm_tracer_done, __ATOMIC_SEQ_CST) == 0) {
            if (req_pid == tr_tid) return 0;
          } else {
            atomic_store(&g_vm_tracer_tid, 0);
            if (a1) CopyToGuest(a1, &g_vm_tracer_status, 4);
            return tr_tid;
          }
        } else if (req_pid == tr_tid || (a2 & 0x40000000 /* __WALL */)) {
          while (__atomic_load_n(&g_vm_tracer_done, __ATOMIC_SEQ_CST) == 0) {
            __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &g_vm_tracer_done, 0, 10000);
          }
          atomic_store(&g_vm_tracer_tid, 0);
          if (a1) CopyToGuest(a1, &g_vm_tracer_status, 4);
          return tr_tid;
        }
      }
      int status = 0;
      if (__builtin_expect(g_orbi_warp_enabled, 0) && !(hopt & WNOHANG)) OrbiRrEnterBlocking(0);
      pid_t r;
      do {
        r = waitpid((pid_t)req_pid, &status, hopt);
      } while (r < 0 && errno == EINTR && !HasActionablePendingSignal(targ));
      if (__builtin_expect(g_orbi_warp_enabled, 0) && !(hopt & WNOHANG)) OrbiRrLeaveBlocking();
      if (r < 0) return -XlatErrnoToLinux(errno);
      if (r > 0) {
        int rec_sig = OrbiProcTableConsumeTermSig((int)r);
        if (a1) {
          int lstat = 0;
          if (rec_sig > 0) lstat = rec_sig & 0x7f;
          else if (WIFSIGNALED(status)) lstat = XlatSigHostToLinux(WTERMSIG(status)) & 0x7f;
          else if (WIFEXITED(status)) lstat = (WEXITSTATUS(status) & 0xff) << 8;
          CopyToGuest(a1, &lstat, 4);
        }
      }
      return r;
    }
    case 222: { /* mmap(addr, len, prot, flags, fd, off) */
      if (a1 == 0) return -EINVAL;
      uint64_t req_va = a0 & 0x0000ffffffffffffULL;
      size_t alen = ((size_t)a1 + 0xfffULL) & ~0xfffULL;
      if ((a3 & (0x10 /* MAP_FIXED */ | 0x100000 /* MAP_FIXED_NOREPLACE */)) &&
          (req_va >= TASK_SIZE_48 || alen > TASK_SIZE_48 - req_va)) {
        return -12 /* -ENOMEM */;
      }
      if ((int)a4 == ORBI_POD_SHM_FD && g_pod_shm) {
        if (alen > POD_SHM_BYTES) alen = POD_SHM_BYTES;
        pthread_mutex_lock(&g_mmu_mu);
        uint64_t va = (a3 & 0x10) ? (req_va & ~0xfffULL) : FindUnmappedAreaLocked(req_va, alen);
        if (a3 & 0x10) HvfRecordLazyVmaLocked(va, alen, -1);
        for (size_t off = 0; off < alen; off += 4096) {
          uint64_t *slot = GetL3SlotLocked(va + off, true);
          *slot = MakePte(POD_SHM_IPA + off, true, (int)a2);
        }
        pthread_mutex_unlock(&g_mmu_mu);
        *need_tlb_flush = true;
        return (int64_t)va;
      }
      /* Zero-physical-RAM demand-paged LazyVMA for:
       *  - any anonymous PROT_NONE reservation (e.g. Go 64MB heap arenas, guard pages),
       *  - MAP_NORESERVE, or
       *  - anonymous mappings >= 4 MiB (unless GPU contiguous slab is active, where
       *    MapGuestRangeLocked allocates physically contiguous frames for MTLBuffer no-copy). */
      bool want_lazy_anon =
          (a3 & 0x20 /* MAP_ANONYMOUS */) &&
          (((int)a2 == 0 /* PROT_NONE */) ||
           (a3 & 0x4000 /* MAP_NORESERVE */) ||
           (alen >= (256ULL << 20)) ||
           (!g_gpu_enabled && alen >= (4ULL << 20)));
      if (want_lazy_anon) {
        pthread_mutex_lock(&g_mmu_mu);
        uint64_t sva;
        if (a3 & 0x10 /* MAP_FIXED */) {
          sva = req_va & ~0xfffULL;
          if (sva < 0x10000ULL) { pthread_mutex_unlock(&g_mmu_mu); return -22 /* -EINVAL */; }
          UnmapGuestRangeLocked(sva, alen);
        } else if (a3 & 0x100000 /* MAP_FIXED_NOREPLACE */) {
          sva = req_va & ~0xfffULL;
          if (sva < 0x10000ULL || FirstGuestConflictEndLocked(sva, alen) != 0) {
            pthread_mutex_unlock(&g_mmu_mu);
            return -17 /* -EEXIST */;
          }
        } else {
          sva = FindUnmappedAreaLocked(req_va, alen);
        }
        HvfRecordLazyVmaLocked(sva, alen, (int)a2);
        pthread_mutex_unlock(&g_mmu_mu);
        *need_tlb_flush = true;
        return (int64_t)sva;
      }
      /* Demand-page MAP_PRIVATE regular files >= 128 KiB (e.g. 115 MiB libLLVM.so,
       * libc.so, libstdc++.so, libasan.so, cygrpc.so) with 64 KiB cluster fault-in! */
      if (!(a3 & 0x20 /* MAP_ANONYMOUS */) && !(a3 & 0x01 /* MAP_SHARED */) &&
          (int)a4 >= 0 && alen >= (128ULL << 10) && ((uint64_t)a5 & 0xfffULL) == 0) {
        char fhp[PATH_MAX];
        struct stat fst;
        if (fcntl((int)a4, F_GETPATH, fhp) == 0 && fstat((int)a4, &fst) == 0 &&
            S_ISREG(fst.st_mode) && fst.st_size > 0) {
          pthread_mutex_lock(&g_mmu_mu);
          int fidx = HvfRegisterLazyFileLocked(fhp, (size_t)fst.st_size);
          if (fidx >= 0 && HvfGetLazyFileMapLocked(fidx) != NULL) {
            uint64_t lva;
            if (a3 & 0x10 /* MAP_FIXED */) {
              lva = req_va & ~0xfffULL;
              if (lva < 0x10000ULL) { pthread_mutex_unlock(&g_mmu_mu); return -22 /* -EINVAL */; }
              UnmapGuestRangeLocked(lva, alen);
            } else if (a3 & 0x100000 /* MAP_FIXED_NOREPLACE */) {
              lva = req_va & ~0xfffULL;
              if (lva < 0x10000ULL || FirstGuestConflictEndLocked(lva, alen) != 0) {
                pthread_mutex_unlock(&g_mmu_mu);
                return -17 /* -EEXIST */;
              }
            } else {
              lva = FindUnmappedAreaLocked(req_va, alen);
            }
            size_t rl = strlen(g_rootfs);
            const char *gp_name = (strncmp(fhp, g_rootfs, rl) == 0) ? (fhp + rl) : fhp;
            HvfRecordNamedVmaLocked(lva, alen, gp_name);
            HvfRecordLazyVmaExLocked(lva, alen, (int)a2, fidx, (uint64_t)a5, lva + (uint64_t)a1);
            if ((int)a2 != 0) {
              (void)HvfFaultInLazyClusterLocked(lva, 4);
            }
            pthread_mutex_unlock(&g_mmu_mu);
            *need_tlb_flush = true;
            return (int64_t)lva;
          }
          pthread_mutex_unlock(&g_mmu_mu);
        }
      }
      void *fbuf = NULL;
      ssize_t fbuf_n = 0;
      if (!(a3 & 0x20 /* MAP_ANONYMOUS */) && (int)a4 >= 0) {
        fbuf = calloc(1, alen);
        if (fbuf) fbuf_n = pread((int)a4, fbuf, (size_t)a1, (off_t)a5);
      }
      pthread_mutex_lock(&g_mmu_mu);
      uint64_t va;
      if (a3 & 0x10 /* MAP_FIXED */) {
        va = req_va & ~0xfffULL;
        if (va < 0x10000ULL) { pthread_mutex_unlock(&g_mmu_mu); free(fbuf); return -22 /* -EINVAL */; }
        HvfRecordLazyVmaLocked(va, alen, -1);
        UnmapGuestRangeLocked(va, alen);
        *need_tlb_flush = true;
      } else if (a3 & 0x100000 /* MAP_FIXED_NOREPLACE */) {
        va = req_va & ~0xfffULL;
        if (va < 0x10000ULL || FirstGuestConflictEndLocked(va, alen) != 0) {
          pthread_mutex_unlock(&g_mmu_mu);
          free(fbuf);
          return -17 /* -EEXIST */;
        }
      } else {
        va = FindUnmappedAreaLocked(req_va, alen);
      }
      /* Populate file bytes & invalidate I-cache BEFORE publishing valid PTEs! */
      for (size_t off = 0; off < alen; off += 4096) {
        uint64_t *slot = GetL3SlotLocked(va + off, true);
        uint64_t old = *slot;
        if ((old & 1) || (old & (1ULL << 55))) {
          FreeDataFrameLocked(old & 0xfffffffff000ULL);
        }
        uint64_t ipa = AllocDataFrameLocked();
        uint8_t *hp = g_ram + (ipa - IPA_BASE);
        if (fbuf && fbuf_n > (ssize_t)off) {
          size_t cn = (size_t)fbuf_n - off;
          if (cn > 4096) cn = 4096;
          memcpy(hp, (const uint8_t *)fbuf + off, cn);
        }
        if ((int)a2 & PROT_EXEC) sys_icache_invalidate(hp, 4096);
        atomic_store_explicit((_Atomic uint64_t *)slot, MakePte(ipa, true, (int)a2), memory_order_release);
      }
      free(fbuf);
      if (!(a3 & 0x20 /* MAP_ANONYMOUS */) && (int)a4 >= 0) {
        char fhp[PATH_MAX];
        if (fcntl((int)a4, F_GETPATH, fhp) == 0) {
          const char *gp_name = HostPathToGuestSub(fhp);
          HvfRecordNamedVmaLocked(va, alen, gp_name ? gp_name : fhp);
        }
      }
      pthread_mutex_unlock(&g_mmu_mu);
      if (!(a3 & 0x20 /* MAP_ANONYMOUS */) && (a3 & 0x01 /* MAP_SHARED */) &&
          ((int)a2 & PROT_WRITE) && (int)a4 >= 0) {
        int dfd = dup((int)a4);
        if (dfd >= 0) {
          dfd = OrbiMoveToHighFd(dfd, 58500);
          fcntl(dfd, F_SETFD, FD_CLOEXEC);
          pthread_mutex_lock(&g_shfmap_mu);
          for (int i = 0; i < 32; ++i) {
            if (!g_shared_fmaps[i].in_use) {
              g_shared_fmaps[i] = (struct HvfSharedFileMap){true, va, (size_t)a1, dfd, (off_t)a5};
              dfd = -1;
              break;
            }
          }
          pthread_mutex_unlock(&g_shfmap_mu);
          if (dfd >= 0) close(dfd);
        }
      }
      *need_tlb_flush = true;
      return (int64_t)va;
    }
    case 223: return 0; /* fadvise64 */
    case 227: /* msync */
      HvfFlushSharedFileMaps(a0 & ~0xfffULL, ((size_t)a1 + 0xfffULL) & ~0xfffULL, false);
      return 0;
    case 228: /* mlock */
    case 229: /* munlock */
    case 230: /* mlockall */
    case 231: /* munlockall */
      return 0;
    case 232: { /* mincore(addr, length, vec) */
      size_t npg = ((size_t)a1 + 0xfffULL) >> 12;
      if (npg > 0 && a2) {
        uint8_t *vec = malloc(npg);
        if (vec) {
          memset(vec, 1, npg);
          CopyToGuest(a2, vec, npg);
          free(vec);
        }
      }
      return 0;
    }
    case 226: { /* mprotect */
      pthread_mutex_lock(&g_mmu_mu);
      uint64_t mva = a0 & 0x0000ffffffffffffULL & ~0xfffULL;
      size_t plen = ((size_t)a1 + 0xfffULL) & ~0xfffULL;
      HvfChprotLazyVmaLocked(mva, plen, (int)a2);
      ProtectGuestRangeLocked(a0, (size_t)a1, (int)a2);
      pthread_mutex_unlock(&g_mmu_mu);
      *need_tlb_flush = true;
      return 0;
    }
    case 233: { /* madvise */
      if ((a2 == 4 /* MADV_DONTNEED */ || a2 == 8 /* MADV_FREE */) && !(a0 & 0xfffULL) && a1 > 0) {
        uint64_t adv_va = a0 & 0x0000ffffffffffffULL;
        size_t adv_len = ((size_t)a1 + 0xfffULL) & ~0xfffULL;
        pthread_mutex_lock(&g_mmu_mu);
        int cur_lprot = PROT_READ | PROT_WRITE;
        (void)HvfLookupLazyVmaLocked(adv_va, &cur_lprot);
        UnmapGuestRangeLocked(adv_va, adv_len);
        HvfRecordLazyVmaLocked(adv_va, adv_len, cur_lprot);
        pthread_mutex_unlock(&g_mmu_mu);
        *need_tlb_flush = true;
      }
      return 0;
    }
    case 278: { /* getrandom — supports Deterministic Record/Replay! */
      void *tmp = malloc(a1 ? (size_t)a1 : 1);
      if (a1 == 0 || !OrbiRrRandom(tmp, (size_t)a1)) {
        size_t rem = (size_t)a1, off = 0;
        while (rem > 0) {
          size_t ch = rem > 256 ? 256 : rem;
          (void)getentropy((uint8_t *)tmp + off, ch);
          off += ch; rem -= ch;
        }
      }
      if (a1) CopyToGuest(a0, tmp, (size_t)a1);
      free(tmp);
      return (int64_t)a1;
    }
    case 279: { /* memfd_create(uname, flags) */
      char tmpl[PATH_MAX];
      snprintf(tmpl, sizeof(tmpl), "%s/tmp/.orbi_memfd_XXXXXX",
               g_upper_dir[0] ? g_upper_dir : g_rootfs);
      int mfd = mkstemp(tmpl);
      if (mfd < 0) return -XlatErrnoToLinux(errno);
      unlink(tmpl);
      if (a1 & 1U /* MFD_CLOEXEC */) fcntl(mfd, F_SETFD, FD_CLOEXEC);
      return mfd;
    }
    case 283: return 0; /* membarrier */
    case 291: /* statx */
    case 293: /* rseq */
    case 435: /* clone3 */
      return -38; /* Linux ENOSYS */
    case 436: { /* close_range */
      uint32_t hi = a1 > 1018 ? 1018 : (uint32_t)a1;
      for (uint32_t fd = (uint32_t)a0; fd <= hi; ++fd) {
        if (fd > 2 && (int)fd != g_ram_backing_fd) { HvfEpollOnClose((int)fd); close((int)fd); }
      }
      return 0;
    }
    default:
      return -38; /* Linux ENOSYS */
  }
}

static void *VcpuWorkerLoop(void *arg) {
  struct VcpuThreadArgs *targ = (struct VcpuThreadArgs *)arg;
  if (targ->lazy_fv_wait) {
    while (!atomic_load(&g_fv_release_siblings)) usleep(250);
  }
  hv_vcpu_t vcpu;
  hv_vcpu_exit_t *vexit = NULL;
  if (hv_vcpu_create(&vcpu, &vexit, NULL) != HV_SUCCESS) {
    fprintf(stderr, "[orbi-hvf] hv_vcpu_create failed\n");
    _Exit(1);
  }
  ConfigureVcpuMmu(vcpu);

  for (int r = 0; r < 31; ++r) {
    hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), targ->regs[r]);
  }
  if (targ->has_simd) {
    for (int q = 0; q < 32; ++q) {
      hv_vcpu_set_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), targ->simd[q]);
    }
    hv_vcpu_set_reg(vcpu, HV_REG_FPCR, targ->fpcr);
    hv_vcpu_set_reg(vcpu, HV_REG_FPSR, targ->fpsr);
  }
  if (targ->tls_el0) {
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL0, targ->tls_el0);
  }
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, targ->sp_el0);
  hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x0ULL); /* EL0t */
  hv_vcpu_set_reg(vcpu, HV_REG_PC, targ->entry_pc);
  OrbiRrRegisterThread();
  int vslot = RegisterActiveVcpu(targ->tid, vcpu, targ);

  for (;;) {
    if (__builtin_expect(atomic_load(&g_fv_pause_req) ||
                         (vslot >= 0 && atomic_load(&g_active_vcpus[vslot].ptrace_stop_req)), 0)) {
      if (vslot >= 0) {
        for (int r = 0; r < 31; ++r) hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), &g_active_vcpus[vslot].snap.regs[r]);
        g_active_vcpus[vslot].orig_x0 = g_active_vcpus[vslot].snap.regs[0];
        for (int q = 0; q < 32; ++q) hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), &g_active_vcpus[vslot].snap.simd[q]);
        hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &g_active_vcpus[vslot].snap.fpcr);
        hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &g_active_vcpus[vslot].snap.fpsr);
        g_active_vcpus[vslot].snap.has_simd = true;
        uint64_t snap_pc = 0, snap_cpsr = 0;
        hv_vcpu_get_reg(vcpu, HV_REG_PC, &snap_pc);
        hv_vcpu_get_reg(vcpu, HV_REG_CPSR, &snap_cpsr);
        if (snap_pc >= VBAR_VA || snap_pc == 0) {
          hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &snap_pc);
          hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, &snap_cpsr);
        }
        g_active_vcpus[vslot].snap.entry_pc = snap_pc;
        g_active_vcpus[vslot].spsr_el1 = snap_cpsr;
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &g_active_vcpus[vslot].snap.sp_el0);
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL0, &g_active_vcpus[vslot].snap.tls_el0);
        if (atomic_load(&g_fv_pause_req)) atomic_store(&g_active_vcpus[vslot].paused, 1);
        if (atomic_load(&g_active_vcpus[vslot].ptrace_stop_req)) atomic_store(&g_active_vcpus[vslot].ptrace_stopped, 1);
      }
      while (atomic_load(&g_fv_pause_req) ||
             (vslot >= 0 && atomic_load(&g_active_vcpus[vslot].ptrace_stop_req))) {
        usleep(50);
      }
      if (vslot >= 0) {
        atomic_store(&g_active_vcpus[vslot].paused, 0);
        atomic_store(&g_active_vcpus[vslot].ptrace_stopped, 0);
      }
    }
    if (__builtin_expect(PendingDeliverableMask(targ, targ->sigmask) != 0, 0)) {
      uint64_t p_pc = 0, p_cpsr = 0;
      hv_vcpu_get_reg(vcpu, HV_REG_PC, &p_pc);
      hv_vcpu_get_reg(vcpu, HV_REG_CPSR, &p_cpsr);
      if ((p_cpsr & 0xfULL) == 0ULL && p_pc < VBAR_VA) {
        if (DeliverPendingSignalToVcpu(vcpu, targ, &p_pc, &p_cpsr, false, 0, false, 0)) {
          hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x0ULL);
          hv_vcpu_set_reg(vcpu, HV_REG_PC, p_pc);
        }
      }
    }
    hv_return_t hr = hv_vcpu_run(vcpu);
    if (hr != HV_SUCCESS) {
      fprintf(stderr, "[orbi-hvf] hv_vcpu_run error 0x%x\n", hr);
      _Exit(1);
    }
    if (vexit->reason != HV_EXIT_REASON_EXCEPTION && vexit->reason != HV_EXIT_REASON_CANCELED) {
      if (vexit->reason == HV_EXIT_REASON_VTIMER_ACTIVATED) {
        hv_vcpu_set_vtimer_mask(vcpu, true);
      }
      continue;
    }
    if (vexit->reason == HV_EXIT_REASON_CANCELED) {
      if (PendingDeliverableMask(targ, targ->sigmask) != 0) {
        uint64_t c_pc = 0, c_cpsr = 0;
        hv_vcpu_get_reg(vcpu, HV_REG_PC, &c_pc);
        hv_vcpu_get_reg(vcpu, HV_REG_CPSR, &c_cpsr);
        if ((c_cpsr & 0xfULL) == 0ULL && c_pc < VBAR_VA) {
          if (DeliverPendingSignalToVcpu(vcpu, targ, &c_pc, &c_cpsr, false, 0, false, 0)) {
            hv_vcpu_set_reg(vcpu, HV_REG_CPSR, c_cpsr & 0xf0000000ULL);
            hv_vcpu_set_reg(vcpu, HV_REG_PC, c_pc);
          }
        }
      }
      continue;
    }
    if (vexit->reason == HV_EXIT_REASON_EXCEPTION) {
      uint32_t hyp_ec = (uint32_t)((vexit->exception.syndrome >> 26) & 0x3f);
      if (hyp_ec == 0x16 /* HVC64 from EL1 vector */) {
        uint64_t saved_el0_x0 = 0;
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL1, &saved_el0_x0);
        hv_vcpu_set_reg(vcpu, HV_REG_X0, saved_el0_x0);
      }
      uint64_t esr_el1 = 0, elr_el1 = 0, far_el1 = 0, spsr_el1 = 0;
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ESR_EL1, &esr_el1);
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &elr_el1);
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, &spsr_el1);
      uint32_t ec1 = (uint32_t)((esr_el1 >> 26) & 0x3f);

      if (ec1 == 0x15 /* SVC64 from EL0 */) {
        uint64_t nr = 0, a0 = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0;
        hv_vcpu_get_reg(vcpu, HV_REG_X8, &nr);
        hv_vcpu_get_reg(vcpu, HV_REG_X0, &a0);
        hv_vcpu_get_reg(vcpu, HV_REG_X1, &a1);
        hv_vcpu_get_reg(vcpu, HV_REG_X2, &a2);
        hv_vcpu_get_reg(vcpu, HV_REG_X3, &a3);
        hv_vcpu_get_reg(vcpu, HV_REG_X4, &a4);
        hv_vcpu_get_reg(vcpu, HV_REG_X5, &a5);

        if (!targ->lazy_fv_wait && !atomic_load(&g_fv_release_siblings) &&
            (nr == 98 || nr == 22 || nr == 72 || nr == 73 || nr == 101 || nr == 115)) {
          atomic_store(&g_fv_release_siblings, 1);
        }

        if (vslot >= 0) {
          for (int r = 0; r < 31; ++r) hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), &g_active_vcpus[vslot].snap.regs[r]);
          g_active_vcpus[vslot].orig_x0 = a0;
          g_active_vcpus[vslot].spsr_el1 = spsr_el1;
          for (int q = 0; q < 32; ++q) hv_vcpu_get_simd_fp_reg(vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + q), &g_active_vcpus[vslot].snap.simd[q]);
          hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &g_active_vcpus[vslot].snap.fpcr);
          hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &g_active_vcpus[vslot].snap.fpsr);
          g_active_vcpus[vslot].snap.has_simd = true;
          g_active_vcpus[vslot].snap.regs[0] = 0;
          g_active_vcpus[vslot].snap.entry_pc = elr_el1;
          hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &g_active_vcpus[vslot].snap.sp_el0);
          hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_TPIDR_EL0, &g_active_vcpus[vslot].snap.tls_el0);
          atomic_store(&g_active_vcpus[vslot].in_syscall, 1);
        }
        if (nr == 98 || nr == 124 || nr == 22 || nr == 202 || nr == 242) {
          HvfChaosPoint(elr_el1);
        }
        bool flush_tlb = false;
        int64_t ret = DispatchArm64LinuxSyscall(vcpu, targ, nr, a0, a1, a2, a3, a4, a5, &flush_tlb);
        if (__builtin_expect(g_hvf_strace, 0) && nr != 124) {
          fprintf(stderr, "[strace tid=%d tr=%d] nr=%llu(0x%llx, 0x%llx, 0x%llx, 0x%llx) -> %lld\n",
                  targ->tid, targ->is_vm_tracer ? 1 : 0,
                  (unsigned long long)nr, (unsigned long long)a0, (unsigned long long)a1,
                  (unsigned long long)a2, (unsigned long long)a3, (long long)ret);
        }
        if (vslot >= 0) {
          if (ret != INT64_MIN) {
            g_active_vcpus[vslot].snap.regs[0] = (uint64_t)ret;
            g_active_vcpus[vslot].orig_x0 = (uint64_t)ret;
          }
          while (__builtin_expect(atomic_load(&g_fv_pause_req) ||
                                  atomic_load(&g_active_vcpus[vslot].ptrace_stop_req), 0)) {
            usleep(50);
          }
          atomic_store(&g_active_vcpus[vslot].in_syscall, 0);
        }
        if (ret == INT64_MIN) {
          /* In-place guest execve already set X0=0, ELR_EL1=start_pc, PC=eret, and flushed TLB */
          continue;
        }
        hv_vcpu_set_reg(vcpu, HV_REG_X0, (uint64_t)ret);
        if (flush_tlb) {
          FlushGuestTlbOnVcpu(vcpu, elr_el1, spsr_el1);
        }
        bool can_restart = (ret == -4 /* -EINTR */) &&
                           (nr == 63 || nr == 64 || nr == 95 || nr == 202 ||
                            nr == 207 || nr == 212 || nr == 242 || nr == 260);
        if (PendingDeliverableMask(targ, targ->sigmask) != 0) {
          (void)DeliverPendingSignalToVcpu(vcpu, targ, &elr_el1, &spsr_el1,
                                           false, 0, can_restart, a0);
        }
        hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
        hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1);
      } else if (ec1 == 0x18 /* Trapped EL0 MRS CNTVCT_EL0 / CNTFRQ_EL0 for Time-Warp + Replay! */) {
        uint32_t rt = (uint32_t)((esr_el1 >> 5) & 0x1f);
        uint32_t crn = (uint32_t)((esr_el1 >> 10) & 0xf);
        uint32_t op2 = (uint32_t)((esr_el1 >> 17) & 0x7);
        uint64_t val = 0;
        if (crn == 14 && op2 == 0) {
          val = 24000000ULL; /* CNTFRQ_EL0 = 24 MHz */
        } else {
          uint64_t raw = 0;
          asm volatile("mrs %0, cntvct_el0" : "=r"(raw));
          val = OrbiRrReadCounter(raw, 24000000ULL);
        }
        if (rt < 31) hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + rt), val);
        hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
        hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1 + 4ULL);
        continue;
      } else if (ec1 == 0x24 /* Data Abort from EL0 — demand-grow stack & sparse/file LazyVMAs! */) {
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_FAR_EL1, &far_el1);
        uint64_t ufar = far_el1 & 0x0000ffffffffffffULL;
        int dfsc = (int)(esr_el1 & 0x3f);
        bool is_trans_fault = (dfsc >= 0x04 && dfsc <= 0x07);
        bool wnr = ((esr_el1 >> 6) & 1ULL) != 0;
        if (is_trans_fault && ufar >= GUEST_STACK_TOP - GUEST_STACK_SIZE && ufar < GUEST_STACK_TOP) {
          pthread_mutex_lock(&g_mmu_mu);
          MapGuestRangeLocked(ufar & ~0xfffULL, 4096, PROT_READ | PROT_WRITE);
          pthread_mutex_unlock(&g_mmu_mu);
          atomic_thread_fence(memory_order_seq_cst);
          hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
          hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1);
          continue;
        }
        int lazy_prot = 0;
        bool is_lazy = false;
        bool faulted_in = false;
        if (is_trans_fault) {
          pthread_mutex_lock(&g_mmu_mu);
          is_lazy = HvfLookupLazyVmaLocked(ufar & ~0xfffULL, &lazy_prot);
          if (is_lazy && lazy_prot != 0 && !(wnr && !(lazy_prot & PROT_WRITE))) {
            faulted_in = HvfFaultInLazyClusterLocked(ufar & ~0xfffULL, 64);
          }
          pthread_mutex_unlock(&g_mmu_mu);
        }
        if (faulted_in) {
          atomic_thread_fence(memory_order_seq_cst);
          hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
          hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1);
          continue;
        }
        int scode = ((is_lazy && (lazy_prot == 0 || (wnr && !(lazy_prot & PROT_WRITE)))) ||
                     (dfsc >= 0x0c && dfsc <= 0x0f))
                        ? 2 /* SEGV_ACCERR */
                        : 1 /* SEGV_MAPERR */;
        if (DeliverSyncFaultSignal(vcpu, targ, 11 /* SIGSEGV */, scode, ufar, &elr_el1, &spsr_el1)) {
          hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
          hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1);
          continue;
        }
        fprintf(stderr, "[orbi-hvf] guest fault EC=0x%x ELR=0x%llx FAR=0x%llx\n",
                ec1, (unsigned long long)elr_el1, (unsigned long long)far_el1);
        OrbiProcTableRecordTermSig(getpid(), 11 /* SIGSEGV */);
        UnregisterActiveVcpu(vslot);
        ShutdownHvfProcess(vcpu, true);
        _Exit(139);
      } else {
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_FAR_EL1, &far_el1);
        int fsig = 11 /* SIGSEGV */, fcode = 1;
        uint64_t faddr = far_el1 & 0x0000ffffffffffffULL;
        if (ec1 == 0x20 /* Instruction Abort from EL0 */) {
          int ifsc = (int)(esr_el1 & 0x3f);
          if (ifsc >= 0x04 && ifsc <= 0x07) {
            int lprot = 0;
            bool ok_exec = false, is_l = false;
            pthread_mutex_lock(&g_mmu_mu);
            is_l = HvfLookupLazyVmaLocked(faddr & ~0xfffULL, &lprot);
            if (is_l && (lprot & PROT_EXEC)) {
              ok_exec = HvfFaultInLazyClusterLocked(faddr & ~0xfffULL, 64);
            }
            pthread_mutex_unlock(&g_mmu_mu);
            if (ok_exec) {
              atomic_thread_fence(memory_order_seq_cst);
              hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
              hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1);
              continue;
            }
            if (is_l) fcode = 2 /* SEGV_ACCERR */;
          } else {
            fcode = (ifsc >= 0x0c && ifsc <= 0x0f) ? 2 : 1;
          }
          fsig = 11;
        } else if (ec1 == 0x22 /* PC alignment */ || ec1 == 0x26 /* SP alignment */) {
          fsig = 7 /* SIGBUS */;
          fcode = 1 /* BUS_ADRALN */;
          faddr = (ec1 == 0x22) ? elr_el1 : faddr;
        } else if (ec1 == 0x00 /* Unknown/UDF */ || ec1 == 0x0e /* Illegal state */) {
          fsig = 4 /* SIGILL */;
          fcode = 1 /* ILL_ILLOPC */;
          faddr = elr_el1;
        } else if (ec1 == 0x3c /* BRK64 */) {
          fsig = 5 /* SIGTRAP */;
          fcode = 1 /* TRAP_BRKPT */;
          faddr = elr_el1;
        }
        if (DeliverSyncFaultSignal(vcpu, targ, fsig, fcode, faddr, &elr_el1, &spsr_el1)) {
          hv_vcpu_set_reg(vcpu, HV_REG_CPSR, spsr_el1 & 0xf0000000ULL);
          hv_vcpu_set_reg(vcpu, HV_REG_PC, elr_el1);
          continue;
        }
        fprintf(stderr, "[orbi-hvf] guest fault EC=0x%x ELR=0x%llx FAR=0x%llx\n",
                ec1, (unsigned long long)elr_el1, (unsigned long long)far_el1);
        OrbiProcTableRecordTermSig(getpid(), fsig);
        UnregisterActiveVcpu(vslot);
        ShutdownHvfProcess(vcpu, true);
        _Exit(128 + fsig);
      }
    }
  }
  return NULL;
}

/* ==================== ELF64 AArch64 Loader & Sandbox Setup ==================== */
typedef struct {
  unsigned char e_ident[16];
  uint16_t e_type, e_machine;
  uint32_t e_version;
  uint64_t e_entry, e_phoff, e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;

typedef struct {
  uint32_t p_type, p_flags;
  uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;

static void LoadElfImage(const char *host_or_guest_path, const char *guest_vma_name,
                         uint64_t load_bias_if_pie,
                         uint64_t *out_base, uint64_t *out_entry,
                         uint64_t *out_phdr, uint16_t *out_phent, uint16_t *out_phnum,
                         char *out_interp, size_t interp_cap) {
  int fd = -1;
  if (g_broker_sock >= 0 &&
      strncmp(host_or_guest_path, g_rootfs, strlen(g_rootfs)) != 0 &&
      (!g_upper_dir[0] || strncmp(host_or_guest_path, g_upper_dir, strlen(g_upper_dir)) != 0)) {
    fd = BrokerCall(BROKER_OP_OPEN, -100, host_or_guest_path, O_RDONLY, 0, NULL, NULL, 0);
  } else {
    fd = open(host_or_guest_path, O_RDONLY);
  }
  if (fd < 0) { perror(host_or_guest_path); _exit(127); }
  struct stat st;
  fstat(fd, &st);
  uint8_t *img = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (img == MAP_FAILED) { perror("mmap elf"); _exit(1); }

  Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
  if (memcmp(eh->e_ident, "\x7f""ELF", 4) != 0 || eh->e_machine != 183 /* EM_AARCH64 */) {
    fprintf(stderr, "[orbi-hvf] not an AArch64 Linux ELF64 executable: %s\n", host_or_guest_path);
    _exit(126);
  }

  uint64_t bias = (eh->e_type == 3 /* ET_DYN */) ? load_bias_if_pie : 0;
  uint64_t min_va = UINT64_MAX, max_va = 0;
  if (out_interp && interp_cap) out_interp[0] = '\0';

  for (int i = 0; i < eh->e_phnum; ++i) {
    Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
    if (ph->p_type == 3 /* PT_INTERP */ && out_interp && ph->p_filesz < interp_cap) {
      memcpy(out_interp, img + ph->p_offset, ph->p_filesz);
      out_interp[ph->p_filesz] = '\0';
    } else if (ph->p_type == 1 /* PT_LOAD */ && ph->p_memsz > 0) {
      uint64_t seg_va = bias + ph->p_vaddr;
      if (seg_va < min_va) min_va = seg_va & ~0xfffULL;
      if (seg_va + ph->p_memsz > max_va) max_va = (seg_va + ph->p_memsz + 0xfffULL) & ~0xfffULL;

      int prot = ((ph->p_flags & 4) ? PROT_READ : 0) |
                 ((ph->p_flags & 2) ? PROT_WRITE : 0) |
                 ((ph->p_flags & 1) ? PROT_EXEC : 0);

      size_t seg_span = (size_t)((seg_va & 0xfffULL) + ph->p_memsz);
      if (!(ph->p_flags & 2 /* PF_W */) && ph->p_filesz >= (256ULL << 10) &&
          ((seg_va & 0xfffULL) == (ph->p_offset & 0xfffULL)) && g_broker_sock < 0) {
        uint64_t lva = seg_va & ~0xfffULL;
        uint64_t foff = ph->p_offset & ~0xfffULL;
        size_t alen = (seg_span + 0xfffULL) & ~0xfffULL;
        pthread_mutex_lock(&g_mmu_mu);
        int fidx = HvfRegisterLazyFileLocked(host_or_guest_path, (size_t)st.st_size);
        if (fidx >= 0 && HvfGetLazyFileMapLocked(fidx) != NULL) {
          if (guest_vma_name && guest_vma_name[0]) {
            HvfRecordNamedVmaLocked(lva, alen, guest_vma_name);
          }
          HvfRecordLazyVmaExLocked(lva, alen, prot, fidx, foff, seg_va + ph->p_filesz);
          if (prot != 0) (void)HvfFaultInLazyClusterLocked(lva, 4);
          pthread_mutex_unlock(&g_mmu_mu);
          continue;
        }
        pthread_mutex_unlock(&g_mmu_mu);
      }

      pthread_mutex_lock(&g_mmu_mu);
      MapGuestRangeLocked(seg_va, seg_span, prot | PROT_WRITE);
      if (guest_vma_name && guest_vma_name[0]) {
        HvfRecordNamedVmaLocked(seg_va, seg_span, guest_vma_name);
      }
      pthread_mutex_unlock(&g_mmu_mu);

      if (ph->p_filesz > 0) {
        CopyToGuest(seg_va, img + ph->p_offset, ph->p_filesz);
      }
      if (!(prot & PROT_WRITE)) {
        pthread_mutex_lock(&g_mmu_mu);
        ProtectGuestRangeLocked(seg_va, (size_t)((seg_va & 0xfffULL) + ph->p_memsz), prot);
        pthread_mutex_unlock(&g_mmu_mu);
      }
    }
  }

  if (out_interp != NULL && max_va > 0) {
    g_brk_base = g_brk_cur = max_va + 0x10000ULL;
  }

  *out_base = (min_va == UINT64_MAX) ? bias : min_va;
  *out_entry = bias + eh->e_entry;
  *out_phdr = *out_base + eh->e_phoff;
  *out_phent = eh->e_phentsize;
  *out_phnum = eh->e_phnum;
  munmap(img, (size_t)st.st_size);
}

static void EnterSeatbeltIfConfigured(void) {
  const char *enable = getenv("ORBI_SANDBOX");
  const char *allow_net = getenv("ORBI_ALLOW_NET");
  const char *allow_port = getenv("ORBI_PORT");
  const char *vols_env = getenv("ORBI_VOLUMES");

  if (!enable || strcmp(enable, "0") == 0) {
    unsetenv("ORBI_MEM_MB");
    unsetenv("ORBI_VOLUMES");
    return;
  }

  char vol_rules[4096] = "";
  if (vols_env && vols_env[0]) {
    size_t vpos = 0;
    char *vc = strdup(vols_env), *sl = NULL;
    for (char *ln = strtok_r(vc, "\n", &sl); ln; ln = strtok_r(NULL, "\n", &sl)) {
      char *s1 = strchr(ln, '|'), *s2 = s1 ? strchr(s1 + 1, '|') : NULL;
      if (!s1 || !s2) continue;
      *s1 = '\0'; *s2 = '\0';
      char rv[PATH_MAX];
      if (!realpath(ln, rv)) continue;
      if (strcmp(s2 + 1, "rw") == 0)
        vpos += (size_t)snprintf(vol_rules + vpos, sizeof(vol_rules) - vpos, "(allow file-read* file-write* (subpath \"%s\"))\n", rv);
      else
        vpos += (size_t)snprintf(vol_rules + vpos, sizeof(vol_rules) - vpos, "(allow file-read* (subpath \"%s\"))\n", rv);
    }
    free(vc);
  }

  char net_rules[1024];
  if (allow_net && strcmp(allow_net, "1") == 0) {
    snprintf(net_rules, sizeof(net_rules), "(allow network-bind)(allow network-inbound)(allow network-outbound)\n");
  } else if (allow_port && atoi(allow_port) > 0) {
    int p = atoi(allow_port);
    snprintf(net_rules, sizeof(net_rules),
        "(allow network-bind (local ip \"*:%d\"))(allow network-inbound (local ip \"*:%d\"))"
        "(allow network-bind (local ip \"localhost:*\"))(allow network-inbound (local ip \"localhost:*\"))"
        "(allow network-outbound (remote ip \"localhost:*\"))(allow network-outbound (remote unix-socket))\n", p, p);
  } else {
    snprintf(net_rules, sizeof(net_rules),
        "(allow network-bind (local ip \"localhost:*\"))(allow network-inbound (local ip \"localhost:*\"))"
        "(allow network-outbound (remote ip \"localhost:*\"))\n");
  }

  char rr_rules[4096] = "";
  size_t rr_pos = 0;
  const char *rr_paths[5] = {getenv("ORBI_WARP_SHM"), OrbiProcShmGetPath(),
                             getenv("ORBI_POD_SHM"), getenv("ORBI_RECORD"),
                             getenv("ORBI_REPLAY")};
  for (int i = 0; i < 5; ++i) {
    if (!rr_paths[i] || !rr_paths[i][0]) continue;
    char rp[PATH_MAX];
    if (!realpath(rr_paths[i], rp)) {
      char dc[PATH_MAX], bc[PATH_MAX], rd[PATH_MAX];
      snprintf(dc, sizeof(dc), "%s", rr_paths[i]);
      snprintf(bc, sizeof(bc), "%s", rr_paths[i]);
      if (realpath(dirname(dc), rd)) snprintf(rp, sizeof(rp), "%s/%s", rd, basename(bc));
      else snprintf(rp, sizeof(rp), "%s", rr_paths[i]);
    }
    rr_pos += (size_t)snprintf(rr_rules + rr_pos, sizeof(rr_rules) - rr_pos,
                               i == 4 ? "(allow file-read* (literal \"%s\"))\n"
                                      : "(allow file-read* file-write* (literal \"%s\"))\n", rp);
  }

  char fs_rules[8192] = "";
  if (g_broker_sock < 0) {
    if (g_upper_dir[0]) {
      snprintf(fs_rules, sizeof(fs_rules),
               "(allow file-read* (subpath \"%s\"))\n"
               "(allow file-read* file-write* (subpath \"%s\"))\n%s%s",
               g_rootfs, g_upper_dir, vol_rules, rr_rules);
    } else {
      snprintf(fs_rules, sizeof(fs_rules),
               "(allow file-read* file-write* (subpath \"%s\"))\n%s%s",
               g_rootfs, vol_rules, rr_rules);
    }
  } else {
    snprintf(fs_rules, sizeof(fs_rules), "%s", rr_rules);
  }

  char gpu_rules[512] = "";
  if (g_gpu_enabled) {
    snprintf(gpu_rules, sizeof(gpu_rules),
             "(allow iokit-open)\n"
             "(allow iokit-get-properties)\n"
             "(allow mach-lookup)\n");
  }

  const char *verify_broker = getenv("ORBI_VERIFY_BROKER");
  bool do_verify_broker = (verify_broker && strcmp(verify_broker, "1") == 0);

  char profile[16384];
  snprintf(profile, sizeof(profile),
      "(version 1)\n(deny default)\n"
      "(allow process-fork)\n"
      "(allow iokit-open (iokit-user-client-class \"AppleHVClient\"))\n"
      "%s"
      "(allow process-exec (literal \"%s\"))\n"
      "(allow file-read* file-map-executable\n"
      "  (literal \"%s\")\n"
      "  (subpath \"/usr/lib\")\n"
      "  (subpath \"/System/Library\")\n"
      "  (subpath \"/System/Cryptexes\")\n"
      "  (subpath \"/System/Volumes/Preboot/Cryptexes\"))\n"
      "(allow file-read*\n"
      "  (literal \"/\")\n"
      "  (literal \"/private\")\n"
      "  (literal \"/System\")\n"
      "  (literal \"/System/Volumes\")\n"
      "  (literal \"/System/Volumes/Preboot\")\n"
      "  (literal \"/dev/dtracehelper\"))\n"
      "(allow process-info*)\n(allow sysctl-read)\n"
      "(allow signal (target self))\n"
      "(allow signal (target children))\n"
      "%s"
      "(allow file-read* file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\"))\n"
      "%s",
      gpu_rules, g_self_bin, g_self_bin, fs_rules, net_rules);

  unsetenv("ORBI_SANDBOX");
  unsetenv("ORBI_UPPER_DIR");
  unsetenv("ORBI_ALLOW_NET");
  unsetenv("ORBI_PORT");
  unsetenv("ORBI_MEM_MB");
  unsetenv("ORBI_VOLUMES");
  unsetenv("ORBI_WORKDIR");
  unsetenv("ORBI_GPU");
  unsetenv("ORBI_BROKER");
  unsetenv("ORBI_VERIFY_BROKER");
  unsetenv("ORBI_TIME_WARP");
  unsetenv("ORBI_RECORD");
  unsetenv("ORBI_REPLAY");
  unsetenv("ORBI_WEAK_MEMORY");
  unsetenv("ORBI_POD_SHM");
  unsetenv("ORBI_PROC_SHM");
  unsetenv("ORBI_CHAOS");
  unsetenv("ORBI_CHAOS_STATS");
  unsetenv("ORBI_STRACE");

  char *err = NULL;
  if (sandbox_init(profile, 0, &err) != 0) {
    fprintf(stderr, "[orbi-hvf] Seatbelt init failed: %s\n", err ? err : "unknown");
    if (err) sandbox_free_error(err);
    _exit(99);
  }

  if (do_verify_broker && g_broker_sock >= 0) {
    char probe_path[PATH_MAX];
    snprintf(probe_path, sizeof(probe_path), "%s/bin/busybox", g_rootfs);
    int direct_fd = open(probe_path, O_RDONLY);
    int direct_err = errno;
    if (direct_fd >= 0) close(direct_fd);
    fprintf(stderr, "[orbi-broker-proof] HVF worker direct open('%s') -> fd=%d errno=%d (%s)\n",
            probe_path, direct_fd, direct_err, strerror(direct_err));
  }
}

int main(int argc, char **argv) {
  {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
      rlim_t target = 61440;
      if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < target) target = rl.rlim_max;
      if (rl.rlim_cur < target) {
        rl.rlim_cur = target;
        (void)setrlimit(RLIMIT_NOFILE, &rl);
      }
    }
  }
  signal(SIGPIPE, SIG_IGN);
  InstallHostSignalBridges();
  if (getenv("ORBI_STRACE") && strcmp(getenv("ORBI_STRACE"), "1") == 0) g_hvf_strace = true;
  atomic_store(&g_next_tid, (int)getpid() + 100000);
  OrbiRrInit();
  if (getenv("ORBI_CHAOS") && strcmp(getenv("ORBI_CHAOS"), "1") == 0) {
    if (!OrbiRrIsReplay()) {
      g_hvf_chaos = true;
      OrbiRrNoteChaosEnabled();
    }
    unsetenv("ORBI_CHAOS");
  }
  if (g_orbi_weak_memory) g_weak_memory = true;
  if (argc == 7 && strcmp(argv[1], "--forkiverse-branch") == 0) {
    /* Zero-Disk-Write MAP_PRIVATE Hardware CoW Speculative Universe Worker! */
    const char *snap_file = argv[2];
    int ram_fd = atoi(argv[3]);
    uint64_t branch_id = strtoull(argv[4], NULL, 10);
    uint64_t req_va = strtoull(argv[5], NULL, 10);
    const char *branch_rfs = argv[6];

    int sfd = open(snap_file, O_RDONLY);
    if (sfd < 0) _Exit(127);
    struct ForkSnapshotHdr *hdr = calloc(1, sizeof(*hdr));
    if (!hdr || ReadFull(sfd, hdr, sizeof(*hdr)) != 0) _Exit(127);
    close(sfd);

    g_is_forked_child = true;
    g_ram_size = hdr->ram_size;
    g_stage2_mapped = hdr->stage2_mapped;
    g_l0_ipa = hdr->l0_ipa;
    g_k_l0_ipa = hdr->k_l0_ipa;
    g_pt_cursor = hdr->pt_cursor;
    g_frame_cursor = hdr->frame_cursor;
    atomic_store(&g_rss_pages, hdr->rss_pages);
    atomic_store(&g_hwm_pages, hdr->hwm_pages);
    g_mem_limit_pages = hdr->mem_limit_pages;
    g_brk_base = hdr->brk_base;
    g_brk_cur = hdr->brk_cur;
    g_mmap_cur = hdr->mmap_cur;
    g_hvf_sparse_cur = hdr->sparse_cur;
    g_hvf_lazy_cnt = hdr->lazy_cnt;
    memcpy(g_hvf_lazy_vmas, hdr->lazy_vmas, sizeof(g_hvf_lazy_vmas));
    g_lazy_file_cnt = hdr->lazy_file_cnt;
    memcpy(g_lazy_files, hdr->lazy_files, sizeof(g_lazy_files));
    memset(g_lazy_file_maps, 0, sizeof(g_lazy_file_maps));
    g_named_vma_cnt = hdr->named_vma_cnt;
    memcpy(g_named_vmas, hdr->named_vmas, sizeof(g_named_vmas));
    snprintf(g_rootfs, sizeof(g_rootfs), "%s", branch_rfs);
    memcpy(g_upper_dir, hdr->upper_dir, sizeof(g_upper_dir));
    memcpy(g_cwd, hdr->cwd, sizeof(g_cwd));
    memcpy(g_self_bin, hdr->self_bin, sizeof(g_self_bin));
    memcpy(g_exe_guest_path, hdr->exe_guest_path, sizeof(g_exe_guest_path));
    if (hdr->proc_shm_path[0]) OrbiProcShmInitPath(hdr->proc_shm_path);
    memcpy(g_sigactions, hdr->sigactions, sizeof(g_sigactions));
    g_cmdline_len = hdr->cmdline_len;
    memcpy(g_cmdline_buf, hdr->cmdline_buf, g_cmdline_len);
    g_environ_len = hdr->environ_len;
    memcpy(g_environ_buf, hdr->environ_buf, g_environ_len);
    OrbiProcTableUpdateSelf(g_exe_guest_path, g_cmdline_buf, g_cmdline_len,
                            g_environ_buf, g_environ_len);
    memcpy(g_vols, hdr->vols, sizeof(g_vols));
    g_nvols = hdr->nvols;

    g_ram = mmap(NULL, g_ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, ram_fd, 0);
    close(ram_fd);
    if (g_ram == MAP_FAILED) _Exit(127);
    (void)minherit(g_ram, g_ram_size, VM_INHERIT_NONE);

    if (hv_vm_create(NULL) != HV_SUCCESS) _Exit(127);
    if (hv_vm_map(g_ram, IPA_BASE, g_stage2_mapped,
                  HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) _Exit(127);

    struct OrbiForkiverseReq freq = {0};
    CopyFromGuest(&freq, req_va, sizeof(freq));
    freq.out_branch_id = branch_id;
    freq.winning_branch = -1;
    CopyToGuest(req_va, &freq, sizeof(freq));

    /* Keep carried-over background threads quiesced until the branch main thread blocks! */
    if (hdr->num_extra_threads > 0) atomic_store(&g_fv_release_siblings, 0);
    for (uint32_t et = 0; et < hdr->num_extra_threads; ++et) {
      struct VcpuThreadArgs *etarg = malloc(sizeof(*etarg));
      if (etarg) {
        *etarg = hdr->extra_threads[et];
        etarg->tid = atomic_fetch_add(&g_next_tid, 1);
        etarg->lazy_fv_wait = true;
        pthread_t pth;
        if (pthread_create(&pth, NULL, VcpuWorkerLoop, etarg) == 0) {
          pthread_detach(pth);
        }
      }
    }

    struct VcpuThreadArgs targ = hdr->targ;
    targ.tid = getpid();
    targ.lazy_fv_wait = false;
    free(hdr);
    VcpuWorkerLoop(&targ);
    return 0;
  }

  if (argc == 3 && strcmp(argv[1], "--fork-resume") == 0) {
    g_is_forked_child = true;
    int sfd = atoi(argv[2]);
    struct ForkSnapshotHdr *hdr = calloc(1, sizeof(*hdr));
    if (!hdr || ReadFull(sfd, hdr, sizeof(*hdr)) != 0) _Exit(127);
    if (hdr->rr_proc_key) OrbiRrSetProcKey(hdr->rr_proc_key);
    g_ram_size = hdr->ram_size;
    g_stage2_mapped = hdr->stage2_mapped;
    g_l0_ipa = hdr->l0_ipa;
    g_k_l0_ipa = hdr->k_l0_ipa;
    g_pt_cursor = hdr->pt_cursor;
    g_frame_cursor = hdr->frame_cursor;
    atomic_store(&g_rss_pages, hdr->rss_pages);
    atomic_store(&g_hwm_pages, hdr->hwm_pages);
    g_mem_limit_pages = hdr->mem_limit_pages;
    g_brk_base = hdr->brk_base;
    g_brk_cur = hdr->brk_cur;
    g_mmap_cur = hdr->mmap_cur;
    g_hvf_sparse_cur = hdr->sparse_cur;
    g_hvf_lazy_cnt = hdr->lazy_cnt;
    memcpy(g_hvf_lazy_vmas, hdr->lazy_vmas, sizeof(g_hvf_lazy_vmas));
    g_lazy_file_cnt = hdr->lazy_file_cnt;
    memcpy(g_lazy_files, hdr->lazy_files, sizeof(g_lazy_files));
    memset(g_lazy_file_maps, 0, sizeof(g_lazy_file_maps));
    g_named_vma_cnt = hdr->named_vma_cnt;
    memcpy(g_named_vmas, hdr->named_vmas, sizeof(g_named_vmas));
    memcpy(g_rootfs, hdr->rootfs, sizeof(g_rootfs));
    memcpy(g_upper_dir, hdr->upper_dir, sizeof(g_upper_dir));
    memcpy(g_cwd, hdr->cwd, sizeof(g_cwd));
    memcpy(g_self_bin, hdr->self_bin, sizeof(g_self_bin));
    memcpy(g_exe_guest_path, hdr->exe_guest_path, sizeof(g_exe_guest_path));
    if (hdr->proc_shm_path[0]) OrbiProcShmInitPath(hdr->proc_shm_path);
    memcpy(g_sigactions, hdr->sigactions, sizeof(g_sigactions));
    g_cmdline_len = hdr->cmdline_len;
    memcpy(g_cmdline_buf, hdr->cmdline_buf, g_cmdline_len);
    g_environ_len = hdr->environ_len;
    memcpy(g_environ_buf, hdr->environ_buf, g_environ_len);
    OrbiProcTableUpdateSelf(g_exe_guest_path, g_cmdline_buf, g_cmdline_len,
                            g_environ_buf, g_environ_len);
    memcpy(g_vols, hdr->vols, sizeof(g_vols));
    g_nvols = hdr->nvols;

    g_ram = mmap(NULL, g_ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (g_ram == MAP_FAILED) _Exit(127);
    (void)minherit(g_ram, g_ram_size, VM_INHERIT_NONE);
    if (ReadFull(sfd, g_ram, g_pt_cursor) != 0) _Exit(127);
    if (g_frame_cursor > DATA_POOL_OFFSET) {
      if (ReadFull(sfd, g_ram + DATA_POOL_OFFSET, g_frame_cursor - DATA_POOL_OFFSET) != 0) _Exit(127);
    }
    close(sfd);
    if (hdr->feeder_pid > 0) waitpid(hdr->feeder_pid, NULL, 0);

    for (int fd = 3; fd < 1024; ++fd) {
      if (hdr->cloexec_bits[fd >> 6] & (1ULL << (fd & 63))) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
      }
    }
    for (int i = 0; i < hdr->num_epolls && i < 8; ++i) {
      int kqfd = hdr->epolls[i].kqfd;
      if (kqfd < 0 || (hdr->cloexec_bits[kqfd >> 6] & (1ULL << (kqfd & 63)))) {
        /* Note: epoll_create1(0) has CLOEXEC=0; even if CLOEXEC=1, fork() inherits it until execve! */
      }
      g_hvf_epolls[i].in_use = true;
      g_hvf_epolls[i].owner_pid = 0; /* force kqueue rebuild onto kqfd on first child epoll op */
      g_hvf_epolls[i].kqfd = kqfd;
      for (int k = 0; k < hdr->epolls[i].num_ents; ++k) {
        int fd = hdr->epolls[i].ents[k].fd;
        g_hvf_epolls[i].fds[fd].active = true;
        g_hvf_epolls[i].fds[fd].events = hdr->epolls[i].ents[k].events;
        g_hvf_epolls[i].fds[fd].data = hdr->epolls[i].ents[k].data;
        if (fd + 1 > g_hvf_epolls[i].max_bound) g_hvf_epolls[i].max_bound = fd + 1;
      }
    }

    if (hv_vm_create(NULL) != HV_SUCCESS) {
      fprintf(stderr, "[orbi-hvf] fork-resume hv_vm_create failed\n");
      _Exit(127);
    }
    if (hv_vm_map(g_ram, IPA_BASE, g_stage2_mapped,
                  HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
      fprintf(stderr, "[orbi-hvf] fork-resume hv_vm_map failed\n");
      _Exit(127);
    }
    struct VcpuThreadArgs targ = hdr->targ;
    targ.tid = getpid();
    free(hdr);
    VcpuWorkerLoop(&targ);
    return 0;
  }

  const char *root_arg = NULL;
  int argi = 1;
  while (argi < argc && argv[argi][0] == '-') {
    if (strcmp(argv[argi], "-C") == 0 && argi + 1 < argc) {
      root_arg = argv[argi + 1];
      argi += 2;
    } else if (strcmp(argv[argi], "-m") == 0) {
      ++argi;
    } else {
      break;
    }
  }
  if (argi >= argc) {
    fprintf(stderr, "Usage: %s [-C <rootfs>] <aarch64-elf> [args...]\n", argv[0]);
    return 1;
  }
  if (!realpath(root_arg ? root_arg : "/", g_rootfs)) {
    perror("realpath(rootfs)");
    return 1;
  }
  const char *upper_arg = getenv("ORBI_UPPER_DIR");
  if (upper_arg && upper_arg[0]) {
    if (!realpath(upper_arg, g_upper_dir)) {
      snprintf(g_upper_dir, sizeof(g_upper_dir), "%s", upper_arg);
    }
    char utmp[PATH_MAX];
    snprintf(utmp, sizeof(utmp), "%s/tmp", g_upper_dir);
    (void)mkdir(utmp, 01777);
  }

  const char *wdir = getenv("ORBI_WORKDIR");
  if (wdir && wdir[0]) snprintf(g_cwd, sizeof(g_cwd), "%s", wdir);

  const char *mem_s = getenv("ORBI_MEM_MB");
  uint64_t ram_mb = DEFAULT_RAM_MB;
  if (mem_s && atof(mem_s) > 0) {
    g_mem_limit_pages = (long)((uint64_t)(atof(mem_s) * 1024.0 * 1024.0) / 4096ULL);
    if ((uint64_t)atof(mem_s) + 64 > ram_mb) ram_mb = (uint64_t)atof(mem_s) + 64;
  }
  g_ram_size = (size_t)(ram_mb * 1024ULL * 1024ULL);

  /* Parse -v volume mounts BEFORE resolving guest command path! */
  char broker_vol_rules[4096] = "";
  const char *vols_init = getenv("ORBI_VOLUMES");
  if (vols_init && vols_init[0]) {
    size_t vpos = 0;
    char *vc = strdup(vols_init), *sl = NULL;
    for (char *ln = strtok_r(vc, "\n", &sl); ln && g_nvols < 16; ln = strtok_r(NULL, "\n", &sl)) {
      char *s1 = strchr(ln, '|'), *s2 = s1 ? strchr(s1 + 1, '|') : NULL;
      if (!s1 || !s2) continue;
      *s1 = '\0'; *s2 = '\0';
      realpath(ln, g_vols[g_nvols].host);
      snprintf(g_vols[g_nvols].guest, sizeof(g_vols[g_nvols].guest), "%s", s1 + 1);
      g_vols[g_nvols].ro = (strcmp(s2 + 1, "rw") != 0);
      if (!g_vols[g_nvols].ro)
        vpos += (size_t)snprintf(broker_vol_rules + vpos, sizeof(broker_vol_rules) - vpos,
                                 "(allow file-read* file-write* (subpath \"%s\"))\n", g_vols[g_nvols].host);
      else
        vpos += (size_t)snprintf(broker_vol_rules + vpos, sizeof(broker_vol_rules) - vpos,
                                 "(allow file-read* (subpath \"%s\"))\n", g_vols[g_nvols].host);
      ++g_nvols;
    }
    free(vc);
  }

  /* Resolve guest command inside rootfs PATH if bare command name */
  char cmd_host[PATH_MAX];
  const char *cmd = argv[argi];
  if (cmd[0] == '/') {
    ResolvePath(-100, cmd, cmd_host, sizeof(cmd_host));
  } else if (strchr(cmd, '/')) {
    ResolvePath(-100, cmd, cmd_host, sizeof(cmd_host));
  } else {
    const char *dirs[] = {"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", NULL};
    cmd_host[0] = '\0';
    for (int i = 0; dirs[i]; ++i) {
      char cand[PATH_MAX], hcand[PATH_MAX];
      snprintf(cand, sizeof(cand), "%s/%s", dirs[i], cmd);
      ResolvePath(-100, cand, hcand, sizeof(hcand));
      if (access(hcand, X_OK) == 0) {
        snprintf(cmd_host, sizeof(cmd_host), "%s", hcand);
        break;
      }
    }
    if (!cmd_host[0]) {
      fprintf(stderr, "[orbi-hvf] command not found: %s\n", cmd);
      return 127;
    }
  }
  /* Follow symlinks inside rootfs (e.g. /bin/sh -> /bin/busybox in Alpine!) */
  for (int hop = 0; hop < 8; ++hop) {
    char ltarget[PATH_MAX];
    ssize_t ln = readlink(cmd_host, ltarget, sizeof(ltarget) - 1);
    if (ln <= 0) break;
    ltarget[ln] = '\0';
    if (ltarget[0] == '/') {
      ResolvePath(-100, ltarget, cmd_host, sizeof(cmd_host));
    } else {
      char *sl = strrchr(cmd_host, '/');
      if (sl) {
        *sl = '\0';
        size_t rlen = strlen(g_rootfs);
        char rel[PATH_MAX];
        snprintf(rel, sizeof(rel), "%s/%s", cmd_host + rlen, ltarget);
        ResolvePath(-100, rel, cmd_host, sizeof(cmd_host));
      }
    }
  }

  /* 1. Initialize GPU Bridge + Time-Warp + Record/Replay + Broker BEFORE hv_vm_create! */
  realpath(argv[0], g_self_bin);
  const char *gpu_env = getenv("ORBI_GPU");
  if (gpu_env && strcmp(gpu_env, "1") == 0) {
    if (OrbiMetalInit() == 0) g_gpu_enabled = true;
  }
  const char *wm_env = getenv("ORBI_WEAK_MEMORY");
  if ((wm_env && strcmp(wm_env, "1") == 0) || g_orbi_weak_memory) {
    g_weak_memory = true;
  }
  const char *pod_env_pre = getenv("ORBI_POD_SHM");
  int pod_fd_pre = -1;
  if (pod_env_pre && pod_env_pre[0]) {
    pod_fd_pre = open(pod_env_pre, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (pod_fd_pre >= 0) {
      struct stat pst;
      if (fstat(pod_fd_pre, &pst) != 0 || !S_ISREG(pst.st_mode) || pst.st_uid != getuid()) {
        close(pod_fd_pre);
        pod_fd_pre = -1;
      } else {
        (void)fchmod(pod_fd_pre, 0600);
        (void)ftruncate(pod_fd_pre, POD_SHM_BYTES);
      }
    }
  }

  const char *broker_env = getenv("ORBI_BROKER");
  if (broker_env && strcmp(broker_env, "1") == 0) {
    int bsv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, bsv) == 0) {
      pid_t bpid = fork(); /* Safe: called BEFORE mmap(g_ram) and BEFORE hv_vm_create! */
      if (bpid == 0) {
        close(bsv[0]);
        RunVfsBrokerLoop(bsv[1], broker_vol_rules);
        _Exit(0);
      } else if (bpid > 0) {
        close(bsv[1]);
        bsv[0] = OrbiMoveToHighFd(bsv[0], 59980);
        fcntl(bsv[0], F_SETFD, FD_CLOEXEC);
        g_broker_sock = bsv[0];
      }
    }
  }

  /* Allocate unlinked sparse backing file so ORBI_IOC_FORKIVERSE branches via O(1) MAP_PRIVATE CoW! */
  char ram_tmpl[PATH_MAX];
  snprintf(ram_tmpl, sizeof(ram_tmpl), "/private/tmp/.orbi-ram-%d-XXXXXX", (int)getpid());
  int raw_rfd = mkstemp(ram_tmpl);
  if (raw_rfd >= 0) {
    unlink(ram_tmpl);
    (void)ftruncate(raw_rfd, (off_t)g_ram_size);
    if (dup2(raw_rfd, ORBI_RAM_BACKING_FD) == ORBI_RAM_BACKING_FD) {
      close(raw_rfd);
      fcntl(ORBI_RAM_BACKING_FD, F_SETFD, 0); /* Inherited across Fork-iverse posix_spawn */
      g_ram_backing_fd = ORBI_RAM_BACKING_FD;
    } else {
      g_ram_backing_fd = raw_rfd;
      fcntl(g_ram_backing_fd, F_SETFD, 0);
    }
    g_ram = mmap(NULL, g_ram_size, PROT_READ | PROT_WRITE, MAP_SHARED, g_ram_backing_fd, 0);
  } else {
    g_ram = mmap(NULL, g_ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  }
  if (g_ram == MAP_FAILED) { perror("mmap g_ram"); return 1; }
  (void)minherit(g_ram, g_ram_size, VM_INHERIT_NONE);
  if (hv_vm_create(NULL) != HV_SUCCESS) {
    fprintf(stderr, "[orbi-hvf] hv_vm_create failed\n");
    return 1;
  }
  g_stage2_mapped = SLAB_STEP_BYTES < g_ram_size ? SLAB_STEP_BYTES : g_ram_size;
  if (hv_vm_map(g_ram, IPA_BASE, g_stage2_mapped,
                HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
    fprintf(stderr, "[orbi-hvf] hv_vm_map failed\n");
    return 1;
  }
  if (pod_fd_pre >= 0) {
    void *pm = mmap(NULL, POD_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, pod_fd_pre, 0);
    close(pod_fd_pre);
    if (pm != MAP_FAILED) {
      (void)minherit(pm, POD_SHM_BYTES, VM_INHERIT_NONE);
      if (hv_vm_map(pm, POD_SHM_IPA, POD_SHM_BYTES, HV_MEMORY_READ | HV_MEMORY_WRITE) == HV_SUCCESS) {
        g_pod_shm = (uint8_t *)pm;
      }
    }
  }

  g_l0_ipa = AllocPtTableLocked();
  g_k_l0_ipa = AllocPtTableLocked();

  /* Map EL1 exception vectors + TLB flush helper at VBAR_VA in TTBR1_EL1 (EL1-only, UXN=1) */
  uint64_t *vbar_pte = GetL3SlotLocked(VBAR_VA, true);
  *vbar_pte = MakePte(IPA_BASE + 0x0000ULL, false, PROT_READ | PROT_EXEC);
  for (int vi = 0; vi < 16; ++vi) {
    uint32_t *ve = (uint32_t *)(g_ram + (size_t)vi * 0x80U);
    ve[0] = 0xd518d080U; /* msr tpidr_el1, x0 — preserve 64-bit guest X0 across HVC! */
    ve[1] = 0xd2800000U; /* mov x0, #0        — prevent Apple HVF SMCCC fast-call eat */
    ve[2] = (vi == 8) ? 0xd4000842U /* hvc #0x42 (EL0_64 sync) */
                      : 0xd4000862U /* hvc #0x43 (other vecs)  */;
    ve[3] = 0x14000000U; /* b . */
  }

  uint32_t *tlb_helper = (uint32_t *)(g_ram + 0x800);
  tlb_helper[0] = 0xd5033a9fU; /* dsb ishst       */
  tlb_helper[1] = 0xd508831fU; /* tlbi vmalle1is  */
  tlb_helper[2] = 0xd5033b9fU; /* dsb ish         */
  tlb_helper[3] = 0xd5033fdfU; /* isb             */
  tlb_helper[4] = 0xd4000882U; /* hvc #0x44       */
  tlb_helper[5] = 0x14000000U; /* b .             */

  snprintf(g_exe_guest_path, sizeof(g_exe_guest_path), "%s",
           (strncmp(cmd_host, g_rootfs, strlen(g_rootfs)) == 0) ? (cmd_host + strlen(g_rootfs)) : cmd);

  /* 2. Load Main ELF64 + Optional Dynamic Linker (PT_INTERP) */
  uint64_t elf_base = 0, elf_entry = 0, elf_phdr = 0;
  uint16_t elf_phent = 0, elf_phnum = 0;
  char interp_rel[PATH_MAX] = "";
  LoadElfImage(cmd_host, g_exe_guest_path, PIE_LOAD_BASE, &elf_base, &elf_entry,
               &elf_phdr, &elf_phent, &elf_phnum, interp_rel, sizeof(interp_rel));

  uint64_t start_pc = elf_entry;
  uint64_t interp_base = 0;
  if (interp_rel[0]) {
    char interp_host[PATH_MAX];
    ResolvePath(-100, interp_rel, interp_host, sizeof(interp_host));
    for (int hop = 0; hop < 8; ++hop) {
      char lt[PATH_MAX];
      ssize_t ln = readlink(interp_host, lt, sizeof(lt) - 1);
      if (ln <= 0) break;
      lt[ln] = '\0';
      if (lt[0] == '/') ResolvePath(-100, lt, interp_host, sizeof(interp_host));
      else {
        char *sl = strrchr(interp_host, '/');
        if (sl) { *sl = '\0'; char rel[PATH_MAX]; snprintf(rel, sizeof(rel), "%s/%s", interp_host + strlen(g_rootfs), lt); ResolvePath(-100, rel, interp_host, sizeof(interp_host)); }
      }
    }
    uint64_t i_entry = 0, i_phdr = 0;
    uint16_t i_phent = 0, i_phnum = 0;
    LoadElfImage(interp_host, interp_rel, INTERP_LOAD_BASE, &interp_base, &i_entry,
                 &i_phdr, &i_phent, &i_phnum, NULL, 0);
    start_pc = i_entry;
  }

  /* 3. Allocate 256 KB Initial Stack (demand-paged up to 8 MB) + VDSO + Linux AArch64 auxv */
  pthread_mutex_lock(&g_mmu_mu);
  MapGuestRangeLocked(GUEST_STACK_TOP - GUEST_STACK_INIT, GUEST_STACK_INIT, PROT_READ | PROT_WRITE);
  MapVdsoTrampolineLocked();
  pthread_mutex_unlock(&g_mmu_mu);

  /* Enter Seatbelt BEFORE building guest env (scrubs ORBI_* vars cleanly!) */
  EnterSeatbeltIfConfigured();

  uint64_t str_cur = GUEST_STACK_TOP - 0x10000ULL;
  uint64_t rand_va = str_cur;
  uint8_t rbytes[16];
  if (!OrbiRrRandom(rbytes, 16)) (void)getentropy(rbytes, 16);
  CopyToGuest(rand_va, rbytes, 16);
  str_cur += 16;

  int g_argc = argc - argi;
  uint64_t argv_ptrs[256];
  g_cmdline_len = 0;
  for (int i = 0; i < g_argc && i < 255; ++i) {
    size_t l = strlen(argv[argi + i]) + 1;
    CopyToGuest(str_cur, argv[argi + i], l);
    argv_ptrs[i] = str_cur;
    str_cur += l;
    if (g_cmdline_len + l <= sizeof(g_cmdline_buf)) {
      memcpy(g_cmdline_buf + g_cmdline_len, argv[argi + i], l);
      g_cmdline_len += l;
    }
  }

  int g_envc = 0;
  uint64_t env_ptrs[256];
  g_environ_len = 0;
  for (int i = 0; environ && environ[i] && g_envc < 255; ++i) {
    if (strncmp(environ[i], "ORBI_", 5) == 0 &&
        strncmp(environ[i], "ORBI_TELEPORT_", 14) != 0 &&
        strncmp(environ[i], "ORBI_CAPABILITY_PROXY=", 22) != 0) {
      continue;
    }
    size_t l = strlen(environ[i]) + 1;
    CopyToGuest(str_cur, environ[i], l);
    env_ptrs[g_envc++] = str_cur;
    str_cur += l;
    if (g_environ_len + l <= sizeof(g_environ_buf)) {
      memcpy(g_environ_buf + g_environ_len, environ[i], l);
      g_environ_len += l;
    }
  }
  OrbiProcTableUpdateSelf(g_exe_guest_path, g_cmdline_buf, g_cmdline_len,
                          g_environ_buf, g_environ_len);

  uint64_t auxv[][2] = {
      {6 /* AT_PAGESZ */, 4096},
      {3 /* AT_PHDR */, elf_phdr},
      {4 /* AT_PHENT */, elf_phent},
      {5 /* AT_PHNUM */, elf_phnum},
      {7 /* AT_BASE */, interp_base},
      {9 /* AT_ENTRY */, elf_entry},
      {11 /* AT_UID */, getuid()},
      {12 /* AT_EUID */, geteuid()},
      {13 /* AT_GID */, getgid()},
      {14 /* AT_EGID */, getegid()},
      {16 /* AT_HWCAP */, 0x3ffULL},
      {17 /* AT_CLKTCK */, 100},
      {23 /* AT_SECURE */, 0},
      {25 /* AT_RANDOM */, rand_va},
      {0 /* AT_NULL */, 0},
  };
  size_t n_aux = sizeof(auxv) / sizeof(auxv[0]);
  size_t frame_words = 1 + (size_t)g_argc + 1 + (size_t)g_envc + 1 + n_aux * 2;
  uint64_t sp = ((GUEST_STACK_TOP - 0x10000ULL) - frame_words * 8ULL) & ~15ULL;

  uint64_t cur = sp;
  uint64_t v64 = (uint64_t)g_argc;
  CopyToGuest(cur, &v64, 8); cur += 8;
  for (int i = 0; i < g_argc; ++i) { CopyToGuest(cur, &argv_ptrs[i], 8); cur += 8; }
  v64 = 0; CopyToGuest(cur, &v64, 8); cur += 8;
  for (int i = 0; i < g_envc; ++i) { CopyToGuest(cur, &env_ptrs[i], 8); cur += 8; }
  v64 = 0; CopyToGuest(cur, &v64, 8); cur += 8;
  CopyToGuest(cur, auxv, sizeof(auxv));

  struct VcpuThreadArgs main_arg = {
      .regs = {0},
      .entry_pc = start_pc,
      .sp_el0 = sp,
      .tls_el0 = 0,
      .clear_tid_va = 0,
      .tid = getpid(),
  };
  VcpuWorkerLoop(&main_arg);
  return 0;
}
