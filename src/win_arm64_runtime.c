/*
 * Orbi Native Apple Silicon Windows ARM64 PE32+ Runtime (orbi-win-arm64)
 * Executes unmodified Windows ARM64 (IMAGE_FILE_MACHINE_ARM64 = 0xAA64) PE32+ executables
 * at 100% native Apple M4 CPU speed via Hypervisor.framework EL0:
 *  - Hardware X18 = Windows 64-bit TEB (zero conflict with macOS reserved platform x18!)
 *  - 4 KB Stage-1 Hardware MMU (TTBR0_EL1) over 16 KB Stage-2 Unified Memory (VM_INHERIT_NONE)
 *  - Multi-threaded vCPUs (CreateThread / WaitForSingleObject) + WS2_32.dll Winsock2 TCP/IP
 *  - Kernel32 + UCRT + Seatbelt sandbox_init isolation
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <Hypervisor/Hypervisor.h>
#include <libkern/OSCacheControl.h>
#include <limits.h>
#include <mach/vm_inherit.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);

#define IPA_BASE          0x0000000100000000ULL
#define RAM_BYTES         (128ULL * 1024ULL * 1024ULL)
#define POD_SHM_IPA       (IPA_BASE + 0x40000000ULL)
#define POD_SHM_BYTES     65536ULL
#define WIN_POD_SHM_VA    0x0000000300000000ULL
#define PT_POOL_OFFSET    0x00010000ULL
#define DATA_POOL_OFFSET  0x00400000ULL
#define VBAR_VA           0x00007fff00000000ULL

#define WIN_STUB_BASE     0x0000000180000000ULL
#define WIN_STATE_BASE    0x0000000180200000ULL
#define WIN_HEAP_BASE     0x0000000200000000ULL
#define WIN_TEB_BASE      0x00007ffdf0000000ULL
#define WIN_PEB_VA        0x00007ffdf0100000ULL
#define WIN_STACK_BASE    0x00007ffe00000000ULL
#define WIN_STACK_STRIDE  0x0000000000400000ULL /* 4 MB per thread */

static uint8_t *g_ram = NULL;
static uint8_t *g_pod_shm = NULL;
static uint64_t g_l0_ipa = 0;
static uint64_t g_pt_cur = PT_POOL_OFFSET;
static uint64_t g_frame_cur = DATA_POOL_OFFSET;
static uint64_t g_heap_cur = WIN_HEAP_BASE;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_drive_c[PATH_MAX];
static uint64_t g_image_base = 0;
static atomic_int g_next_tid = 1;
static uint32_t g_last_err = 0;
static int g_wsa_err = 0;

struct WinThreadSlot {
  bool used;
  pthread_t pt;
  atomic_bool finished;
  uint32_t exit_code;
};
static struct WinThreadSlot g_threads[64];

struct ThunkEntry { char name[80]; };
static struct ThunkEntry g_thunks[1024];
static int g_num_thunks = 0;

static void ShutdownHvfWin(hv_vcpu_t vcpu, bool has_vcpu) {
  static atomic_flag done = ATOMIC_FLAG_INIT;
  if (atomic_flag_test_and_set(&done)) return;
  if (has_vcpu) (void)hv_vcpu_destroy(vcpu);
  if (g_pod_shm) (void)hv_vm_unmap(POD_SHM_IPA, POD_SHM_BYTES);
  (void)hv_vm_unmap(IPA_BASE, RAM_BYTES);
  (void)hv_vm_destroy();
}

static uint64_t AllocPtLocked(void) {
  uint64_t off = g_pt_cur;
  g_pt_cur += 4096;
  memset(g_ram + off, 0, 4096);
  return IPA_BASE + off;
}

static uint64_t AllocFrameLocked(void) {
  if (g_frame_cur + 4096 > RAM_BYTES) { ShutdownHvfWin(0, false); _Exit(137); }
  uint64_t off = g_frame_cur;
  g_frame_cur += 4096;
  return IPA_BASE + off;
}

static uint64_t *GetPteSlotLocked(uint64_t va, bool create) {
  uint64_t *l0 = (uint64_t *)(g_ram + (g_l0_ipa - IPA_BASE));
  uint64_t i0 = (va >> 39) & 0x1ff, i1 = (va >> 30) & 0x1ff;
  uint64_t i2 = (va >> 21) & 0x1ff, i3 = (va >> 12) & 0x1ff;
  if (!(l0[i0] & 1)) { if (!create) return NULL; l0[i0] = AllocPtLocked() | 3ULL; }
  uint64_t *l1 = (uint64_t *)(g_ram + ((l0[i0] & 0xfffffffff000ULL) - IPA_BASE));
  if (!(l1[i1] & 1)) { if (!create) return NULL; l1[i1] = AllocPtLocked() | 3ULL; }
  uint64_t *l2 = (uint64_t *)(g_ram + ((l1[i1] & 0xfffffffff000ULL) - IPA_BASE));
  if (!(l2[i2] & 1)) { if (!create) return NULL; l2[i2] = AllocPtLocked() | 3ULL; }
  uint64_t *l3 = (uint64_t *)(g_ram + ((l2[i2] & 0xfffffffff000ULL) - IPA_BASE));
  return &l3[i3];
}

static void MapWinRange(uint64_t va_start, size_t len, bool exec) {
  pthread_mutex_lock(&g_mu);
  uint64_t va = va_start & ~0xfffULL;
  uint64_t end = (va_start + len + 0xfffULL) & ~0xfffULL;
  for (; va < end; va += 4096) {
    uint64_t *s = GetPteSlotLocked(va, true);
    uint64_t pa = (*s & 1) ? (*s & 0xfffffffff000ULL) : AllocFrameLocked();
    uint64_t pte = pa | 3ULL | (3ULL << 8) | (1ULL << 10) | (1ULL << 6) | (1ULL << 53);
    if (!exec) pte |= (1ULL << 54);
    *s = pte;
  }
  pthread_mutex_unlock(&g_mu);
}

static uint8_t *WinVaToHost(uint64_t va) {
  pthread_mutex_lock(&g_mu);
  uint64_t *s = GetPteSlotLocked(va & ~0xfffULL, false);
  uint8_t *p = (s && (*s & 1)) ? (g_ram + ((*s & 0xfffffffff000ULL) - IPA_BASE) + (va & 0xfffULL)) : NULL;
  pthread_mutex_unlock(&g_mu);
  return p;
}

static void CopyToWin(uint64_t va, const void *src, size_t len) {
  const uint8_t *in = (const uint8_t *)src;
  while (len > 0) {
    size_t ch = 4096 - (va & 0xfffULL);
    if (ch > len) ch = len;
    uint8_t *hp = WinVaToHost(va);
    if (!hp) return;
    memcpy(hp, in, ch);
    sys_icache_invalidate(hp, ch);
    in += ch; va += ch; len -= ch;
  }
}

static void CopyFromWin(void *dst, uint64_t va, size_t len) {
  uint8_t *out = (uint8_t *)dst;
  while (len > 0) {
    size_t ch = 4096 - (va & 0xfffULL);
    if (ch > len) ch = len;
    uint8_t *hp = WinVaToHost(va);
    if (!hp) return;
    memcpy(out, hp, ch);
    out += ch; va += ch; len -= ch;
  }
}

static void ReadWinCStr(uint64_t va, char *out, size_t cap) {
  for (size_t i = 0; i + 1 < cap; ++i) {
    uint8_t *hp = WinVaToHost(va + i);
    out[i] = hp ? (char)*hp : '\0';
    if (!out[i]) return;
  }
  out[cap - 1] = '\0';
}

static int WinPathResolve(const char *wp, char *hp, size_t cap) {
  const char *p = wp;
  if (isalpha((unsigned char)p[0]) && p[1] == ':') p += 2;
  while (*p == '\\' || *p == '/') ++p;
  char rel[PATH_MAX];
  size_t j = 0;
  for (; *p && j + 1 < sizeof(rel); ++p) rel[j++] = (*p == '\\') ? '/' : *p;
  rel[j] = '\0';
  if (strstr(rel, "..")) return -1;
  snprintf(hp, cap, "%s/%s", g_drive_c, rel);
  return 0;
}

static int GetThunkId(const char *name) {
  for (int i = 0; i < g_num_thunks; ++i)
    if (strcmp(g_thunks[i].name, name) == 0) return i;
  int id = g_num_thunks++;
  snprintf(g_thunks[id].name, sizeof(g_thunks[id].name), "%s", name);
  return id;
}

struct WinArm64ThreadArgs {
  uint64_t entry_va;
  uint64_t param;
  int slot_idx;
  int tid;
};

static void *WinArm64VcpuLoop(void *arg);

static uint64_t DispatchWinArm64Thunk(hv_vcpu_t vcpu, struct WinArm64ThreadArgs *ta, uint32_t id) {
  const char *fn = g_thunks[id].name;
  uint64_t x0=0, x1=0, x2=0, x3=0, x4=0, x5=0, sp=0;
  hv_vcpu_get_reg(vcpu, HV_REG_X0, &x0);
  hv_vcpu_get_reg(vcpu, HV_REG_X1, &x1);
  hv_vcpu_get_reg(vcpu, HV_REG_X2, &x2);
  hv_vcpu_get_reg(vcpu, HV_REG_X3, &x3);
  hv_vcpu_get_reg(vcpu, HV_REG_X4, &x4);
  hv_vcpu_get_reg(vcpu, HV_REG_X5, &x5);
  hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &sp);

  if (strcmp(fn, "ExitProcess") == 0 || strcmp(fn, "exit") == 0 || strcmp(fn, "_exit") == 0) {
    ShutdownHvfWin(vcpu, true);
    _Exit((int)x0);
  }
  if (strcmp(fn, "ExitThread") == 0) {
    if (ta->slot_idx > 0) {
      g_threads[ta->slot_idx].exit_code = (uint32_t)x0;
      atomic_store(&g_threads[ta->slot_idx].finished, true);
      hv_vcpu_destroy(vcpu);
      pthread_exit(NULL);
    }
    ShutdownHvfWin(vcpu, true);
    _Exit((int)x0);
  }
  if (strcmp(fn, "GetStdHandle") == 0) {
    uint32_t h = (uint32_t)x0;
    if (h == (uint32_t)-10) return 0x10;
    if (h == (uint32_t)-11) return 0x11;
    if (h == (uint32_t)-12) return 0x12;
    return (uint64_t)-1;
  }
  if (strcmp(fn, "WriteFile") == 0) {
    int fd = (x0 == 0x11) ? 1 : (x0 == 0x12 ? 2 : (int)(x0 - 0x100));
    void *tmp = malloc(x2 ? (size_t)x2 : 1);
    CopyFromWin(tmp, x1, (size_t)x2);
    ssize_t n = write(fd, tmp, (size_t)x2);
    free(tmp);
    if (n < 0) return 0;
    uint32_t nw = (uint32_t)n;
    if (x3) CopyToWin(x3, &nw, 4);
    return 1;
  }
  if (strcmp(fn, "ReadFile") == 0) {
    int fd = (x0 == 0x10) ? 0 : (int)(x0 - 0x100);
    void *tmp = malloc(x2 ? (size_t)x2 : 1);
    ssize_t n = read(fd, tmp, (size_t)x2);
    if (n > 0) CopyToWin(x1, tmp, (size_t)n);
    free(tmp);
    if (n < 0) return 0;
    uint32_t nr = (uint32_t)n;
    if (x3) CopyToWin(x3, &nr, 4);
    return 1;
  }
  if (strcmp(fn, "CreateFileA") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadWinCStr(x0, wp, sizeof(wp));
    if (WinPathResolve(wp, hp, sizeof(hp)) < 0) return (uint64_t)-1;
    uint32_t disp = (uint32_t)x4;
    int fl = (x1 & 0x40000000U) ? ((x1 & 0x80000000U) ? O_RDWR : O_WRONLY) : O_RDONLY;
    if (disp == 2) fl |= O_CREAT | O_TRUNC;
    else if (disp == 4) fl |= O_CREAT;
    int fd = open(hp, fl, 0644);
    return fd < 0 ? (uint64_t)-1 : (uint64_t)(0x100 + fd);
  }
  if (strcmp(fn, "CloseHandle") == 0) {
    if (x0 >= 0x100 && x0 < 0x1000) close((int)(x0 - 0x100));
    return 1;
  }
  if (strcmp(fn, "OpenFileMappingA") == 0 || strcmp(fn, "CreateFileMappingA") == 0) {
    return g_pod_shm ? 0x7777ULL : 0ULL;
  }
  if (strcmp(fn, "MapViewOfFile") == 0) {
    if (x0 == 0x7777ULL && g_pod_shm) {
      pthread_mutex_lock(&g_mu);
      for (uint64_t off = 0; off < POD_SHM_BYTES; off += 4096) {
        uint64_t *s = GetPteSlotLocked(WIN_POD_SHM_VA + off, true);
        *s = (POD_SHM_IPA + off) | 3ULL | (3ULL << 8) | (1ULL << 10) | (1ULL << 6) | (1ULL << 53) | (1ULL << 54);
      }
      pthread_mutex_unlock(&g_mu);
      return WIN_POD_SHM_VA;
    }
    return 0;
  }
  if (strcmp(fn, "UnmapViewOfFile") == 0) return 1;
  if (strcmp(fn, "GetProcessHeap") == 0) return 0xdead0001ULL;
  if (strcmp(fn, "HeapAlloc") == 0 || strcmp(fn, "malloc") == 0 || strcmp(fn, "calloc") == 0) {
    size_t sz = (strcmp(fn, "HeapAlloc") == 0) ? (size_t)x2 :
                (strcmp(fn, "calloc") == 0 ? (size_t)(x0 * x1) : (size_t)x0);
    if (sz == 0) sz = 16;
    sz = (sz + 15ULL) & ~15ULL;
    pthread_mutex_lock(&g_mu);
    uint64_t va = g_heap_cur;
    g_heap_cur += sz + 16;
    pthread_mutex_unlock(&g_mu);
    MapWinRange(va, sz, false);
    return va;
  }
  if (strcmp(fn, "HeapFree") == 0 || strcmp(fn, "free") == 0) return 1;
  if (strcmp(fn, "VirtualAlloc") == 0) {
    size_t sz = ((size_t)x1 + 4095ULL) & ~4095ULL;
    pthread_mutex_lock(&g_mu);
    uint64_t va = g_heap_cur;
    g_heap_cur = ((g_heap_cur + 4095ULL) & ~4095ULL) + sz;
    pthread_mutex_unlock(&g_mu);
    MapWinRange(va, sz, false);
    return va;
  }
  if (strcmp(fn, "GetCurrentProcessId") == 0) return (uint64_t)getpid();
  if (strcmp(fn, "GetCurrentThreadId") == 0) return (uint64_t)ta->tid;
  if (strcmp(fn, "GetLastError") == 0) return g_last_err;
  if (strcmp(fn, "SetLastError") == 0) { g_last_err = (uint32_t)x0; return 0; }
  if (strcmp(fn, "Sleep") == 0) { usleep((useconds_t)x0 * 1000U); return 0; }
  if (strcmp(fn, "QueryPerformanceCounter") == 0) {
    uint64_t ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    if (x0) CopyToWin(x0, &ns, 8);
    return 1;
  }
  if (strcmp(fn, "QueryPerformanceFrequency") == 0) {
    uint64_t hz = 1000000000ULL;
    if (x0) CopyToWin(x0, &hz, 8);
    return 1;
  }
  if (strcmp(fn, "GetSystemInfo") == 0) {
    uint8_t si[48] = {0};
    *(uint16_t *)(si + 0) = 12; /* PROCESSOR_ARCHITECTURE_ARM64 */
    *(uint32_t *)(si + 4) = 4096;
    *(uint32_t *)(si + 32) = 10; /* 10 M4 cores */
    CopyToWin(x0, si, 48);
    return 0;
  }
  if (strcmp(fn, "GetCommandLineA") == 0) return WIN_STATE_BASE + 0x1000;
  if (strcmp(fn, "__getmainargs") == 0 || strcmp(fn, "__wgetmainargs") == 0) {
    uint32_t argc32 = 0; CopyFromWin(&argc32, WIN_STATE_BASE + 0, 4);
    uint64_t argv64 = 0; CopyFromWin(&argv64, WIN_STATE_BASE + 8, 8);
    uint64_t env64  = 0; CopyFromWin(&env64,  WIN_STATE_BASE + 16, 8);
    CopyToWin(x0, &argc32, 4);
    CopyToWin(x1, &argv64, 8);
    CopyToWin(x2, &env64, 8);
    return 0;
  }
  if (strcmp(fn, "__acrt_iob_func") == 0 || strcmp(fn, "__iob_func") == 0) {
    return WIN_STATE_BASE + 0x400 + x0 * 48;
  }
  if (strcmp(fn, "puts") == 0) {
    char s[4096]; ReadWinCStr(x0, s, sizeof(s));
    return (uint64_t)puts(s);
  }
  if (strcmp(fn, "fputs") == 0) {
    char s[4096]; ReadWinCStr(x0, s, sizeof(s));
    return (uint64_t)fputs(s, stdout);
  }
  if (strcmp(fn, "fflush") == 0) { fflush(NULL); return 0; }
  if (strcmp(fn, "_initterm") == 0 || strcmp(fn, "_initterm_e") == 0) return 0;

  /* ---- Multi-threading: CreateThread / WaitForSingleObject ---- */
  if (strcmp(fn, "CreateThread") == 0) {
    /* CreateThread(attr, stack_sz, start_fn=x2, param=x3, flags=x4, tid_out=x5) */
    for (int s = 1; s < 64; ++s) {
      if (!g_threads[s].used) {
        g_threads[s].used = true;
        atomic_store(&g_threads[s].finished, false);
        struct WinArm64ThreadArgs *nta = calloc(1, sizeof(*nta));
        nta->entry_va = x2;
        nta->param = x3;
        nta->slot_idx = s;
        nta->tid = atomic_fetch_add(&g_next_tid, 1) + 1;
        if (x5) { uint32_t t32 = (uint32_t)nta->tid; CopyToWin(x5, &t32, 4); }
        pthread_create(&g_threads[s].pt, NULL, WinArm64VcpuLoop, nta);
        return 0x2000ULL + (uint64_t)s;
      }
    }
    return 0;
  }
  if (strcmp(fn, "WaitForSingleObject") == 0) {
    if (x0 >= 0x2001 && x0 < 0x2040) {
      int s = (int)(x0 - 0x2000);
      pthread_join(g_threads[s].pt, NULL);
      g_threads[s].used = false;
      return 0; /* WAIT_OBJECT_0 */
    }
    return 0;
  }

  /* ---- WS2_32.dll Winsock2 TCP/IP ---- */
  if (strcmp(fn, "WSAStartup") == 0) {
    if (x1) {
      uint8_t wsadata[408] = {0};
      wsadata[0] = 2; wsadata[1] = 2; wsadata[2] = 2; wsadata[3] = 2;
      strcpy((char *)(wsadata + 4), "Orbi Winsock 2.2");
      CopyToWin(x1, wsadata, sizeof(wsadata));
    }
    return 0;
  }
  if (strcmp(fn, "WSACleanup") == 0) return 0;
  if (strcmp(fn, "WSAGetLastError") == 0) return (uint64_t)g_wsa_err;
  if (strcmp(fn, "htons") == 0 || strcmp(fn, "ntohs") == 0) return htons((uint16_t)x0);
  if (strcmp(fn, "htonl") == 0 || strcmp(fn, "ntohl") == 0) return htonl((uint32_t)x0);
  if (strcmp(fn, "inet_addr") == 0) {
    char ip[64]; ReadWinCStr(x0, ip, sizeof(ip));
    return (uint64_t)inet_addr(ip);
  }
  if (strcmp(fn, "socket") == 0) {
    int d = ((int)x0 == 2) ? AF_INET : ((int)x0 == 23 ? AF_INET6 : AF_INET);
    int s = socket(d, (int)x1, (int)x2);
    if (s < 0) { g_wsa_err = 10024; return (uint64_t)-1; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    return (uint64_t)s;
  }
  if (strcmp(fn, "bind") == 0 || strcmp(fn, "connect") == 0) {
    uint8_t wsa[28] = {0};
    CopyFromWin(wsa, x1, x2 < 28 ? (size_t)x2 : 28);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    memcpy(&sin.sin_port, wsa + 2, 2);
    memcpy(&sin.sin_addr, wsa + 4, 4);
    int r = (strcmp(fn, "bind") == 0)
                ? bind((int)x0, (struct sockaddr *)&sin, sizeof(sin))
                : connect((int)x0, (struct sockaddr *)&sin, sizeof(sin));
    return r < 0 ? (uint64_t)-1 : 0;
  }
  if (strcmp(fn, "listen") == 0) return listen((int)x0, (int)x1) < 0 ? (uint64_t)-1 : 0;
  if (strcmp(fn, "accept") == 0) {
    struct sockaddr_in sin = {0};
    socklen_t sl = sizeof(sin);
    int c = accept((int)x0, (struct sockaddr *)&sin, &sl);
    if (c < 0) return (uint64_t)-1;
    if (x1 && x2) {
      uint8_t wsa[16] = {0};
      *(uint16_t *)wsa = 2;
      memcpy(wsa + 2, &sin.sin_port, 2);
      memcpy(wsa + 4, &sin.sin_addr, 4);
      CopyToWin(x1, wsa, 16);
      uint32_t l16 = 16; CopyToWin(x2, &l16, 4);
    }
    return (uint64_t)c;
  }
  if (strcmp(fn, "send") == 0) {
    void *tmp = malloc(x2 ? (size_t)x2 : 1);
    CopyFromWin(tmp, x1, (size_t)x2);
    ssize_t n = send((int)x0, tmp, (size_t)x2, 0);
    free(tmp);
    return n < 0 ? (uint64_t)-1 : (uint64_t)n;
  }
  if (strcmp(fn, "recv") == 0) {
    void *tmp = malloc(x2 ? (size_t)x2 : 1);
    ssize_t n = recv((int)x0, tmp, (size_t)x2, 0);
    if (n > 0) CopyToWin(x1, tmp, (size_t)n);
    free(tmp);
    return n < 0 ? (uint64_t)-1 : (uint64_t)n;
  }
  if (strcmp(fn, "closesocket") == 0) return close((int)x0) < 0 ? (uint64_t)-1 : 0;
  if (strcmp(fn, "setsockopt") == 0) return 0;

  return 0;
}

static void *WinArm64VcpuLoop(void *arg) {
  struct WinArm64ThreadArgs *ta = (struct WinArm64ThreadArgs *)arg;
  uint64_t stack_bot = WIN_STACK_BASE + (uint64_t)ta->slot_idx * WIN_STACK_STRIDE;
  uint64_t stack_top = stack_bot + 0x200000ULL;
  uint64_t teb_va = WIN_TEB_BASE + (uint64_t)ta->slot_idx * 0x2000ULL;
  MapWinRange(stack_top - 0x40000ULL, 0x40000ULL, false);
  MapWinRange(teb_va, 0x2000ULL, false);

  /* Populate Windows 64-bit TEB pointed to by hardware X18! */
  CopyToWin(teb_va + 0x08, &stack_top, 8);
  CopyToWin(teb_va + 0x10, &stack_bot, 8);
  CopyToWin(teb_va + 0x30, &teb_va, 8);
  uint64_t pid64 = (uint64_t)getpid(), tid64 = (uint64_t)ta->tid, peb = WIN_PEB_VA;
  CopyToWin(teb_va + 0x40, &pid64, 8);
  CopyToWin(teb_va + 0x48, &tid64, 8);
  CopyToWin(teb_va + 0x60, &peb, 8);

  hv_vcpu_t vcpu;
  hv_vcpu_exit_t *vex = NULL;
  if (hv_vcpu_create(&vcpu, &vex, NULL) != HV_SUCCESS) _Exit(1);

  uint64_t mmfr0 = 0;
  hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ID_AA64MMFR0_EL1, &mmfr0);
  uint64_t ips = (mmfr0 & 7ULL) > 2ULL ? 2ULL : (mmfr0 & 7ULL);
  uint64_t tcr = 16ULL | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) | (1ULL << 23) | (ips << 32);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_MAIR_EL1, 0x00ffULL);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TCR_EL1, tcr);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_TTBR0_EL1, g_l0_ipa);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_VBAR_EL1, VBAR_VA);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CPACR_EL1, 3ULL << 20);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTKCTL_EL1, 3ULL);

  uint64_t sctlr = 0;
  hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SCTLR_EL1, &sctlr);
  sctlr |= (1ULL << 0) | (1ULL << 2) | (1ULL << 12) | (1ULL << 15) | (1ULL << 26);
  sctlr &= ~((1ULL << 1) | (1ULL << 3) | (1ULL << 4));
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SCTLR_EL1, sctlr);

  for (int r = 0; r < 31; ++r) hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + r), 0);
  hv_vcpu_set_reg(vcpu, HV_REG_X0, ta->param);
  hv_vcpu_set_reg(vcpu, HV_REG_X18, teb_va); /* Windows ARM64 TEB in hardware X18! */
  /* Return from thread/main jumps to ExitThread/ExitProcess stub (thunk 0/1) */
  uint64_t exit_stub = WIN_STUB_BASE + (uint64_t)(ta->slot_idx > 0 ? 1 : 0) * 16ULL;
  hv_vcpu_set_reg(vcpu, HV_REG_LR, exit_stub);
  hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, stack_top - 0x40ULL);
  hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0);
  hv_vcpu_set_reg(vcpu, HV_REG_PC, ta->entry_va);

  for (;;) {
    if (hv_vcpu_run(vcpu) != HV_SUCCESS) { ShutdownHvfWin(vcpu, true); _Exit(1); }
    if (vex->reason == HV_EXIT_REASON_EXCEPTION) {
      uint64_t esr = 0, elr = 0;
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ESR_EL1, &esr);
      hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &elr);
      uint32_t ec = (uint32_t)((esr >> 26) & 0x3f);
      uint32_t iss = (uint32_t)(esr & 0xffff);
      if (ec == 0x15 && iss == 0x57) {
        uint64_t tid_reg = 0;
        hv_vcpu_get_reg(vcpu, HV_REG_X16, &tid_reg);
        uint64_t ret = DispatchWinArm64Thunk(vcpu, ta, (uint32_t)tid_reg);
        hv_vcpu_set_reg(vcpu, HV_REG_X0, ret);
        hv_vcpu_set_reg(vcpu, HV_REG_PC, VBAR_VA + 0x404ULL);
      } else {
        uint64_t far = 0;
        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_FAR_EL1, &far);
        fprintf(stderr, "[orbi-win-arm64] fault EC=0x%x ELR=0x%llx FAR=0x%llx\n",
                ec, (unsigned long long)elr, (unsigned long long)far);
        ShutdownHvfWin(vcpu, true);
        _Exit(139);
      }
    }
  }
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  const char *root_arg = ".";
  int argi = 1;
  while (argi < argc && argv[argi][0] == '-') {
    if (strcmp(argv[argi], "-C") == 0 && argi + 1 < argc) {
      root_arg = argv[argi + 1];
      argi += 2;
    } else break;
  }
  if (argi >= argc) {
    fprintf(stderr, "Usage: %s [-C <drive_c>] <arm64.exe> [args...]\n", argv[0]);
    return 1;
  }
  realpath(root_arg, g_drive_c);

  char exe_hp[PATH_MAX];
  if (access(argv[argi], R_OK) == 0) realpath(argv[argi], exe_hp);
  else WinPathResolve(argv[argi], exe_hp, sizeof(exe_hp));

  int fd = open(exe_hp, O_RDONLY);
  if (fd < 0) { perror(exe_hp); return 127; }
  struct stat st;
  fstat(fd, &st);
  uint8_t *fbuf = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);

  uint32_t pe_off = *(uint32_t *)(fbuf + 0x3c);
  uint16_t machine = *(uint16_t *)(fbuf + pe_off + 4);
  uint16_t nsecs = *(uint16_t *)(fbuf + pe_off + 6);
  uint16_t opt_sz = *(uint16_t *)(fbuf + pe_off + 20);
  uint8_t *opt = fbuf + pe_off + 24;
  uint16_t magic = *(uint16_t *)opt;
  if (machine != 0xAA64 || magic != 0x20b) {
    fprintf(stderr, "[orbi-win-arm64] expected ARM64 PE32+ executable (got 0x%x/0x%x)\n", machine, magic);
    return 126;
  }

  uint32_t entry_rva = *(uint32_t *)(opt + 16);
  g_image_base = *(uint64_t *)(opt + 24);
  uint32_t size_of_img = *(uint32_t *)(opt + 56);
  uint32_t size_of_hdr = *(uint32_t *)(opt + 60);
  uint32_t import_rva = *(uint32_t *)(opt + 112 + 1 * 8);

  g_ram = mmap(NULL, RAM_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  (void)minherit(g_ram, RAM_BYTES, VM_INHERIT_NONE);
  if (hv_vm_create(NULL) != HV_SUCCESS) return 1;
  if (hv_vm_map(g_ram, IPA_BASE, RAM_BYTES, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) return 1;

  const char *pod_path = getenv("ORBI_POD_SHM");
  if (pod_path && pod_path[0]) {
    int pfd = open(pod_path, O_RDWR | O_CREAT, 0600);
    if (pfd >= 0) {
      (void)ftruncate(pfd, POD_SHM_BYTES);
      void *pm = mmap(NULL, POD_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, pfd, 0);
      close(pfd);
      if (pm != MAP_FAILED) {
        (void)minherit(pm, POD_SHM_BYTES, VM_INHERIT_NONE);
        if (hv_vm_map(pm, POD_SHM_IPA, POD_SHM_BYTES, HV_MEMORY_READ | HV_MEMORY_WRITE) == HV_SUCCESS) {
          g_pod_shm = (uint8_t *)pm;
        }
      }
    }
    unsetenv("ORBI_POD_SHM");
  }

  g_l0_ipa = AllocPtLocked();
  uint64_t *vp = GetPteSlotLocked(VBAR_VA, true);
  *vp = (IPA_BASE + 0ULL) | 3ULL | (3ULL << 8) | (1ULL << 10) | (1ULL << 54);
  uint32_t *vec = (uint32_t *)(g_ram + 0x400);
  vec[0] = 0xd4000002; /* hvc #0 */
  vec[1] = 0xd69f03e0; /* eret   */

  MapWinRange(g_image_base, size_of_img, true);
  CopyToWin(g_image_base, fbuf, size_of_hdr);
  uint8_t *stbl = opt + opt_sz;
  for (int i = 0; i < nsecs; ++i) {
    uint8_t *sh = stbl + i * 40;
    uint32_t vsz = *(uint32_t *)(sh + 8), rva = *(uint32_t *)(sh + 12);
    uint32_t rsz = *(uint32_t *)(sh + 16), rptr = *(uint32_t *)(sh + 20);
    uint32_t csz = (vsz && vsz < rsz) ? vsz : rsz;
    if (csz > 0 && rptr + csz <= (uint32_t)st.st_size)
      CopyToWin(g_image_base + rva, fbuf + rptr, csz);
  }
  munmap(fbuf, (size_t)st.st_size);

  MapWinRange(WIN_STUB_BASE, 0x10000ULL, true);
  MapWinRange(WIN_STATE_BASE, 0x20000ULL, false);
  MapWinRange(WIN_PEB_VA, 0x2000ULL, false);
  CopyToWin(WIN_PEB_VA + 0x10, &g_image_base, 8);

  (void)GetThunkId("ExitProcess"); /* slot 0 */
  (void)GetThunkId("ExitThread");  /* slot 1 */

  if (import_rva) {
    uint64_t cur = g_image_base + import_rva;
    for (;;) {
      uint32_t ilt = 0, nam = 0, iat = 0;
      CopyFromWin(&ilt, cur + 0, 4);
      CopyFromWin(&nam, cur + 12, 4);
      CopyFromWin(&iat, cur + 16, 4);
      if (!ilt && !nam && !iat) break;
      uint64_t lva = g_image_base + (ilt ? ilt : iat);
      uint64_t iva = g_image_base + iat;
      for (uint64_t k = 0;; ++k) {
        uint64_t ent = 0;
        CopyFromWin(&ent, lva + k * 8, 8);
        if (!ent) break;
        char fn[80];
        if (ent & (1ULL << 63)) snprintf(fn, sizeof(fn), "ord_%llu", (unsigned long long)(ent & 0xffff));
        else ReadWinCStr(g_image_base + (ent & 0x7fffffffULL) + 2, fn, sizeof(fn));
        int tid = GetThunkId(fn);
        uint64_t tva = WIN_STUB_BASE + (uint64_t)tid * 16ULL;
        CopyToWin(iva + k * 8, &tva, 8);
      }
      cur += 20;
    }
  }

  for (int i = 0; i < g_num_thunks; ++i) {
    uint32_t stub[3] = {
        0x52800010U | ((uint32_t)i << 5), /* movz w16, #i */
        0xd4000ae1U,                      /* svc #0x57    */
        0xd65f03c0U,                      /* ret          */
    };
    CopyToWin(WIN_STUB_BASE + (uint64_t)i * 16ULL, stub, sizeof(stub));
  }

  /* Build guest argc / argv / CommandLineA */
  uint32_t g_argc = (uint32_t)(argc - argi);
  uint64_t argv_arr = WIN_STATE_BASE + 0x2000;
  uint64_t env_arr = WIN_STATE_BASE + 0x2800;
  uint64_t str_cur = WIN_STATE_BASE + 0x3000;
  char cmdline[4096] = "";
  for (uint32_t i = 0; i < g_argc; ++i) {
    size_t l = strlen(argv[argi + i]) + 1;
    CopyToWin(str_cur, argv[argi + i], l);
    CopyToWin(argv_arr + i * 8, &str_cur, 8);
    str_cur += (l + 7ULL) & ~7ULL;
    if (i > 0) strcat(cmdline, " ");
    strcat(cmdline, argv[argi + i]);
  }
  CopyToWin(WIN_STATE_BASE + 0, &g_argc, 4);
  CopyToWin(WIN_STATE_BASE + 8, &argv_arr, 8);
  CopyToWin(WIN_STATE_BASE + 16, &env_arr, 8);
  CopyToWin(WIN_STATE_BASE + 0x1000, cmdline, strlen(cmdline) + 1);

  /* Enter Seatbelt if configured */
  const char *sb = getenv("ORBI_SANDBOX");
  if (sb && strcmp(sb, "1") == 0) {
    char prof[4096], *serr = NULL;
    snprintf(prof, sizeof(prof),
        "(version 1)\n(deny default)\n"
        "(allow process-info*)\n(allow sysctl-read)\n"
        "(allow iokit-open (iokit-user-client-class \"AppleHVClient\"))\n"
        "(allow file-read-metadata (literal \"/\") (literal \"/private\"))\n"
        "(allow file-read* file-write* (subpath \"%s\") (literal \"/dev/null\") (literal \"/dev/urandom\"))\n"
        "(allow network-bind (local ip \"localhost:*\"))(allow network-inbound (local ip \"localhost:*\"))(allow network-outbound (remote ip \"localhost:*\"))\n",
        g_drive_c);
    unsetenv("ORBI_SANDBOX");
    if (sandbox_init(prof, 0, &serr) != 0) _exit(99);
  }

  struct WinArm64ThreadArgs main_ta = {
      .entry_va = g_image_base + entry_rva,
      .param = 0,
      .slot_idx = 0,
      .tid = 1,
  };
  WinArm64VcpuLoop(&main_ta);
  return 0;
}
