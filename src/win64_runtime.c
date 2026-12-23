/*
 * Orbi Win64 Non-Virtualized Container Runtime (orbi-win64)
 * Pure Native Apple Silicon (arm64 Mach-O) — Zero Rosetta 2, Zero Virtual Machine.
 *
 * Architecture:
 *  - CPU Execution: Blink x86_64 -> arm64 MAP_JIT Dynamic Binary Translator
 *  - Loader: PE32+ (AMD64) section mapper, base relocations, TLS callbacks, TEB/PEB (%gs)
 *  - Fast Guest CRT: Position-independent ms_abi x86_64 helpers (string/mem/qsort/_initterm/setjmp)
 *  - Win32 + UCRT Bridge: Table-driven 0x5749xxxx hypercall stubs -> Darwin POSIX/Mach
 *  - Isolation: APFS clonefile(2) CoW C:\ drive + XNU Kernel Sandbox.kext (sandbox_init)
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/bus.h"
#include "blink/endian.h"
#include "blink/flag.h"
#include "blink/flags.h"
#include "blink/jit.h"
#include "blink/log.h"
#include "blink/orbi_sandbox.h"
#include "blink/machine.h"
#include "blink/map.h"
#include "blink/pml4t.h"
#include "blink/util.h"
#include "blink/x86.h"

#include "win64_guest_helpers.h"

extern void (*g_win64_syscall_hook)(struct Machine *m, u32 thunk_id);

void TerminateSignal(struct Machine *m, int sig, int code) {
  (void)m;
  (void)code;
  int syssig = (sig > 0 && sig < 32) ? sig : SIGABRT;
  OrbiRrFlush();
  _Exit(128 + syssig);
}

/* ==================== Guest Virtual Address Layout ==================== */
#define GUEST_STUB_BASE     0x0000000180000000ULL  /* IAT Hypercall Stubs (64KB) */
#define GUEST_HELPER_BASE   0x0000000180100000ULL  /* Native x86_64 CRT Helpers  */
#define GUEST_STATE_BASE    0x0000000180200000ULL  /* argc/argv/env/iob/errno    */
#define GUEST_HEAP_BASE     0x0000000200000000ULL  /* Win32 + UCRT Heap (up to 1GB) */
#define GUEST_MMAP_BASE     0x0000000280000000ULL  /* MapViewOfFile / VirtualAlloc */
#define GUEST_TEB_ADDR      0x00007ffdf0000000ULL  /* 64-bit TEB (%gs base)      */
#define GUEST_PEB_ADDR      0x00007ffdf0001000ULL  /* 64-bit PEB                 */
#define GUEST_TLS_ARR_ADDR  0x00007ffdf0002000ULL  /* ThreadLocalStoragePointer  */
#define GUEST_TLS_DATA_ADDR 0x00007ffdf0010000ULL  /* Module 0 .tls template     */
#define GUEST_STACK_BOTTOM  0x00007ffe00000000ULL
#define GUEST_STACK_SIZE    (8ULL * 1024ULL * 1024ULL)
#define GUEST_STACK_TOP     (GUEST_STACK_BOTTOM + GUEST_STACK_SIZE)

/* Offsets within GUEST_STATE_BASE (0x180200000) */
#define STATE_ARGC_ADDR      (GUEST_STATE_BASE + 0x0000)
#define STATE_ARGV_PTR_ADDR  (GUEST_STATE_BASE + 0x0008)
#define STATE_WARGV_PTR_ADDR (GUEST_STATE_BASE + 0x0010)
#define STATE_ENV_PTR_ADDR   (GUEST_STATE_BASE + 0x0018)
#define STATE_WENV_PTR_ADDR  (GUEST_STATE_BASE + 0x0020)
#define STATE_FMODE_ADDR     (GUEST_STATE_BASE + 0x0028)
#define STATE_COMMODE_ADDR   (GUEST_STATE_BASE + 0x0030)
#define STATE_ERRNO_ADDR     (GUEST_STATE_BASE + 0x0038)
#define STATE_DAYLIGHT_ADDR  (GUEST_STATE_BASE + 0x0040)
#define STATE_TIMEZONE_ADDR  (GUEST_STATE_BASE + 0x0048)
#define STATE_TZNAME_ADDR    (GUEST_STATE_BASE + 0x0050)
#define STATE_LOCALECONV     (GUEST_STATE_BASE + 0x0100)
#define STATE_TM_BUF         (GUEST_STATE_BASE + 0x0200)
#define STATE_STRERR_BUF     (GUEST_STATE_BASE + 0x0300)
#define STATE_FULLPATH_BUF   (GUEST_STATE_BASE + 0x0500)
#define STATE_IOB_BASE       (GUEST_STATE_BASE + 0x1000) /* 128 FILE slots * 64B */
#define STATE_CMDLINE_A      (GUEST_STATE_BASE + 0x4000)
#define STATE_CMDLINE_W      (GUEST_STATE_BASE + 0x8000)
#define STATE_ENVBLOCK_W     (GUEST_STATE_BASE + 0x10000)
#define STATE_ARGV_AREA      (GUEST_STATE_BASE + 0x18000)

/* ==================== Runtime Globals ==================== */
static char g_drive_c[PATH_MAX];
static char g_guest_cwd[PATH_MAX] = "C:\\";
static char g_exe_win_path[PATH_MAX] = "C:\\app.exe";
static uint64_t g_image_base = 0x140000000ULL;
static uint32_t g_last_error = 0;

static uint64_t g_heap_cur = GUEST_HEAP_BASE;
static uint64_t g_heap_mapped_end = GUEST_HEAP_BASE;
static uint64_t g_mmap_cur = GUEST_MMAP_BASE;

struct FreeBlock {
  uint64_t addr;
  uint64_t cap;
  struct FreeBlock *next;
};
static struct FreeBlock *g_free_list = NULL;

/* Win32 TLS / FLS slots */
static uint64_t g_tls_slots[128];
static bool g_tls_used[128];

/* Win32 HANDLE table */
enum HandleKind {
  HK_NONE = 0,
  HK_FD,
  HK_DIR_FIND,
  HK_MAPPING,
  HK_SYNC,
};

struct WinHandle {
  enum HandleKind kind;
  int fd;
  DIR *dirp;
  char dir_host_path[PATH_MAX];
  char dir_glob[256];
  uint64_t map_size;
};

#define MAX_WIN_HANDLES 512
static struct WinHandle g_handles[MAX_WIN_HANDLES];

/* UCRT FILE* table (slot 0=stdin, 1=stdout, 2=stderr, 3..127=opened files) */
#define MAX_CRT_FILES 128
static FILE *g_crt_files[MAX_CRT_FILES];

/* ==================== Memory Helpers ==================== */
static uint64_t ReadGuest64(struct Machine *m, uint64_t addr) {
  uint8_t b[8] = {0};
  CopyFromUser(m, b, (i64)addr, 8);
  return Read64(b);
}

static uint32_t ReadGuest32(struct Machine *m, uint64_t addr) {
  uint8_t b[4] = {0};
  CopyFromUser(m, b, (i64)addr, 4);
  return Read32(b);
}

static uint16_t ReadGuest16(struct Machine *m, uint64_t addr) {
  uint8_t b[2] = {0};
  CopyFromUser(m, b, (i64)addr, 2);
  return Read16(b);
}

static void WriteGuest64(struct Machine *m, uint64_t addr, uint64_t val) {
  uint8_t b[8];
  Write64(b, val);
  CopyToUser(m, (i64)addr, b, 8);
}

static void WriteGuest32(struct Machine *m, uint64_t addr, uint32_t val) {
  uint8_t b[4];
  Write32(b, val);
  CopyToUser(m, (i64)addr, b, 4);
}

static void WriteGuest16(struct Machine *m, uint64_t addr, uint16_t val) {
  uint8_t b[2];
  Write16(b, val);
  CopyToUser(m, (i64)addr, b, 2);
}

static void ReadGuestCStr(struct Machine *m, uint64_t addr, char *out, size_t max_len) {
  if (!addr || max_len == 0) {
    if (max_len) out[0] = 0;
    return;
  }
  size_t i = 0;
  while (i + 1 < max_len) {
    char c = 0;
    if (CopyFromUser(m, &c, (i64)(addr + i), 1) == -1 || c == 0) break;
    out[i++] = c;
  }
  out[i] = 0;
}

/* UTF-16LE <-> UTF-8 helpers */
static size_t ReadGuestWStrToUtf8(struct Machine *m, uint64_t waddr, int max_wchars,
                                  char *out, size_t out_sz) {
  if (!waddr || out_sz == 0) {
    if (out_sz) out[0] = 0;
    return 0;
  }
  size_t o = 0;
  int idx = 0;
  while (max_wchars < 0 || idx < max_wchars) {
    uint16_t ch = ReadGuest16(m, waddr + (uint64_t)idx * 2);
    ++idx;
    if (max_wchars < 0 && ch == 0) break;
    uint32_t cp = ch;
    if (ch >= 0xD800 && ch <= 0xDBFF && (max_wchars < 0 || idx < max_wchars)) {
      uint16_t lo = ReadGuest16(m, waddr + (uint64_t)idx * 2);
      if (lo >= 0xDC00 && lo <= 0xDFFF) {
        cp = 0x10000 + (((uint32_t)(ch - 0xD800) << 10) | (lo - 0xDC00));
        ++idx;
      }
    }
    if (cp == 0) {
      if (o + 1 < out_sz) out[o++] = 0;
      continue;
    }
    if (cp < 0x80) {
      if (o + 1 < out_sz) out[o++] = (char)cp;
    } else if (cp < 0x800) {
      if (o + 2 < out_sz) {
        out[o++] = (char)(0xC0 | (cp >> 6));
        out[o++] = (char)(0x80 | (cp & 0x3F));
      }
    } else if (cp < 0x10000) {
      if (o + 3 < out_sz) {
        out[o++] = (char)(0xE0 | (cp >> 12));
        out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[o++] = (char)(0x80 | (cp & 0x3F));
      }
    } else {
      if (o + 4 < out_sz) {
        out[o++] = (char)(0xF0 | (cp >> 18));
        out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[o++] = (char)(0x80 | (cp & 0x3F));
      }
    }
  }
  if (o < out_sz) out[o] = 0;
  else out[out_sz - 1] = 0;
  return o;
}

static int Utf8ToUtf16(const char *s, int cbMultiByte, uint16_t *wout, int cchMax) {
  int len = (cbMultiByte < 0) ? ((int)strlen(s) + 1) : cbMultiByte;
  int i = 0, w = 0;
  while (i < len) {
    unsigned char c = (unsigned char)s[i++];
    uint32_t cp = c;
    if ((c & 0xE0) == 0xC0 && i < len) {
      cp = ((uint32_t)(c & 0x1F) << 6) | (s[i++] & 0x3F);
    } else if ((c & 0xF0) == 0xE0 && i + 1 < len) {
      cp = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(s[i] & 0x3F) << 6) | (s[i + 1] & 0x3F);
      i += 2;
    } else if ((c & 0xF8) == 0xF0 && i + 2 < len) {
      cp = ((uint32_t)(c & 0x07) << 18) | ((uint32_t)(s[i] & 0x3F) << 12) |
           ((uint32_t)(s[i + 1] & 0x3F) << 6) | (s[i + 2] & 0x3F);
      i += 3;
    }
    if (cp < 0x10000) {
      if (cchMax > 0) {
        if (w >= cchMax) return 0;
        wout[w] = (uint16_t)cp;
      }
      ++w;
    } else {
      cp -= 0x10000;
      if (cchMax > 0) {
        if (w + 1 >= cchMax) return 0;
        wout[w] = (uint16_t)(0xD800 + (cp >> 10));
        wout[w + 1] = (uint16_t)(0xDC00 + (cp & 0x3FF));
      }
      w += 2;
    }
  }
  return w;
}

static size_t WriteGuestWStrFromUtf8(struct Machine *m, uint64_t waddr, const char *s, size_t max_wchars) {
  uint16_t tmp[PATH_MAX + 256];
  int cap = (int)(max_wchars < (sizeof(tmp) / 2) ? max_wchars : (sizeof(tmp) / 2));
  int n = Utf8ToUtf16(s, -1, tmp, cap);
  if (n <= 0) return 0;
  CopyToUser(m, (i64)waddr, tmp, (uint64_t)n * 2);
  return (size_t)(n - 1);
}

/* ==================== Guest Heap Allocator ==================== */
static uint64_t GuestAlloc(struct Machine *m, uint64_t size, bool zero_init) {
  if (size == 0) size = 8;
  uint64_t aligned = (size + 15ULL) & ~15ULL;

  struct FreeBlock **prev = &g_free_list;
  for (struct FreeBlock *cur = g_free_list; cur; prev = &cur->next, cur = cur->next) {
    if (cur->cap >= aligned && cur->cap <= aligned * 2 + 64) {
      uint64_t user_ptr = cur->addr;
      *prev = cur->next;
      free(cur);
      WriteGuest64(m, user_ptr - 8, size);
      if (zero_init) {
        static const uint8_t z[4096] = {0};
        uint64_t off = 0;
        while (off < size) {
          uint64_t ch = (size - off > sizeof(z)) ? sizeof(z) : (size - off);
          CopyToUser(m, (i64)(user_ptr + off), (void *)z, ch);
          off += ch;
        }
      }
      return user_ptr;
    }
  }

  uint64_t total = 16 + aligned;
  if (g_heap_cur + total > g_heap_mapped_end) {
    uint64_t grow = ((total + 0x3fffffULL) & ~0x3fffffULL); /* 4MB chunks */
    if (ReserveVirtual(m->system, (i64)g_heap_mapped_end, (i64)grow,
                       PAGE_U | PAGE_RW | PAGE_XD, -1, 0, false, false) == -1) {
      return 0;
    }
    g_heap_mapped_end += grow;
  }
  uint64_t hdr = g_heap_cur;
  uint64_t user_ptr = hdr + 16;
  g_heap_cur += total;
  WriteGuest64(m, hdr, aligned);     /* capacity */
  WriteGuest64(m, hdr + 8, size);    /* requested size */
  return user_ptr; /* ReserveVirtual pages are already zero-initialized */
}

static void GuestFree(struct Machine *m, uint64_t ptr) {
  if (ptr < GUEST_HEAP_BASE + 16 || ptr >= g_heap_cur) return;
  uint64_t cap = ReadGuest64(m, ptr - 16);
  if (cap == 0 || cap > (1ULL << 30)) return;
  struct FreeBlock *fb = (struct FreeBlock *)malloc(sizeof(*fb));
  if (fb) {
    fb->addr = ptr;
    fb->cap = cap;
    fb->next = g_free_list;
    g_free_list = fb;
  }
}

static uint64_t GuestRealloc(struct Machine *m, uint64_t ptr, uint64_t new_size, bool zero_extra) {
  if (!ptr) return GuestAlloc(m, new_size, zero_extra);
  if (new_size == 0) {
    GuestFree(m, ptr);
    return 0;
  }
  uint64_t cap = ReadGuest64(m, ptr - 16);
  uint64_t old_size = ReadGuest64(m, ptr - 8);
  if (new_size <= cap) {
    if (zero_extra && new_size > old_size) {
      uint64_t diff = new_size - old_size;
      void *z = calloc(1, diff);
      if (z) { CopyToUser(m, (i64)(ptr + old_size), z, diff); free(z); }
    }
    WriteGuest64(m, ptr - 8, new_size);
    return ptr;
  }
  uint64_t nptr = GuestAlloc(m, new_size, zero_extra);
  if (!nptr) return 0;
  uint64_t copy_len = old_size < new_size ? old_size : new_size;
  if (copy_len > 0) {
    void *tmp = malloc(copy_len);
    if (tmp) {
      CopyFromUser(m, tmp, (i64)ptr, copy_len);
      CopyToUser(m, (i64)nptr, tmp, copy_len);
      free(tmp);
    }
  }
  GuestFree(m, ptr);
  return nptr;
}

/* ==================== C:\ Drive Path Virtualization ==================== */
static int WinPathToHost(const char *win_path, char *host_out, size_t out_sz) {
  if (!win_path || !win_path[0]) return -1;
  if (strcmp(win_path, "NUL") == 0 || strcasecmp(win_path, "nul") == 0) {
    snprintf(host_out, out_sz, "/dev/null");
    return 0;
  }
  const char *p = win_path;
  if (strncmp(p, "\\\\?\\", 4) == 0 || strncmp(p, "\\\\.\\", 4) == 0) p += 4;

  char rel[PATH_MAX];
  if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') {
    char drive = (char)toupper((unsigned char)p[0]);
    if (drive != 'C') {
      /* Reject attempts to escape to e.g. Z:\ host root */
      g_last_error = 3; /* ERROR_PATH_NOT_FOUND */
      return -1;
    }
    p += 2;
    while (*p == '\\' || *p == '/') ++p;
    snprintf(rel, sizeof(rel), "%s", p);
  } else if (p[0] == '\\' || p[0] == '/') {
    while (*p == '\\' || *p == '/') ++p;
    snprintf(rel, sizeof(rel), "%s", p);
  } else {
    const char *cwd_rel = g_guest_cwd;
    if (cwd_rel[0] && cwd_rel[1] == ':') cwd_rel += 2;
    while (*cwd_rel == '\\' || *cwd_rel == '/') ++cwd_rel;
    if (*cwd_rel)
      snprintf(rel, sizeof(rel), "%s/%s", cwd_rel, p);
    else
      snprintf(rel, sizeof(rel), "%s", p);
  }

  for (char *c = rel; *c; ++c) {
    if (*c == '\\') *c = '/';
  }

  /* Normalize segments and block '..' above C:\ root */
  char *segs[128];
  int nseg = 0;
  char copy_buf[PATH_MAX];
  snprintf(copy_buf, sizeof(copy_buf), "%s", rel);
  char *tok = strtok(copy_buf, "/");
  while (tok) {
    if (strcmp(tok, ".") == 0) {
      /* skip */
    } else if (strcmp(tok, "..") == 0) {
      if (nseg == 0) {
        g_last_error = 5; /* ERROR_ACCESS_DENIED */
        return -1;
      }
      --nseg;
    } else if (nseg < 128) {
      segs[nseg++] = tok;
    }
    tok = strtok(NULL, "/");
  }

  size_t pos = snprintf(host_out, out_sz, "%s", g_drive_c);
  for (int i = 0; i < nseg && pos + 2 < out_sz; ++i) {
    pos += snprintf(host_out + pos, out_sz - pos, "/%s", segs[i]);
  }
  return 0;
}

static void HostRelToWinFull(const char *win_in, char *win_full, size_t out_sz) {
  char host[PATH_MAX];
  if (WinPathToHost(win_in, host, sizeof(host)) != 0) {
    snprintf(win_full, out_sz, "C:\\");
    return;
  }
  size_t root_len = strlen(g_drive_c);
  const char *sub = (strncmp(host, g_drive_c, root_len) == 0) ? (host + root_len) : "";
  while (*sub == '/') ++sub;
  snprintf(win_full, out_sz, "C:\\%s", sub);
  for (char *c = win_full; *c; ++c) {
    if (*c == '/') *c = '\\';
  }
}

/* ==================== Handle Helpers ==================== */
static int HandleToFd(uint64_t h) {
  uint32_t lo = (uint32_t)h;
  if (h == 0x10 || lo == 0xFFFFFFF6u) return 0;
  if (h == 0x11 || lo == 0xFFFFFFF5u) return 1;
  if (h == 0x12 || lo == 0xFFFFFFF4u) return 2;
  if (h >= 0x100 && h < 0x100 + MAX_WIN_HANDLES) {
    struct WinHandle *wh = &g_handles[h - 0x100];
    if (wh->kind == HK_FD) return wh->fd;
  }
  return -1;
}

static uint64_t AllocFdHandle(int fd) {
  for (int i = 0; i < MAX_WIN_HANDLES; ++i) {
    if (g_handles[i].kind == HK_NONE) {
      memset(&g_handles[i], 0, sizeof(g_handles[i]));
      g_handles[i].kind = HK_FD;
      g_handles[i].fd = fd;
      return 0x100 + (uint64_t)i;
    }
  }
  return UINT64_MAX;
}

static FILE *GuestFileToHost(uint64_t gfile) {
  if (gfile >= STATE_IOB_BASE && gfile < STATE_IOB_BASE + MAX_CRT_FILES * 64) {
    size_t idx = (gfile - STATE_IOB_BASE) / 64;
    return g_crt_files[idx];
  }
  return NULL;
}

static uint64_t AllocGuestFile(FILE *fp) {
  if (!fp) return 0;
  for (int i = 3; i < MAX_CRT_FILES; ++i) {
    if (!g_crt_files[i]) {
      g_crt_files[i] = fp;
      return STATE_IOB_BASE + (uint64_t)i * 64;
    }
  }
  fclose(fp);
  return 0;
}

/* ==================== Windows FILETIME Conversion ==================== */
#define EPOCH_DIFF_100NS 116444736000000000ULL

static uint64_t TimespecToFiletime(time_t sec, long nsec) {
  return ((uint64_t)sec * 10000000ULL) + ((uint64_t)nsec / 100ULL) + EPOCH_DIFF_100NS;
}

static void FiletimeToSystemtime(uint64_t ft, uint16_t st_out[8], bool local) {
  time_t sec = 0;
  uint16_t msec = 0;
  if (ft >= EPOCH_DIFF_100NS) {
    uint64_t unix_100ns = ft - EPOCH_DIFF_100NS;
    sec = (time_t)(unix_100ns / 10000000ULL);
    msec = (uint16_t)((unix_100ns % 10000000ULL) / 10000ULL);
  }
  struct tm tmv;
  if (local) localtime_r(&sec, &tmv);
  else gmtime_r(&sec, &tmv);
  st_out[0] = (uint16_t)(tmv.tm_year + 1900);
  st_out[1] = (uint16_t)(tmv.tm_mon + 1);
  st_out[2] = (uint16_t)tmv.tm_wday;
  st_out[3] = (uint16_t)tmv.tm_mday;
  st_out[4] = (uint16_t)tmv.tm_hour;
  st_out[5] = (uint16_t)tmv.tm_min;
  st_out[6] = (uint16_t)tmv.tm_sec;
  st_out[7] = msec;
}

/* ==================== MS x64 va_list Printf Engine ==================== */
static char *FormatMsPrintf(struct Machine *m, const char *fmt, uint64_t va_addr, size_t *out_len) {
  size_t cap = 1024, len = 0;
  char *buf = (char *)malloc(cap);
  if (!buf) return NULL;

#define APPEND_BYTES(src, n) do { \
    size_t _n = (n); \
    if (len + _n + 1 > cap) { \
      while (len + _n + 1 > cap) cap *= 2; \
      buf = (char *)realloc(buf, cap); \
    } \
    memcpy(buf + len, (src), _n); \
    len += _n; \
  } while (0)

  const char *p = fmt;
  while (*p) {
    if (*p != '%') {
      const char *start = p;
      while (*p && *p != '%') ++p;
      APPEND_BYTES(start, (size_t)(p - start));
      continue;
    }
    ++p; /* skip '%' */
    if (*p == '%') {
      APPEND_BYTES("%", 1);
      ++p;
      continue;
    }

    char spec[64];
    int si = 0;
    spec[si++] = '%';

    /* Flags */
    while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') {
      if (si < 48) spec[si++] = *p;
      ++p;
    }

    /* Width */
    bool has_star_w = false;
    int star_w = 0;
    if (*p == '*') {
      has_star_w = true;
      star_w = (int)(int32_t)ReadGuest64(m, va_addr);
      va_addr += 8;
      spec[si++] = '*';
      ++p;
    } else {
      while (*p >= '0' && *p <= '9') {
        if (si < 48) spec[si++] = *p;
        ++p;
      }
    }

    /* Precision */
    bool has_star_p = false;
    int star_p = -1;
    int explicit_p = -1;
    if (*p == '.') {
      spec[si++] = '.';
      ++p;
      if (*p == '*') {
        has_star_p = true;
        star_p = (int)(int32_t)ReadGuest64(m, va_addr);
        va_addr += 8;
        spec[si++] = '*';
        ++p;
      } else {
        explicit_p = 0;
        while (*p >= '0' && *p <= '9') {
          explicit_p = explicit_p * 10 + (*p - '0');
          if (si < 52) spec[si++] = *p;
          ++p;
        }
      }
    }

    /* Length modifiers (including Microsoft I64 / I32 / I) */
    bool is_wide = false;
    if (p[0] == 'I' && p[1] == '6' && p[2] == '4') {
      spec[si++] = 'l'; spec[si++] = 'l';
      p += 3;
    } else if (p[0] == 'I' && p[1] == '3' && p[2] == '2') {
      p += 3;
    } else if (p[0] == 'I') {
      spec[si++] = 'l'; spec[si++] = 'l';
      ++p;
    } else if (p[0] == 'l' && p[1] == 'l') {
      spec[si++] = 'l'; spec[si++] = 'l';
      p += 2;
    } else if (p[0] == 'h' && p[1] == 'h') {
      spec[si++] = 'h'; spec[si++] = 'h';
      p += 2;
    } else if (*p == 'l') {
      is_wide = true;
      spec[si++] = 'l';
      ++p;
    } else if (*p == 'h' || *p == 'z' || *p == 't' || *p == 'j' || *p == 'L') {
      spec[si++] = *p++;
    } else if (*p == 'w') {
      is_wide = true;
      ++p;
    }

    char conv = *p ? *p++ : 0;
    if (!conv) break;

    char piece[512];
    if (conv == 's' || conv == 'S') {
      uint64_t sptr = ReadGuest64(m, va_addr);
      va_addr += 8;
      int max_chars = has_star_p ? star_p : explicit_p;
      char *str_val = NULL;
      if (!sptr) {
        str_val = strdup("(null)");
      } else if (conv == 'S' || is_wide) {
        size_t bsz = (max_chars >= 0 ? (size_t)max_chars * 4 : 4096) + 16;
        str_val = (char *)malloc(bsz);
        ReadGuestWStrToUtf8(m, sptr, max_chars, str_val, bsz);
      } else {
        size_t lim = (max_chars >= 0) ? (size_t)max_chars : 65536;
        str_val = (char *)malloc(lim + 1);
        size_t k = 0;
        while (k < lim) {
          char ch = 0;
          if (CopyFromUser(m, &ch, (i64)(sptr + k), 1) == -1 || ch == 0) break;
          str_val[k++] = ch;
        }
        str_val[k] = 0;
      }
      /* Rebuild clean %[-]width.precs without 'l' */
      if (is_wide && si > 1 && spec[si - 1] == 'l') --si;
      spec[si++] = 's';
      spec[si] = 0;
      int needed = 0;
      if (has_star_w && has_star_p) needed = snprintf(NULL, 0, spec, star_w, star_p, str_val);
      else if (has_star_w) needed = snprintf(NULL, 0, spec, star_w, str_val);
      else if (has_star_p) needed = snprintf(NULL, 0, spec, star_p, str_val);
      else needed = snprintf(NULL, 0, spec, str_val);
      if (needed > 0) {
        char *tmp = (char *)malloc((size_t)needed + 1);
        if (has_star_w && has_star_p) snprintf(tmp, (size_t)needed + 1, spec, star_w, star_p, str_val);
        else if (has_star_w) snprintf(tmp, (size_t)needed + 1, spec, star_w, str_val);
        else if (has_star_p) snprintf(tmp, (size_t)needed + 1, spec, star_p, str_val);
        else snprintf(tmp, (size_t)needed + 1, spec, str_val);
        APPEND_BYTES(tmp, (size_t)needed);
        free(tmp);
      }
      free(str_val);
    } else if (strchr("fFeEgGaA", conv)) {
      uint64_t bits = ReadGuest64(m, va_addr);
      va_addr += 8;
      double dval = 0.0;
      memcpy(&dval, &bits, 8);
      spec[si++] = conv;
      spec[si] = 0;
      int n = 0;
      if (has_star_w && has_star_p) n = snprintf(piece, sizeof(piece), spec, star_w, star_p, dval);
      else if (has_star_w) n = snprintf(piece, sizeof(piece), spec, star_w, dval);
      else if (has_star_p) n = snprintf(piece, sizeof(piece), spec, star_p, dval);
      else n = snprintf(piece, sizeof(piece), spec, dval);
      if (n > 0) APPEND_BYTES(piece, (size_t)n);
    } else if (conv == 'n') {
      uint64_t nptr = ReadGuest64(m, va_addr);
      va_addr += 8;
      if (nptr) WriteGuest32(m, nptr, (uint32_t)len);
    } else {
      /* Integer / char / pointer */
      uint64_t ival = ReadGuest64(m, va_addr);
      va_addr += 8;
      /* Ensure 64-bit safe host format for d/i/u/x/X/o unless narrow modifier was given */
      if (conv == 'p') {
        n_fmt_ptr:;
        int n = snprintf(piece, sizeof(piece), "%016llx", (unsigned long long)ival);
        if (n > 0) APPEND_BYTES(piece, (size_t)n);
      } else {
        spec[si++] = conv;
        spec[si] = 0;
        int n = 0;
        if (has_star_w && has_star_p) n = snprintf(piece, sizeof(piece), spec, star_w, star_p, ival);
        else if (has_star_w) n = snprintf(piece, sizeof(piece), spec, star_w, ival);
        else if (has_star_p) n = snprintf(piece, sizeof(piece), spec, star_p, ival);
        else n = snprintf(piece, sizeof(piece), spec, ival);
        if (n > 0) APPEND_BYTES(piece, (size_t)n);
      }
      if (0) goto n_fmt_ptr;
    }
  }
  buf[len] = 0;
  *out_len = len;
  return buf;
#undef APPEND_BYTES
}

/* ==================== Thunk Registry & Win32/UCRT Implementation ==================== */
#define MAX_THUNKS 512
static char g_thunk_names[MAX_THUNKS][80];
static int g_num_thunks = 0;

static int GetOrCreateThunkId(const char *fn_name) {
  for (int i = 0; i < g_num_thunks; ++i) {
    if (strcmp(g_thunk_names[i], fn_name) == 0) return i;
  }
  if (g_num_thunks >= MAX_THUNKS) {
    fprintf(stderr, "[orbi-win64] exceeded MAX_THUNKS\n");
    _exit(1);
  }
  int id = g_num_thunks++;
  snprintf(g_thunk_names[id], sizeof(g_thunk_names[id]), "%s", fn_name);
  return id;
}

static uint64_t GuestArgStack(struct Machine *m, int arg_idx_0based) {
  /* arg 0..3 are rcx,rdx,r8,r9; arg 4 is at [rsp + 0x28], arg 5 at [rsp + 0x30]... */
  uint64_t rsp = Get64(m->sp);
  return ReadGuest64(m, rsp + 8 + (uint64_t)arg_idx_0based * 8);
}

static bool TryLookupGuestHelper(const char *fn_name, uint64_t *out_addr) {
  for (size_t i = 0; kGuestHelperSyms[i].name != NULL; ++i) {
    if (strcmp(fn_name, kGuestHelperSyms[i].name) == 0) {
      *out_addr = GUEST_HELPER_BASE + kGuestHelperSyms[i].offset;
      return true;
    }
  }
  return false;
}

/* Write WIN32_FIND_DATAW (592 bytes) into guest memory */
static void PopulateFindDataW(struct Machine *m, uint64_t find_addr,
                              const char *dir_host, const char *entry_name) {
  uint8_t buf[592] = {0};
  char full[PATH_MAX];
  snprintf(full, sizeof(full), "%s/%s", dir_host, entry_name);
  struct stat st;
  uint32_t attrs = 0x80; /* FILE_ATTRIBUTE_NORMAL */
  uint64_t fsize = 0, ft = 0;
  if (stat(full, &st) == 0) {
    attrs = S_ISDIR(st.st_mode) ? 0x10 /* DIRECTORY */ : 0x20 /* ARCHIVE */;
    fsize = (uint64_t)st.st_size;
    ft = TimespecToFiletime(st.st_mtime, 0);
  }
  Write32(buf + 0, attrs);
  Write64(buf + 4, ft);
  Write64(buf + 12, ft);
  Write64(buf + 20, ft);
  Write32(buf + 28, (uint32_t)(fsize >> 32));
  Write32(buf + 32, (uint32_t)(fsize & 0xFFFFFFFFu));
  uint16_t wname[260] = {0};
  Utf8ToUtf16(entry_name, -1, wname, 260);
  memcpy(buf + 44, wname, sizeof(wname));
  CopyToUser(m, (i64)find_addr, buf, sizeof(buf));
}

static bool MatchSimpleGlob(const char *pat, const char *name) {
  if (!pat || strcmp(pat, "*") == 0 || strcmp(pat, "*.*") == 0) return true;
  while (*pat && *name) {
    if (*pat == '*') {
      ++pat;
      if (!*pat) return true;
      while (*name) {
        if (MatchSimpleGlob(pat, name)) return true;
        ++name;
      }
      return false;
    }
    if (*pat != '?' && tolower((unsigned char)*pat) != tolower((unsigned char)*name))
      return false;
    ++pat;
    ++name;
  }
  while (*pat == '*') ++pat;
  return *pat == 0 && *name == 0;
}

static void PopulateUcrtStat64(struct Machine *m, uint64_t st_addr, const struct stat *hst) {
  /* Windows struct _stat64 is 56 bytes on x64 */
  uint8_t b[56] = {0};
  Write32(b + 0, 2); /* st_dev = C: */
  uint16_t mode = S_ISDIR(hst->st_mode) ? 0040755 : 0100644;
  Write16(b + 6, mode);
  Write16(b + 8, 1);
  Write64(b + 16, (uint64_t)hst->st_size);
  Write64(b + 24, (uint64_t)hst->st_atime);
  Write64(b + 32, (uint64_t)hst->st_mtime);
  Write64(b + 40, (uint64_t)hst->st_ctime);
  CopyToUser(m, (i64)st_addr, b, sizeof(b));
}

static void Win64DispatchThunk(struct Machine *m, u32 id) {
  if (id >= (u32)g_num_thunks) {
    Put64(m->ax, 0);
    return;
  }
  const char *fn = g_thunk_names[id];
  uint64_t a0 = Get64(m->cx);
  uint64_t a1 = Get64(m->dx);
  uint64_t a2 = Get64(m->r8);
  uint64_t a3 = Get64(m->r9);
  uint64_t ret = 0;

  /* ---- Process / Termination ---- */
  if (strcmp(fn, "ExitProcess") == 0 || strcmp(fn, "exit") == 0 ||
      strcmp(fn, "_exit") == 0 || strcmp(fn, "_cexit") == 0) {
    fflush(NULL);
    if (strcmp(fn, "_cexit") == 0) {
      Put64(m->ax, 0);
      return;
    }
    _exit((int)(uint32_t)a0);
  } else if (strcmp(fn, "TerminateProcess") == 0) {
    fflush(NULL);
    _exit((int)(uint32_t)a1);
  } else if (strcmp(fn, "abort") == 0 || strcmp(fn, "_wassert") == 0) {
    fflush(NULL);
    _exit(3);

  /* ---- Error / Diagnostics ---- */
  } else if (strcmp(fn, "GetLastError") == 0) {
    ret = g_last_error;
  } else if (strcmp(fn, "SetLastError") == 0) {
    g_last_error = (uint32_t)a0;
  } else if (strcmp(fn, "_errno") == 0) {
    WriteGuest32(m, STATE_ERRNO_ADDR, (uint32_t)errno);
    ret = STATE_ERRNO_ADDR;
  } else if (strcmp(fn, "strerror") == 0) {
    const char *s = strerror((int)a0);
    CopyToUser(m, (i64)STATE_STRERR_BUF, (void *)s, strlen(s) + 1);
    ret = STATE_STRERR_BUF;
  } else if (strcmp(fn, "perror") == 0) {
    char pfx[256];
    ReadGuestCStr(m, a0, pfx, sizeof(pfx));
    fprintf(stderr, "%s: %s\n", pfx, strerror(errno));
  } else if (strcmp(fn, "IsDebuggerPresent") == 0) {
    ret = 0;
  } else if (strcmp(fn, "IsProcessorFeaturePresent") == 0) {
    /* PF_XMMI64_INSTRUCTIONS_AVAILABLE=10, PF_FASTFAIL_AVAILABLE=23 */
    ret = (a0 == 10 || a0 == 6) ? 1 : 0;
  } else if (strcmp(fn, "AreFileApisANSI") == 0) {
    ret = 1;
  } else if (strcmp(fn, "SetUnhandledExceptionFilter") == 0 ||
             strcmp(fn, "_set_invalid_parameter_handler") == 0 ||
             strcmp(fn, "__setusermatherr") == 0 ||
             strcmp(fn, "_set_new_mode") == 0 ||
             strcmp(fn, "_set_app_type") == 0 ||
             strcmp(fn, "signal") == 0) {
    ret = 0;
  } else if (strcmp(fn, "_crt_atexit") == 0 || strcmp(fn, "_crt_at_quick_exit") == 0 ||
             strcmp(fn, "atexit") == 0) {
    ret = 0;

  /* ---- Dynamic Module & Proc Lookup ---- */
  } else if (strcmp(fn, "GetModuleHandleA") == 0 || strcmp(fn, "GetModuleHandleW") == 0) {
    if (a0 == 0) {
      ret = g_image_base;
    } else {
      char mod[128];
      if (fn[15] == 'W') ReadGuestWStrToUtf8(m, a0, -1, mod, sizeof(mod));
      else ReadGuestCStr(m, a0, mod, sizeof(mod));
      if (strcasestr(mod, "kernel32") || strcasestr(mod, "ntdll") || strcasestr(mod, "msvcrt") || strcasestr(mod, "ucrt"))
        ret = 0x7ff800000000ULL;
      else {
        g_last_error = 126;
        ret = 0;
      }
    }
  } else if (strcmp(fn, "GetModuleHandleExW") == 0) {
    if (a2) WriteGuest64(m, a2, g_image_base);
    ret = 1;
  } else if (strcmp(fn, "LoadLibraryA") == 0 || strcmp(fn, "LoadLibraryW") == 0 ||
             strcmp(fn, "LoadLibraryExW") == 0) {
    g_last_error = 126; /* ERROR_MOD_NOT_FOUND - triggers graceful fallback in sqlite3 */
    ret = 0;
  } else if (strcmp(fn, "FreeLibrary") == 0) {
    ret = 1;
  } else if (strcmp(fn, "GetProcAddress") == 0) {
    if (a1 > 0xFFFFULL) {
      char sym[128];
      ReadGuestCStr(m, a1, sym, sizeof(sym));
      /* Return stub only for functions we actually implement! */
      uint64_t haddr = 0;
      if (TryLookupGuestHelper(sym, &haddr)) {
        ret = haddr;
      } else {
        int found = -1;
        for (int i = 0; i < g_num_thunks; ++i) {
          if (strcmp(g_thunk_names[i], sym) == 0) { found = i; break; }
        }
        if (found >= 0) ret = GUEST_STUB_BASE + (uint64_t)found * 16;
        else { g_last_error = 127; ret = 0; }
      }
    } else {
      g_last_error = 127;
      ret = 0;
    }
  } else if (strcmp(fn, "EncodePointer") == 0 || strcmp(fn, "DecodePointer") == 0) {
    ret = a0;

  /* ---- Process / Thread Info & TLS/FLS ---- */
  } else if (strcmp(fn, "GetCurrentProcess") == 0) {
    ret = UINT64_MAX;
  } else if (strcmp(fn, "GetCurrentThread") == 0) {
    ret = UINT64_MAX - 1;
  } else if (strcmp(fn, "GetCurrentProcessId") == 0) {
    ret = (uint64_t)getpid();
  } else if (strcmp(fn, "GetCurrentThreadId") == 0) {
    ret = 1;
  } else if (strcmp(fn, "GetProcessAffinityMask") == 0) {
    if (a1) WriteGuest64(m, a1, 0x3FF);
    if (a2) WriteGuest64(m, a2, 0x3FF);
    ret = 1;
  } else if (strcmp(fn, "SetProcessAffinityMask") == 0 ||
             strcmp(fn, "SetThreadPriority") == 0) {
    ret = 1;
  } else if (strcmp(fn, "GetThreadPriority") == 0) {
    ret = 0;
  } else if (strcmp(fn, "GetSystemInfo") == 0) {
    /* SYSTEM_INFO (48 bytes on x64) */
    uint8_t si[48] = {0};
    Write16(si + 0, 9);          /* PROCESSOR_ARCHITECTURE_AMD64 */
    Write32(si + 4, 4096);       /* dwPageSize */
    Write64(si + 8, 0x10000);    /* lpMinimumApplicationAddress */
    Write64(si + 16, 0x7FFFFFFEFFFFULL);
    Write64(si + 24, 0x3FF);     /* dwActiveProcessorMask */
    Write32(si + 32, 10);        /* dwNumberOfProcessors */
    Write32(si + 36, 8664);      /* dwProcessorType */
    Write32(si + 40, 65536);     /* dwAllocationGranularity */
    CopyToUser(m, (i64)a0, si, sizeof(si));
  } else if (strcmp(fn, "TlsAlloc") == 0 || strcmp(fn, "FlsAlloc") == 0) {
    ret = 0xFFFFFFFFu;
    for (int i = 1; i < 128; ++i) {
      if (!g_tls_used[i]) { g_tls_used[i] = true; g_tls_slots[i] = 0; ret = (uint64_t)i; break; }
    }
  } else if (strcmp(fn, "TlsGetValue") == 0 || strcmp(fn, "FlsGetValue") == 0) {
    g_last_error = 0;
    ret = (a0 < 128) ? g_tls_slots[a0] : 0;
  } else if (strcmp(fn, "TlsSetValue") == 0 || strcmp(fn, "FlsSetValue") == 0) {
    if (a0 < 128) { g_tls_slots[a0] = a1; ret = 1; } else ret = 0;
  } else if (strcmp(fn, "TlsFree") == 0 || strcmp(fn, "FlsFree") == 0) {
    if (a0 < 128) g_tls_used[a0] = false;
    ret = 1;

  /* ---- Critical Sections / Sync ---- */
  } else if (strcmp(fn, "InitializeCriticalSection") == 0 ||
             strcmp(fn, "InitializeCriticalSectionAndSpinCount") == 0 ||
             strcmp(fn, "EnterCriticalSection") == 0 ||
             strcmp(fn, "LeaveCriticalSection") == 0 ||
             strcmp(fn, "DeleteCriticalSection") == 0 ||
             strcmp(fn, "InitializeSListHead") == 0 ||
             strcmp(fn, "_lock_file") == 0 ||
             strcmp(fn, "_unlock_file") == 0) {
    ret = 1;
  } else if (strcmp(fn, "TryEnterCriticalSection") == 0) {
    ret = 1;
  } else if (strcmp(fn, "CreateMutexW") == 0 || strcmp(fn, "CreateEventA") == 0 ||
             strcmp(fn, "CreateSemaphoreA") == 0) {
    for (int i = 0; i < MAX_WIN_HANDLES; ++i) {
      if (g_handles[i].kind == HK_NONE) {
        g_handles[i].kind = HK_SYNC;
        ret = 0x100 + (uint64_t)i;
        break;
      }
    }
  } else if (strcmp(fn, "SetEvent") == 0 || strcmp(fn, "ResetEvent") == 0 ||
             strcmp(fn, "ReleaseSemaphore") == 0) {
    ret = 1;
  } else if (strcmp(fn, "WaitForSingleObject") == 0 ||
             strcmp(fn, "WaitForSingleObjectEx") == 0 ||
             strcmp(fn, "WaitForMultipleObjects") == 0) {
    ret = 0; /* WAIT_OBJECT_0 */
  } else if (strcmp(fn, "Sleep") == 0) {
    if (a0 > 0) usleep((useconds_t)(a0 * 1000));

  /* ---- Heap & Virtual Memory ---- */
  } else if (strcmp(fn, "GetProcessHeap") == 0 || strcmp(fn, "HeapCreate") == 0) {
    ret = GUEST_HEAP_BASE;
  } else if (strcmp(fn, "HeapDestroy") == 0 || strcmp(fn, "HeapValidate") == 0 ||
             strcmp(fn, "HeapCompact") == 0) {
    ret = 1;
  } else if (strcmp(fn, "HeapAlloc") == 0) {
    ret = GuestAlloc(m, a2, !!(a1 & 0x08 /* HEAP_ZERO_MEMORY */));
  } else if (strcmp(fn, "HeapReAlloc") == 0) {
    ret = GuestRealloc(m, a2, a3, !!(a1 & 0x08));
  } else if (strcmp(fn, "HeapFree") == 0) {
    GuestFree(m, a2);
    ret = 1;
  } else if (strcmp(fn, "HeapSize") == 0) {
    ret = (a2 >= GUEST_HEAP_BASE + 16 && a2 < g_heap_cur) ? ReadGuest64(m, a2 - 8) : UINT64_MAX;
  } else if (strcmp(fn, "LocalFree") == 0) {
    GuestFree(m, a0);
    ret = 0;
  } else if (strcmp(fn, "malloc") == 0) {
    ret = GuestAlloc(m, a0, false);
  } else if (strcmp(fn, "calloc") == 0) {
    ret = GuestAlloc(m, a0 * a1, true);
  } else if (strcmp(fn, "realloc") == 0) {
    ret = GuestRealloc(m, a0, a1, false);
  } else if (strcmp(fn, "free") == 0) {
    GuestFree(m, a0);
  } else if (strcmp(fn, "_strdup") == 0) {
    char tmp[8192];
    ReadGuestCStr(m, a0, tmp, sizeof(tmp));
    size_t l = strlen(tmp) + 1;
    ret = GuestAlloc(m, l, false);
    if (ret) CopyToUser(m, (i64)ret, tmp, l);
  } else if (strcmp(fn, "VirtualProtect") == 0) {
    if (a3) WriteGuest32(m, a3, 0x04 /* PAGE_READWRITE */);
    ret = 1;
  } else if (strcmp(fn, "VirtualQuery") == 0) {
    if (a1 && a2 >= 48) {
      uint8_t mbi[48] = {0};
      Write64(mbi + 0, a0 & ~0xFFFULL);
      Write64(mbi + 8, a0 & ~0xFFFULL);
      Write32(mbi + 16, 0x04);
      Write64(mbi + 24, 0x10000);
      Write32(mbi + 32, 0x1000 /* MEM_COMMIT */);
      Write32(mbi + 36, 0x04);
      Write32(mbi + 40, 0x20000 /* MEM_PRIVATE */);
      CopyToUser(m, (i64)a1, mbi, 48);
      ret = 48;
    }

  /* ---- Startup / CommandLine / Environment / UCRT Init ---- */
  } else if (strcmp(fn, "GetStartupInfoW") == 0) {
    uint8_t si[104] = {0};
    Write32(si, 104);
    CopyToUser(m, (i64)a0, si, 104);
  } else if (strcmp(fn, "GetCommandLineA") == 0) {
    ret = STATE_CMDLINE_A;
  } else if (strcmp(fn, "GetCommandLineW") == 0) {
    ret = STATE_CMDLINE_W;
  } else if (strcmp(fn, "__p___argc") == 0) {
    ret = STATE_ARGC_ADDR;
  } else if (strcmp(fn, "__p___argv") == 0) {
    ret = STATE_ARGV_PTR_ADDR;
  } else if (strcmp(fn, "__p___wargv") == 0) {
    ret = STATE_WARGV_PTR_ADDR;
  } else if (strcmp(fn, "__p__environ") == 0) {
    ret = STATE_ENV_PTR_ADDR;
  } else if (strcmp(fn, "__p__wenviron") == 0) {
    ret = STATE_WENV_PTR_ADDR;
  } else if (strcmp(fn, "__p__fmode") == 0) {
    ret = STATE_FMODE_ADDR;
  } else if (strcmp(fn, "__p__commode") == 0) {
    ret = STATE_COMMODE_ADDR;
  } else if (strcmp(fn, "_configure_narrow_argv") == 0 ||
             strcmp(fn, "_configure_wide_argv") == 0 ||
             strcmp(fn, "_initialize_narrow_environment") == 0 ||
             strcmp(fn, "_initialize_wide_environment") == 0) {
    ret = 0;
  } else if (strcmp(fn, "GetEnvironmentStringsW") == 0) {
    ret = STATE_ENVBLOCK_W;
  } else if (strcmp(fn, "FreeEnvironmentStringsW") == 0) {
    ret = 1;
  } else if (strcmp(fn, "GetEnvironmentVariableA") == 0) {
    char name[256];
    ReadGuestCStr(m, a0, name, sizeof(name));
    const char *v = NULL;
    if (strcasecmp(name, "TMP") == 0 || strcasecmp(name, "TEMP") == 0) v = "C:\\Temp";
    else if (strcasecmp(name, "USERPROFILE") == 0 || strcasecmp(name, "HOME") == 0) v = "C:\\Users\\Container";
    else v = getenv(name);
    if (!v) { g_last_error = 203; ret = 0; }
    else {
      size_t l = strlen(v);
      if (a2 > l && a1) { CopyToUser(m, (i64)a1, (void *)v, l + 1); ret = l; }
      else ret = l + 1;
    }
  } else if (strcmp(fn, "SetEnvironmentVariableW") == 0) {
    ret = 1;
  } else if (strcmp(fn, "getenv") == 0) {
    char name[256];
    ReadGuestCStr(m, a0, name, sizeof(name));
    /* Keep container deterministic & isolated */
    const char *v = NULL;
    if (strcasecmp(name, "NO_COLOR") == 0) v = getenv("NO_COLOR");
    else if (strcasecmp(name, "JQ_COLORS") == 0) v = NULL;
    if (!v) ret = 0;
    else {
      size_t l = strlen(v) + 1;
      uint64_t gp = GuestAlloc(m, l, false);
      CopyToUser(m, (i64)gp, (void *)v, l);
      ret = gp;
    }

  /* ---- Codepage / Locale / Wide-MultiByte ---- */
  } else if (strcmp(fn, "GetACP") == 0 || strcmp(fn, "GetOEMCP") == 0 ||
             strcmp(fn, "GetConsoleOutputCP") == 0) {
    ret = 65001; /* CP_UTF8 */
  } else if (strcmp(fn, "IsValidCodePage") == 0 || strcmp(fn, "IsValidLocale") == 0) {
    ret = 1;
  } else if (strcmp(fn, "IsDBCSLeadByteEx") == 0) {
    ret = 0;
  } else if (strcmp(fn, "GetCPInfo") == 0) {
    if (a1) {
      uint8_t cp[20] = {0};
      Write32(cp, 4);
      cp[4] = '?';
      CopyToUser(m, (i64)a1, cp, 20);
    }
    ret = 1;
  } else if (strcmp(fn, "GetUserDefaultLCID") == 0) {
    ret = 0x0409; /* en-US */
  } else if (strcmp(fn, "localeconv") == 0) {
    ret = STATE_LOCALECONV;
  } else if (strcmp(fn, "setlocale") == 0) {
    static uint64_t c_loc_str = 0;
    if (!c_loc_str) {
      c_loc_str = GuestAlloc(m, 8, true);
      CopyToUser(m, (i64)c_loc_str, "C", 2);
    }
    ret = c_loc_str;
  } else if (strcmp(fn, "MultiByteToWideChar") == 0) {
    /* (CodePage=a0, Flags=a1, lpMultiByteStr=a2, cbMultiByte=(int)a3, lpWideCharStr=arg4, cchWideChar=(int)arg5) */
    int cb = (int)(int32_t)a3;
    uint64_t wdst = GuestArgStack(m, 4);
    int cch = (int)(int32_t)GuestArgStack(m, 5);
    size_t read_lim = (cb < 0) ? 65536 : (size_t)cb;
    char *mb = (char *)malloc(read_lim + 1);
    if (cb < 0) ReadGuestCStr(m, a2, mb, read_lim + 1);
    else { CopyFromUser(m, mb, (i64)a2, read_lim); mb[read_lim] = 0; }
    if (cch == 0 || wdst == 0) {
      ret = (uint64_t)Utf8ToUtf16(mb, cb, NULL, 0);
    } else {
      uint16_t *wbuf = (uint16_t *)calloc((size_t)cch + 1, sizeof(uint16_t));
      int written = Utf8ToUtf16(mb, cb, wbuf, cch);
      if (written > 0) CopyToUser(m, (i64)wdst, wbuf, (uint64_t)written * 2);
      else g_last_error = 122; /* ERROR_INSUFFICIENT_BUFFER */
      free(wbuf);
      ret = (uint64_t)written;
    }
    free(mb);
  } else if (strcmp(fn, "WideCharToMultiByte") == 0) {
    /* (CP=a0, Flags=a1, lpWideStr=a2, cchWide=(int)a3, lpMultiByte=arg4, cbMultiByte=(int)arg5, ...) */
    int cch = (int)(int32_t)a3;
    uint64_t mdst = GuestArgStack(m, 4);
    int cb = (int)(int32_t)GuestArgStack(m, 5);
    size_t max_u8 = ((cch < 0) ? 65536 : (size_t)cch * 4) + 8;
    char *u8 = (char *)malloc(max_u8);
    size_t u8_len = ReadGuestWStrToUtf8(m, a2, cch, u8, max_u8);
    size_t needed = (cch < 0) ? (u8_len + 1) : u8_len;
    if (cb == 0 || mdst == 0) {
      ret = needed;
    } else if ((size_t)cb >= needed) {
      CopyToUser(m, (i64)mdst, u8, needed);
      ret = needed;
    } else {
      g_last_error = 122;
      ret = 0;
    }
    free(u8);
  } else if (strcmp(fn, "mbrtowc") == 0) {
    /* mbrtowc(wchar_t *pwc=a0, const char *s=a1, size_t n=a2, mbstate_t *ps=a3) */
    if (!a1) ret = 0;
    else if (a2 == 0) ret = (uint64_t)-2;
    else {
      uint8_t s[4] = {0};
      size_t take = a2 > 4 ? 4 : a2;
      CopyFromUser(m, s, (i64)a1, take);
      if (s[0] == 0) {
        if (a0) WriteGuest16(m, a0, 0);
        ret = 0;
      } else if (s[0] < 0x80) {
        if (a0) WriteGuest16(m, a0, s[0]);
        ret = 1;
      } else if ((s[0] & 0xE0) == 0xC0 && take >= 2) {
        if (a0) WriteGuest16(m, a0, (uint16_t)(((s[0] & 0x1F) << 6) | (s[1] & 0x3F)));
        ret = 2;
      } else if ((s[0] & 0xF0) == 0xE0 && take >= 3) {
        if (a0) WriteGuest16(m, a0, (uint16_t)(((s[0] & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F)));
        ret = 3;
      } else {
        if (a0) WriteGuest16(m, a0, s[0]);
        ret = 1;
      }
    }
  } else if (strcmp(fn, "mbrlen") == 0) {
    if (!a0 || a1 == 0) ret = 0;
    else {
      uint8_t c = 0;
      CopyFromUser(m, &c, (i64)a0, 1);
      if (c == 0) ret = 0;
      else if (c < 0x80) ret = 1;
      else if ((c & 0xE0) == 0xC0) ret = 2;
      else if ((c & 0xF0) == 0xE0) ret = 3;
      else ret = 4;
    }
  } else if (strcmp(fn, "wcrtomb") == 0) {
    if (!a0) ret = 1;
    else {
      uint16_t wc = (uint16_t)a1;
      uint8_t out[4];
      size_t n = 0;
      if (wc < 0x80) { out[0] = (uint8_t)wc; n = 1; }
      else if (wc < 0x800) { out[0] = 0xC0 | (wc >> 6); out[1] = 0x80 | (wc & 0x3F); n = 2; }
      else { out[0] = 0xE0 | (wc >> 12); out[1] = 0x80 | ((wc >> 6) & 0x3F); out[2] = 0x80 | (wc & 0x3F); n = 3; }
      CopyToUser(m, (i64)a0, out, n);
      ret = n;
    }
  } else if (strcmp(fn, "mbsrtowcs") == 0) {
    /* mbsrtowcs(wchar_t *dst=a0, const char **src=a1, size_t len=a2, mbstate_t *ps=a3) */
    uint64_t sptr = ReadGuest64(m, a1);
    char s[4096];
    ReadGuestCStr(m, sptr, s, sizeof(s));
    uint16_t wtmp[4096];
    int n = Utf8ToUtf16(s, -1, wtmp, 4096);
    int chars = (n > 0) ? (n - 1) : 0;
    if (!a0) {
      ret = (uint64_t)chars;
    } else {
      size_t copy_n = ((size_t)chars < a2) ? (size_t)(chars + 1) : a2;
      CopyToUser(m, (i64)a0, wtmp, copy_n * 2);
      if ((size_t)chars < a2) WriteGuest64(m, a1, 0);
      else WriteGuest64(m, a1, sptr + a2);
      ret = ((size_t)chars < a2) ? (uint64_t)chars : a2;
    }

  /* ---- Number Parsing ---- */
  } else if (strcmp(fn, "strtol") == 0 || strcmp(fn, "strtoll") == 0) {
    char buf[256], *endp = NULL;
    ReadGuestCStr(m, a0, buf, sizeof(buf));
    errno = 0;
    long long v = strtoll(buf, &endp, (int)a2);
    if (a1) WriteGuest64(m, a1, a0 + (uint64_t)(endp - buf));
    ret = (uint64_t)v;
  } else if (strcmp(fn, "strtoul") == 0 || strcmp(fn, "strtoull") == 0) {
    char buf[256], *endp = NULL;
    ReadGuestCStr(m, a0, buf, sizeof(buf));
    errno = 0;
    unsigned long long v = strtoull(buf, &endp, (int)a2);
    if (a1) WriteGuest64(m, a1, a0 + (uint64_t)(endp - buf));
    ret = (uint64_t)v;

  /* ---- Win32 Console & File Handles ---- */
  } else if (strcmp(fn, "GetStdHandle") == 0) {
    uint32_t id32 = (uint32_t)a0;
    if (id32 == 0xFFFFFFF6u) ret = 0x10;      /* STD_INPUT_HANDLE */
    else if (id32 == 0xFFFFFFF5u) ret = 0x11; /* STD_OUTPUT_HANDLE */
    else if (id32 == 0xFFFFFFF4u) ret = 0x12; /* STD_ERROR_HANDLE */
    else ret = UINT64_MAX;
  } else if (strcmp(fn, "SetStdHandle") == 0 || strcmp(fn, "SetConsoleCtrlHandler") == 0 ||
             strcmp(fn, "SetConsoleMode") == 0 || strcmp(fn, "SetConsoleTextAttribute") == 0) {
    ret = 1;
  } else if (strcmp(fn, "GetFileType") == 0) {
    int fd = HandleToFd(a0);
    if (fd < 0) ret = 0;
    else ret = isatty(fd) ? 2 /* FILE_TYPE_CHAR */ : 1 /* FILE_TYPE_DISK */;
  } else if (strcmp(fn, "GetConsoleMode") == 0) {
    int fd = HandleToFd(a0);
    if (fd >= 0 && isatty(fd)) {
      if (a1) WriteGuest32(m, a1, 0x0007);
      ret = 1;
    } else {
      g_last_error = 6; /* ERROR_INVALID_HANDLE -> forces clean UTF-8 ReadFile/WriteFile */
      ret = 0;
    }
  } else if (strcmp(fn, "GetConsoleScreenBufferInfo") == 0) {
    if (a1) {
      uint8_t csbi[22] = {0};
      Write16(csbi + 0, 120); Write16(csbi + 2, 40);
      Write16(csbi + 8, 7);
      Write16(csbi + 14, 119); Write16(csbi + 16, 39);
      CopyToUser(m, (i64)a1, csbi, 22);
    }
    ret = 1;
  } else if (strcmp(fn, "WriteConsoleW") == 0) {
    /* (hOut=a0, lpBuf=a1, nChars=a2, lpCharsWritten=a3, lpReserved=arg4) */
    int fd = HandleToFd(a0);
    size_t max_u8 = a2 * 4 + 8;
    char *u8 = (char *)malloc(max_u8);
    size_t u8_len = ReadGuestWStrToUtf8(m, a1, (int)a2, u8, max_u8);
    if (fd >= 0 && u8_len > 0) (void)write(fd, u8, u8_len);
    free(u8);
    if (a3) WriteGuest32(m, a3, (uint32_t)a2);
    ret = 1;
  } else if (strcmp(fn, "ReadConsoleW") == 0) {
    int fd = HandleToFd(a0);
    char line[4096];
    ssize_t n = (fd >= 0) ? read(fd, line, sizeof(line) - 1) : 0;
    if (n <= 0) {
      if (a3) WriteGuest32(m, a3, 0);
      ret = 1;
    } else {
      line[n] = 0;
      uint16_t wbuf[4096];
      int wc = Utf8ToUtf16(line, (int)n, wbuf, (int)(a2 < 4096 ? a2 : 4096));
      if (wc > 0) CopyToUser(m, (i64)a1, wbuf, (uint64_t)wc * 2);
      if (a3) WriteGuest32(m, a3, (uint32_t)wc);
      ret = 1;
    }
  } else if (strcmp(fn, "CreateFileA") == 0 || strcmp(fn, "CreateFileW") == 0) {
    char wpath[PATH_MAX], hpath[PATH_MAX];
    if (fn[10] == 'W') ReadGuestWStrToUtf8(m, a0, -1, wpath, sizeof(wpath));
    else ReadGuestCStr(m, a0, wpath, sizeof(wpath));

    if (WinPathToHost(wpath, hpath, sizeof(hpath)) != 0) {
      ret = UINT64_MAX; /* INVALID_HANDLE_VALUE */
    } else {
      uint32_t access = (uint32_t)a1;
      uint32_t disp = (uint32_t)GuestArgStack(m, 4);
      int oflags = 0;
      bool rd = !!(access & 0x80000000u) || (access == 0);
      bool wr = !!(access & 0x40000000u);
      if (rd && wr) oflags = O_RDWR;
      else if (wr) oflags = O_WRONLY;
      else oflags = O_RDONLY;

      switch (disp) {
        case 1: oflags |= O_CREAT | O_EXCL; break;  /* CREATE_NEW */
        case 2: oflags |= O_CREAT | O_TRUNC; break; /* CREATE_ALWAYS */
        case 3: break;                              /* OPEN_EXISTING */
        case 4: oflags |= O_CREAT; break;           /* OPEN_ALWAYS */
        case 5: oflags |= O_TRUNC; break;           /* TRUNCATE_EXISTING */
      }
      struct stat st_ex;
      bool existed = (stat(hpath, &st_ex) == 0);
      int fd = open(hpath, oflags, 0644);
      if (fd < 0) {
        g_last_error = (errno == ENOENT) ? 2 : ((errno == EACCES || errno == EPERM) ? 5 : 1);
        ret = UINT64_MAX;
      } else {
        g_last_error = (disp == 4 && existed) ? 183 /* ERROR_ALREADY_EXISTS */ : 0;
        ret = AllocFdHandle(fd);
      }
    }
  } else if (strcmp(fn, "ReadFile") == 0) {
    int fd = HandleToFd(a0);
    if (fd < 0) { g_last_error = 6; ret = 0; }
    else {
      uint64_t ovl = GuestArgStack(m, 4);
      ssize_t n = 0;
      void *buf = malloc(a2 ? a2 : 1);
      if (ovl) {
        uint64_t off = (uint64_t)ReadGuest32(m, ovl + 16) | ((uint64_t)ReadGuest32(m, ovl + 20) << 32);
        n = pread(fd, buf, (size_t)a2, (off_t)off);
      } else {
        n = read(fd, buf, (size_t)a2);
      }
      if (n < 0) {
        free(buf);
        g_last_error = 5;
        ret = 0;
      } else {
        if (n > 0) CopyToUser(m, (i64)a1, buf, (uint64_t)n);
        free(buf);
        if (a3) WriteGuest32(m, a3, (uint32_t)n);
        g_last_error = 0;
        ret = 1;
      }
    }
  } else if (strcmp(fn, "WriteFile") == 0) {
    int fd = HandleToFd(a0);
    if (fd < 0) { g_last_error = 6; ret = 0; }
    else {
      uint64_t ovl = GuestArgStack(m, 4);
      void *buf = malloc(a2 ? a2 : 1);
      if (a2 > 0) CopyFromUser(m, buf, (i64)a1, a2);
      ssize_t n = 0;
      if (ovl) {
        uint64_t off = (uint64_t)ReadGuest32(m, ovl + 16) | ((uint64_t)ReadGuest32(m, ovl + 20) << 32);
        n = pwrite(fd, buf, (size_t)a2, (off_t)off);
      } else {
        n = write(fd, buf, (size_t)a2);
      }
      free(buf);
      if (n < 0) { g_last_error = 5; ret = 0; }
      else {
        if (a3) WriteGuest32(m, a3, (uint32_t)n);
        ret = 1;
      }
    }
  } else if (strcmp(fn, "SetFilePointer") == 0) {
    int fd = HandleToFd(a0);
    int64_t dist = (int32_t)(uint32_t)a1;
    if (a2) {
      int32_t hi = (int32_t)ReadGuest32(m, a2);
      dist = ((int64_t)hi << 32) | (uint32_t)a1;
    }
    int whence = (a3 == 0) ? SEEK_SET : (a3 == 1 ? SEEK_CUR : SEEK_END);
    off_t pos = (fd >= 0) ? lseek(fd, (off_t)dist, whence) : -1;
    if (pos < 0) { g_last_error = 6; ret = 0xFFFFFFFFu; }
    else {
      if (a2) WriteGuest32(m, a2, (uint32_t)((uint64_t)pos >> 32));
      g_last_error = 0;
      ret = (uint32_t)((uint64_t)pos & 0xFFFFFFFFu);
    }
  } else if (strcmp(fn, "SetFilePointerEx") == 0) {
    int fd = HandleToFd(a0);
    int whence = (a3 == 0) ? SEEK_SET : (a3 == 1 ? SEEK_CUR : SEEK_END);
    off_t pos = (fd >= 0) ? lseek(fd, (off_t)(int64_t)a1, whence) : -1;
    if (pos < 0) { g_last_error = 6; ret = 0; }
    else {
      if (a2) WriteGuest64(m, a2, (uint64_t)pos);
      ret = 1;
    }
  } else if (strcmp(fn, "GetFileSize") == 0) {
    int fd = HandleToFd(a0);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { g_last_error = 6; ret = 0xFFFFFFFFu; }
    else {
      if (a1) WriteGuest32(m, a1, (uint32_t)((uint64_t)st.st_size >> 32));
      g_last_error = 0;
      ret = (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu);
    }
  } else if (strcmp(fn, "GetFileSizeEx") == 0) {
    int fd = HandleToFd(a0);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { g_last_error = 6; ret = 0; }
    else {
      if (a1) WriteGuest64(m, a1, (uint64_t)st.st_size);
      ret = 1;
    }
  } else if (strcmp(fn, "SetEndOfFile") == 0) {
    int fd = HandleToFd(a0);
    off_t cur = (fd >= 0) ? lseek(fd, 0, SEEK_CUR) : -1;
    ret = (cur >= 0 && ftruncate(fd, cur) == 0) ? 1 : 0;
  } else if (strcmp(fn, "FlushFileBuffers") == 0) {
    int fd = HandleToFd(a0);
    if (fd > 2) fsync(fd);
    ret = 1;
  } else if (strcmp(fn, "LockFile") == 0 || strcmp(fn, "LockFileEx") == 0 ||
             strcmp(fn, "UnlockFile") == 0 || strcmp(fn, "UnlockFileEx") == 0) {
    ret = 1;
  } else if (strcmp(fn, "CloseHandle") == 0) {
    if (a0 >= 0x100 && a0 < 0x100 + MAX_WIN_HANDLES) {
      struct WinHandle *wh = &g_handles[a0 - 0x100];
      if (wh->kind == HK_FD && wh->fd > 2) close(wh->fd);
      else if (wh->kind == HK_DIR_FIND && wh->dirp) closedir(wh->dirp);
      memset(wh, 0, sizeof(*wh));
    }
    ret = 1;
  } else if (strcmp(fn, "DuplicateHandle") == 0) {
    uint64_t target_out = GuestArgStack(m, 3);
    int fd = HandleToFd(a1);
    if (fd >= 0) {
      int nfd = dup(fd);
      if (target_out) WriteGuest64(m, target_out, AllocFdHandle(nfd));
      ret = 1;
    } else {
      if (target_out) WriteGuest64(m, target_out, a1);
      ret = 1;
    }
  } else if (strcmp(fn, "GetHandleInformation") == 0) {
    if (a1) WriteGuest32(m, a1, 0);
    ret = 1;
  } else if (strcmp(fn, "GetFileInformationByHandle") == 0) {
    int fd = HandleToFd(a0);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { g_last_error = 6; ret = 0; }
    else {
      uint8_t info[52] = {0};
      Write32(info + 0, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
      uint64_t ft = TimespecToFiletime(st.st_mtime, 0);
      Write64(info + 4, ft);
      Write64(info + 12, ft);
      Write64(info + 20, ft);
      Write32(info + 32, (uint32_t)((uint64_t)st.st_size >> 32));
      Write32(info + 36, (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu));
      Write32(info + 40, 1);
      Write32(info + 48, (uint32_t)st.st_ino);
      CopyToUser(m, (i64)a1, info, 52);
      ret = 1;
    }
  } else if (strcmp(fn, "CreateFileMappingW") == 0 ||
             strcmp(fn, "CreateFileMappingA") == 0 ||
             strcmp(fn, "OpenFileMappingA") == 0 ||
             strcmp(fn, "OpenFileMappingW") == 0) {
    bool is_open = (strncmp(fn, "OpenFileMapping", 15) == 0);
    int fd = is_open ? -1 : HandleToFd(a0);
    bool is_pod = false;
    if ((is_open || a0 == (uint64_t)-1 || a0 == 0xFFFFFFFFULL) && g_orbi_pod_shm_fd >= 0) {
      fd = g_orbi_pod_shm_fd;
      is_pod = true;
    }
    for (int i = 0; i < MAX_WIN_HANDLES; ++i) {
      if (g_handles[i].kind == HK_NONE) {
        g_handles[i].kind = HK_MAPPING;
        g_handles[i].fd = fd;
        g_handles[i].map_size = is_pod ? (16ULL * 1024ULL * 1024ULL)
                                       : ((a3 << 32) | (uint32_t)GuestArgStack(m, 4));
        ret = 0x100 + (uint64_t)i;
        break;
      }
    }
  } else if (strcmp(fn, "MapViewOfFile") == 0) {
    if (a0 >= 0x100 && a0 < 0x100 + MAX_WIN_HANDLES && g_handles[a0 - 0x100].kind == HK_MAPPING) {
      int fd = g_handles[a0 - 0x100].fd;
      uint64_t off = (a2 << 32) | (uint32_t)a3;
      uint64_t sz = GuestArgStack(m, 4);
      if (sz == 0) {
        struct stat st;
        if (fd >= 0 && fstat(fd, &st) == 0 && (uint64_t)st.st_size > off)
          sz = (uint64_t)st.st_size - off;
        else sz = g_handles[a0 - 0x100].map_size;
      }
      if (sz > 0) {
        if (fd >= 0 && fd == g_orbi_pod_shm_fd && g_orbi_pod_shm_ptr) {
          uint64_t map_sz = (sz + 4095ULL) & ~4095ULL;
          uint64_t vaddr = (uint64_t)ToGuest((uint8_t *)g_orbi_pod_shm_ptr + off);
          LOCK(&m->system->mmap_lock);
          if (OrbiMapHostShared(m->system, (i64)vaddr, (uint8_t *)g_orbi_pod_shm_ptr + off, map_sz) != -1) {
            ret = vaddr;
          }
          UNLOCK(&m->system->mmap_lock);
        } else {
          uint64_t map_sz = (sz + 4095ULL) & ~4095ULL;
          uint64_t vaddr = g_mmap_cur;
          g_mmap_cur += map_sz + 0x10000;
          ReserveVirtual(m->system, (i64)vaddr, (i64)map_sz, PAGE_U | PAGE_RW | PAGE_XD, -1, 0, false, false);
          if (fd >= 0) {
            void *tmp = calloc(1, sz);
            if (tmp) { pread(fd, tmp, sz, (off_t)off); CopyToUser(m, (i64)vaddr, tmp, sz); free(tmp); }
          }
          ret = vaddr;
        }
      }
    }
  } else if (strcmp(fn, "UnmapViewOfFile") == 0 || strcmp(fn, "FlushViewOfFile") == 0) {
    ret = 1;

  /* ---- Filesystem Metadata & Directory Enumeration ---- */
  } else if (strcmp(fn, "GetFileAttributesA") == 0 || strcmp(fn, "GetFileAttributesW") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    if (fn[17] == 'W') ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    else ReadGuestCStr(m, a0, wp, sizeof(wp));
    struct stat st;
    if (WinPathToHost(wp, hp, sizeof(hp)) != 0 || stat(hp, &st) != 0) {
      g_last_error = 2;
      ret = 0xFFFFFFFFu; /* INVALID_FILE_ATTRIBUTES */
    } else {
      ret = S_ISDIR(st.st_mode) ? 0x10 : 0x20;
    }
  } else if (strcmp(fn, "GetFileAttributesExW") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    struct stat st;
    if (WinPathToHost(wp, hp, sizeof(hp)) != 0 || stat(hp, &st) != 0) {
      g_last_error = 2;
      ret = 0;
    } else {
      /* WIN32_FILE_ATTRIBUTE_DATA (36 bytes) */
      uint8_t fad[36] = {0};
      Write32(fad + 0, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
      uint64_t ft = TimespecToFiletime(st.st_mtime, 0);
      Write64(fad + 4, ft);
      Write64(fad + 12, ft);
      Write64(fad + 20, ft);
      Write32(fad + 28, (uint32_t)((uint64_t)st.st_size >> 32));
      Write32(fad + 32, (uint32_t)((uint64_t)st.st_size & 0xFFFFFFFFu));
      CopyToUser(m, (i64)a2, fad, 36);
      ret = 1;
    }
  } else if (strcmp(fn, "SetFileAttributesW") == 0 || strcmp(fn, "SetFileTime") == 0) {
    ret = 1;
  } else if (strcmp(fn, "DeleteFileA") == 0 || strcmp(fn, "DeleteFileW") == 0 ||
             strcmp(fn, "remove") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    if (strcmp(fn, "DeleteFileW") == 0) ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    else ReadGuestCStr(m, a0, wp, sizeof(wp));
    bool ok = (WinPathToHost(wp, hp, sizeof(hp)) == 0 && unlink(hp) == 0);
    if (strcmp(fn, "remove") == 0) ret = ok ? 0 : UINT64_MAX;
    else { if (!ok) g_last_error = 2; ret = ok ? 1 : 0; }
  } else if (strcmp(fn, "CreateDirectoryW") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    if (WinPathToHost(wp, hp, sizeof(hp)) == 0 && mkdir(hp, 0755) == 0) ret = 1;
    else { g_last_error = (errno == EEXIST) ? 183 : 3; ret = 0; }
  } else if (strcmp(fn, "GetCurrentDirectoryW") == 0) {
    if (a0 == 0 || !a1) ret = strlen(g_guest_cwd) + 1;
    else ret = WriteGuestWStrFromUtf8(m, a1, g_guest_cwd, (size_t)a0);
  } else if (strcmp(fn, "SetCurrentDirectoryW") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    struct stat st;
    if (WinPathToHost(wp, hp, sizeof(hp)) == 0 && stat(hp, &st) == 0 && S_ISDIR(st.st_mode)) {
      HostRelToWinFull(wp, g_guest_cwd, sizeof(g_guest_cwd));
      ret = 1;
    } else { g_last_error = 3; ret = 0; }
  } else if (strcmp(fn, "GetFullPathNameA") == 0) {
    char wp[PATH_MAX], full[PATH_MAX];
    ReadGuestCStr(m, a0, wp, sizeof(wp));
    HostRelToWinFull(wp, full, sizeof(full));
    size_t l = strlen(full);
    if (a1 > l && a2) {
      CopyToUser(m, (i64)a2, full, l + 1);
      if (a3) {
        const char *slash = strrchr(full, '\\');
        WriteGuest64(m, a3, slash ? (a2 + (uint64_t)(slash - full + 1)) : a2);
      }
      ret = l;
    } else ret = l + 1;
  } else if (strcmp(fn, "GetFullPathNameW") == 0) {
    char wp[PATH_MAX], full[PATH_MAX];
    ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    HostRelToWinFull(wp, full, sizeof(full));
    size_t l = strlen(full);
    if (a1 > l && a2) {
      ret = WriteGuestWStrFromUtf8(m, a2, full, (size_t)a1);
      if (a3) {
        const char *slash = strrchr(full, '\\');
        WriteGuest64(m, a3, slash ? (a2 + (uint64_t)(slash - full + 1) * 2) : a2);
      }
    } else ret = l + 1;
  } else if (strcmp(fn, "_fullpath") == 0) {
    char wp[PATH_MAX], full[PATH_MAX];
    ReadGuestCStr(m, a1, wp, sizeof(wp));
    HostRelToWinFull(wp, full, sizeof(full));
    size_t l = strlen(full) + 1;
    uint64_t dst = a0 ? a0 : GuestAlloc(m, l, false);
    if (dst && (!a0 || a2 >= l)) { CopyToUser(m, (i64)dst, full, l); ret = dst; }
    else ret = 0;
  } else if (strcmp(fn, "PathIsRelativeA") == 0) {
    char wp[PATH_MAX];
    ReadGuestCStr(m, a0, wp, sizeof(wp));
    bool abs_p = (wp[0] == '\\' || wp[0] == '/' || (isalpha((unsigned char)wp[0]) && wp[1] == ':'));
    ret = abs_p ? 0 : 1;
  } else if (strcmp(fn, "GetTempPathA") == 0) {
    const char *tp = "C:\\Temp\\";
    if (a0 > strlen(tp) && a1) CopyToUser(m, (i64)a1, (void *)tp, strlen(tp) + 1);
    ret = strlen(tp);
  } else if (strcmp(fn, "GetTempPathW") == 0) {
    const char *tp = "C:\\Temp\\";
    if (a0 > strlen(tp) && a1) ret = WriteGuestWStrFromUtf8(m, a1, tp, (size_t)a0);
    else ret = strlen(tp) + 1;
  } else if (strcmp(fn, "GetModuleFileNameW") == 0) {
    ret = WriteGuestWStrFromUtf8(m, a1, g_exe_win_path, (size_t)a2);
  } else if (strcmp(fn, "GetDriveTypeW") == 0) {
    ret = 3; /* DRIVE_FIXED */
  } else if (strcmp(fn, "GetDiskFreeSpaceA") == 0 || strcmp(fn, "GetDiskFreeSpaceW") == 0) {
    if (a1) WriteGuest32(m, a1, 8);
    if (a2) WriteGuest32(m, a2, 512);
    if (a3) WriteGuest32(m, a3, 1000000);
    uint64_t tot = GuestArgStack(m, 4);
    if (tot) WriteGuest32(m, tot, 2000000);
    ret = 1;
  } else if (strcmp(fn, "FindFirstFileW") == 0 || strcmp(fn, "FindFirstFileExW") == 0) {
    uint64_t pat_addr = a0;
    uint64_t fdata_addr = (strcmp(fn, "FindFirstFileW") == 0) ? a1 : a2;
    char wpat[PATH_MAX], dir_part[PATH_MAX], glob_part[256], hdir[PATH_MAX];
    ReadGuestWStrToUtf8(m, pat_addr, -1, wpat, sizeof(wpat));
    const char *sl1 = strrchr(wpat, '\\');
    const char *sl2 = strrchr(wpat, '/');
    const char *sl = (sl1 > sl2) ? sl1 : sl2;
    if (sl) {
      size_t dl = (size_t)(sl - wpat);
      memcpy(dir_part, wpat, dl);
      dir_part[dl] = 0;
      snprintf(glob_part, sizeof(glob_part), "%s", sl + 1);
    } else {
      snprintf(dir_part, sizeof(dir_part), ".");
      snprintf(glob_part, sizeof(glob_part), "%s", wpat);
    }
    if (WinPathToHost(dir_part[0] ? dir_part : "C:\\", hdir, sizeof(hdir)) != 0) {
      g_last_error = 3;
      ret = UINT64_MAX;
    } else {
      DIR *dp = opendir(hdir);
      if (!dp) { g_last_error = 2; ret = UINT64_MAX; }
      else {
        struct dirent *de;
        bool matched = false;
        while ((de = readdir(dp)) != NULL) {
          if (MatchSimpleGlob(glob_part, de->d_name)) {
            PopulateFindDataW(m, fdata_addr, hdir, de->d_name);
            matched = true;
            break;
          }
        }
        if (!matched) {
          closedir(dp);
          g_last_error = 2; /* ERROR_FILE_NOT_FOUND */
          ret = UINT64_MAX;
        } else {
          for (int i = 0; i < MAX_WIN_HANDLES; ++i) {
            if (g_handles[i].kind == HK_NONE) {
              g_handles[i].kind = HK_DIR_FIND;
              g_handles[i].dirp = dp;
              snprintf(g_handles[i].dir_host_path, sizeof(g_handles[i].dir_host_path), "%s", hdir);
              snprintf(g_handles[i].dir_glob, sizeof(g_handles[i].dir_glob), "%s", glob_part);
              ret = 0x100 + (uint64_t)i;
              break;
            }
          }
        }
      }
    }
  } else if (strcmp(fn, "FindNextFileW") == 0) {
    if (a0 >= 0x100 && a0 < 0x100 + MAX_WIN_HANDLES && g_handles[a0 - 0x100].kind == HK_DIR_FIND) {
      struct WinHandle *wh = &g_handles[a0 - 0x100];
      struct dirent *de;
      bool matched = false;
      while ((de = readdir(wh->dirp)) != NULL) {
        if (MatchSimpleGlob(wh->dir_glob, de->d_name)) {
          PopulateFindDataW(m, a1, wh->dir_host_path, de->d_name);
          matched = true;
          break;
        }
      }
      if (!matched) { g_last_error = 18 /* ERROR_NO_MORE_FILES */; ret = 0; }
      else ret = 1;
    } else ret = 0;
  } else if (strcmp(fn, "FindClose") == 0) {
    if (a0 >= 0x100 && a0 < 0x100 + MAX_WIN_HANDLES && g_handles[a0 - 0x100].kind == HK_DIR_FIND) {
      closedir(g_handles[a0 - 0x100].dirp);
      memset(&g_handles[a0 - 0x100], 0, sizeof(g_handles[0]));
    }
    ret = 1;

  /* ---- Time & Clocks ---- */
  } else if (strcmp(fn, "GetSystemTimeAsFileTime") == 0) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    WriteGuest64(m, a0, TimespecToFiletime(ts.tv_sec, ts.tv_nsec));
  } else if (strcmp(fn, "GetSystemTime") == 0) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint16_t st8[8];
    FiletimeToSystemtime(TimespecToFiletime(ts.tv_sec, ts.tv_nsec), st8, false);
    CopyToUser(m, (i64)a0, st8, 16);
  } else if (strcmp(fn, "FileTimeToSystemTime") == 0) {
    uint64_t ft = ReadGuest64(m, a0);
    uint16_t st8[8];
    FiletimeToSystemtime(ft, st8, false);
    CopyToUser(m, (i64)a1, st8, 16);
    ret = 1;
  } else if (strcmp(fn, "SystemTimeToFileTime") == 0) {
    uint16_t st8[8] = {0};
    CopyFromUser(m, st8, (i64)a0, 16);
    struct tm tmv = {0};
    tmv.tm_year = st8[0] - 1900;
    tmv.tm_mon = st8[1] - 1;
    tmv.tm_mday = st8[3];
    tmv.tm_hour = st8[4];
    tmv.tm_min = st8[5];
    tmv.tm_sec = st8[6];
    time_t sec = timegm(&tmv);
    WriteGuest64(m, a1, TimespecToFiletime(sec, (long)st8[7] * 1000000L));
    ret = 1;
  } else if (strcmp(fn, "SystemTimeToTzSpecificLocalTime") == 0) {
    uint8_t tmp[16];
    CopyFromUser(m, tmp, (i64)a1, 16);
    CopyToUser(m, (i64)a2, tmp, 16);
    ret = 1;
  } else if (strcmp(fn, "GetTimeZoneInformation") == 0) {
    uint8_t tzi[172] = {0};
    CopyToUser(m, (i64)a0, tzi, 172);
    ret = 0;
  } else if (strcmp(fn, "QueryPerformanceCounter") == 0) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    WriteGuest64(m, a0, (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec);
    ret = 1;
  } else if (strcmp(fn, "QueryPerformanceFrequency") == 0) {
    WriteGuest64(m, a0, 1000000000ULL);
    ret = 1;
  } else if (strcmp(fn, "GetTickCount") == 0) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ret = (uint32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL);
  } else if (strcmp(fn, "_time64") == 0) {
    uint64_t t = (uint64_t)time(NULL);
    if (a0) WriteGuest64(m, a0, t);
    ret = t;
  } else if (strcmp(fn, "_gmtime64") == 0 || strcmp(fn, "_localtime64") == 0) {
    time_t t = (time_t)ReadGuest64(m, a0);
    struct tm tmv;
    if (fn[1] == 'g') gmtime_r(&t, &tmv);
    else localtime_r(&t, &tmv);
    int32_t wtm[9] = {tmv.tm_sec, tmv.tm_min, tmv.tm_hour, tmv.tm_mday,
                      tmv.tm_mon, tmv.tm_year, tmv.tm_wday, tmv.tm_yday, tmv.tm_isdst};
    CopyToUser(m, (i64)STATE_TM_BUF, wtm, sizeof(wtm));
    ret = STATE_TM_BUF;
  } else if (strcmp(fn, "_localtime64_s") == 0) {
    /* _localtime64_s(struct tm *tmDest=a0, const __time64_t *sourceTime=a1) */
    time_t t = (time_t)ReadGuest64(m, a1);
    struct tm tmv;
    localtime_r(&t, &tmv);
    int32_t wtm[9] = {tmv.tm_sec, tmv.tm_min, tmv.tm_hour, tmv.tm_mday,
                      tmv.tm_mon, tmv.tm_year, tmv.tm_wday, tmv.tm_yday, tmv.tm_isdst};
    CopyToUser(m, (i64)a0, wtm, sizeof(wtm));
    ret = 0;
  } else if (strcmp(fn, "_mkgmtime64") == 0) {
    int32_t wtm[9] = {0};
    CopyFromUser(m, wtm, (i64)a0, sizeof(wtm));
    struct tm tmv = {0};
    tmv.tm_sec = wtm[0]; tmv.tm_min = wtm[1]; tmv.tm_hour = wtm[2];
    tmv.tm_mday = wtm[3]; tmv.tm_mon = wtm[4]; tmv.tm_year = wtm[5];
    ret = (uint64_t)timegm(&tmv);
  } else if (strcmp(fn, "strftime") == 0) {
    char fmt[256], out[512];
    ReadGuestCStr(m, a2, fmt, sizeof(fmt));
    int32_t wtm[9] = {0};
    CopyFromUser(m, wtm, (i64)a3, sizeof(wtm));
    struct tm tmv = {0};
    tmv.tm_sec = wtm[0]; tmv.tm_min = wtm[1]; tmv.tm_hour = wtm[2];
    tmv.tm_mday = wtm[3]; tmv.tm_mon = wtm[4]; tmv.tm_year = wtm[5];
    tmv.tm_wday = wtm[6]; tmv.tm_yday = wtm[7]; tmv.tm_isdst = wtm[8];
    size_t n = strftime(out, sizeof(out), fmt, &tmv);
    if (n > 0 && n + 1 <= a1) { CopyToUser(m, (i64)a0, out, n + 1); ret = n; }
    else ret = 0;
  } else if (strcmp(fn, "_tzset") == 0) {
    tzset();
  } else if (strcmp(fn, "__daylight") == 0) {
    ret = STATE_DAYLIGHT_ADDR;
  } else if (strcmp(fn, "__timezone") == 0) {
    ret = STATE_TIMEZONE_ADDR;
  } else if (strcmp(fn, "__tzname") == 0) {
    ret = STATE_TZNAME_ADDR;
  } else if (strcmp(fn, "FormatMessageA") == 0 || strcmp(fn, "FormatMessageW") == 0) {
    ret = 0;

  /* ---- UCRT Stdio & Low-level POSIX I/O ---- */
  } else if (strcmp(fn, "__acrt_iob_func") == 0) {
    ret = (a0 < MAX_CRT_FILES) ? (STATE_IOB_BASE + a0 * 64) : 0;
  } else if (strcmp(fn, "fopen") == 0 || strcmp(fn, "_wfopen") == 0) {
    char wp[PATH_MAX], mode[32], hp[PATH_MAX];
    if (fn[0] == '_') {
      ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
      ReadGuestWStrToUtf8(m, a1, -1, mode, sizeof(mode));
    } else {
      ReadGuestCStr(m, a0, wp, sizeof(wp));
      ReadGuestCStr(m, a1, mode, sizeof(mode));
    }
    /* Strip Windows 'b'/'t'/'c'/'N' mode suffixes unknown to BSD fopen */
    char clean_mode[16];
    int mi = 0;
    for (int i = 0; mode[i] && mi < 14; ++i) {
      if (strchr("rwa+", mode[i])) clean_mode[mi++] = mode[i];
    }
    clean_mode[mi] = 0;
    if (!clean_mode[0]) strcpy(clean_mode, "r");
    if (WinPathToHost(wp, hp, sizeof(hp)) != 0) { errno = EACCES; ret = 0; }
    else ret = AllocGuestFile(fopen(hp, clean_mode));
  } else if (strcmp(fn, "_fdopen") == 0) {
    char mode[16], clean[8];
    ReadGuestCStr(m, a1, mode, sizeof(mode));
    int mi = 0;
    for (int i = 0; mode[i] && mi < 6; ++i) if (strchr("rwa+", mode[i])) clean[mi++] = mode[i];
    clean[mi] = 0;
    if ((int)a0 >= 0 && (int)a0 <= 2) ret = STATE_IOB_BASE + a0 * 64;
    else ret = AllocGuestFile(fdopen((int)a0, clean[0] ? clean : "r"));
  } else if (strcmp(fn, "fclose") == 0) {
    if (a0 >= STATE_IOB_BASE + 3 * 64 && a0 < STATE_IOB_BASE + MAX_CRT_FILES * 64) {
      size_t idx = (a0 - STATE_IOB_BASE) / 64;
      if (g_crt_files[idx]) { ret = (uint64_t)fclose(g_crt_files[idx]); g_crt_files[idx] = NULL; }
    }
  } else if (strcmp(fn, "fflush") == 0) {
    FILE *fp = a0 ? GuestFileToHost(a0) : NULL;
    ret = (uint64_t)fflush(fp);
  } else if (strcmp(fn, "fread") == 0) {
    FILE *fp = GuestFileToHost(a3);
    size_t total = a1 * a2;
    if (!fp || total == 0) ret = 0;
    else {
      void *buf = malloc(total);
      size_t n = fread(buf, (size_t)a1, (size_t)a2, fp);
      if (n > 0) CopyToUser(m, (i64)a0, buf, n * a1);
      free(buf);
      ret = n;
    }
  } else if (strcmp(fn, "fwrite") == 0) {
    FILE *fp = GuestFileToHost(a3);
    size_t total = a1 * a2;
    if (!fp || total == 0) ret = 0;
    else {
      void *buf = malloc(total);
      CopyFromUser(m, buf, (i64)a0, total);
      ret = fwrite(buf, (size_t)a1, (size_t)a2, fp);
      free(buf);
    }
  } else if (strcmp(fn, "fgetc") == 0 || strcmp(fn, "getc") == 0) {
    FILE *fp = GuestFileToHost(a0);
    ret = fp ? (uint64_t)(int64_t)fgetc(fp) : (uint64_t)-1;
  } else if (strcmp(fn, "fputc") == 0 || strcmp(fn, "putc") == 0) {
    FILE *fp = GuestFileToHost(a1);
    ret = fp ? (uint64_t)(int64_t)fputc((int)a0, fp) : (uint64_t)-1;
  } else if (strcmp(fn, "ungetc") == 0) {
    FILE *fp = GuestFileToHost(a1);
    ret = fp ? (uint64_t)(int64_t)ungetc((int)a0, fp) : (uint64_t)-1;
  } else if (strcmp(fn, "fgets") == 0) {
    FILE *fp = GuestFileToHost(a2);
    int cap = (int)a1;
    if (!fp || cap <= 0) ret = 0;
    else {
      char *buf = (char *)malloc((size_t)cap + 1);
      if (fgets(buf, cap, fp)) {
        CopyToUser(m, (i64)a0, buf, strlen(buf) + 1);
        ret = a0;
      } else ret = 0;
      free(buf);
    }
  } else if (strcmp(fn, "fputs") == 0) {
    FILE *fp = GuestFileToHost(a1);
    char tmp[8192];
    ReadGuestCStr(m, a0, tmp, sizeof(tmp));
    ret = fp ? (uint64_t)(int64_t)fputs(tmp, fp) : (uint64_t)-1;
  } else if (strcmp(fn, "feof") == 0) {
    FILE *fp = GuestFileToHost(a0);
    ret = fp ? (uint64_t)feof(fp) : 1;
  } else if (strcmp(fn, "ferror") == 0) {
    FILE *fp = GuestFileToHost(a0);
    ret = fp ? (uint64_t)ferror(fp) : 0;
  } else if (strcmp(fn, "clearerr") == 0) {
    FILE *fp = GuestFileToHost(a0);
    if (fp) clearerr(fp);
  } else if (strcmp(fn, "setvbuf") == 0) {
    ret = 0;
  } else if (strcmp(fn, "_fseeki64") == 0) {
    FILE *fp = GuestFileToHost(a0);
    ret = fp ? (uint64_t)(int64_t)fseeko(fp, (off_t)(int64_t)a1, (int)a2) : UINT64_MAX;
  } else if (strcmp(fn, "_ftelli64") == 0) {
    FILE *fp = GuestFileToHost(a0);
    ret = fp ? (uint64_t)(int64_t)ftello(fp) : UINT64_MAX;
  } else if (strcmp(fn, "_fileno") == 0) {
    FILE *fp = GuestFileToHost(a0);
    ret = fp ? (uint64_t)(int64_t)fileno(fp) : UINT64_MAX;
  } else if (strcmp(fn, "_get_osfhandle") == 0) {
    if (a0 == 0) ret = 0x10;
    else if (a0 == 1) ret = 0x11;
    else if (a0 == 2) ret = 0x12;
    else ret = AllocFdHandle((int)a0);
  } else if (strcmp(fn, "_isatty") == 0) {
    ret = isatty((int)a0) ? 1 : 0;
  } else if (strcmp(fn, "_setmode") == 0) {
    ret = 0x8000; /* _O_BINARY */
  } else if (strcmp(fn, "_chsize_s") == 0) {
    ret = (ftruncate((int)a0, (off_t)a1) == 0) ? 0 : (uint64_t)errno;
  } else if (strcmp(fn, "_open") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadGuestCStr(m, a0, wp, sizeof(wp));
    if (WinPathToHost(wp, hp, sizeof(hp)) != 0) ret = UINT64_MAX;
    else {
      int wf = (int)a1, hf = 0;
      if (wf & 0x0002) hf = O_RDWR;
      else if (wf & 0x0001) hf = O_WRONLY;
      else hf = O_RDONLY;
      if (wf & 0x0100) hf |= O_CREAT;
      if (wf & 0x0200) hf |= O_TRUNC;
      if (wf & 0x0400) hf |= O_EXCL;
      if (wf & 0x0008) hf |= O_APPEND;
      int fd = open(hp, hf, 0644);
      ret = (fd < 0) ? UINT64_MAX : (uint64_t)fd;
    }
  } else if (strcmp(fn, "_write") == 0) {
    void *buf = malloc(a2 ? a2 : 1);
    if (a2) CopyFromUser(m, buf, (i64)a1, a2);
    ssize_t n = write((int)a0, buf, (size_t)a2);
    free(buf);
    ret = (uint64_t)(int64_t)n;
  } else if (strcmp(fn, "_close") == 0) {
    ret = ((int)a0 > 2) ? (uint64_t)(int64_t)close((int)a0) : 0;
  } else if (strcmp(fn, "_fstat64") == 0) {
    struct stat st;
    if (fstat((int)a0, &st) == 0) { PopulateUcrtStat64(m, a1, &st); ret = 0; }
    else ret = UINT64_MAX;
  } else if (strcmp(fn, "_stat64") == 0 || strcmp(fn, "_wstat64") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    if (fn[1] == 'w') ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    else ReadGuestCStr(m, a0, wp, sizeof(wp));
    struct stat st;
    if (WinPathToHost(wp, hp, sizeof(hp)) == 0 && stat(hp, &st) == 0) {
      PopulateUcrtStat64(m, a1, &st);
      ret = 0;
    } else ret = UINT64_MAX;
  } else if (strcmp(fn, "_waccess") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadGuestWStrToUtf8(m, a0, -1, wp, sizeof(wp));
    int mode = F_OK;
    if (a1 & 4) mode |= R_OK;
    if (a1 & 2) mode |= W_OK;
    ret = (WinPathToHost(wp, hp, sizeof(hp)) == 0 && access(hp, mode) == 0) ? 0 : UINT64_MAX;
  } else if (strcmp(fn, "__stdio_common_vfprintf") == 0) {
    /* (options=a0, stream=a1, format=a2, locale=a3, arglist=arg4) */
    FILE *fp = GuestFileToHost(a1);
    uint64_t va = GuestArgStack(m, 4);
    char fmt[8192];
    ReadGuestCStr(m, a2, fmt, sizeof(fmt));
    size_t flen = 0;
    char *s = FormatMsPrintf(m, fmt, va, &flen);
    if (s && fp) {
      fwrite(s, 1, flen, fp);
      if (fp == stdout || fp == stderr) fflush(fp);
    }
    free(s);
    ret = flen;
  } else if (strcmp(fn, "__stdio_common_vfwprintf") == 0) {
    FILE *fp = GuestFileToHost(a1);
    uint64_t va = GuestArgStack(m, 4);
    char fmt[8192];
    ReadGuestWStrToUtf8(m, a2, -1, fmt, sizeof(fmt));
    size_t flen = 0;
    char *s = FormatMsPrintf(m, fmt, va, &flen);
    if (s && fp) { fwrite(s, 1, flen, fp); fflush(fp); }
    free(s);
    ret = flen;
  } else if (strcmp(fn, "__stdio_common_vsprintf") == 0) {
    /* (options=a0, buffer=a1, buffer_count=a2, format=a3, locale=arg4, arglist=arg5) */
    uint64_t va = GuestArgStack(m, 5);
    char fmt[8192];
    ReadGuestCStr(m, a3, fmt, sizeof(fmt));
    size_t flen = 0;
    char *s = FormatMsPrintf(m, fmt, va, &flen);
    if (!a1 || a2 == 0) {
      ret = flen;
    } else if (flen < a2) {
      CopyToUser(m, (i64)a1, s, flen + 1);
      ret = flen;
    } else {
      CopyToUser(m, (i64)a1, s, a2 - 1);
      uint8_t z = 0;
      CopyToUser(m, (i64)(a1 + a2 - 1), &z, 1);
      ret = (a0 & 2 /* STANDARD_SNPRINTF */) ? flen : (uint64_t)(int64_t)-2;
    }
    free(s);

  /* ---- Random & Utility ---- */
  } else if (strcmp(fn, "rand") == 0) {
    ret = (uint64_t)(rand() & 0x7FFF);
  } else if (strcmp(fn, "rand_s") == 0) {
    uint32_t rv = 0;
    (void)getentropy(&rv, sizeof(rv));
    if (a0) WriteGuest32(m, a0, rv);
    ret = 0;

  /* ---- Math (xmm0, xmm1 -> xmm0) ---- */
  } else {
    double d0 = 0.0, d1 = 0.0, dr = 0.0;
    memcpy(&d0, m->xmm[0], 8);
    memcpy(&d1, m->xmm[1], 8);
    bool is_math = true;
    if (strcmp(fn, "sin") == 0) dr = sin(d0);
    else if (strcmp(fn, "cos") == 0) dr = cos(d0);
    else if (strcmp(fn, "tan") == 0) dr = tan(d0);
    else if (strcmp(fn, "asin") == 0) dr = asin(d0);
    else if (strcmp(fn, "acos") == 0) dr = acos(d0);
    else if (strcmp(fn, "atan") == 0) dr = atan(d0);
    else if (strcmp(fn, "atan2") == 0) dr = atan2(d0, d1);
    else if (strcmp(fn, "sinh") == 0) dr = sinh(d0);
    else if (strcmp(fn, "cosh") == 0) dr = cosh(d0);
    else if (strcmp(fn, "tanh") == 0) dr = tanh(d0);
    else if (strcmp(fn, "asinh") == 0) dr = asinh(d0);
    else if (strcmp(fn, "acosh") == 0) dr = acosh(d0);
    else if (strcmp(fn, "atanh") == 0) dr = atanh(d0);
    else if (strcmp(fn, "exp") == 0) dr = exp(d0);
    else if (strcmp(fn, "exp2") == 0) dr = exp2(d0);
    else if (strcmp(fn, "expm1") == 0) dr = expm1(d0);
    else if (strcmp(fn, "log") == 0) dr = log(d0);
    else if (strcmp(fn, "log10") == 0) dr = log10(d0);
    else if (strcmp(fn, "log1p") == 0) dr = log1p(d0);
    else if (strcmp(fn, "log2") == 0) dr = log2(d0);
    else if (strcmp(fn, "logb") == 0) dr = logb(d0);
    else if (strcmp(fn, "pow") == 0) dr = pow(d0, d1);
    else if (strcmp(fn, "sqrt") == 0) dr = sqrt(d0);
    else if (strcmp(fn, "cbrt") == 0) dr = cbrt(d0);
    else if (strcmp(fn, "hypot") == 0) dr = hypot(d0, d1);
    else if (strcmp(fn, "erf") == 0) dr = erf(d0);
    else if (strcmp(fn, "erfc") == 0) dr = erfc(d0);
    else if (strcmp(fn, "tgamma") == 0) dr = tgamma(d0);
    else if (strcmp(fn, "floor") == 0) dr = floor(d0);
    else if (strcmp(fn, "nearbyint") == 0) dr = nearbyint(d0);
    else if (strcmp(fn, "round") == 0) dr = round(d0);
    else if (strcmp(fn, "fmod") == 0) dr = fmod(d0, d1);
    else if (strcmp(fn, "remainder") == 0) dr = remainder(d0, d1);
    else if (strcmp(fn, "fdim") == 0) dr = fdim(d0, d1);
    else if (strcmp(fn, "fmax") == 0) dr = fmax(d0, d1);
    else if (strcmp(fn, "fmin") == 0) dr = fmin(d0, d1);
    else if (strcmp(fn, "nextafter") == 0) dr = nextafter(d0, d1);
    else if (strcmp(fn, "_j0") == 0) dr = j0(d0);
    else if (strcmp(fn, "_j1") == 0) dr = j1(d0);
    else if (strcmp(fn, "_y0") == 0) dr = y0(d0);
    else if (strcmp(fn, "_y1") == 0) dr = y1(d0);
    else if (strcmp(fn, "_jn") == 0) {
      memcpy(&d1, m->xmm[1], 8);
      dr = jn((int)a0, d1);
    } else if (strcmp(fn, "_yn") == 0) {
      memcpy(&d1, m->xmm[1], 8);
      dr = yn((int)a0, d1);
    } else if (strcmp(fn, "fma") == 0) {
      double d2 = 0.0;
      memcpy(&d2, m->xmm[2], 8);
      dr = fma(d0, d1, d2);
    } else if (strcmp(fn, "frexp") == 0) {
      int exp_out = 0;
      dr = frexp(d0, &exp_out);
      if (a1) WriteGuest32(m, a1, (uint32_t)exp_out);
    } else if (strcmp(fn, "modf") == 0) {
      double ipart = 0.0;
      dr = modf(d0, &ipart);
      if (a1) {
        uint64_t ibits = 0;
        memcpy(&ibits, &ipart, 8);
        WriteGuest64(m, a1, ibits);
      }
    } else {
      is_math = false;
    }

    if (is_math) {
      memset(m->xmm[0], 0, 16);
      memcpy(m->xmm[0], &dr, 8);
      return;
    }

    /* ---- WS2_32.dll Winsock2 TCP/IP ---- */
    if (strcmp(fn, "WSAStartup") == 0) {
      if (a1) {
        uint8_t wsadata[408] = {0};
        wsadata[0] = 2; wsadata[1] = 2; wsadata[2] = 2; wsadata[3] = 2;
        strcpy((char *)(wsadata + 4), "Orbi Winsock 2.2");
        CopyToUser(m, (i64)a1, wsadata, sizeof(wsadata));
      }
      ret = 0;
    } else if (strcmp(fn, "WSACleanup") == 0 || strcmp(fn, "setsockopt") == 0) {
      ret = 0;
    } else if (strcmp(fn, "WSAGetLastError") == 0) {
      ret = g_last_error;
    } else if (strcmp(fn, "htons") == 0 || strcmp(fn, "ntohs") == 0) {
      ret = htons((uint16_t)a0);
    } else if (strcmp(fn, "htonl") == 0 || strcmp(fn, "ntohl") == 0) {
      ret = htonl((uint32_t)a0);
    } else if (strcmp(fn, "inet_addr") == 0) {
      char ip[64]; ReadGuestCStr(m, a0, ip, sizeof(ip));
      ret = (uint64_t)inet_addr(ip);
    } else if (strcmp(fn, "socket") == 0) {
      int s = socket(((int)a0 == 23) ? AF_INET6 : AF_INET, (int)a1, (int)a2);
      if (s < 0) ret = UINT64_MAX;
      else { int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, 4); ret = (uint64_t)s; }
    } else if (strcmp(fn, "bind") == 0 || strcmp(fn, "connect") == 0) {
      uint8_t wsa[28] = {0};
      CopyFromUser(m, wsa, (i64)a1, a2 < 28 ? (size_t)a2 : 28);
      struct sockaddr_in sin = {0};
      sin.sin_len = sizeof(sin);
      sin.sin_family = AF_INET;
      memcpy(&sin.sin_port, wsa + 2, 2);
      memcpy(&sin.sin_addr, wsa + 4, 4);
      int r = (strcmp(fn, "bind") == 0)
                  ? bind((int)a0, (struct sockaddr *)&sin, sizeof(sin))
                  : connect((int)a0, (struct sockaddr *)&sin, sizeof(sin));
      ret = r < 0 ? UINT64_MAX : 0;
    } else if (strcmp(fn, "listen") == 0) {
      ret = listen((int)a0, (int)a1) < 0 ? UINT64_MAX : 0;
    } else if (strcmp(fn, "accept") == 0) {
      struct sockaddr_in sin = {0}; socklen_t sl = sizeof(sin);
      int c = accept((int)a0, (struct sockaddr *)&sin, &sl);
      ret = c < 0 ? UINT64_MAX : (uint64_t)c;
    } else if (strcmp(fn, "send") == 0) {
      void *tmp = malloc(a2 ? (size_t)a2 : 1);
      CopyFromUser(m, tmp, (i64)a1, (size_t)a2);
      ssize_t n = send((int)a0, tmp, (size_t)a2, 0);
      free(tmp);
      ret = n < 0 ? UINT64_MAX : (uint64_t)n;
    } else if (strcmp(fn, "recv") == 0) {
      void *tmp = malloc(a2 ? (size_t)a2 : 1);
      ssize_t n = recv((int)a0, tmp, (size_t)a2, 0);
      if (n > 0) CopyToUser(m, (i64)a1, tmp, (size_t)n);
      free(tmp);
      ret = n < 0 ? UINT64_MAX : (uint64_t)n;
    } else if (strcmp(fn, "closesocket") == 0) {
      ret = close((int)a0) < 0 ? UINT64_MAX : 0;
    } else {
      /* Graceful default for rare diagnostic/UI stubs */
      ret = 0;
    }
  }

  Put64(m->ax, ret);
}

/* ==================== PE32+ Loader & Bootstrapper ==================== */
static void Usage(const char *prog) {
  fprintf(stderr, "Usage: %s [-C <drive_c_rootfs>] <program.exe> [args...]\n", prog);
  exit(1);
}

int main(int argc, char **argv) {
  const char *root_arg = NULL;
  int argi = 1;
  while (argi < argc && argv[argi][0] == '-') {
    if (strcmp(argv[argi], "-C") == 0 && argi + 1 < argc) {
      root_arg = argv[argi + 1];
      argi += 2;
    } else {
      break;
    }
  }
  if (argi >= argc) Usage(argv[0]);

  if (!root_arg) root_arg = ".";
  if (!realpath(root_arg, g_drive_c)) {
    perror("realpath(drive_c)");
    return 1;
  }

  /* Ensure C:\Temp exists inside container drive_c */
  char tmp_dir[PATH_MAX];
  snprintf(tmp_dir, sizeof(tmp_dir), "%s/Temp", g_drive_c);
  mkdir(tmp_dir, 0755);

  const char *exe_arg = argv[argi];
  char exe_host_path[PATH_MAX];
  if (access(exe_arg, R_OK) == 0) {
    realpath(exe_arg, exe_host_path);
  } else if (WinPathToHost(exe_arg, exe_host_path, sizeof(exe_host_path)) != 0 ||
             access(exe_host_path, R_OK) != 0) {
    fprintf(stderr, "[orbi-win64] executable not found: %s\n", exe_arg);
    return 1;
  }

  const char *base_exe = strrchr(exe_host_path, '/');
  snprintf(g_exe_win_path, sizeof(g_exe_win_path), "C:\\bin\\%s", base_exe ? base_exe + 1 : exe_arg);

  int fd = open(exe_host_path, O_RDONLY);
  if (fd < 0) { perror("open exe"); return 1; }
  struct stat st;
  fstat(fd, &st);
  size_t file_sz = (size_t)st.st_size;
  uint8_t *file_buf = (uint8_t *)mmap(NULL, file_sz, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (file_buf == MAP_FAILED) { perror("mmap exe"); return 1; }

  if (file_sz < 0x100 || memcmp(file_buf, "MZ", 2) != 0) {
    fprintf(stderr, "[orbi-win64] not a valid MZ/PE executable\n");
    return 1;
  }
  uint32_t pe_off = Read32(file_buf + 0x3c);
  if (pe_off + 264 > file_sz || memcmp(file_buf + pe_off, "PE\0\0", 4) != 0) {
    fprintf(stderr, "[orbi-win64] invalid PE signature\n");
    return 1;
  }
  uint16_t machine = Read16(file_buf + pe_off + 4);
  uint16_t num_secs = Read16(file_buf + pe_off + 6);
  uint16_t opt_sz = Read16(file_buf + pe_off + 20);
  uint8_t *opt = file_buf + pe_off + 24;
  uint16_t opt_magic = Read16(opt);
  if (machine != 0x8664 || opt_magic != 0x20b) {
    fprintf(stderr, "[orbi-win64] expected x86_64 PE32+ executable (got machine=0x%x magic=0x%x)\n",
            machine, opt_magic);
    return 1;
  }

  uint32_t entry_rva = Read32(opt + 16);
  g_image_base = Read64(opt + 24);
  uint32_t size_of_image = Read32(opt + 56);
  uint32_t size_of_headers = Read32(opt + 60);
  uint32_t import_rva = Read32(opt + 112 + 1 * 8);
  uint32_t tls_rva = Read32(opt + 112 + 9 * 8);

  /* Initialize Blink arm64 MAP_JIT x86_64 Engine in 4KB PML4 Mode */
  FLAG_nolinear = true;
  InitMap();
  InitBus();
  g_win64_syscall_hook = Win64DispatchThunk;

  struct System *sys = NewSystem(XED_MACHINE_MODE_LONG);
  struct Machine *m = NewMachine(sys, 0);
  g_machine = m;
  ResetCpu(m);
  m->flags = SetFlag(m->flags, FLAGS_IF, 1);
  sys->cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_PG;
  sys->cr3 = AllocatePageTable(sys);
  m->cs.sel = USER_CS_LINUX;
  m->ss.sel = USER_DS_LINUX;

  /* 1. Map PE32+ Image & Sections */
  uint64_t img_aligned = (size_of_image + 4095ULL) & ~4095ULL;
  unassert(ReserveVirtual(sys, (i64)g_image_base, (i64)img_aligned,
                          PAGE_U | PAGE_RW, -1, 0, false, false) != -1);
  CopyToUser(m, (i64)g_image_base, file_buf,
             size_of_headers < file_sz ? size_of_headers : file_sz);

  uint8_t *sec_tbl = opt + opt_sz;
  for (int i = 0; i < num_secs; ++i) {
    uint8_t *sh = sec_tbl + i * 40;
    uint32_t vsz = Read32(sh + 8);
    uint32_t rva = Read32(sh + 12);
    uint32_t rawsz = Read32(sh + 16);
    uint32_t rawptr = Read32(sh + 20);
    uint32_t copy_sz = (vsz && vsz < rawsz) ? vsz : rawsz;
    if (copy_sz > 0 && rawptr + copy_sz <= file_sz) {
      CopyToUser(m, (i64)(g_image_base + rva), file_buf + rawptr, copy_sz);
    }
  }
  munmap(file_buf, file_sz);

  /* 2. Map Native x86_64 Guest CRT Helpers + IAT Thunk Stubs */
  uint64_t helper_sz = (sizeof(kGuestHelperCode) + 4095ULL) & ~4095ULL;
  unassert(ReserveVirtual(sys, (i64)GUEST_HELPER_BASE, (i64)helper_sz,
                          PAGE_U | PAGE_RW, -1, 0, false, false) != -1);
  CopyToUser(m, (i64)GUEST_HELPER_BASE, (void *)kGuestHelperCode, sizeof(kGuestHelperCode));

  unassert(ReserveVirtual(sys, (i64)GUEST_STUB_BASE, 0x20000,
                          PAGE_U | PAGE_RW, -1, 0, false, false) != -1);

  /* Always reserve thunk 0 = ExitProcess for bootstrapper exit */
  (void)GetOrCreateThunkId("ExitProcess");

  /* 3. Resolve PE Import Directory -> Guest Helpers or Hypercall Stubs */
  if (import_rva) {
    uint64_t imp_cur = g_image_base + import_rva;
    while (1) {
      uint32_t ilt_rva = ReadGuest32(m, imp_cur + 0);
      uint32_t name_rva = ReadGuest32(m, imp_cur + 12);
      uint32_t iat_rva = ReadGuest32(m, imp_cur + 16);
      if (!ilt_rva && !name_rva && !iat_rva) break;

      uint64_t lookup = g_image_base + (ilt_rva ? ilt_rva : iat_rva);
      uint64_t iat = g_image_base + iat_rva;
      for (uint64_t k = 0;; ++k) {
        uint64_t entry = ReadGuest64(m, lookup + k * 8);
        if (entry == 0) break;
        char fn_name[80];
        if (entry & (1ULL << 63)) {
          snprintf(fn_name, sizeof(fn_name), "ord_%llu", (unsigned long long)(entry & 0xFFFF));
        } else {
          ReadGuestCStr(m, g_image_base + (entry & 0x7FFFFFFFULL) + 2, fn_name, sizeof(fn_name));
        }

        uint64_t target_addr = 0;
        if (!TryLookupGuestHelper(fn_name, &target_addr)) {
          int tid = GetOrCreateThunkId(fn_name);
          target_addr = GUEST_STUB_BASE + (uint64_t)tid * 16;
        }
        WriteGuest64(m, iat + k * 8, target_addr);
      }
      imp_cur += 20;
    }
  }

  /* Emit all hypercall stubs: mov eax, 0x57490000|id; syscall; ret */
  for (int i = 0; i < g_num_thunks; ++i) {
    uint8_t stub[8];
    uint32_t tag = 0x57490000u | (uint32_t)i;
    stub[0] = 0xB8;
    Write32(stub + 1, tag);
    stub[5] = 0x0F;
    stub[6] = 0x05;
    stub[7] = 0xC3;
    CopyToUser(m, (i64)(GUEST_STUB_BASE + (uint64_t)i * 16), stub, sizeof(stub));
  }

  /* 4. Setup TEB (%gs), PEB, Module TLS, Stack, and UCRT State */
  unassert(ReserveVirtual(sys, (i64)GUEST_TEB_ADDR, 0x20000,
                          PAGE_U | PAGE_RW | PAGE_XD, -1, 0, false, false) != -1);
  unassert(ReserveVirtual(sys, (i64)GUEST_STACK_BOTTOM, (i64)GUEST_STACK_SIZE,
                          PAGE_U | PAGE_RW | PAGE_XD, -1, 0, false, false) != -1);
  unassert(ReserveVirtual(sys, (i64)GUEST_STATE_BASE, 0x40000,
                          PAGE_U | PAGE_RW | PAGE_XD, -1, 0, false, false) != -1);

  WriteGuest64(m, GUEST_TEB_ADDR + 0x08, GUEST_STACK_TOP);
  WriteGuest64(m, GUEST_TEB_ADDR + 0x10, GUEST_STACK_BOTTOM);
  WriteGuest64(m, GUEST_TEB_ADDR + 0x30, GUEST_TEB_ADDR); /* Self */
  WriteGuest64(m, GUEST_TEB_ADDR + 0x40, (uint64_t)getpid());
  WriteGuest64(m, GUEST_TEB_ADDR + 0x48, 1);
  WriteGuest64(m, GUEST_TEB_ADDR + 0x58, GUEST_TLS_ARR_ADDR);
  WriteGuest64(m, GUEST_TEB_ADDR + 0x60, GUEST_PEB_ADDR);
  WriteGuest64(m, GUEST_PEB_ADDR + 0x10, g_image_base);
  WriteGuest64(m, GUEST_TLS_ARR_ADDR + 0, GUEST_TLS_DATA_ADDR);
  m->gs.base = GUEST_TEB_ADDR;

  /* Populate TLS template & collect TLS callbacks if present */
  uint64_t tls_callbacks[16];
  int num_tls_cb = 0;
  if (tls_rva) {
    uint64_t tdir = g_image_base + tls_rva;
    uint64_t raw_start = ReadGuest64(m, tdir + 0);
    uint64_t raw_end = ReadGuest64(m, tdir + 8);
    uint64_t idx_va = ReadGuest64(m, tdir + 16);
    uint64_t cb_va = ReadGuest64(m, tdir + 24);
    if (idx_va) WriteGuest32(m, idx_va, 0);
    if (raw_end > raw_start && raw_end - raw_start <= 0x8000) {
      size_t tsz = (size_t)(raw_end - raw_start);
      void *tbuf = malloc(tsz);
      CopyFromUser(m, tbuf, (i64)raw_start, tsz);
      CopyToUser(m, (i64)GUEST_TLS_DATA_ADDR, tbuf, tsz);
      free(tbuf);
    }
    if (cb_va) {
      while (num_tls_cb < 16) {
        uint64_t fn_va = ReadGuest64(m, cb_va + (uint64_t)num_tls_cb * 8);
        if (!fn_va) break;
        tls_callbacks[num_tls_cb++] = fn_va;
      }
    }
  }

  /* Populate UCRT stdio slots & localeconv */
  g_crt_files[0] = stdin;
  g_crt_files[1] = stdout;
  g_crt_files[2] = stderr;

  /* Minimal struct lconv with "." decimal_point */
  uint64_t dot_str = STATE_LOCALECONV + 0x80;
  uint64_t empty_str = STATE_LOCALECONV + 0x84;
  CopyToUser(m, (i64)dot_str, ".", 2);
  CopyToUser(m, (i64)empty_str, "", 1);
  WriteGuest64(m, STATE_LOCALECONV + 0x00, dot_str);
  for (int k = 1; k < 10; ++k) WriteGuest64(m, STATE_LOCALECONV + k * 8, empty_str);

  /* Build guest argc / argv / wargv / CommandLineA / CommandLineW */
  int g_argc = argc - argi;
  WriteGuest32(m, STATE_ARGC_ADDR, (uint32_t)g_argc);
  uint64_t cur_area = STATE_ARGV_AREA;
  uint64_t argv_arr = cur_area;
  cur_area += (uint64_t)(g_argc + 1) * 8;
  uint64_t wargv_arr = cur_area;
  cur_area += (uint64_t)(g_argc + 1) * 8;
  uint64_t env_arr = cur_area;
  cur_area += 16;
  uint64_t wenv_arr = cur_area;
  cur_area += 16;

  WriteGuest64(m, STATE_ARGV_PTR_ADDR, argv_arr);
  WriteGuest64(m, STATE_WARGV_PTR_ADDR, wargv_arr);
  WriteGuest64(m, STATE_ENV_PTR_ADDR, env_arr);
  WriteGuest64(m, STATE_WENV_PTR_ADDR, wenv_arr);
  WriteGuest64(m, env_arr, 0);
  WriteGuest64(m, wenv_arr, 0);

  char cmdline[16384] = {0};
  size_t cpos = 0;
  for (int i = 0; i < g_argc; ++i) {
    const char *a = (i == 0) ? g_exe_win_path : argv[argi + i];
    size_t alen = strlen(a) + 1;
    CopyToUser(m, (i64)cur_area, (void *)a, alen);
    WriteGuest64(m, argv_arr + (uint64_t)i * 8, cur_area);
    cur_area = (cur_area + alen + 7ULL) & ~7ULL;

    WriteGuestWStrFromUtf8(m, cur_area, a, 2048);
    WriteGuest64(m, wargv_arr + (uint64_t)i * 8, cur_area);
    cur_area = (cur_area + alen * 4 + 15ULL) & ~7ULL;

    if (i > 0 && cpos + 1 < sizeof(cmdline)) cmdline[cpos++] = ' ';
    bool need_q = (strchr(a, ' ') != NULL || strchr(a, '\t') != NULL || a[0] == 0);
    if (need_q && cpos + 1 < sizeof(cmdline)) cmdline[cpos++] = '"';
    for (const char *c = a; *c && cpos + 2 < sizeof(cmdline); ++c) {
      cmdline[cpos++] = *c;
    }
    if (need_q && cpos + 1 < sizeof(cmdline)) cmdline[cpos++] = '"';
  }
  cmdline[cpos] = 0;
  WriteGuest64(m, argv_arr + (uint64_t)g_argc * 8, 0);
  WriteGuest64(m, wargv_arr + (uint64_t)g_argc * 8, 0);

  CopyToUser(m, (i64)STATE_CMDLINE_A, cmdline, cpos + 1);
  WriteGuestWStrFromUtf8(m, STATE_CMDLINE_W, cmdline, 8192);
  WriteGuestWStrFromUtf8(m, STATE_ENVBLOCK_W, "OS=Windows_NT", 64);

  /* 5. Emit PE Bootstrapper (invokes TLS callbacks then EntryPoint then ExitProcess) */
  uint64_t boot_addr = GUEST_STUB_BASE + 0x10000;
  uint8_t boot[512];
  int bi = 0;
  /* sub rsp, 0x28 (aligns rsp%16==0 since initial rsp%16==8, plus 32B shadow space) */
  boot[bi++] = 0x48; boot[bi++] = 0x83; boot[bi++] = 0xEC; boot[bi++] = 0x28;

  for (int i = 0; i < num_tls_cb; ++i) {
    /* mov rcx, g_image_base */
    boot[bi++] = 0x48; boot[bi++] = 0xB9; Write64(boot + bi, g_image_base); bi += 8;
    /* mov edx, 1 (DLL_PROCESS_ATTACH) */
    boot[bi++] = 0xBA; Write32(boot + bi, 1); bi += 4;
    /* xor r8d, r8d */
    boot[bi++] = 0x45; boot[bi++] = 0x31; boot[bi++] = 0xC0;
    /* mov rax, tls_callbacks[i]; call rax */
    boot[bi++] = 0x48; boot[bi++] = 0xB8; Write64(boot + bi, tls_callbacks[i]); bi += 8;
    boot[bi++] = 0xFF; boot[bi++] = 0xD0;
  }

  /* mov rax, ImageBase + EntryRVA; call rax */
  boot[bi++] = 0x48; boot[bi++] = 0xB8; Write64(boot + bi, g_image_base + entry_rva); bi += 8;
  boot[bi++] = 0xFF; boot[bi++] = 0xD0;
  /* mov rcx, rax; mov eax, 0x57490000 (ExitProcess); syscall */
  boot[bi++] = 0x48; boot[bi++] = 0x89; boot[bi++] = 0xC1;
  boot[bi++] = 0xB8; Write32(boot + bi, 0x57490000u); bi += 4;
  boot[bi++] = 0x0F; boot[bi++] = 0x05;

  CopyToUser(m, (i64)boot_addr, boot, (uint64_t)bi);

  m->ip = boot_addr;
  Put64(m->sp, GUEST_STACK_TOP - 0x88); /* 16-byte aligned minus 8 (0x88 % 16 == 8) */

  /* 6. Enter Irreversible XNU Kernel Sandbox.kext Jail around C:\ Rootfs! */
  OrbiEnterSandboxIfConfigured(g_drive_c);

  Blink(m);
  return 0;
}
