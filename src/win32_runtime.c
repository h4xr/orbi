/*
 * Orbi 32-Bit Windows i386 PE32 Runtime (orbi-win32)
 * Executes unmodified 32-bit Windows x86 (IMAGE_FILE_MACHINE_I386 = 0x014c, PE32)
 * executables on Apple Silicon macOS using Blink XED_MACHINE_MODE_LEGACY + 4KB MMU:
 *  - Maps <4 GB PE32 ImageBase (0x00400000) blocked by macOS 64-bit __PAGEZERO
 *  - Configures 32-bit %fs TEB (0x7ffdf000) via GDT descriptor + PEB
 *  - Handles both Win32/Winsock2 __stdcall (callee stack cleanup) and MSVCRT __cdecl
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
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
#include <time.h>
#include <unistd.h>

#include "blink/assert.h"
#include "blink/bus.h"
#include "blink/endian.h"
#include "blink/flag.h"
#include "blink/flags.h"
#include "blink/jit.h"
#include "blink/orbi_sandbox.h"
#include "blink/machine.h"
#include "blink/map.h"
#include "blink/pml4t.h"
#include "blink/util.h"
#include "blink/x86.h"

extern void (*g_int80_hook)(struct Machine *m, int trapno);

void TerminateSignal(struct Machine *m, int sig, int code) {
  (void)m; (void)code;
  int syssig = (sig > 0 && sig < 32) ? sig : SIGABRT;
  signal(syssig, SIG_DFL);
  raise(syssig);
  _exit(128 + syssig);
}

#define W32_STUB_BASE   0x70000000U
#define W32_STATE_BASE  0x70100000U
#define W32_HEAP_BASE   0x20000000U
#define W32_TEB_VA      0x7ffdf000U
#define W32_PEB_VA      0x7ffde000U
#define W32_GDT_VA      0x7ffdd000U
#define W32_STACK_BOT   0x7f000000U
#define W32_STACK_SIZE  0x00400000U
#define W32_STACK_TOP   (W32_STACK_BOT + W32_STACK_SIZE)

static char g_drive_c[PATH_MAX];
static uint32_t g_heap_cur = W32_HEAP_BASE;
static uint32_t g_last_err = 0;

struct W32Thunk {
  char name[80];
  uint16_t stdcall_pop;
};
static struct W32Thunk g_thunks[512];
static int g_num_thunks = 0;

static uint16_t StdcallPopBytes(const char *fn) {
  static const struct { const char *n; uint16_t b; } kTbl[] = {
      {"ExitProcess", 4}, {"GetStdHandle", 4}, {"CloseHandle", 4},
      {"WriteFile", 20}, {"ReadFile", 20}, {"CreateFileA", 28},
      {"GetProcessHeap", 0}, {"HeapAlloc", 12}, {"HeapFree", 12},
      {"VirtualAlloc", 16}, {"VirtualFree", 12},
      {"GetCurrentProcessId", 0}, {"GetCurrentThreadId", 0},
      {"GetCurrentProcess", 0}, {"IsProcessorFeaturePresent", 4},
      {"GetLastError", 0}, {"SetLastError", 4}, {"Sleep", 4},
      {"GetCommandLineA", 0}, {"GetCommandLineW", 0},
      {"GetEnvironmentStrings", 0}, {"GetEnvironmentStringsW", 0},
      {"FreeEnvironmentStringsA", 4}, {"FreeEnvironmentStringsW", 4},
      {"GetModuleHandleA", 4}, {"GetModuleHandleW", 4}, {"GetProcAddress", 8},
      {"GetStartupInfoA", 4}, {"GetStartupInfoW", 4}, {"GetSystemInfo", 4},
      {"GetSystemTimeAsFileTime", 4}, {"QueryPerformanceCounter", 4},
      {"QueryPerformanceFrequency", 4}, {"GetTickCount", 0},
      {"SetUnhandledExceptionFilter", 4}, {"UnhandledExceptionFilter", 4},
      {"TlsAlloc", 0}, {"TlsGetValue", 4}, {"TlsSetValue", 8}, {"TlsFree", 4},
      {"InitializeCriticalSection", 4}, {"InitializeCriticalSectionAndSpinCount", 8},
      {"EnterCriticalSection", 4}, {"LeaveCriticalSection", 4}, {"DeleteCriticalSection", 4},
      {"WSAStartup", 8}, {"WSACleanup", 0}, {"WSAGetLastError", 0},
      {"socket", 12}, {"bind", 12}, {"connect", 12}, {"listen", 8},
      {"accept", 12}, {"send", 16}, {"recv", 16}, {"closesocket", 4},
      {"htons", 4}, {"htonl", 4}, {"ntohs", 4}, {"ntohl", 4}, {"inet_addr", 4},
      {NULL, 0}
  };
  for (int i = 0; kTbl[i].n; ++i)
    if (strcmp(kTbl[i].n, fn) == 0) return kTbl[i].b;
  return 0; /* MSVCRT / UCRT functions are __cdecl */
}

static int GetW32Thunk(const char *fn) {
  /* Strip optional @NN stdcall decoration */
  char clean[80];
  snprintf(clean, sizeof(clean), "%s", fn);
  uint16_t explicit_pop = 0;
  char *at = strchr(clean, '@');
  if (at && isdigit((unsigned char)at[1])) {
    explicit_pop = (uint16_t)atoi(at + 1);
    *at = '\0';
  }
  for (int i = 0; i < g_num_thunks; ++i)
    if (strcmp(g_thunks[i].name, clean) == 0) return i;
  int id = g_num_thunks++;
  snprintf(g_thunks[id].name, sizeof(g_thunks[id].name), "%s", clean);
  g_thunks[id].stdcall_pop = explicit_pop ? explicit_pop : StdcallPopBytes(clean);
  return id;
}

static uint32_t Read32Guest(struct Machine *m, uint32_t va) {
  uint8_t b[4] = {0};
  CopyFromUser(m, b, (i64)va, 4);
  return Read32(b);
}

static void Write32Guest(struct Machine *m, uint32_t va, uint32_t v) {
  uint8_t b[4];
  Write32(b, v);
  CopyToUser(m, (i64)va, b, 4);
}

static void ReadCStr32(struct Machine *m, uint32_t va, char *out, size_t cap) {
  for (size_t i = 0; i + 1 < cap; ++i) {
    char c = 0;
    if (CopyFromUser(m, &c, (i64)(va + i), 1) == -1) { out[i] = 0; return; }
    out[i] = c;
    if (!c) return;
  }
  out[cap - 1] = 0;
}

static int Win32PathResolve(const char *wp, char *hp, size_t cap) {
  const char *p = wp;
  if (isalpha((unsigned char)p[0]) && p[1] == ':') p += 2;
  while (*p == '\\' || *p == '/') ++p;
  char rel[PATH_MAX];
  size_t j = 0;
  for (; *p && j + 1 < sizeof(rel); ++p) rel[j++] = (*p == '\\') ? '/' : *p;
  rel[j] = 0;
  if (strstr(rel, "..")) return -1;
  snprintf(hp, cap, "%s/%s", g_drive_c, rel);
  return 0;
}

static uint64_t MakeDesc32(uint32_t base, uint32_t limit, bool code) {
  uint64_t d = (limit & 0xffffU) | ((uint64_t)(base & 0xffffffU) << 16);
  d |= (uint64_t)(code ? 0xfaU : 0xf2U) << 40;
  d |= (uint64_t)((limit >> 16) & 0xfU) << 48;
  d |= (uint64_t)0xcU << 52;
  d |= (uint64_t)((base >> 24) & 0xffU) << 56;
  return d;
}

static void DispatchWin32Trap(struct Machine *m, int trapno) {
  if (trapno != 0x2e) return;
  uint32_t id = Get32(m->ax) & 0xffffU;
  if (id >= (uint32_t)g_num_thunks) { Put64(m->ax, 0); return; }
  const char *fn = g_thunks[id].name;
  uint32_t esp = Get32(m->sp);
  /* On entry to stub via `call [IAT]`, [esp] = return_eip, [esp+4] = arg0, [esp+8] = arg1... */
  uint32_t a0 = Read32Guest(m, esp + 4);
  uint32_t a1 = Read32Guest(m, esp + 8);
  uint32_t a2 = Read32Guest(m, esp + 12);
  uint32_t a3 = Read32Guest(m, esp + 16);
  uint32_t a4 = Read32Guest(m, esp + 20);
  uint32_t ret = 0;

  if (strcmp(fn, "ExitProcess") == 0 || strcmp(fn, "exit") == 0 || strcmp(fn, "_exit") == 0) {
    _Exit((int)a0);
  } else if (strcmp(fn, "GetStdHandle") == 0) {
    if (a0 == (uint32_t)-10) ret = 0x10;
    else if (a0 == (uint32_t)-11) ret = 0x11;
    else if (a0 == (uint32_t)-12) ret = 0x12;
    else ret = 0xffffffffU;
  } else if (strcmp(fn, "WriteFile") == 0) {
    int fd = (a0 == 0x11) ? 1 : (a0 == 0x12 ? 2 : (int)(a0 - 0x100));
    void *tmp = malloc(a2 ? a2 : 1);
    CopyFromUser(m, tmp, (i64)a1, a2);
    ssize_t n = write(fd, tmp, a2);
    free(tmp);
    if (n >= 0) { if (a3) Write32Guest(m, a3, (uint32_t)n); ret = 1; }
  } else if (strcmp(fn, "ReadFile") == 0) {
    int fd = (a0 == 0x10) ? 0 : (int)(a0 - 0x100);
    void *tmp = malloc(a2 ? a2 : 1);
    ssize_t n = read(fd, tmp, a2);
    if (n > 0) CopyToUser(m, (i64)a1, tmp, (size_t)n);
    free(tmp);
    if (n >= 0) { if (a3) Write32Guest(m, a3, (uint32_t)n); ret = 1; }
  } else if (strcmp(fn, "CreateFileA") == 0) {
    char wp[PATH_MAX], hp[PATH_MAX];
    ReadCStr32(m, a0, wp, sizeof(wp));
    if (Win32PathResolve(wp, hp, sizeof(hp)) < 0) ret = 0xffffffffU;
    else {
      int fl = (a1 & 0x40000000U) ? ((a1 & 0x80000000U) ? O_RDWR : O_WRONLY) : O_RDONLY;
      if (a4 == 2) fl |= O_CREAT | O_TRUNC;
      else if (a4 == 4) fl |= O_CREAT;
      int fd = open(hp, fl, 0644);
      ret = fd < 0 ? 0xffffffffU : (uint32_t)(0x100 + fd);
    }
  } else if (strcmp(fn, "CloseHandle") == 0) {
    if (a0 >= 0x100 && a0 < 0x1000) close((int)(a0 - 0x100));
    ret = 1;
  } else if (strcmp(fn, "GetProcessHeap") == 0) {
    ret = 0x12340000U;
  } else if (strcmp(fn, "HeapAlloc") == 0 || strcmp(fn, "malloc") == 0 || strcmp(fn, "calloc") == 0) {
    uint32_t sz = (strcmp(fn, "HeapAlloc") == 0) ? a2 : (strcmp(fn, "calloc") == 0 ? a0 * a1 : a0);
    if (!sz) sz = 16;
    sz = (sz + 15U) & ~15U;
    uint32_t va = g_heap_cur;
    uint32_t end_pg = (va + sz + 4095U) & ~4095U;
    uint32_t cur_pg = (va + 4095U) & ~4095U;
    if ((va & 4095U) == 0) cur_pg = va;
    if (end_pg > cur_pg) {
      ReserveVirtual(m->system, (i64)cur_pg, (i64)(end_pg - cur_pg), PAGE_U | PAGE_RW, -1, 0, false, false);
    }
    g_heap_cur += sz + 16U;
    ret = va;
  } else if (strcmp(fn, "HeapFree") == 0 || strcmp(fn, "free") == 0) {
    ret = 1;
  } else if (strcmp(fn, "VirtualAlloc") == 0) {
    uint32_t sz = (a1 + 4095U) & ~4095U;
    uint32_t va = (g_heap_cur + 4095U) & ~4095U;
    ReserveVirtual(m->system, (i64)va, (i64)sz, PAGE_U | PAGE_RW, -1, 0, false, false);
    g_heap_cur = va + sz + 0x1000U;
    ret = va;
  } else if (strcmp(fn, "GetCurrentProcessId") == 0) {
    ret = (uint32_t)getpid();
  } else if (strcmp(fn, "GetCurrentThreadId") == 0) {
    ret = 1;
  } else if (strcmp(fn, "GetLastError") == 0) {
    ret = g_last_err;
  } else if (strcmp(fn, "SetLastError") == 0) {
    g_last_err = a0;
  } else if (strcmp(fn, "GetSystemInfo") == 0) {
    uint8_t si[36] = {0};
    Write16(si + 0, 0); /* PROCESSOR_ARCHITECTURE_INTEL (x86) */
    Write32(si + 4, 4096);
    Write32(si + 20, 10);
    CopyToUser(m, (i64)a0, si, 36);
  } else if (strcmp(fn, "GetCommandLineA") == 0) {
    ret = W32_STATE_BASE + 0x1000U;
  } else if (strcmp(fn, "GetStartupInfoA") == 0 || strcmp(fn, "GetStartupInfoW") == 0) {
    uint8_t z[68] = {0};
    Write32(z, 68);
    CopyToUser(m, (i64)a0, z, 68);
  } else if (strcmp(fn, "__getmainargs") == 0) {
    Write32Guest(m, a0, Read32Guest(m, W32_STATE_BASE + 0));
    Write32Guest(m, a1, Read32Guest(m, W32_STATE_BASE + 4));
    Write32Guest(m, a2, Read32Guest(m, W32_STATE_BASE + 8));
    ret = 0;
  } else if (strcmp(fn, "__p__fmode") == 0) {
    ret = W32_STATE_BASE + 0x20U;
  } else if (strcmp(fn, "__p__environ") == 0) {
    ret = W32_STATE_BASE + 0x08U;
  } else if (strcmp(fn, "_setmode") == 0) {
    ret = 0x8000;
  } else if (strcmp(fn, "puts") == 0) {
    char s[4096]; ReadCStr32(m, a0, s, sizeof(s));
    ret = (uint32_t)puts(s);
  } else if (strcmp(fn, "printf") == 0) {
    char s[4096]; ReadCStr32(m, a0, s, sizeof(s));
    ret = (uint32_t)fputs(s, stdout);
  } else if (strcmp(fn, "fflush") == 0) {
    fflush(NULL);
  } else if (strcmp(fn, "WSAStartup") == 0) {
    ret = 0;
  } else if (strcmp(fn, "WSACleanup") == 0) {
    ret = 0;
  } else if (strcmp(fn, "QueryPerformanceCounter") == 0) {
    uint64_t ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    uint8_t b[8]; Write64(b, ns); CopyToUser(m, (i64)a0, b, 8);
    ret = 1;
  } else if (strcmp(fn, "QueryPerformanceFrequency") == 0) {
    uint8_t b[8]; Write64(b, 1000000000ULL); CopyToUser(m, (i64)a0, b, 8);
    ret = 1;
  }

  Put64(m->ax, ret);
}

int main(int argc, char **argv) {
  const char *root_arg = ".";
  int argi = 1;
  while (argi < argc && argv[argi][0] == '-') {
    if (strcmp(argv[argi], "-C") == 0 && argi + 1 < argc) {
      root_arg = argv[argi + 1];
      argi += 2;
    } else break;
  }
  if (argi >= argc) {
    fprintf(stderr, "Usage: %s [-C <drive_c>] <win32.exe> [args...]\n", argv[0]);
    return 1;
  }
  realpath(root_arg, g_drive_c);

  char exe_hp[PATH_MAX];
  if (access(argv[argi], R_OK) == 0) realpath(argv[argi], exe_hp);
  else Win32PathResolve(argv[argi], exe_hp, sizeof(exe_hp));

  int fd = open(exe_hp, O_RDONLY);
  if (fd < 0) { perror(exe_hp); return 127; }
  struct stat st;
  fstat(fd, &st);
  uint8_t *fbuf = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);

  uint32_t pe_off = Read32(fbuf + 0x3c);
  uint16_t machine = Read16(fbuf + pe_off + 4);
  uint16_t nsecs = Read16(fbuf + pe_off + 6);
  uint16_t opt_sz = Read16(fbuf + pe_off + 20);
  uint8_t *opt = fbuf + pe_off + 24;
  uint16_t magic = Read16(opt);
  if (machine != 0x014c || magic != 0x10b) {
    fprintf(stderr, "[orbi-win32] expected 32-bit i386 PE32 executable (got 0x%x/0x%x)\n", machine, magic);
    return 126;
  }

  uint32_t entry_rva = Read32(opt + 16);
  uint32_t img_base  = Read32(opt + 28);
  uint32_t img_size  = Read32(opt + 56);
  uint32_t hdr_size  = Read32(opt + 60);
  uint32_t imp_rva   = Read32(opt + 96 + 1 * 8);

  FLAG_nolinear = true;
  InitMap();
  InitBus();
  g_int80_hook = DispatchWin32Trap;

  struct System *sys = NewSystem(XED_MACHINE_MODE_LEGACY_32);
  struct Machine *m = NewMachine(sys, 0);
  g_machine = m;
  ResetCpu(m);
  m->mode = XED_MACHINE_MODE_LEGACY_32;
  m->flags = SetFlag(m->flags, FLAGS_IF, 1);
  sys->cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_PG;
  sys->cr3 = AllocatePageTable(sys);

  /* GDT: CS=0x0b, DS/SS=0x13, FS=0x1b (points to 32-bit TEB at 0x7ffdf000!) */
  ReserveVirtual(sys, (i64)W32_GDT_VA, 0x1000, PAGE_U | PAGE_RW, -1, 0, false, false);
  sys->gdt_base = W32_GDT_VA;
  sys->gdt_limit = 0xfff;
  uint8_t dc[8], dd[8], dfs[8];
  Write64(dc,  MakeDesc32(0, 0xfffffU, true));
  Write64(dd,  MakeDesc32(0, 0xfffffU, false));
  Write64(dfs, MakeDesc32(W32_TEB_VA, 0xfffU, false));
  CopyToUser(m, (i64)(W32_GDT_VA + 1 * 8), dc, 8);
  CopyToUser(m, (i64)(W32_GDT_VA + 2 * 8), dd, 8);
  CopyToUser(m, (i64)(W32_GDT_VA + 3 * 8), dfs, 8);
  m->cs.sel = (1 << 3) | 3; m->cs.base = 0;
  m->ds.sel = (2 << 3) | 3; m->ds.base = 0;
  m->es.sel = (2 << 3) | 3; m->es.base = 0;
  m->ss.sel = (2 << 3) | 3; m->ss.base = 0;
  m->fs.sel = (3 << 3) | 3; m->fs.base = W32_TEB_VA;

  ReserveVirtual(sys, (i64)img_base, (i64)((img_size + 4095U) & ~4095U), PAGE_U | PAGE_RW, -1, 0, false, false);
  CopyToUser(m, (i64)img_base, fbuf, hdr_size);
  uint8_t *stbl = opt + opt_sz;
  for (int i = 0; i < nsecs; ++i) {
    uint8_t *sh = stbl + i * 40;
    uint32_t vsz = Read32(sh + 8), rva = Read32(sh + 12);
    uint32_t rsz = Read32(sh + 16), rptr = Read32(sh + 20);
    uint32_t csz = (vsz && vsz < rsz) ? vsz : rsz;
    if (csz > 0 && rptr + csz <= (uint32_t)st.st_size)
      CopyToUser(m, (i64)(img_base + rva), fbuf + rptr, csz);
  }
  munmap(fbuf, (size_t)st.st_size);

  ReserveVirtual(sys, (i64)W32_STUB_BASE, 0x10000, PAGE_U | PAGE_RW, -1, 0, false, false);
  ReserveVirtual(sys, (i64)W32_STATE_BASE, 0x20000, PAGE_U | PAGE_RW, -1, 0, false, false);
  ReserveVirtual(sys, (i64)W32_HEAP_BASE, 0x10000, PAGE_U | PAGE_RW, -1, 0, false, false);
  ReserveVirtual(sys, (i64)W32_PEB_VA, 0x2000, PAGE_U | PAGE_RW, -1, 0, false, false);
  ReserveVirtual(sys, (i64)W32_STACK_BOT, (i64)W32_STACK_SIZE, PAGE_U | PAGE_RW, -1, 0, false, false);

  Write32Guest(m, W32_TEB_VA + 0x00, 0xffffffffU); /* SEH list end */
  Write32Guest(m, W32_TEB_VA + 0x04, W32_STACK_TOP);
  Write32Guest(m, W32_TEB_VA + 0x08, W32_STACK_BOT);
  Write32Guest(m, W32_TEB_VA + 0x18, W32_TEB_VA);  /* NT_TIB.Self */
  Write32Guest(m, W32_TEB_VA + 0x20, (uint32_t)getpid());
  Write32Guest(m, W32_TEB_VA + 0x24, 1);
  Write32Guest(m, W32_TEB_VA + 0x30, W32_PEB_VA);
  Write32Guest(m, W32_PEB_VA + 0x08, img_base);

  (void)GetW32Thunk("ExitProcess"); /* slot 0 */

  if (imp_rva) {
    uint32_t cur = img_base + imp_rva;
    for (;;) {
      uint32_t ilt = Read32Guest(m, cur + 0);
      uint32_t nam = Read32Guest(m, cur + 12);
      uint32_t iat = Read32Guest(m, cur + 16);
      if (!ilt && !nam && !iat) break;
      uint32_t lva = img_base + (ilt ? ilt : iat);
      uint32_t iva = img_base + iat;
      for (uint32_t k = 0;; ++k) {
        uint32_t ent = Read32Guest(m, lva + k * 4);
        if (!ent) break;
        char fn[80];
        if (ent & 0x80000000U) snprintf(fn, sizeof(fn), "ord_%u", ent & 0xffffU);
        else ReadCStr32(m, img_base + (ent & 0x7fffffffU) + 2, fn, sizeof(fn));
        int tid = GetW32Thunk(fn);
        Write32Guest(m, iva + k * 4, W32_STUB_BASE + (uint32_t)tid * 16U);
      }
      cur += 20;
    }
  }

  for (int i = 0; i < g_num_thunks; ++i) {
    uint8_t stub[12];
    stub[0] = 0xb8; /* mov eax, imm32 */
    Write32(stub + 1, (uint32_t)i);
    stub[5] = 0xcd; stub[6] = 0x2e; /* int $0x2e */
    if (g_thunks[i].stdcall_pop > 0) {
      stub[7] = 0xc2; /* ret imm16 */
      Write16(stub + 8, g_thunks[i].stdcall_pop);
    } else {
      stub[7] = 0xc3; /* ret */
      stub[8] = 0x90; stub[9] = 0x90;
    }
    CopyToUser(m, (i64)(W32_STUB_BASE + (uint32_t)i * 16U), stub, 10);
  }

  /* Populate argc / argv / CommandLineA */
  uint32_t g_argc = (uint32_t)(argc - argi);
  uint32_t argv_arr = W32_STATE_BASE + 0x2000U;
  uint32_t env_arr  = W32_STATE_BASE + 0x2400U;
  uint32_t str_cur  = W32_STATE_BASE + 0x2800U;
  char cmdline[4096] = "";
  for (uint32_t i = 0; i < g_argc; ++i) {
    size_t l = strlen(argv[argi + i]) + 1;
    CopyToUser(m, (i64)str_cur, argv[argi + i], l);
    Write32Guest(m, argv_arr + i * 4U, str_cur);
    str_cur += (uint32_t)((l + 3U) & ~3U);
    if (i > 0) strcat(cmdline, " ");
    strcat(cmdline, argv[argi + i]);
  }
  Write32Guest(m, W32_STATE_BASE + 0x00U, g_argc);
  Write32Guest(m, W32_STATE_BASE + 0x04U, argv_arr);
  Write32Guest(m, W32_STATE_BASE + 0x08U, env_arr);
  CopyToUser(m, (i64)(W32_STATE_BASE + 0x1000U), cmdline, strlen(cmdline) + 1);

  /* Bootstrapper: call EntryPoint; push eax; call ExitProcess */
  uint32_t boot_va = W32_STUB_BASE + 0xf000U;
  uint8_t boot[16];
  boot[0] = 0xb8; Write32(boot + 1, img_base + entry_rva);
  boot[5] = 0xff; boot[6] = 0xd0; /* call eax */
  boot[7] = 0x50;                 /* push eax */
  boot[8] = 0x50;                 /* dummy ret eip */
  boot[9] = 0xb8; Write32(boot + 10, 0);
  boot[14] = 0xcd; boot[15] = 0x2e;
  CopyToUser(m, (i64)boot_va, boot, 16);

  OrbiEnterSandboxIfConfigured(g_drive_c);

  m->ip = boot_va;
  Put64(m->sp, W32_STACK_TOP - 0x40U);
  Blink(m);
  return 0;
}
