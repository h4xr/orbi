/*
 * Orbi 32-Bit Linux i386 ELF32 Container Runtime (orbi-linux-i386)
 * Runs unmodified 32-bit x86 (EM_386) static & dynamically linked (ld-musl-i386 / ld-linux.so.2)
 * binaries on Apple Silicon macOS with <4 GB 4KB virtual paging, GDT TLS, and Seatbelt isolation.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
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

static uint32_t g_last_nr = 0;

void TerminateSignal(struct Machine *m, int sig, int code) {
  if (getenv("ORBI_DEBUG_I386")) {
    fprintf(stderr, "[i386-fault] sig=%d code=%d eip=0x%llx faultaddr=0x%llx esp=0x%x gs_base=0x%llx last_nr=%u\n",
            sig, code, (unsigned long long)m->ip, (unsigned long long)m->faultaddr,
            Get32(m->sp), (unsigned long long)m->gs.base, g_last_nr);
  }
  int syssig = (sig > 0 && sig < 32) ? sig : SIGABRT;
  signal(syssig, SIG_DFL);
  raise(syssig);
  _exit(128 + syssig);
}

#define I386_PIE_BASE     0x56555000U
#define I386_INTERP_BASE  0xf7ec0000U
#define I386_MMAP_BASE    0xe0000000U
#define I386_STACK_BOTTOM 0xff700000U
#define I386_STACK_SIZE   0x00800000U
#define I386_STACK_TOP    (I386_STACK_BOTTOM + I386_STACK_SIZE)
#define I386_VSYSCALL_VA  0xf7ffd000U
#define I386_GDT_VA       0xffffd000U

static char g_rootfs[PATH_MAX];
static char g_cwd[PATH_MAX] = "/";
static uint32_t g_brk_base = 0x57000000U;
static uint32_t g_brk_cur = 0x57000000U;
static uint32_t g_mmap_cur = I386_MMAP_BASE;
static DIR *g_dirs[1024];

typedef struct {
  unsigned char e_ident[16];
  uint16_t e_type, e_machine;
  uint32_t e_version, e_entry, e_phoff, e_shoff, e_flags;
  uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} Elf32_Ehdr_Local;

typedef struct {
  uint32_t p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align;
} Elf32_Phdr_Local;

static int ResolveI386Path(int dirfd, const char *gpath, char *hout, size_t hcap, bool follow_last) {
  if (!gpath) return -EFAULT;
  if (strcmp(gpath, "/dev/null") == 0 || strcmp(gpath, "/dev/zero") == 0 ||
      strcmp(gpath, "/dev/urandom") == 0 || strcmp(gpath, "/dev/random") == 0) {
    snprintf(hout, hcap, "%s", gpath);
    return 0;
  }
  char logical[PATH_MAX];
  if (gpath[0] == '/') {
    snprintf(logical, sizeof(logical), "%s", gpath);
  } else if (dirfd == -100) {
    snprintf(logical, sizeof(logical), "%s/%s", strcmp(g_cwd, "/") == 0 ? "" : g_cwd, gpath);
  } else {
    char bh[PATH_MAX];
    if (fcntl(dirfd, F_GETPATH, bh) == -1) return -EBADF;
    size_t rl = strlen(g_rootfs);
    const char *sub = (strncmp(bh, g_rootfs, rl) == 0) ? (bh + rl) : "";
    snprintf(logical, sizeof(logical), "%s/%s", sub, gpath);
  }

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
    char norm[PATH_MAX] = "";
    bool restarted = false;
    for (int i = 0; i < nseg && pos + 2 < sizeof(norm); ++i) {
      size_t prev = pos;
      pos += (size_t)snprintf(norm + pos, sizeof(norm) - pos, "/%s", segs[i]);
      if (i == nseg - 1 && !follow_last) break;
      char hcand[PATH_MAX], lt[PATH_MAX];
      snprintf(hcand, sizeof(hcand), "%s%s", g_rootfs, norm);
      ssize_t ln = readlink(hcand, lt, sizeof(lt) - 1);
      if (ln > 0) {
        lt[ln] = '\0';
        char tail[PATH_MAX] = "";
        size_t tp = 0;
        for (int j = i + 1; j < nseg && tp + 2 < sizeof(tail); ++j)
          tp += (size_t)snprintf(tail + tp, sizeof(tail) - tp, "/%s", segs[j]);
        if (lt[0] == '/') snprintf(logical, sizeof(logical), "%s%s", lt, tail);
        else { norm[prev] = '\0'; snprintf(logical, sizeof(logical), "%s/%s%s", norm, lt, tail); }
        restarted = true;
        break;
      }
    }
    if (restarted) continue;
    snprintf(hout, hcap, "%s%s", g_rootfs, norm[0] ? norm : "");
    return 0;
  }
  return -ELOOP;
}

static int ReadStr32(struct Machine *m, uint32_t va, char *out, size_t cap) {
  for (size_t i = 0; i + 1 < cap; ++i) {
    char c = 0;
    if (CopyFromUser(m, &c, (i64)(va + i), 1) == -1) return -EFAULT;
    out[i] = c;
    if (!c) return 0;
  }
  out[cap - 1] = '\0';
  return 0;
}

static void WriteU32(struct Machine *m, uint32_t va, uint32_t v) {
  uint8_t b[4];
  Write32(b, v);
  CopyToUser(m, (i64)va, b, 4);
}

static uint32_t ReadU32(struct Machine *m, uint32_t va) {
  uint8_t b[4] = {0};
  CopyFromUser(m, b, (i64)va, 4);
  return Read32(b);
}

/* Linux i386 struct stat64 (96 bytes) */
static void FillStat64I386(uint8_t out[96], const struct stat *st) {
  memset(out, 0, 96);
  Write64(out + 0, (uint64_t)st->st_dev);
  Write32(out + 12, (uint32_t)st->st_ino);
  Write32(out + 16, (uint32_t)st->st_mode);
  Write32(out + 20, (uint32_t)st->st_nlink);
  Write32(out + 24, (uint32_t)st->st_uid);
  Write32(out + 28, (uint32_t)st->st_gid);
  Write64(out + 32, (uint64_t)st->st_rdev);
  Write64(out + 44, (uint64_t)st->st_size);
  Write32(out + 52, (uint32_t)st->st_blksize);
  Write64(out + 56, (uint64_t)st->st_blocks);
  Write32(out + 64, (uint32_t)st->st_atimespec.tv_sec);
  Write32(out + 68, (uint32_t)st->st_atimespec.tv_nsec);
  Write32(out + 72, (uint32_t)st->st_mtimespec.tv_sec);
  Write32(out + 76, (uint32_t)st->st_mtimespec.tv_nsec);
  Write32(out + 80, (uint32_t)st->st_ctimespec.tv_sec);
  Write32(out + 84, (uint32_t)st->st_ctimespec.tv_nsec);
  Write64(out + 88, (uint64_t)st->st_ino);
}

/* Linux i386 O_* flags -> Darwin */
static int XlatOpenI386(int lf) {
  int hf = lf & 3;
  if (lf & 0x0040) hf |= O_CREAT;
  if (lf & 0x0080) hf |= O_EXCL;
  if (lf & 0x0200) hf |= O_TRUNC;
  if (lf & 0x0400) hf |= O_APPEND;
  if (lf & 0x0800) hf |= O_NONBLOCK;
  if (lf & 0x10000) hf |= O_DIRECTORY;
  if (lf & 0x20000) hf |= O_NOFOLLOW;
  if (lf & 0x80000) hf |= O_CLOEXEC;
  return hf;
}

static int XlatErrI386(int e) {
  if (e == EAGAIN) return 11;
  if (e == ENOSYS) return 38;
  if (e == ENOTEMPTY) return 39;
  if (e == ELOOP) return 40;
  if (e == ETIMEDOUT) return 110;
  return e;
}

static uint64_t MakeX86Desc32(uint32_t base, uint32_t limit, bool is_code) {
  uint64_t d = 0;
  d |= (uint64_t)(limit & 0xffffU);
  d |= (uint64_t)(base & 0xffffffU) << 16;
  d |= (uint64_t)(is_code ? 0xfaU : 0xf2U) << 40; /* P=1, DPL=3, S=1, Code/Data */
  d |= (uint64_t)((limit >> 16) & 0xfU) << 48;
  d |= (uint64_t)0xcU << 52; /* G=1 (4KB), D/B=1 (32-bit) */
  d |= (uint64_t)((base >> 24) & 0xffU) << 56;
  return d;
}

static void DispatchI386Int80(struct Machine *m, int trapno) {
  if (trapno != 0x80) return;
  uint32_t nr  = Get32(m->ax);
  g_last_nr = nr;
  uint32_t ebx = Get32(m->bx);
  uint32_t ecx = Get32(m->cx);
  uint32_t edx = Get32(m->dx);
  uint32_t esi = Get32(m->si);
  uint32_t edi = Get32(m->di);
  uint32_t ebp = Get32(m->bp);
  int32_t ret = -38; /* -ENOSYS */

  switch (nr) {
    case 1:   /* exit */
    case 252: /* exit_group */
      _Exit((int)ebx);

    case 3: { /* read */
      void *buf = malloc(edx ? edx : 1);
      ssize_t n = read((int)ebx, buf, edx);
      if (n > 0) CopyToUser(m, (i64)ecx, buf, (size_t)n);
      free(buf);
      ret = n < 0 ? -XlatErrI386(errno) : (int32_t)n;
      break;
    }
    case 4: { /* write */
      void *buf = malloc(edx ? edx : 1);
      CopyFromUser(m, buf, (i64)ecx, edx);
      ssize_t n = write((int)ebx, buf, edx);
      free(buf);
      ret = n < 0 ? -XlatErrI386(errno) : (int32_t)n;
      break;
    }
    case 5:   /* open(pathname, flags, mode) */
    case 295: /* openat(dirfd, pathname, flags, mode) */ {
      int dirfd = (nr == 5) ? -100 : (int32_t)ebx;
      uint32_t pva = (nr == 5) ? ebx : ecx;
      int lfl = (int)(nr == 5 ? ecx : edx);
      int mode = (int)(nr == 5 ? edx : esi);
      char gp[PATH_MAX], hp[PATH_MAX];
      ReadStr32(m, pva, gp, sizeof(gp));
      if (ResolveI386Path(dirfd, gp, hp, sizeof(hp), !(lfl & 0x20000)) < 0) {
        ret = -ENOENT;
      } else {
        int fd = open(hp, XlatOpenI386(lfl), (mode_t)mode);
        ret = fd < 0 ? -XlatErrI386(errno) : fd;
      }
      break;
    }
    case 6: { /* close */
      if ((int)ebx >= 0 && (int)ebx < 1024 && g_dirs[ebx]) {
        closedir(g_dirs[ebx]);
        g_dirs[ebx] = NULL;
        ret = 0;
      } else if ((int)ebx <= 2) {
        ret = 0;
      } else {
        ret = close((int)ebx) < 0 ? -XlatErrI386(errno) : 0;
      }
      break;
    }
    case 10:  /* unlink */
    case 301: /* unlinkat */ {
      int dirfd = (nr == 10) ? -100 : (int32_t)ebx;
      uint32_t pva = (nr == 10) ? ebx : ecx;
      char gp[PATH_MAX], hp[PATH_MAX];
      ReadStr32(m, pva, gp, sizeof(gp));
      ResolveI386Path(dirfd, gp, hp, sizeof(hp), false);
      int r = (nr == 301 && (edx & 0x200)) ? rmdir(hp) : unlink(hp);
      ret = r < 0 ? -XlatErrI386(errno) : 0;
      break;
    }
    case 12: { /* chdir */
      char gp[PATH_MAX], hp[PATH_MAX];
      ReadStr32(m, ebx, gp, sizeof(gp));
      struct stat st;
      if (ResolveI386Path(-100, gp, hp, sizeof(hp), true) < 0 || stat(hp, &st) < 0) ret = -ENOENT;
      else if (!S_ISDIR(st.st_mode)) ret = -ENOTDIR;
      else {
        const char *sub = hp + strlen(g_rootfs);
        snprintf(g_cwd, sizeof(g_cwd), "%s", sub[0] ? sub : "/");
        ret = 0;
      }
      break;
    }
    case 19: { /* lseek */
      off_t r = lseek((int)ebx, (int32_t)ecx, (int)edx);
      ret = r < 0 ? -XlatErrI386(errno) : (int32_t)r;
      break;
    }
    case 20:  ret = getpid(); break;
    case 64:  ret = getppid(); break;
    case 24: case 47: case 49: case 50:
    case 199: case 200: case 201: case 202:
      ret = (int32_t)getuid();
      break;
    case 33:  /* access */
    case 307: /* faccessat */ {
      int dirfd = (nr == 33) ? -100 : (int32_t)ebx;
      uint32_t pva = (nr == 33) ? ebx : ecx;
      int am = (int)(nr == 33 ? ecx : edx);
      char gp[PATH_MAX], hp[PATH_MAX];
      ReadStr32(m, pva, gp, sizeof(gp));
      ResolveI386Path(dirfd, gp, hp, sizeof(hp), true);
      ret = access(hp, am) < 0 ? -XlatErrI386(errno) : 0;
      break;
    }
    case 39:  /* mkdir */
    case 296: /* mkdirat */ {
      int dirfd = (nr == 39) ? -100 : (int32_t)ebx;
      uint32_t pva = (nr == 39) ? ebx : ecx;
      mode_t md = (mode_t)(nr == 39 ? ecx : edx);
      char gp[PATH_MAX], hp[PATH_MAX];
      ReadStr32(m, pva, gp, sizeof(gp));
      ResolveI386Path(dirfd, gp, hp, sizeof(hp), true);
      ret = mkdir(hp, md) < 0 ? -XlatErrI386(errno) : 0;
      break;
    }
    case 41: { int r = dup((int)ebx); ret = r < 0 ? -XlatErrI386(errno) : r; break; }
    case 63: { int r = dup2((int)ebx, (int)ecx); ret = r < 0 ? -XlatErrI386(errno) : r; break; }
    case 42:  /* pipe */
    case 331: /* pipe2 */ {
      int pfds[2];
      if (pipe(pfds) < 0) ret = -XlatErrI386(errno);
      else {
        WriteU32(m, ebx, (uint32_t)pfds[0]);
        WriteU32(m, ebx + 4, (uint32_t)pfds[1]);
        ret = 0;
      }
      break;
    }
    case 45: { /* brk */
      if (ebx >= g_brk_base) {
        uint32_t nb = (ebx + 4095U) & ~4095U;
        if (nb > g_brk_cur) {
          ReserveVirtual(m->system, (i64)g_brk_cur, (i64)(nb - g_brk_cur),
                         PAGE_U | PAGE_RW, -1, 0, false, false);
        }
        g_brk_cur = nb;
      }
      ret = (int32_t)g_brk_cur;
      break;
    }
    case 54: { /* ioctl */
      if (ecx == 0x5413 /* TIOCGWINSZ */) {
        if (!isatty((int)ebx)) ret = -ENOTTY;
        else { uint16_t ws[4] = {24, 80, 0, 0}; CopyToUser(m, (i64)edx, ws, 8); ret = 0; }
      } else {
        ret = isatty((int)ebx) ? 0 : -ENOTTY;
      }
      break;
    }
    case 55:  /* fcntl */
    case 221: /* fcntl64 */ {
      int cmd = (int)ecx;
      if (cmd == 0 || cmd == 1030) { int r = fcntl((int)ebx, F_DUPFD, (int)edx); ret = r < 0 ? -XlatErrI386(errno) : r; }
      else if (cmd == 1) ret = fcntl((int)ebx, F_GETFD);
      else if (cmd == 2) ret = fcntl((int)ebx, F_SETFD, (int)edx);
      else if (cmd == 3) ret = fcntl((int)ebx, F_GETFL) & 3;
      else ret = 0;
      break;
    }
    case 85:  /* readlink */
    case 305: /* readlinkat */ {
      int dirfd = (nr == 85) ? -100 : (int32_t)ebx;
      uint32_t pva = (nr == 85) ? ebx : ecx;
      uint32_t bva = (nr == 85) ? ecx : edx;
      uint32_t bsz = (nr == 85) ? edx : esi;
      char gp[PATH_MAX], hp[PATH_MAX], lb[PATH_MAX];
      ReadStr32(m, pva, gp, sizeof(gp));
      if (strcmp(gp, "/proc/self/exe") == 0) {
        const char *s = "/bin/exe";
        size_t l = strlen(s) < bsz ? strlen(s) : bsz;
        CopyToUser(m, (i64)bva, (void *)s, l);
        ret = (int32_t)l;
      } else {
        ResolveI386Path(dirfd, gp, hp, sizeof(hp), false);
        ssize_t n = readlink(hp, lb, sizeof(lb));
        if (n < 0) ret = -XlatErrI386(errno);
        else {
          if ((uint32_t)n > bsz) n = bsz;
          CopyToUser(m, (i64)bva, lb, (size_t)n);
          ret = (int32_t)n;
        }
      }
      break;
    }
    case 91: /* munmap */
      FreeVirtual(m->system, (i64)(ebx & ~4095U), (i64)((ecx + 4095U) & ~4095U));
      ret = 0;
      break;

    case 122: { /* uname */
      char u[6][65] = {0};
      strcpy(u[0], "Linux");
      strcpy(u[1], "orbi-i386");
      strcpy(u[2], "6.6.0-orbi-386");
      strcpy(u[3], "#1 SMP Orbi 32-bit x86 Engine");
      strcpy(u[4], "i686");
      strcpy(u[5], "localdomain");
      CopyToUser(m, (i64)ebx, u, sizeof(u));
      ret = 0;
      break;
    }
    case 125: /* mprotect */
      ret = 0;
      break;

    case 140: { /* _llseek(fd, off_hi, off_lo, result_ptr, whence) */
      int64_t off = ((int64_t)ecx << 32) | edx;
      off_t r = lseek((int)ebx, (off_t)off, (int)edi);
      if (r < 0) ret = -XlatErrI386(errno);
      else {
        uint8_t b[8]; Write64(b, (uint64_t)r);
        CopyToUser(m, (i64)esi, b, 8);
        ret = 0;
      }
      break;
    }
    case 145: /* readv */
    case 146: /* writev */ {
      ssize_t tot = 0;
      for (uint32_t i = 0; i < edx; ++i) {
        uint32_t base = ReadU32(m, ecx + i * 8);
        uint32_t len  = ReadU32(m, ecx + i * 8 + 4);
        if (!len) continue;
        void *tmp = malloc(len);
        ssize_t n;
        if (nr == 145) {
          n = read((int)ebx, tmp, len);
          if (n > 0) CopyToUser(m, (i64)base, tmp, (size_t)n);
        } else {
          CopyFromUser(m, tmp, (i64)base, len);
          n = write((int)ebx, tmp, len);
        }
        free(tmp);
        if (n < 0) { if (!tot) tot = -XlatErrI386(errno); break; }
        tot += n;
        if ((uint32_t)n < len) break;
      }
      ret = (int32_t)tot;
      break;
    }
    case 162: /* nanosleep */
    case 265: /* clock_gettime (32-bit timespec) */
    case 403: /* clock_gettime64 (64-bit timespec!) */ {
      if (nr == 162) {
        struct timespec ts = {(time_t)(int32_t)ReadU32(m, ebx), (long)ReadU32(m, ebx + 4)};
        nanosleep(&ts, NULL);
        ret = 0;
      } else {
        struct timespec ts;
        clock_gettime(ebx == 0 ? CLOCK_REALTIME : CLOCK_UPTIME_RAW, &ts);
        if (nr == 265) {
          WriteU32(m, ecx, (uint32_t)ts.tv_sec);
          WriteU32(m, ecx + 4, (uint32_t)ts.tv_nsec);
        } else {
          uint8_t b[16];
          Write64(b, (uint64_t)ts.tv_sec);
          Write64(b + 8, (uint64_t)ts.tv_nsec);
          CopyToUser(m, (i64)ecx, b, 16);
        }
        ret = 0;
      }
      break;
    }
    case 78: { /* gettimeofday */
      struct timeval tv;
      gettimeofday(&tv, NULL);
      if (ebx) {
        WriteU32(m, ebx, (uint32_t)tv.tv_sec);
        WriteU32(m, ebx + 4, (uint32_t)tv.tv_usec);
      }
      ret = 0;
      break;
    }
    case 174:
    case 175:
    case 186:
      ret = 0; /* rt_sigaction / rt_sigprocmask / sigaltstack */
      break;

    case 183: { /* getcwd */
      size_t l = strlen(g_cwd) + 1;
      if (ecx < l) ret = -ERANGE;
      else { CopyToUser(m, (i64)ebx, g_cwd, l); ret = (int32_t)l; }
      break;
    }
    case 191: /* ugetrlimit */
      if (ecx) { WriteU32(m, ecx, 0xffffffffU); WriteU32(m, ecx + 4, 0xffffffffU); }
      ret = 0;
      break;

    case 192: { /* mmap2(addr, len, prot, flags, fd, pgoffset) */
      uint32_t alen = (ecx + 4095U) & ~4095U;
      uint32_t va;
      if ((esi & 0x10 /* MAP_FIXED */) && ebx) {
        va = ebx & ~4095U;
      } else {
        va = g_mmap_cur;
        g_mmap_cur += alen + 0x1000U;
      }
      ReserveVirtual(m->system, (i64)va, (i64)alen, PAGE_U | PAGE_RW, -1, 0, false, false);
      if (!(esi & 0x20 /* MAP_ANONYMOUS */) && (int32_t)edi >= 0) {
        void *tmp = calloc(1, alen);
        ssize_t n = pread((int32_t)edi, tmp, ecx, (off_t)ebp * 4096ULL);
        if (n > 0) CopyToUser(m, (i64)va, tmp, (size_t)n);
        free(tmp);
      }
      ret = (int32_t)va;
      break;
    }
    case 195: /* stat64 */
    case 196: /* lstat64 */
    case 197: /* fstat64 */
    case 300: /* fstatat64 */ {
      struct stat st;
      int r;
      uint32_t sb_va = ecx;
      if (nr == 197) {
        r = fstat((int)ebx, &st);
      } else if (nr == 300) {
        sb_va = edx;
        char gp[PATH_MAX], hp[PATH_MAX];
        ReadStr32(m, ecx, gp, sizeof(gp));
        bool follow = !(esi & 0x100);
        ResolveI386Path((int32_t)ebx, gp, hp, sizeof(hp), follow);
        r = follow ? stat(hp, &st) : lstat(hp, &st);
      } else {
        char gp[PATH_MAX], hp[PATH_MAX];
        ReadStr32(m, ebx, gp, sizeof(gp));
        ResolveI386Path(-100, gp, hp, sizeof(hp), nr == 195);
        r = (nr == 195) ? stat(hp, &st) : lstat(hp, &st);
      }
      if (r < 0) ret = -XlatErrI386(errno);
      else {
        uint8_t sb[96];
        FillStat64I386(sb, &st);
        CopyToUser(m, (i64)sb_va, sb, 96);
        ret = 0;
      }
      break;
    }
    case 220: { /* getdents64 */
      int fd = (int)ebx;
      if (fd < 0 || fd >= 1024) { ret = -EBADF; break; }
      if (!g_dirs[fd]) {
        int dfd = dup(fd);
        g_dirs[fd] = dfd >= 0 ? fdopendir(dfd) : NULL;
        if (!g_dirs[fd]) { if (dfd >= 0) close(dfd); ret = -ENOTDIR; break; }
      }
      uint8_t *kb = calloc(1, edx);
      size_t pos = 0;
      struct dirent *de;
      while ((de = readdir(g_dirs[fd])) != NULL) {
        size_t nl = strlen(de->d_name) + 1;
        uint16_t rl = (uint16_t)((19 + nl + 7) & ~7);
        if (pos + rl > edx) break;
        Write64(kb + pos + 0, de->d_ino);
        Write64(kb + pos + 8, (uint64_t)(pos + rl));
        Write16(kb + pos + 16, rl);
        kb[pos + 18] = de->d_type;
        memcpy(kb + pos + 19, de->d_name, nl);
        pos += rl;
      }
      if (pos > 0) CopyToUser(m, (i64)ecx, kb, pos);
      free(kb);
      ret = (int32_t)pos;
      break;
    }
    case 240: /* futex */
    case 422: /* futex_time64 */
      ret = 0;
      break;

    case 243: { /* set_thread_area(struct user_desc *u_info) */
      int32_t entry_num = (int32_t)ReadU32(m, ebx + 0);
      uint32_t base_addr = ReadU32(m, ebx + 4);
      uint32_t limit = ReadU32(m, ebx + 8);
      if (entry_num == -1) {
        entry_num = 6; /* standard Linux GDT TLS slot 6 -> selector 0x33 */
        WriteU32(m, ebx + 0, (uint32_t)entry_num);
      }
      if (entry_num >= 6 && entry_num < 16) {
        uint64_t desc = MakeX86Desc32(base_addr, limit ? limit : 0xfffffU, false);
        uint8_t db[8];
        Write64(db, desc);
        CopyToUser(m, (i64)(I386_GDT_VA + (uint32_t)entry_num * 8), db, 8);
        m->gs.base = base_addr;
        ret = 0;
      } else {
        ret = -EINVAL;
      }
      break;
    }
    case 258: /* set_tid_address */
      ret = getpid();
      break;
    case 311: /* set_robust_list */
      ret = 0;
      break;
    case 340: /* prlimit64 */
      if (esi) {
        uint8_t b[16];
        Write64(b, 0xffffffffffffffffULL);
        Write64(b + 8, 0xffffffffffffffffULL);
        CopyToUser(m, (i64)esi, b, 16);
      }
      ret = 0;
      break;
    case 355: { /* getrandom */
      void *tmp = malloc(ecx ? ecx : 1);
      size_t rem = ecx, off = 0;
      while (rem > 0) {
        size_t ch = rem > 256 ? 256 : rem;
        (void)getentropy((uint8_t *)tmp + off, ch);
        off += ch; rem -= ch;
      }
      if (ecx) CopyToUser(m, (i64)ebx, tmp, ecx);
      free(tmp);
      ret = (int32_t)ecx;
      break;
    }
    default:
      ret = -38; /* -ENOSYS */
      break;
  }

  Put64(m->ax, (uint32_t)ret);
}

static void LoadElf32Image(struct Machine *m, const char *hpath, uint32_t pie_bias,
                           uint32_t *out_base, uint32_t *out_entry,
                           uint32_t *out_phdr, uint16_t *out_phent, uint16_t *out_phnum,
                           char *out_interp, size_t icap) {
  int fd = open(hpath, O_RDONLY);
  if (fd < 0) { perror(hpath); _exit(127); }
  struct stat st;
  fstat(fd, &st);
  uint8_t *img = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (img == MAP_FAILED) { perror("mmap elf32"); _exit(1); }

  Elf32_Ehdr_Local *eh = (Elf32_Ehdr_Local *)img;
  if (memcmp(eh->e_ident, "\x7f""ELF", 4) != 0 || eh->e_ident[4] != 1 /* ELFCLASS32 */ ||
      eh->e_machine != 3 /* EM_386 */) {
    fprintf(stderr, "[orbi-i386] expected 32-bit i386 ELF32 executable: %s\n", hpath);
    _exit(126);
  }

  uint32_t bias = (eh->e_type == 3 /* ET_DYN */) ? pie_bias : 0;
  uint32_t min_va = UINT32_MAX, max_va = 0;
  if (out_interp && icap) out_interp[0] = '\0';

  for (int i = 0; i < eh->e_phnum; ++i) {
    Elf32_Phdr_Local *ph = (Elf32_Phdr_Local *)(img + eh->e_phoff + (size_t)i * eh->e_phentsize);
    if (ph->p_type == 3 /* PT_INTERP */ && out_interp && ph->p_filesz < icap) {
      memcpy(out_interp, img + ph->p_offset, ph->p_filesz);
      out_interp[ph->p_filesz] = '\0';
    } else if (ph->p_type == 1 /* PT_LOAD */ && ph->p_memsz > 0) {
      uint32_t lo = (bias + ph->p_vaddr) & ~4095U;
      uint32_t hi = (bias + ph->p_vaddr + ph->p_memsz + 4095U) & ~4095U;
      if (lo < min_va) min_va = lo;
      if (hi > max_va) max_va = hi;
      ReserveVirtual(m->system, (i64)lo, (i64)(hi - lo), PAGE_U | PAGE_RW, -1, 0, false, false);
      if (ph->p_filesz > 0) {
        CopyToUser(m, (i64)(bias + ph->p_vaddr), img + ph->p_offset, ph->p_filesz);
      }
    }
  }
  if (pie_bias == I386_PIE_BASE && max_va > 0) {
    g_brk_base = g_brk_cur = max_va + 0x10000U;
  }
  *out_base = (min_va == UINT32_MAX) ? bias : min_va;
  *out_entry = bias + eh->e_entry;
  *out_phdr = *out_base + eh->e_phoff;
  *out_phent = eh->e_phentsize;
  *out_phnum = eh->e_phnum;
  munmap(img, (size_t)st.st_size);
}

extern char **environ;

int main(int argc, char **argv) {
  const char *root_arg = "/";
  int argi = 1;
  while (argi < argc && argv[argi][0] == '-') {
    if (strcmp(argv[argi], "-C") == 0 && argi + 1 < argc) {
      root_arg = argv[argi + 1];
      argi += 2;
    } else {
      break;
    }
  }
  if (argi >= argc) {
    fprintf(stderr, "Usage: %s [-C <rootfs>] <i386-elf> [args...]\n", argv[0]);
    return 1;
  }
  if (!realpath(root_arg, g_rootfs)) { perror("realpath"); return 1; }

  char cmd_host[PATH_MAX];
  if (argv[argi][0] == '/' || strchr(argv[argi], '/')) {
    ResolveI386Path(-100, argv[argi], cmd_host, sizeof(cmd_host), true);
  } else {
    const char *dirs[] = {"/usr/local/bin", "/usr/bin", "/bin", "/sbin", NULL};
    cmd_host[0] = '\0';
    for (int i = 0; dirs[i]; ++i) {
      char c[PATH_MAX], hc[PATH_MAX];
      snprintf(c, sizeof(c), "%s/%s", dirs[i], argv[argi]);
      ResolveI386Path(-100, c, hc, sizeof(hc), true);
      if (access(hc, X_OK) == 0) { strcpy(cmd_host, hc); break; }
    }
    if (!cmd_host[0]) {
      fprintf(stderr, "[orbi-i386] command not found: %s\n", argv[argi]);
      return 127;
    }
  }

  FLAG_nolinear = true;
  InitMap();
  InitBus();
  g_int80_hook = DispatchI386Int80;

  struct System *sys = NewSystem(XED_MACHINE_MODE_LEGACY_32);
  struct Machine *m = NewMachine(sys, 0);
  g_machine = m;
  ResetCpu(m);
  m->mode = XED_MACHINE_MODE_LEGACY_32;
  m->flags = SetFlag(m->flags, FLAGS_IF, 1);
  sys->cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_PG;
  sys->cr3 = AllocatePageTable(sys);

  /* Map GDT page (for user_desc %gs TLS descriptors + flat CS/DS/SS) */
  unassert(ReserveVirtual(sys, (i64)I386_GDT_VA, 0x1000, PAGE_U | PAGE_RW, -1, 0, false, false) != -1);
  sys->gdt_base = I386_GDT_VA;
  sys->gdt_limit = 0xfff;
  uint8_t d_code[8], d_data[8];
  Write64(d_code, MakeX86Desc32(0, 0xfffffU, true));
  Write64(d_data, MakeX86Desc32(0, 0xfffffU, false));
  CopyToUser(m, (i64)(I386_GDT_VA + 1 * 8), d_code, 8);
  CopyToUser(m, (i64)(I386_GDT_VA + 2 * 8), d_data, 8);
  m->cs.sel = (1 << 3) | 3; m->cs.base = 0;
  m->ds.sel = (2 << 3) | 3; m->ds.base = 0;
  m->es.sel = (2 << 3) | 3; m->es.base = 0;
  m->ss.sel = (2 << 3) | 3; m->ss.base = 0;

  /* Map __kernel_vsyscall (`int $0x80; ret`) at I386_VSYSCALL_VA */
  unassert(ReserveVirtual(sys, (i64)I386_VSYSCALL_VA, 0x1000, PAGE_U | PAGE_RW, -1, 0, false, false) != -1);
  const uint8_t vsys_code[] = {0xcd, 0x80, 0xc3};
  CopyToUser(m, (i64)I386_VSYSCALL_VA, (void *)vsys_code, sizeof(vsys_code));

  uint32_t elf_base = 0, elf_entry = 0, elf_phdr = 0;
  uint16_t elf_phent = 0, elf_phnum = 0;
  char interp_rel[PATH_MAX] = "";
  LoadElf32Image(m, cmd_host, I386_PIE_BASE, &elf_base, &elf_entry,
                 &elf_phdr, &elf_phent, &elf_phnum, interp_rel, sizeof(interp_rel));

  uint32_t start_eip = elf_entry;
  uint32_t interp_base = 0;
  if (interp_rel[0]) {
    char ihost[PATH_MAX];
    ResolveI386Path(-100, interp_rel, ihost, sizeof(ihost), true);
    uint32_t ie = 0, iph = 0;
    uint16_t ipe = 0, ipn = 0;
    LoadElf32Image(m, ihost, I386_INTERP_BASE, &interp_base, &ie, &iph, &ipe, &ipn, NULL, 0);
    start_eip = ie;
  }

  unassert(ReserveVirtual(sys, (i64)I386_STACK_BOTTOM, (i64)I386_STACK_SIZE,
                          PAGE_U | PAGE_RW, -1, 0, false, false) != -1);

  OrbiEnterSandboxIfConfigured(g_rootfs);

  uint32_t str_cur = I386_STACK_TOP - 0x10000U;
  uint32_t rand_va = str_cur;
  uint8_t rb[16];
  (void)getentropy(rb, 16);
  CopyToUser(m, (i64)rand_va, rb, 16);
  str_cur += 16;

  int g_argc = argc - argi;
  uint32_t argv_ptrs[256];
  for (int i = 0; i < g_argc && i < 255; ++i) {
    size_t l = strlen(argv[argi + i]) + 1;
    CopyToUser(m, (i64)str_cur, argv[argi + i], l);
    argv_ptrs[i] = str_cur;
    str_cur += (uint32_t)l;
  }

  int g_envc = 0;
  uint32_t env_ptrs[256];
  for (int i = 0; environ && environ[i] && g_envc < 255; ++i) {
    if (strncmp(environ[i], "ORBI_", 5) == 0) continue;
    size_t l = strlen(environ[i]) + 1;
    CopyToUser(m, (i64)str_cur, environ[i], l);
    env_ptrs[g_envc++] = str_cur;
    str_cur += (uint32_t)l;
  }

  uint32_t auxv[][2] = {
      {32 /* AT_SYSINFO */, I386_VSYSCALL_VA},
      {6  /* AT_PAGESZ */, 4096},
      {3  /* AT_PHDR */, elf_phdr},
      {4  /* AT_PHENT */, elf_phent},
      {5  /* AT_PHNUM */, elf_phnum},
      {7  /* AT_BASE */, interp_base},
      {9  /* AT_ENTRY */, elf_entry},
      {11 /* AT_UID */, (uint32_t)getuid()},
      {12 /* AT_EUID */, (uint32_t)geteuid()},
      {13 /* AT_GID */, (uint32_t)getgid()},
      {14 /* AT_EGID */, (uint32_t)getegid()},
      {17 /* AT_CLKTCK */, 100},
      {23 /* AT_SECURE */, 0},
      {25 /* AT_RANDOM */, rand_va},
      {0  /* AT_NULL */, 0},
  };
  size_t n_aux = sizeof(auxv) / sizeof(auxv[0]);
  size_t words = 1 + (size_t)g_argc + 1 + (size_t)g_envc + 1 + n_aux * 2;
  uint32_t esp = ((I386_STACK_TOP - 0x10000U) - (uint32_t)(words * 4U)) & ~15U;

  uint32_t cur = esp;
  WriteU32(m, cur, (uint32_t)g_argc); cur += 4;
  for (int i = 0; i < g_argc; ++i) { WriteU32(m, cur, argv_ptrs[i]); cur += 4; }
  WriteU32(m, cur, 0); cur += 4;
  for (int i = 0; i < g_envc; ++i) { WriteU32(m, cur, env_ptrs[i]); cur += 4; }
  WriteU32(m, cur, 0); cur += 4;
  for (size_t i = 0; i < n_aux; ++i) {
    WriteU32(m, cur, auxv[i][0]); cur += 4;
    WriteU32(m, cur, auxv[i][1]); cur += 4;
  }

  m->ip = start_eip;
  Put64(m->sp, esp);
  Put64(m->dx, 0);
  Blink(m);
  return 0;
}
