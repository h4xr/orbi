/*
 * Pure self-contained Microsoft x64 ABI (ms_abi) guest helpers for orbi-win64.
 * Compiled via `/usr/bin/clang -target x86_64-pc-windows-msvc -O2 -fno-builtin`
 * into position-independent flat x86_64 machine code with zero external relocations,
 * so hot string/memory/sort/callback/setjmp operations execute 100% inside MAP_JIT.
 */
typedef unsigned long long size_t;
typedef long long ptrdiff_t;
typedef unsigned short wchar_t;

void g_initterm(void (**first)(void), void (**last)(void)) {
  while (first < last) {
    if (*first) (*first)();
    ++first;
  }
}

int g_initterm_e(int (**first)(void), int (**last)(void)) {
  while (first < last) {
    if (*first) {
      int rc = (*first)();
      if (rc != 0) return rc;
    }
    ++first;
  }
  return 0;
}

void g_qsort(void *base, size_t nmemb, size_t size,
             int (*compar)(const void *, const void *)) {
  if (!base || nmemb < 2 || size == 0 || !compar) return;
  unsigned char *arr = (unsigned char *)base;
  // Shell sort (O(n log^2 n), iterative, zero stack/heap allocation, handles arbitrary size)
  for (size_t gap = nmemb / 2; gap > 0; gap /= 2) {
    for (size_t i = gap; i < nmemb; ++i) {
      size_t j = i;
      while (j >= gap) {
        unsigned char *a = arr + (j - gap) * size;
        unsigned char *b = arr + j * size;
        if (compar(a, b) <= 0) break;
        for (size_t k = 0; k < size; ++k) {
          unsigned char tmp = a[k];
          a[k] = b[k];
          b[k] = tmp;
        }
        j -= gap;
      }
    }
  }
}

void *g_memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
  return dst;
}

void *g_memmove(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  if (d < s || d >= s + n) {
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
  } else if (n > 0) {
    for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
  }
  return dst;
}

void *g_memset(void *dst, int c, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  unsigned char v = (unsigned char)c;
  for (size_t i = 0; i < n; ++i) d[i] = v;
  return dst;
}

int g_memcmp(const void *s1, const void *s2, size_t n) {
  const unsigned char *a = (const unsigned char *)s1;
  const unsigned char *b = (const unsigned char *)s2;
  for (size_t i = 0; i < n; ++i) {
    if (a[i] != b[i]) return (int)a[i] - (int)b[i];
  }
  return 0;
}

void *g_memchr(const void *s, int c, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  unsigned char target = (unsigned char)c;
  for (size_t i = 0; i < n; ++i) {
    if (p[i] == target) return (void *)(p + i);
  }
  return (void *)0;
}

size_t g_strlen(const char *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

size_t g_wcslen(const wchar_t *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

int g_strcmp(const char *a, const char *b) {
  while (*a && (*a == *b)) { ++a; ++b; }
  return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int g_strncmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    unsigned char ca = (unsigned char)a[i];
    unsigned char cb = (unsigned char)b[i];
    if (ca != cb || ca == 0) return (int)ca - (int)cb;
  }
  return 0;
}

static inline int lo_ch(int c) {
  return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

int g_stricmp(const char *a, const char *b) {
  while (*a && lo_ch((unsigned char)*a) == lo_ch((unsigned char)*b)) {
    ++a; ++b;
  }
  return lo_ch((unsigned char)*a) - lo_ch((unsigned char)*b);
}

int g_strnicmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    int ca = lo_ch((unsigned char)a[i]);
    int cb = lo_ch((unsigned char)b[i]);
    if (ca != cb || ca == 0) return ca - cb;
  }
  return 0;
}

char *g_strcpy(char *dst, const char *src) {
  char *r = dst;
  while ((*dst++ = *src++) != 0) {}
  return r;
}

char *g_strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0;
  for (; i < n && src[i]; ++i) dst[i] = src[i];
  for (; i < n; ++i) dst[i] = 0;
  return dst;
}

char *g_strcat(char *dst, const char *src) {
  char *d = dst;
  while (*d) ++d;
  while ((*d++ = *src++) != 0) {}
  return dst;
}

char *g_strchr(const char *s, int c) {
  char ch = (char)c;
  for (;; ++s) {
    if (*s == ch) return (char *)s;
    if (!*s) return (char *)0;
  }
}

char *g_strrchr(const char *s, int c) {
  char ch = (char)c;
  const char *last = (const char *)0;
  for (;; ++s) {
    if (*s == ch) last = s;
    if (!*s) return (char *)last;
  }
}

char *g_strstr(const char *hay, const char *needle) {
  if (!*needle) return (char *)hay;
  for (; *hay; ++hay) {
    const char *h = hay, *n = needle;
    while (*h && *n && *h == *n) { ++h; ++n; }
    if (!*n) return (char *)hay;
  }
  return (char *)0;
}

size_t g_strspn(const char *s, const char *accept) {
  size_t count = 0;
  for (; *s; ++s) {
    int ok = 0;
    for (const char *a = accept; *a; ++a) {
      if (*s == *a) { ok = 1; break; }
    }
    if (!ok) break;
    ++count;
  }
  return count;
}

size_t g_strcspn(const char *s, const char *reject) {
  size_t count = 0;
  for (; *s; ++s) {
    for (const char *r = reject; *r; ++r) {
      if (*s == *r) return count;
    }
    ++count;
  }
  return count;
}

char *g_strpbrk(const char *s, const char *accept) {
  for (; *s; ++s) {
    for (const char *a = accept; *a; ++a) {
      if (*s == *a) return (char *)s;
    }
  }
  return (char *)0;
}

int g_isalpha(int c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
int g_isdigit(int c) { return (c >= '0' && c <= '9'); }
int g_isalnum(int c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
int g_iscntrl(int c) { return (c >= 0 && c < 32) || c == 127; }
int g_isspace(int c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
int g_ispunct(int c) { return (c > 32 && c < 127) && !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')); }
int g_isxdigit(int c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int g_tolower(int c) { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
int g_toupper(int c) { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }

int g_atoi(const char *s) {
  if (!s) return 0;
  while (*s == ' ' || (*s >= '\t' && *s <= '\r')) ++s;
  int sign = 1;
  if (*s == '-') { sign = -1; ++s; }
  else if (*s == '+') { ++s; }
  long long v = 0;
  while (*s >= '0' && *s <= '9') {
    v = v * 10 + (*s - '0');
    ++s;
  }
  return (int)(v * sign);
}

char *g_ultoa(unsigned long val, char *buf, int radix) {
  if (radix < 2 || radix > 36) { buf[0] = 0; return buf; }
  char tmp[66];
  int i = 0;
  if (val == 0) tmp[i++] = '0';
  while (val > 0) {
    unsigned long rem = val % (unsigned long)radix;
    tmp[i++] = (char)(rem < 10 ? ('0' + rem) : ('a' + rem - 10));
    val /= (unsigned long)radix;
  }
  int j = 0;
  while (i > 0) buf[j++] = tmp[--i];
  buf[j] = 0;
  return buf;
}

__attribute__((naked)) int g_setjmpex(void *jb, void *frame) {
  __asm__ volatile(
      "movq %rdx, 0x00(%rcx)\n"
      "movq %rbx, 0x08(%rcx)\n"
      "leaq 8(%rsp), %rax\n"
      "movq %rax, 0x10(%rcx)\n"
      "movq %rbp, 0x18(%rcx)\n"
      "movq %rsi, 0x20(%rcx)\n"
      "movq %rdi, 0x28(%rcx)\n"
      "movq %r12, 0x30(%rcx)\n"
      "movq %r13, 0x38(%rcx)\n"
      "movq %r14, 0x40(%rcx)\n"
      "movq %r15, 0x48(%rcx)\n"
      "movq (%rsp), %rax\n"
      "movq %rax, 0x50(%rcx)\n"
      "movups %xmm6, 0x60(%rcx)\n"
      "movups %xmm7, 0x70(%rcx)\n"
      "movups %xmm8, 0x80(%rcx)\n"
      "movups %xmm9, 0x90(%rcx)\n"
      "movups %xmm10, 0xa0(%rcx)\n"
      "movups %xmm11, 0xb0(%rcx)\n"
      "movups %xmm12, 0xc0(%rcx)\n"
      "movups %xmm13, 0xd0(%rcx)\n"
      "movups %xmm14, 0xe0(%rcx)\n"
      "movups %xmm15, 0xf0(%rcx)\n"
      "xorl %eax, %eax\n"
      "retq\n"
  );
}

__attribute__((naked)) void g_longjmp(void *jb, int val) {
  __asm__ volatile(
      "movl %edx, %eax\n"
      "testl %eax, %eax\n"
      "jnz 1f\n"
      "movl $1, %eax\n"
      "1:\n"
      "movq 0x08(%rcx), %rbx\n"
      "movq 0x18(%rcx), %rbp\n"
      "movq 0x20(%rcx), %rsi\n"
      "movq 0x28(%rcx), %rdi\n"
      "movq 0x30(%rcx), %r12\n"
      "movq 0x38(%rcx), %r13\n"
      "movq 0x40(%rcx), %r14\n"
      "movq 0x48(%rcx), %r15\n"
      "movups 0x60(%rcx), %xmm6\n"
      "movups 0x70(%rcx), %xmm7\n"
      "movups 0x80(%rcx), %xmm8\n"
      "movups 0x90(%rcx), %xmm9\n"
      "movups 0xa0(%rcx), %xmm10\n"
      "movups 0xb0(%rcx), %xmm11\n"
      "movups 0xc0(%rcx), %xmm12\n"
      "movups 0xd0(%rcx), %xmm13\n"
      "movups 0xe0(%rcx), %xmm14\n"
      "movups 0xf0(%rcx), %xmm15\n"
      "movq 0x10(%rcx), %rsp\n"
      "jmpq *0x50(%rcx)\n"
  );
}
