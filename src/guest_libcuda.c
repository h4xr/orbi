/*
 * Orbi Drop-In Freestanding Linux Guest CUDA Driver (`libcuda.so.1`)
 * Zero libc / GLIBC / musl dependency (-nostdlib -shared -fPIC) so a single binary
 * per ISA (`aarch64` and `x86_64`) loads cleanly into glibc (Ubuntu/Debian/Python)
 * and musl (Alpine) containers alike.
 */
#include <stddef.h>
#include <stdint.h>

#define ORBI_METAL_IOC_INFO     0x4D4200UL
#define ORBI_METAL_IOC_DISPATCH 0x4D4201UL
#define ORBI_METAL_OP_TRISILICON_GEMM 4U

static inline long sys_open_rw(const char *path) {
  long ret;
#if defined(__aarch64__)
  register long x8 __asm__("x8") = 56; /* __NR_openat */
  register long x0 __asm__("x0") = -100; /* AT_FDCWD */
  register long x1 __asm__("x1") = (long)path;
  register long x2 __asm__("x2") = 2; /* O_RDWR */
  register long x3 __asm__("x3") = 0;
  __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8), "0"(x0), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
  ret = x0;
#elif defined(__x86_64__)
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(257L /* __NR_openat */), "D"(-100L), "S"(path), "d"(2L /* O_RDWR */), "r"(r10)
                   : "rcx", "r11", "memory");
#endif
  return ret < 0 ? -1 : ret;
}

static inline long sys_ioctl3(int fd, unsigned long req, void *arg) {
  long ret;
#if defined(__aarch64__)
  register long x8 __asm__("x8") = 29; /* __NR_ioctl */
  register long x0 __asm__("x0") = fd;
  register long x1 __asm__("x1") = (long)req;
  register long x2 __asm__("x2") = (long)arg;
  __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8), "0"(x0), "r"(x1), "r"(x2) : "memory", "cc");
  ret = x0;
#elif defined(__x86_64__)
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(16L /* __NR_ioctl */), "D"((long)fd), "S"(req), "d"(arg)
                   : "rcx", "r11", "memory");
#endif
  return ret < 0 ? -1 : 0;
}

static inline void *sys_mmap_anon(size_t len) {
  long ret;
#if defined(__aarch64__)
  register long x8 __asm__("x8") = 222; /* __NR_mmap */
  register long x0 __asm__("x0") = 0;
  register long x1 __asm__("x1") = (long)len;
  register long x2 __asm__("x2") = 3;   /* PROT_READ | PROT_WRITE */
  register long x3 __asm__("x3") = 0x22;/* MAP_PRIVATE | MAP_ANONYMOUS */
  register long x4 __asm__("x4") = -1;
  register long x5 __asm__("x5") = 0;
  __asm__ volatile("svc #0"
                   : "=r"(x0)
                   : "r"(x8), "0"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "memory", "cc");
  ret = x0;
#elif defined(__x86_64__)
  register long r10 __asm__("r10") = 0x22L;
  register long r8 __asm__("r8") = -1L;
  register long r9 __asm__("r9") = 0L;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(9L /* __NR_mmap */), "D"(0L), "S"(len), "d"(3L), "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
#endif
  return (ret < 0 && ret > -4096) ? (void *)-1 : (void *)ret;
}

static inline void sys_munmap_p(void *p, size_t len) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = 215; /* __NR_munmap */
  register long x0 __asm__("x0") = (long)p;
  register long x1 __asm__("x1") = (long)len;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
#elif defined(__x86_64__)
  long ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(11L), "D"(p), "S"(len) : "rcx", "r11", "memory");
  (void)ret;
#endif
}

static inline void c_zero(void *dst, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  for (size_t i = 0; i < n; ++i) d[i] = 0;
}

static inline void c_copy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static inline size_t c_strlen(const char *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

typedef int CUresult;
typedef int CUdevice;
typedef void *CUcontext;
typedef uint64_t CUdeviceptr;

struct OrbiMetalInfo {
  char device_name[128];
  uint64_t recommended_max_working_set;
  uint32_t unified_memory;
  uint32_t max_threads_per_group;
};

struct OrbiMetalDispatchReq {
  uint32_t op, M, N, K;
  float alpha;
  uint32_t _pad;
  uint64_t va_a, va_b, va_c, va_msl_src, va_entry_name;
  uint64_t out_gpu_ns;
  uint32_t out_zero_copy;
  int32_t  out_status;
};

struct AllocRec {
  uint64_t va;
  size_t len;
};
static struct AllocRec g_allocs[256];
static int g_metal_fd = -1;
static struct OrbiMetalInfo g_info;

__attribute__((visibility("default")))
CUresult cuInit(unsigned int flags) {
  (void)flags;
  if (g_metal_fd < 0) {
    g_metal_fd = (int)sys_open_rw("/dev/orbi-metal");
    if (g_metal_fd < 0) return 100; /* CUDA_ERROR_NO_DEVICE */
    sys_ioctl3(g_metal_fd, ORBI_METAL_IOC_INFO, &g_info);
  }
  return 0; /* CUDA_SUCCESS */
}

__attribute__((visibility("default")))
CUresult cuDriverGetVersion(int *driverVersion) {
  if (!driverVersion) return 1;
  *driverVersion = 12060; /* CUDA 12.6 compatible */
  return 0;
}

__attribute__((visibility("default")))
CUresult cuDeviceGetCount(int *count) {
  if (g_metal_fd < 0 && cuInit(0) != 0) {
    if (count) *count = 0;
    return 100;
  }
  if (count) *count = 1;
  return 0;
}

__attribute__((visibility("default")))
CUresult cuDeviceGet(CUdevice *device, int ordinal) {
  if (ordinal != 0 || !device) return 101;
  *device = 0;
  return 0;
}

__attribute__((visibility("default")))
CUresult cuDeviceGetName(char *name, int len, CUdevice dev) {
  (void)dev;
  if (g_metal_fd < 0 && cuInit(0) != 0) return 100;
  if (!name || len <= 0) return 1;
  size_t sl = c_strlen(g_info.device_name);
  if (sl >= (size_t)len) sl = (size_t)len - 1;
  c_copy(name, g_info.device_name, sl);
  name[sl] = '\0';
  return 0;
}

__attribute__((visibility("default")))
CUresult cuDeviceTotalMem_v2(size_t *bytes, CUdevice dev) {
  (void)dev;
  if (g_metal_fd < 0 && cuInit(0) != 0) return 100;
  if (bytes) *bytes = (size_t)g_info.recommended_max_working_set;
  return 0;
}

__attribute__((visibility("default")))
CUresult cuCtxCreate_v2(CUcontext *pctx, unsigned int flags, CUdevice dev) {
  (void)flags; (void)dev;
  if (g_metal_fd < 0 && cuInit(0) != 0) return 100;
  if (pctx) *pctx = (void *)0x1;
  return 0;
}

__attribute__((visibility("default")))
CUresult cuCtxSynchronize(void) {
  return 0;
}

__attribute__((visibility("default")))
CUresult cuMemAlloc_v2(CUdeviceptr *dptr, size_t bytesize) {
  if (!dptr || bytesize == 0) return 1;
  size_t aligned = ((bytesize + 4096UL) + 65535UL) & ~65535UL;
  uint8_t *raw = (uint8_t *)sys_mmap_anon(aligned);
  if (raw == (uint8_t *)-1) return 2; /* CUDA_ERROR_OUT_OF_MEMORY */
  *(size_t *)raw = aligned;
  *dptr = (CUdeviceptr)(uintptr_t)(raw + 4096UL);
  return 0;
}

__attribute__((visibility("default")))
CUresult cuMemFree_v2(CUdeviceptr dptr) {
  if (!dptr) return 0;
  uint8_t *raw = (uint8_t *)(uintptr_t)(dptr - 4096UL);
  size_t aligned = *(size_t *)raw;
  sys_munmap_p(raw, aligned);
  return 0;
}

__attribute__((visibility("default")))
CUresult cuMemcpyHtoD_v2(CUdeviceptr dstDevice, const void *srcHost, size_t ByteCount) {
  if ((const void *)dstDevice != srcHost) {
    c_copy((void *)dstDevice, srcHost, ByteCount);
  }
  return 0;
}

__attribute__((visibility("default")))
CUresult cuMemcpyDtoH_v2(void *dstHost, CUdeviceptr srcDevice, size_t ByteCount) {
  if (dstHost != (const void *)srcDevice) {
    c_copy(dstHost, (const void *)srcDevice, ByteCount);
  }
  return 0;
}

/* Drop-in Tri-Silicon SGEMM (`C = alpha * A * B`) executing on MPSGraph (Metal GPU + ANE)! */
__attribute__((visibility("default")))
CUresult cuOrbiTriSiliconSgemm(uint32_t M, uint32_t N, uint32_t K, float alpha,
                               CUdeviceptr dA, CUdeviceptr dB, CUdeviceptr dC,
                               uint64_t *out_hw_ns, uint32_t *out_zero_copy) {
  if (g_metal_fd < 0 && cuInit(0) != 0) return 100;
  struct OrbiMetalDispatchReq req;
  c_zero(&req, sizeof(req));
  req.op = ORBI_METAL_OP_TRISILICON_GEMM;
  req.M = M; req.N = N; req.K = K; req.alpha = alpha;
  req.va_a = dA; req.va_b = dB; req.va_c = dC;
  if (sys_ioctl3(g_metal_fd, ORBI_METAL_IOC_DISPATCH, &req) != 0) return 700;
  if (out_hw_ns) *out_hw_ns = req.out_gpu_ns;
  if (out_zero_copy) *out_zero_copy = req.out_zero_copy;
  return 0;
}
