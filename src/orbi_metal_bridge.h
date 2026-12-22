#ifndef ORBI_METAL_BRIDGE_H_
#define ORBI_METAL_BRIDGE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Guest ABI structure passed to ioctl(fd, ORBI_METAL_IOC_DISPATCH, &req) on /dev/orbi-metal */
#define ORBI_METAL_IOC_INFO     0x4D4200UL
#define ORBI_METAL_IOC_DISPATCH 0x4D4201UL

#define ORBI_METAL_OP_SGEMM_FP32      1U /* C[M,N] = alpha * A[M,K] * B[K,N] (Custom Tiled Metal) */
#define ORBI_METAL_OP_SAXPY_FP32      2U /* C[i]   = alpha * A[i] + B[i]                          */
#define ORBI_METAL_OP_CUSTOM_MSL      3U /* Runtime-compiled custom MSL compute kernel            */
#define ORBI_METAL_OP_TRISILICON_GEMM 4U /* Apple MPSGraph Matrix Engine (Metal GPU + ANE Graph)  */

struct OrbiMetalInfo {
  char device_name[128];
  uint64_t recommended_max_working_set;
  uint32_t unified_memory;
  uint32_t max_threads_per_group;
};

struct OrbiMetalDispatchReq {
  uint32_t op;
  uint32_t M;
  uint32_t N;
  uint32_t K;
  float alpha;
  uint32_t _pad;
  uint64_t va_a;          /* Guest virtual address of buffer A (zero-copy!) */
  uint64_t va_b;          /* Guest virtual address of buffer B (zero-copy!) */
  uint64_t va_c;          /* Guest virtual address of output C (zero-copy!) */
  uint64_t va_msl_src;    /* Optional guest VA of custom MSL source string  */
  uint64_t va_entry_name; /* Optional guest VA of custom kernel entry name  */
  uint64_t out_gpu_ns;    /* Returned hardware GPU execution time in ns     */
  uint32_t out_zero_copy; /* 1 when backed by MTLBuffer(bytesNoCopy:)       */
  int32_t  out_status;
};

int OrbiMetalInit(void);
int OrbiMetalGetInfo(struct OrbiMetalInfo *out_info);
int OrbiMetalExecuteSlab(void *slab_base, size_t slab_size,
                           size_t off_a, size_t len_a,
                           size_t off_b, size_t len_b,
                           size_t off_c, size_t len_c,
                           uint32_t op, uint32_t M, uint32_t N, uint32_t K,
                           float alpha, const char *msl_src, const char *entry_name,
                           uint64_t *out_gpu_ns, uint32_t *out_zero_copy);

#ifdef __cplusplus
}
#endif

#endif /* ORBI_METAL_BRIDGE_H_ */
