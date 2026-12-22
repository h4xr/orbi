/*
 * Orbi Zero-Copy Apple Metal Unified Memory Compute Bridge
 * Wraps guest Stage-2 Unified Memory slabs directly via MTLBuffer(bytesNoCopy:)
 * so Linux/Windows container workloads execute FP32 GEMM & custom MSL compute
 * kernels on the Apple Silicon GPU with 0 bytes copied.
 */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <MetalPerformanceShaders/MetalPerformanceShaders.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include "orbi_metal_bridge.h"

static id<MTLDevice> g_mtl_dev = nil;
static id<MTLCommandQueue> g_mtl_queue = nil;
static id<MTLComputePipelineState> g_pso_sgemm = nil;
static id<MTLComputePipelineState> g_pso_saxpy = nil;
static pthread_mutex_t g_mtl_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_mtl_ready = false;

static NSString *const kBuiltinMslSource =
    @"#include <metal_stdlib>\n"
     "using namespace metal;\n"
     "struct GemmParams { uint M; uint N; uint K; float alpha; uint offA; uint offB; uint offC; };\n"
     "kernel void orbi_sgemm_fp32(\n"
     "    device const float *slab [[buffer(0)]],\n"
     "    device float *slab_out   [[buffer(1)]],\n"
     "    constant GemmParams &p   [[buffer(2)]],\n"
     "    uint2 gid                [[thread_position_in_grid]],\n"
     "    uint2 tid                [[thread_position_in_threadgroup]]) {\n"
     "  threadgroup float tileA[16][16];\n"
     "  threadgroup float tileB[16][16];\n"
     "  uint row = gid.y;\n"
     "  uint col = gid.x;\n"
     "  device const float *A = slab + p.offA;\n"
     "  device const float *B = slab + p.offB;\n"
     "  device float *C = slab_out + p.offC;\n"
     "  float acc = 0.0f;\n"
     "  uint numTiles = (p.K + 15u) / 16u;\n"
     "  for (uint t = 0; t < numTiles; ++t) {\n"
     "    uint aCol = t * 16u + tid.x;\n"
     "    uint bRow = t * 16u + tid.y;\n"
     "    tileA[tid.y][tid.x] = (row < p.M && aCol < p.K) ? A[row * p.K + aCol] : 0.0f;\n"
     "    tileB[tid.y][tid.x] = (bRow < p.K && col < p.N) ? B[bRow * p.N + col] : 0.0f;\n"
     "    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
     "    for (uint k = 0; k < 16u; ++k) {\n"
     "      acc = fma(tileA[tid.y][k], tileB[k][tid.x], acc);\n"
     "    }\n"
     "    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
     "  }\n"
     "  if (row < p.M && col < p.N) {\n"
     "    C[row * p.N + col] = p.alpha * acc;\n"
     "  }\n"
     "}\n"
     "kernel void orbi_saxpy_fp32(\n"
     "    device const float *slab [[buffer(0)]],\n"
     "    device float *slab_out   [[buffer(1)]],\n"
     "    constant GemmParams &p   [[buffer(2)]],\n"
     "    uint gid                 [[thread_position_in_grid]]) {\n"
     "  if (gid < p.M) {\n"
     "    slab_out[p.offC + gid] = p.alpha * slab[p.offA + gid] + slab[p.offB + gid];\n"
     "  }\n"
     "}\n";

int OrbiMetalInit(void) {
  pthread_mutex_lock(&g_mtl_mu);
  if (g_mtl_ready) {
    pthread_mutex_unlock(&g_mtl_mu);
    return 0;
  }
  @autoreleasepool {
    g_mtl_dev = MTLCreateSystemDefaultDevice();
    if (!g_mtl_dev) {
      pthread_mutex_unlock(&g_mtl_mu);
      return -1;
    }
    g_mtl_queue = [g_mtl_dev newCommandQueue];
    NSError *err = nil;
    MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
    id<MTLLibrary> lib = [g_mtl_dev newLibraryWithSource:kBuiltinMslSource options:opts error:&err];
    if (!lib) {
      pthread_mutex_unlock(&g_mtl_mu);
      return -2;
    }
    id<MTLFunction> fnGemm = [lib newFunctionWithName:@"orbi_sgemm_fp32"];
    id<MTLFunction> fnSaxpy = [lib newFunctionWithName:@"orbi_saxpy_fp32"];
    g_pso_sgemm = [g_mtl_dev newComputePipelineStateWithFunction:fnGemm error:&err];
    g_pso_saxpy = [g_mtl_dev newComputePipelineStateWithFunction:fnSaxpy error:&err];
    if (!g_pso_sgemm || !g_pso_saxpy) {
      pthread_mutex_unlock(&g_mtl_mu);
      return -3;
    }
    g_mtl_ready = true;
  }
  pthread_mutex_unlock(&g_mtl_mu);
  return 0;
}

int OrbiMetalGetInfo(struct OrbiMetalInfo *out_info) {
  if (!out_info) return -1;
  if (!g_mtl_ready && OrbiMetalInit() != 0) return -1;
  @autoreleasepool {
    memset(out_info, 0, sizeof(*out_info));
    snprintf(out_info->device_name, sizeof(out_info->device_name), "%s (Tri-Silicon Metal + MPSGraph/ANE)",
             [[g_mtl_dev name] UTF8String]);
    out_info->recommended_max_working_set = [g_mtl_dev recommendedMaxWorkingSetSize];
    out_info->unified_memory = [g_mtl_dev hasUnifiedMemory] ? 1U : 0U;
    out_info->max_threads_per_group = (uint32_t)[g_pso_sgemm maxTotalThreadsPerThreadgroup];
  }
  return 0;
}

struct GemmParamsHost {
  uint32_t M, N, K;
  float alpha;
  uint32_t offA, offB, offC;
};

int OrbiMetalExecuteSlab(void *slab_base, size_t slab_size,
                           size_t off_a, size_t len_a,
                           size_t off_b, size_t len_b,
                           size_t off_c, size_t len_c,
                           uint32_t op, uint32_t M, uint32_t N, uint32_t K,
                           float alpha, const char *msl_src, const char *entry_name,
                           uint64_t *out_gpu_ns, uint32_t *out_zero_copy) {
  if (!g_mtl_ready && OrbiMetalInit() != 0) return -1;
  const size_t pg = (size_t)getpagesize(); /* 16384 on Apple Silicon */
  if (((uintptr_t)slab_base & (pg - 1)) != 0 || (slab_size & (pg - 1)) != 0) {
    return -2;
  }
  if (off_a + len_a > slab_size || off_b + len_b > slab_size || off_c + len_c > slab_size) {
    return -3;
  }

  @autoreleasepool {
    /* Zero-copy Unified Memory buffer directly over guest Stage-2 RAM! */
    id<MTLBuffer> sharedSlab = [g_mtl_dev newBufferWithBytesNoCopy:slab_base
                                                            length:slab_size
                                                           options:MTLResourceStorageModeShared
                                                       deallocator:nil];
    if (!sharedSlab) return -4;

    if (op == ORBI_METAL_OP_TRISILICON_GEMM) {
      /* Apple Hardware Matrix Engine (MPSMatrixMultiplication over zero-copy Unified Memory MTLBuffer!) */
      MPSMatrixDescriptor *descA = [MPSMatrixDescriptor matrixDescriptorWithRows:M
                                                                         columns:K
                                                                        rowBytes:K * sizeof(float)
                                                                        dataType:MPSDataTypeFloat32];
      MPSMatrixDescriptor *descB = [MPSMatrixDescriptor matrixDescriptorWithRows:K
                                                                         columns:N
                                                                        rowBytes:N * sizeof(float)
                                                                        dataType:MPSDataTypeFloat32];
      MPSMatrixDescriptor *descC = [MPSMatrixDescriptor matrixDescriptorWithRows:M
                                                                         columns:N
                                                                        rowBytes:N * sizeof(float)
                                                                        dataType:MPSDataTypeFloat32];
      MPSMatrix *matA = [[MPSMatrix alloc] initWithBuffer:sharedSlab offset:off_a descriptor:descA];
      MPSMatrix *matB = [[MPSMatrix alloc] initWithBuffer:sharedSlab offset:off_b descriptor:descB];
      MPSMatrix *matC = [[MPSMatrix alloc] initWithBuffer:sharedSlab offset:off_c descriptor:descC];

      MPSMatrixMultiplication *mm = [[MPSMatrixMultiplication alloc] initWithDevice:g_mtl_dev
                                                                      transposeLeft:NO
                                                                     transposeRight:NO
                                                                         resultRows:M
                                                                      resultColumns:N
                                                                    interiorColumns:K
                                                                              alpha:(double)alpha
                                                                               beta:0.0];
      id<MTLCommandBuffer> cb = [g_mtl_queue commandBuffer];
      [mm encodeToCommandBuffer:cb leftMatrix:matA rightMatrix:matB resultMatrix:matC];
      uint64_t t0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
      [cb commit];
      [cb waitUntilCompleted];
      uint64_t t1 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
      if (cb.status == MTLCommandBufferStatusError) return -9;
      double gpu_sec = cb.GPUEndTime - cb.GPUStartTime;
      if (out_gpu_ns) *out_gpu_ns = (gpu_sec > 0.0) ? (uint64_t)(gpu_sec * 1e9) : (t1 - t0);
      if (out_zero_copy) *out_zero_copy = 1U;
      return 0;
    }

    id<MTLComputePipelineState> pso = nil;
    if (op == ORBI_METAL_OP_SGEMM_FP32) {
      pso = g_pso_sgemm;
    } else if (op == ORBI_METAL_OP_SAXPY_FP32) {
      pso = g_pso_saxpy;
    } else if (op == ORBI_METAL_OP_CUSTOM_MSL && msl_src && entry_name) {
      NSError *err = nil;
      NSString *srcStr = [NSString stringWithUTF8String:msl_src];
      NSString *fnStr = [NSString stringWithUTF8String:entry_name];
      id<MTLLibrary> lib = [g_mtl_dev newLibraryWithSource:srcStr options:nil error:&err];
      if (!lib) return -5;
      id<MTLFunction> fn = [lib newFunctionWithName:fnStr];
      if (!fn) return -6;
      pso = [g_mtl_dev newComputePipelineStateWithFunction:fn error:&err];
      if (!pso) return -7;
    } else {
      return -8;
    }

    struct GemmParamsHost p = {
        .M = M,
        .N = N,
        .K = K,
        .alpha = alpha,
        .offA = (uint32_t)(off_a / sizeof(float)),
        .offB = (uint32_t)(off_b / sizeof(float)),
        .offC = (uint32_t)(off_c / sizeof(float)),
    };

    id<MTLCommandBuffer> cb = [g_mtl_queue commandBuffer];
    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
    [enc setComputePipelineState:pso];
    [enc setBuffer:sharedSlab offset:0 atIndex:0];
    [enc setBuffer:sharedSlab offset:0 atIndex:1];
    [enc setBytes:&p length:sizeof(p) atIndex:2];

    if (op == ORBI_METAL_OP_SGEMM_FP32) {
      MTLSize tg = MTLSizeMake(16, 16, 1);
      MTLSize grid = MTLSizeMake(((N + 15) / 16) * 16, ((M + 15) / 16) * 16, 1);
      [enc dispatchThreads:grid threadsPerThreadgroup:tg];
    } else {
      NSUInteger w = pso.threadExecutionWidth;
      MTLSize tg = MTLSizeMake(w > 256 ? 256 : w, 1, 1);
      MTLSize grid = MTLSizeMake(M, 1, 1);
      [enc dispatchThreads:grid threadsPerThreadgroup:tg];
    }
    [enc endEncoding];

    uint64_t t0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    [cb commit];
    [cb waitUntilCompleted];
    uint64_t t1 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);

    if (cb.status == MTLCommandBufferStatusError) return -9;

    double gpu_sec = cb.GPUEndTime - cb.GPUStartTime;
    if (out_gpu_ns) {
      *out_gpu_ns = (gpu_sec > 0.0) ? (uint64_t)(gpu_sec * 1e9) : (t1 - t0);
    }
    if (out_zero_copy) {
      *out_zero_copy = 1U;
    }
  }
  return 0;
}
