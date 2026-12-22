#ifndef ORBI_RR_H_
#define ORBI_RR_H_

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

enum OrbiClockKind {
  ORBI_CLK_REALTIME = 0,
  ORBI_CLK_MONOTONIC = 1,
  ORBI_CLK_GETTIMEOFDAY = 2,
  ORBI_CLK_TIME_SEC = 3,
  ORBI_CLK_RDTSC = 4,
};

extern bool g_orbi_rr_enabled;
extern bool g_orbi_sched_rr_enabled;
extern bool g_orbi_warp_enabled;
extern bool g_orbi_weak_memory;
extern _Thread_local int g_orbi_sb_count;
extern atomic_uint_fast64_t g_orbi_chaos_hits;

void OrbiRrInit(void);
void OrbiRrFlush(void);
void OrbiRrRegisterThread(void);
void OrbiRrUnregisterThread(void);

double OrbiRrGetWarpFactor(void);
int64_t OrbiRrGetVirtualOffsetNs(void);
int64_t OrbiRrNowVirtMonoNs(void);

/* Idle-gated discrete-event blocking & virtual time-warp */
void OrbiRrEnterBlocking(int64_t wake_virt_mono_ns);
void OrbiRrLeaveBlocking(void);
bool OrbiRrIdleTick(int64_t my_wake_virt_mono_ns);
int OrbiRrSleepNs(int64_t req_ns, int64_t *rem_ns);

/* Deterministic clock, RDTSC/CNTVCT, and CSPRNG record/replay */
int OrbiRrClockGettime(int kind, clockid_t host_clk, struct timespec *out);
uint64_t OrbiRrReadCounter(uint64_t raw_host_ticks, uint64_t freq_hz);
bool OrbiRrRandom(void *buf, size_t len);

/* Deterministic RLE Thread-Turn Schedule Recording & Replay */
uint32_t OrbiRrAllocTidSeq(void);
void OrbiRrBindTidSeq(uint32_t seq);
uint32_t OrbiRrGetTidSeq(void);
void OrbiRrSchedBegin(void);
void OrbiRrSchedEndEx(bool committed);
static inline void OrbiRrSchedEnd(void) { OrbiRrSchedEndEx(true); }

/* Strict-FIFO Byte-Exact x86-TSO / Weak-Memory Store Buffer */
uint8_t OrbiWeakLoad8(uint8_t *p);
uint16_t OrbiWeakLoad16(uint8_t *p);
uint32_t OrbiWeakLoad32(uint8_t *p);
uint64_t OrbiWeakLoad64(uint8_t *p);
void OrbiWeakStore8(uint8_t *p, uint64_t x);
void OrbiWeakStore16(uint8_t *p, uint64_t x);
void OrbiWeakStore32(uint8_t *p, uint64_t x);
void OrbiWeakStore64(uint8_t *p, uint64_t x);
void OrbiWeakFenceFlush(void);
static inline void OrbiWeakFlushIfPending(void) {
  if (__builtin_expect(g_orbi_sb_count > 0, 0)) OrbiWeakFenceFlush();
}

#ifdef __cplusplus
}
#endif

#endif /* ORBI_RR_H_ */
