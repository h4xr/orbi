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

enum OrbiIoOp {
  ORBI_IO_SOCKET       = 1,
  ORBI_IO_SOCKETPAIR   = 2,
  ORBI_IO_ACCEPT       = 3,
  ORBI_IO_CONNECT      = 4,
  ORBI_IO_BIND         = 5,
  ORBI_IO_LISTEN       = 6,
  ORBI_IO_SHUTDOWN     = 7,
  ORBI_IO_SETSOCKOPT   = 8,
  ORBI_IO_GETSOCKOPT   = 9,
  ORBI_IO_SOCKNAME     = 10,
  ORBI_IO_SEND         = 11,
  ORBI_IO_RECV         = 12,
  ORBI_IO_RECVMSG      = 13,
  ORBI_IO_IOCTL        = 20,
};

extern bool g_orbi_rr_enabled;
extern bool g_orbi_sched_rr_enabled;
extern bool g_orbi_warp_enabled;
extern bool g_orbi_weak_memory;
extern bool g_orbi_rr_recorded_chaos;
extern _Thread_local int g_orbi_sb_count;
extern atomic_uint_fast64_t g_orbi_chaos_hits;
extern atomic_uint_fast64_t g_orbi_chaos_delays;
extern atomic_uint_fast64_t g_orbi_chaos_sites;
extern bool g_orbi_chaos_stats;

void OrbiChaosNoteSite(uint64_t pc, bool delayed);
void OrbiChaosPrintSummaryIfRequested(void);

void OrbiRrInit(void);
void OrbiRrFlush(void);
void OrbiRrRecordExit(int exit_code);
void OrbiRrOnExecArgs(const char *prog, char *const argv[]);
void OrbiRrNoteChaosEnabled(void);
uint32_t OrbiRrNextChildProcKey(void);
void OrbiRrSetProcKey(uint32_t proc_key);
int OrbiMoveToHighFd(int fd, int min_fd);

bool OrbiRrIsRecord(void);
bool OrbiRrIsReplay(void);
bool OrbiRrHasVsocks(void);
bool OrbiRrShouldReplayChaos(void);
void OrbiOnSocketChaosReplayActive(bool enable);
void OrbiRrWaitTidStarted(uint32_t seq);

/* Stateful Per-Socket Stream & Readiness Virtualization (TCP/UDP/Unix/TLS/epoll/poll/select) */
int32_t OrbiVsockAllocId(void);
void OrbiVsockRecord(int32_t vsock_id, uint16_t io_op, int32_t sub_vsock_id,
                     int64_t ret_val, int32_t err_val,
                     const void *aux, uint32_t aux_len);
int64_t OrbiVsockReplay(int32_t vsock_id, uint16_t io_op, int32_t *out_sub_vsock_id,
                        int32_t *out_err, const uint8_t **out_aux, uint32_t *out_aux_len);
uint32_t OrbiVsockPollEvents(int32_t vsock_id, uint32_t want_epoll_events);
bool OrbiVsockAnyRemainingWork(void);
void OrbiVsockCheckIdleExhausted(void);
void OrbiVsockNoteSelfBind(int32_t vsock_id, uint16_t port_host_order);
bool OrbiVsockCheckSelfConnectRecord(int32_t cli_vsock_id, uint16_t dst_port_host_order);
void OrbiVsockNoteSelfClientPort(uint16_t src_port_host_order);
bool OrbiVsockConsumeSelfClientPort(uint16_t peer_port_host_order);
bool OrbiVsockIsSelfLoopReplay(int32_t vsock_id);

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

/* Deterministic clock, RDTSC/CNTVCT, CSPRNG, and futex-timeout record/replay */
int OrbiRrClockGettime(int kind, clockid_t host_clk, struct timespec *out);
int OrbiRrPeekClockGettime(int kind, clockid_t host_clk, struct timespec *out);
uint64_t OrbiRrReadCounter(uint64_t raw_host_ticks, uint64_t freq_hz);
bool OrbiRrRandom(void *buf, size_t len);
void OrbiRrRecordFutexTimeout(bool timed_out);
int OrbiRrReplayFutexTimeout(void); /* -1 = run live, 0 = wait for wake (no ETIMEDOUT), 1 = return ETIMEDOUT */

/* Shared Per-Container Process Metadata Table for Cross-PID /proc/<pid>/... */
void OrbiProcShmInitPath(const char *shm_path);
const char *OrbiProcShmGetPath(void);
void OrbiProcTableUpdateSelf(const char *guest_exe,
                             const char *cmdline, size_t cmdline_len,
                             const char *envbuf, size_t env_len);
void OrbiProcTableNoteExec(void);
void OrbiProcTablePreRegisterChild(int32_t child_pid, const char *guest_exe,
                                   const char *cmdline, size_t cmdline_len,
                                   const char *envbuf, size_t env_len);
void OrbiProcTableRecordTermSig(int32_t pid, int lsig);
int OrbiProcTableConsumeTermSig(int32_t pid);
bool OrbiProcTableLookup(int32_t pid, int32_t *out_ppid,
                         char out_comm[32], char out_exe[256],
                         const char **out_cmd, size_t *out_cmd_len,
                         const char **out_env, size_t *out_env_len);
int OrbiProcTableListPids(int32_t *out_pids, int max_pids);

/* Deterministic RLE Thread-Turn Schedule Recording & Replay */
uint32_t OrbiRrAllocTidSeq(void);
void OrbiRrBindTidSeq(uint32_t seq);
uint32_t OrbiRrGetTidSeq(void);
void OrbiRrSchedBeginAddr(const void *addr);
static inline void OrbiRrSchedBegin(void) { OrbiRrSchedBeginAddr(NULL); }
void OrbiRrSchedEndEx(bool committed);
static inline void OrbiRrSchedEnd(void) { OrbiRrSchedEndEx(true); }
void OrbiRrMarkFutexAddr(uintptr_t addr);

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
