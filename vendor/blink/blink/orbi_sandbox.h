#ifndef BLINK_ORBI_SANDBOX_H_
#define BLINK_ORBI_SANDBOX_H_

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

extern uint64_t g_orbi_mem_limit_bytes;
extern long g_orbi_mem_limit_pages;
extern atomic_long g_orbi_rss_hwm_pages;
extern bool g_orbi_chaos;

void OrbiInitLimitsFromEnv(void);
void OrbiEnterSandboxIfConfigured(const char *rootfs_prefix);
void OrbiChaosPoint(void);

#endif /* BLINK_ORBI_SANDBOX_H_ */
