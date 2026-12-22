#ifndef BLINK_ORBI_SANDBOX_H_
#define BLINK_ORBI_SANDBOX_H_

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include "../../../src/orbi_rr.h"

struct Machine;
struct System;

extern uint64_t g_orbi_mem_limit_bytes;
extern long g_orbi_mem_limit_pages;
extern atomic_long g_orbi_rss_hwm_pages;
extern bool g_orbi_chaos;

void OrbiInitLimitsFromEnv(void);
void OrbiEnterSandboxIfConfigured(const char *rootfs_prefix);
void OrbiChaosPoint(void);

/* Demand-paged sparse VMAs for AddressSanitizer / TSan / >=256MB MAP_NORESERVE */
int64_t OrbiAllocSparseAddr(int64_t size);
void OrbiRecordLazyVma(int64_t start, int64_t size, uint64_t pte_key);
bool OrbiLookupLazyVma(uint64_t page, uint64_t *out_key);

#endif /* BLINK_ORBI_SANDBOX_H_ */
