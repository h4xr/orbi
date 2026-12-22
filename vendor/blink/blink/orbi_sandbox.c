#include "orbi_sandbox.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#ifdef __APPLE__
extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
#endif

uint64_t g_orbi_mem_limit_bytes = 0;
long g_orbi_mem_limit_pages = 0;
atomic_long g_orbi_rss_hwm_pages = 0;
bool g_orbi_chaos = false;

#include <sched.h>

void OrbiChaosPoint(void) {
  if (!g_orbi_chaos) return;
  /* Probabilistic Concurrency Testing (PCT) scheduler perturbation:
     fast xorshift PRNG injects rare 60-200 us thread delays at C++ atomic/futex points
     while sibling threads run unthrottled, opening narrow UAF/reload race windows. */
  static _Thread_local uint32_t rng = 0;
  if (!rng) rng = (uint32_t)(uintptr_t)&rng ^ 0x9e3779b9U;
  rng ^= rng << 13;
  rng ^= rng >> 17;
  rng ^= rng << 5;
  if ((rng & 0x7ffU) == 0) {
    /* Multi-ms stall (~4ms) spans full SSL_CTX / allocator reload windows */
    usleep(3500 + (rng & 0xfffU));
  } else if ((rng & 0x3ffU) == 1) {
    usleep(50 + (rng & 0x7fU));
  } else if ((rng & 0x3fU) == 2) {
    sched_yield();
  }
}

void OrbiInitLimitsFromEnv(void) {
  const char *chaos_str = getenv("ORBI_CHAOS");
  if (chaos_str && strcmp(chaos_str, "1") == 0) {
    g_orbi_chaos = true;
    unsetenv("ORBI_CHAOS");
  }
  const char *mem_mb_str = getenv("ORBI_MEM_MB");
  if (mem_mb_str && mem_mb_str[0]) {
    double mb = strtod(mem_mb_str, NULL);
    if (mb > 0.0) {
      g_orbi_mem_limit_bytes = (uint64_t)(mb * 1024.0 * 1024.0);
      g_orbi_mem_limit_pages = (long)(g_orbi_mem_limit_bytes / 4096ULL);
      if (g_orbi_mem_limit_pages < 1) g_orbi_mem_limit_pages = 1;
    }
  }
}

void OrbiEnterSandboxIfConfigured(const char *rootfs_prefix) {
  OrbiInitLimitsFromEnv();
#ifdef __APPLE__
  const char *enable = getenv("ORBI_SANDBOX");
  if (!enable || strcmp(enable, "0") == 0) {
    unsetenv("ORBI_MEM_MB");
    return;
  }
  if (!rootfs_prefix || !rootfs_prefix[0]) {
    fprintf(stderr, "[orbi] error: ORBI_SANDBOX=1 requires a container rootfs (-C / BLINK_PREFIX)\n");
    _exit(98);
  }

  char real_root[PATH_MAX];
  if (!realpath(rootfs_prefix, real_root)) {
    fprintf(stderr, "[orbi] error: failed to resolve container rootfs '%s'\n", rootfs_prefix);
    _exit(98);
  }

  const char *allow_net = getenv("ORBI_ALLOW_NET");
  const char *allow_port = getenv("ORBI_PORT");
  const char *mem_mb_str = getenv("ORBI_MEM_MB");

  if (mem_mb_str && atoi(mem_mb_str) > 0) {
    struct rlimit rl;
    rlim_t bytes = (rlim_t)atol(mem_mb_str) * 1024ULL * 1024ULL;
    rl.rlim_cur = bytes;
    rl.rlim_max = bytes;
    setrlimit(RLIMIT_DATA, &rl);
  }

  char net_rules[1024];
  if (allow_net && strcmp(allow_net, "1") == 0) {
    snprintf(net_rules, sizeof(net_rules),
             "(allow network-bind)\n"
             "(allow network-inbound)\n"
             "(allow network-outbound)\n");
  } else if (allow_port && atoi(allow_port) > 0) {
    int port = atoi(allow_port);
    snprintf(net_rules, sizeof(net_rules),
             "(allow network-bind (local ip \"*:%d\"))\n"
             "(allow network-inbound (local ip \"*:%d\"))\n"
             "(allow network-bind (local ip \"localhost:*\"))\n"
             "(allow network-inbound (local ip \"localhost:*\"))\n"
             "(allow network-outbound (remote ip \"localhost:*\"))\n"
             "(allow network-outbound (remote unix-socket))\n",
             port, port);
  } else {
    // Loopback-only inside container; zero external network access
    snprintf(net_rules, sizeof(net_rules),
             "(allow network-bind (local ip \"localhost:*\"))\n"
             "(allow network-inbound (local ip \"localhost:*\"))\n"
             "(allow network-outbound (remote ip \"localhost:*\"))\n");
  }

  char vol_rules[4096] = "";
  const char *vols_env = getenv("ORBI_VOLUMES");
  if (vols_env && vols_env[0]) {
    size_t vpos = 0;
    char *vcopy = strdup(vols_env);
    char *save_l = NULL;
    for (char *line = strtok_r(vcopy, "\n", &save_l); line;
         line = strtok_r(NULL, "\n", &save_l)) {
      char *s1 = strchr(line, '|');
      char *s2 = s1 ? strchr(s1 + 1, '|') : NULL;
      if (!s1 || !s2) continue;
      *s1 = '\0';
      *s2 = '\0';
      const char *hpath = line;
      const char *vmode = s2 + 1;
      char real_vol[PATH_MAX];
      if (!realpath(hpath, real_vol)) continue;
      if (strcmp(vmode, "rw") == 0) {
        vpos += (size_t)snprintf(vol_rules + vpos, sizeof(vol_rules) - vpos,
                                 "(allow file-read* file-write* (subpath \"%s\"))\n",
                                 real_vol);
      } else {
        vpos += (size_t)snprintf(vol_rules + vpos, sizeof(vol_rules) - vpos,
                                 "(allow file-read* (subpath \"%s\"))\n",
                                 real_vol);
      }
      if (vpos + 256 >= sizeof(vol_rules)) break;
    }
    free(vcopy);
  }

  char profile[12288];
  snprintf(profile, sizeof(profile),
      "(version 1)\n"
      "(deny default)\n"
      "(allow dynamic-code-generation)\n"
      "(allow process-fork)\n"
      "(allow process-info*)\n"
      "(allow sysctl-read)\n"
      "(allow signal (target self))\n"
      "(allow signal (target children))\n"
      "(allow file-read-metadata (literal \"/\") (literal \"/private\"))\n"
      "(allow file-read* file-write* (subpath \"%s\"))\n"
      "%s"
      "(allow file-read* file-write*\n"
      "  (literal \"/dev/null\")\n"
      "  (literal \"/dev/zero\")\n"
      "  (literal \"/dev/random\")\n"
      "  (literal \"/dev/urandom\")\n"
      "  (literal \"/dev/tty\"))\n"
      "%s",
      real_root, vol_rules, net_rules);

  // Scrub ORBI_* control vars before handing off to guest environment
  unsetenv("ORBI_SANDBOX");
  unsetenv("ORBI_ALLOW_NET");
  unsetenv("ORBI_PORT");
  unsetenv("ORBI_MEM_MB");
  unsetenv("ORBI_VOLUMES");
  unsetenv("ORBI_WORKDIR");

  char *err = NULL;
  if (sandbox_init(profile, 0, &err) != 0) {
    fprintf(stderr, "[orbi] XNU Sandbox.kext initialization failed: %s\n",
            err ? err : "unknown");
    if (err) sandbox_free_error(err);
    _exit(99);
  }
#else
  (void)rootfs_prefix;
#endif
}
