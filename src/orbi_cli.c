/*
 * orbi_cli.c — Sub-millisecond Native Mach-O Launcher for Orbi Containers
 *
 * Fast-paths `orbi run --rm ... <linux-image> <cmd> [args...]` in < 1 ms using
 * zero-clone copy-on-write ORBI_UPPER_DIR overlays (0 base-image inodes cloned,
 * preserving hot XNU unified page-cache vnodes across runs), with full SIGTERM
 * process-group supervision, `--rm` cleanup, and IPC zero-wipe.
 * Delegates management subcommands (pull, import, build, compose, ps, daemon,
 * detached `-d`, Windows/i386, etc.) seamlessly to `bin/orbi-py`.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <libgen.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ORBITAL_VERSION "0.1.0"

extern char **environ;
extern int clonefile(const char *src, const char *dst, int flags);

static void ResolveStateDir(const char *root_dir, char out[PATH_MAX]) {
  const char *ov = getenv("ORBITAL_HOME");
  if (!ov || !ov[0]) ov = getenv("ORBI_HOME");
  if (ov && ov[0]) {
    snprintf(out, PATH_MAX, "%s", ov);
    (void)mkdir(out, 0755);
    return;
  }
  char vchk[PATH_MAX];
  snprintf(vchk, sizeof(vchk), "%s/vendor", root_dir);
  struct stat st;
  if (stat(vchk, &st) == 0 && S_ISDIR(st.st_mode)) {
    snprintf(out, PATH_MAX, "%s", root_dir);
    return;
  }
  const char *hm = getenv("HOME");
  snprintf(out, PATH_MAX, "%s/.orbital", (hm && hm[0]) ? hm : "/tmp");
  (void)mkdir(out, 0755);
}

static volatile sig_atomic_t g_caught_sig = 0;

static void OnTermSignal(int sig) {
  g_caught_sig = sig;
}

static void ExecPythonFallback(const char *root_dir, int argc, char **argv) {
  (void)argc;
  char py_script[PATH_MAX];
  snprintf(py_script, sizeof(py_script), "%s/bin/orbi-py", root_dir);
  argv[0] = py_script;
  execv(py_script, argv);
  perror("[orbi] exec orbi-py");
  _exit(127);
}

static void MkdirParents(const char *fullpath) {
  char tmp[PATH_MAX];
  size_t len = strlen(fullpath);
  if (len >= sizeof(tmp)) return;
  memcpy(tmp, fullpath, len + 1);
  for (size_t i = 1; i < len; ++i) {
    if (tmp[i] == '/') {
      tmp[i] = '\0';
      (void)mkdir(tmp, 0755);
      tmp[i] = '/';
    }
  }
}

static int UnlinkCb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
  (void)sb;
  (void)typeflag;
  (void)ftwbuf;
  return remove(fpath);
}

static void RemoveTreeFast(const char *path) {
  struct stat st;
  if (!path || !path[0] || lstat(path, &st) != 0) return;
  (void)nftw(path, UnlinkCb, 32, FTW_DEPTH | FTW_PHYS);
}

static void WipeAndRemoveFile(const char *path) {
  if (!path || !path[0]) return;
  struct stat st;
  if (lstat(path, &st) != 0) return;
  if (S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= (16 * 1024 * 1024)) {
    int fd = open(path, O_WRONLY | O_NOFOLLOW);
    if (fd >= 0) {
      static const uint8_t zeros[65536] = {0};
      off_t rem = st.st_size;
      while (rem > 0) {
        size_t ch = rem >= (off_t)sizeof(zeros) ? sizeof(zeros) : (size_t)rem;
        if (write(fd, zeros, ch) <= 0) break;
        rem -= (off_t)ch;
      }
      close(fd);
    }
  }
  (void)unlink(path);
}

static void KillPgidTree(pid_t pgid) {
  if (pgid <= 0) return;
  if (killpg(pgid, SIGTERM) != 0 && kill(pgid, SIGTERM) != 0) return;
  for (int i = 0; i < 15; ++i) {
    if (killpg(pgid, 0) != 0) return;
    usleep(10000);
  }
  (void)killpg(pgid, SIGKILL);
  (void)kill(pgid, SIGKILL);
}

static void ResolveIpcDir(char out[PATH_MAX]) {
  char buf[1024] = {0};
  size_t n = confstr(_CS_DARWIN_USER_TEMP_DIR, buf, sizeof(buf));
  char real_base[PATH_MAX];
  const char *base = (n > 0 && buf[0]) ? buf : (getenv("TMPDIR") ? getenv("TMPDIR") : "/private/tmp");
  if (!realpath(base, real_base)) snprintf(real_base, sizeof(real_base), "%s", base);
  snprintf(out, PATH_MAX, "%s/orbi-ipc-%u", real_base, (unsigned)getuid());
  (void)mkdir(out, 0700);
  (void)chmod(out, 0700);
}

static bool AotCacheHasAnyDylib(const char *root_dir) {
  char dirp[PATH_MAX];
  snprintf(dirp, sizeof(dirp), "%s/aot-cache", root_dir);
  DIR *d = opendir(dirp);
  if (!d) return false;
  struct dirent *de;
  bool found = false;
  while ((de = readdir(d)) != NULL) {
    size_t l = strlen(de->d_name);
    if (l > 6 && strcmp(de->d_name + l - 6, ".dylib") == 0) {
      found = true;
      break;
    }
  }
  closedir(d);
  return found;
}

static int ParseMemMb(const char *val) {
  if (!val || !val[0]) return -1;
  char buf[64];
  size_t n = strlen(val);
  if (n >= sizeof(buf)) return -1;
  for (size_t i = 0; i <= n; ++i) buf[i] = (char)tolower((unsigned char)val[i]);
  double mult = 1.0;
  if (n > 2 && strcmp(buf + n - 2, "mb") == 0) { buf[n - 2] = '\0'; mult = 1.0; }
  else if (n > 1 && strcmp(buf + n - 1, "m") == 0) { buf[n - 1] = '\0'; mult = 1.0; }
  else if (n > 2 && strcmp(buf + n - 2, "gb") == 0) { buf[n - 2] = '\0'; mult = 1024.0; }
  else if (n > 1 && strcmp(buf + n - 1, "g") == 0) { buf[n - 1] = '\0'; mult = 1024.0; }
  else if (n > 2 && strcmp(buf + n - 2, "kb") == 0) { buf[n - 2] = '\0'; mult = 1.0 / 1024.0; }
  else if (n > 1 && strcmp(buf + n - 1, "k") == 0) { buf[n - 1] = '\0'; mult = 1.0 / 1024.0; }
  char *endp = NULL;
  double v = strtod(buf, &endp);
  if (!endp || *endp != '\0' || v <= 0) return -1;
  int mb = (int)(v * mult);
  return mb < 1 ? 1 : mb;
}

static void AbsPath(const char *in, char out[PATH_MAX]) {
  if (in[0] == '/') {
    snprintf(out, PATH_MAX, "%s", in);
    return;
  }
  char cwd[PATH_MAX];
  if (getcwd(cwd, sizeof(cwd))) snprintf(out, PATH_MAX, "%s/%s", cwd, in);
  else snprintf(out, PATH_MAX, "%s", in);
}

/* Returns: 1 = linux/arm64, 2 = linux/x86_64, 0 = delegate to Python (Windows / i386 / unknown) */
static int ProbeBinaryArch(const char *host_fp) {
  int fd = open(host_fp, O_RDONLY);
  if (fd < 0) return -1;
  uint8_t hdr[64] = {0};
  ssize_t n = read(fd, hdr, sizeof(hdr));
  close(fd);
  if (n >= 2 && hdr[0] == 'M' && hdr[1] == 'Z') return 0;
  if (n >= 20 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
    uint16_t em = (uint16_t)(hdr[18] | (hdr[19] << 8));
    if (em == 183) return 1; /* EM_AARCH64 */
    if (em == 62) return 2;  /* EM_X86_64 */
    return 0;                /* EM_386 or other -> fallback */
  }
  return -1; /* script (#!) or non-ELF */
}

static int DetectImageAndCmdArch(const char *img_dir, const char *cmd0,
                                 int nvols, char vol_hosts[][PATH_MAX], char vol_guests[][PATH_MAX]) {
  /* Check Windows .exe in /bin first */
  char bdir[PATH_MAX];
  snprintf(bdir, sizeof(bdir), "%s/bin", img_dir);
  DIR *d = opendir(bdir);
  if (d) {
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
      size_t l = strlen(de->d_name);
      if (l > 4 && strcasecmp(de->d_name + l - 4, ".exe") == 0) {
        closedir(d);
        return 0;
      }
    }
    closedir(d);
  }

  /* Probe target command if it resolves to an ELF/PE binary */
  char cand[PATH_MAX];
  if (cmd0 && cmd0[0]) {
    for (int v = 0; v < nvols; ++v) {
      size_t gl = strlen(vol_guests[v]);
      if (strcmp(cmd0, vol_guests[v]) == 0) {
        int r = ProbeBinaryArch(vol_hosts[v]);
        if (r >= 0) return r;
      } else if (strncmp(cmd0, vol_guests[v], gl) == 0 && cmd0[gl] == '/') {
        snprintf(cand, sizeof(cand), "%s/%s", vol_hosts[v], cmd0 + gl + 1);
        int r = ProbeBinaryArch(cand);
        if (r >= 0) return r;
      }
    }
    if (cmd0[0] == '/') {
      snprintf(cand, sizeof(cand), "%s%s", img_dir, cmd0);
      int r = ProbeBinaryArch(cand);
      if (r >= 0) return r;
    } else {
      static const char *const pdirs[] = {"usr/local/bin", "usr/bin", "bin", "usr/sbin", "sbin"};
      for (size_t i = 0; i < sizeof(pdirs) / sizeof(pdirs[0]); ++i) {
        snprintf(cand, sizeof(cand), "%s/%s/%s", img_dir, pdirs[i], cmd0);
        int r = ProbeBinaryArch(cand);
        if (r >= 0) return r;
      }
    }
  }

  /* Probe standard rootfs binaries (following container-relative symlinks like /bin/sh -> busybox) */
  static const char *const probes[] = {
      "bin/sh", "bin/busybox", "bin/bash", "usr/bin/bash", "usr/bin/env", "usr/bin/python3"};
  for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i) {
    snprintf(cand, sizeof(cand), "%s/%s", img_dir, probes[i]);
    struct stat st;
    if (lstat(cand, &st) != 0) continue;
    if (S_ISLNK(st.st_mode)) {
      char lt[PATH_MAX];
      ssize_t ln = readlink(cand, lt, sizeof(lt) - 1);
      if (ln > 0) {
        lt[ln] = '\0';
        if (lt[0] == '/') snprintf(cand, sizeof(cand), "%s%s", img_dir, lt);
        else {
          char dcopy[PATH_MAX];
          snprintf(dcopy, sizeof(dcopy), "%s/%s", img_dir, probes[i]);
          char *sl = strrchr(dcopy, '/');
          if (sl) { *sl = '\0'; snprintf(cand, sizeof(cand), "%s/%s", dcopy, lt); }
        }
      }
    }
    int r = ProbeBinaryArch(cand);
    if (r >= 0) return r;
  }
  return 0;
}

struct EnvKV {
  char key[128];
  char *val;
};

static void SetEnvKV(struct EnvKV *list, int *cnt, int cap, const char *k, const char *v) {
  for (int i = 0; i < *cnt; ++i) {
    if (strcmp(list[i].key, k) == 0) {
      free(list[i].val);
      list[i].val = strdup(v ? v : "");
      return;
    }
  }
  if (*cnt >= cap) return;
  snprintf(list[*cnt].key, sizeof(list[0].key), "%s", k);
  list[*cnt].val = strdup(v ? v : "");
  (*cnt)++;
}

int main(int argc, char **argv) {
  char exe_raw[PATH_MAX], exe_real[PATH_MAX], root_dir[PATH_MAX];
  uint32_t esz = sizeof(exe_raw);
  bool resolved_exe = (_NSGetExecutablePath(exe_raw, &esz) == 0 && realpath(exe_raw, exe_real));
  if (!resolved_exe && argc > 0 && argv[0] && realpath(argv[0], exe_real)) {
    resolved_exe = true;
  }
  if (!resolved_exe) {
    fprintf(stderr, "[orbi] error: unable to determine installation root\n");
    return 1;
  }
  char *s1 = strrchr(exe_real, '/');
  if (s1) *s1 = '\0';
  char *s2 = strrchr(exe_real, '/');
  if (s2) *s2 = '\0';
  snprintf(root_dir, sizeof(root_dir), "%s", exe_real);

  if (argc == 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0 ||
                    strcmp(argv[1], "version") == 0)) {
    printf("orbital %s (arm64-apple-darwin; HVF + Blink JIT; zero-VM)\n", ORBITAL_VERSION);
    return 0;
  }

  char state_dir[PATH_MAX];
  ResolveStateDir(root_dir, state_dir);

  /* Fast-path applies exclusively to synchronous `orbital/orbi run --rm ...` */
  if (argc < 3 || strcmp(argv[1], "run") != 0) {
    ExecPythonFallback(root_dir, argc, argv);
  }

  bool flag_rm = false;
  bool flag_allow_net = false;
  bool flag_chaos = false;
  bool flag_chaos_stats = false;
  bool flag_gpu = false;
  bool flag_broker = false;
  bool flag_no_aot = false;
  bool flag_weak_mem = false;
  const char *opt_name = NULL;
  const char *opt_port = NULL;
  const char *opt_mem = NULL;
  const char *opt_workdir = NULL;
  const char *opt_time_warp = NULL;
  const char *opt_record = NULL;
  const char *opt_replay = NULL;
  const char *opt_pod = NULL;

  const char *env_specs[128];
  int n_env_specs = 0;
  const char *vol_specs[32];
  int n_vol_specs = 0;

  int i = 2;
  while (i < argc) {
    const char *a = argv[i];
    if (strcmp(a, "--") == 0) { ++i; break; }
    if (a[0] != '-' || strcmp(a, "-") == 0) break;

    if (strcmp(a, "--rm") == 0) { flag_rm = true; ++i; }
    else if (strcmp(a, "--allow-net") == 0) { flag_allow_net = true; ++i; }
    else if (strcmp(a, "--chaos") == 0) { flag_chaos = true; ++i; }
    else if (strcmp(a, "--chaos-stats") == 0) { flag_chaos_stats = true; ++i; }
    else if (strcmp(a, "--gpu") == 0) { flag_gpu = true; ++i; }
    else if (strcmp(a, "--broker") == 0) { flag_broker = true; ++i; }
    else if (strcmp(a, "--no-aot") == 0) { flag_no_aot = true; ++i; }
    else if (strcmp(a, "--weak-memory") == 0) { flag_weak_mem = true; ++i; }
    else if (strcmp(a, "--name") == 0 && i + 1 < argc) { opt_name = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--name=", 7) == 0) { opt_name = a + 7; ++i; }
    else if ((strcmp(a, "-p") == 0 || strcmp(a, "--port") == 0) && i + 1 < argc) { opt_port = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--port=", 7) == 0) { opt_port = a + 7; ++i; }
    else if ((strcmp(a, "--mem") == 0 || strcmp(a, "--memory") == 0) && i + 1 < argc) { opt_mem = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--mem=", 6) == 0) { opt_mem = a + 6; ++i; }
    else if (strncmp(a, "--memory=", 9) == 0) { opt_mem = a + 9; ++i; }
    else if ((strcmp(a, "-w") == 0 || strcmp(a, "--workdir") == 0) && i + 1 < argc) { opt_workdir = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--workdir=", 10) == 0) { opt_workdir = a + 10; ++i; }
    else if (strcmp(a, "--time-warp") == 0 && i + 1 < argc) { opt_time_warp = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--time-warp=", 12) == 0) { opt_time_warp = a + 12; ++i; }
    else if (strcmp(a, "--record") == 0 && i + 1 < argc) { opt_record = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--record=", 9) == 0) { opt_record = a + 9; ++i; }
    else if (strcmp(a, "--replay") == 0 && i + 1 < argc) { opt_replay = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--replay=", 9) == 0) { opt_replay = a + 9; ++i; }
    else if ((strcmp(a, "--pod") == 0 || strcmp(a, "--pod-shm") == 0) && i + 1 < argc) { opt_pod = argv[i + 1]; i += 2; }
    else if (strncmp(a, "--pod=", 6) == 0) { opt_pod = a + 6; ++i; }
    else if (strncmp(a, "--pod-shm=", 10) == 0) { opt_pod = a + 10; ++i; }
    else if ((strcmp(a, "-e") == 0 || strcmp(a, "--env") == 0) && i + 1 < argc) {
      if (n_env_specs < 128) env_specs[n_env_specs++] = argv[i + 1];
      i += 2;
    } else if (strncmp(a, "--env=", 6) == 0) {
      if (n_env_specs < 128) env_specs[n_env_specs++] = a + 6;
      ++i;
    } else if ((strcmp(a, "-v") == 0 || strcmp(a, "--volume") == 0) && i + 1 < argc) {
      if (n_vol_specs < 32) vol_specs[n_vol_specs++] = argv[i + 1];
      i += 2;
    } else if (strncmp(a, "--volume=", 9) == 0) {
      if (n_vol_specs < 32) vol_specs[n_vol_specs++] = a + 9;
      ++i;
    } else {
      /* -d / --detach, --secret-inject, -h / --help, etc. -> delegate */
      ExecPythonFallback(root_dir, argc, argv);
    }
  }

  /* Need --rm, image, and explicit guest command for zero-clone overlay fast path */
  if (!flag_rm || i + 1 >= argc) {
    ExecPythonFallback(root_dir, argc, argv);
  }

  const char *image = argv[i];
  char **guest_argv = &argv[i + 1];
  int guest_argc = argc - (i + 1);

  char img_dir[PATH_MAX], real_img[PATH_MAX], cfg_check[PATH_MAX];
  snprintf(img_dir, sizeof(img_dir), "%s/images/%s", state_dir, image);
  struct stat ist;
  if (stat(img_dir, &ist) != 0 || !S_ISDIR(ist.st_mode) || !realpath(img_dir, real_img)) {
    ExecPythonFallback(root_dir, argc, argv);
  }
  snprintf(cfg_check, sizeof(cfg_check), "%s/.orbi-image.json", real_img);
  if (access(cfg_check, F_OK) == 0) {
    ExecPythonFallback(root_dir, argc, argv);
  }

  /* If container name already has persistent metadata from `orbi create`, delegate */
  char name_buf[256];
  if (opt_name && opt_name[0]) {
    snprintf(name_buf, sizeof(name_buf), "%s", opt_name);
    char meta_p[PATH_MAX];
    snprintf(meta_p, sizeof(meta_p), "%s/containers/.%s.json", state_dir, name_buf);
    if (access(meta_p, F_OK) == 0) {
      ExecPythonFallback(root_dir, argc, argv);
    }
  } else {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    long long ms = (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000;
    snprintf(name_buf, sizeof(name_buf), "%s-%lld-%d", image, ms, (int)getpid());
  }

  /* Pre-parse -v volume specs so we can resolve guest command inside mounted dirs */
  char vol_hosts[32][PATH_MAX];
  char vol_guests[32][PATH_MAX];
  char vol_modes[32][8];
  bool vol_is_dir[32];
  for (int v = 0; v < n_vol_specs; ++v) {
    char scopy[PATH_MAX * 2];
    snprintf(scopy, sizeof(scopy), "%s", vol_specs[v]);
    char *c1 = strchr(scopy, ':');
    if (!c1) ExecPythonFallback(root_dir, argc, argv);
    *c1 = '\0';
    char *gpart = c1 + 1;
    char *c2 = strchr(gpart, ':');
    const char *mpart = "ro";
    if (c2) { *c2 = '\0'; mpart = c2 + 1; }
    if (strcmp(mpart, "ro") != 0 && strcmp(mpart, "rw") != 0) {
      ExecPythonFallback(root_dir, argc, argv);
    }
    char hexp[PATH_MAX];
    if (scopy[0] == '~' && (scopy[1] == '/' || scopy[1] == '\0')) {
      const char *hm = getenv("HOME");
      snprintf(hexp, sizeof(hexp), "%s%s", hm ? hm : "", scopy + 1);
    } else {
      snprintf(hexp, sizeof(hexp), "%s", scopy);
    }
    struct stat vst;
    if (!realpath(hexp, vol_hosts[v]) || stat(vol_hosts[v], &vst) != 0) {
      ExecPythonFallback(root_dir, argc, argv);
    }
    vol_is_dir[v] = S_ISDIR(vst.st_mode);
    snprintf(vol_guests[v], PATH_MAX, "%s%s", gpart[0] == '/' ? "" : "/", gpart);
    snprintf(vol_modes[v], sizeof(vol_modes[0]), "%s", mpart);
  }

  int arch_kind = DetectImageAndCmdArch(real_img, guest_argv[0], n_vol_specs, vol_hosts, vol_guests);
  if (arch_kind != 1 && arch_kind != 2) {
    ExecPythonFallback(root_dir, argc, argv);
  }
  if (arch_kind == 2 && !flag_no_aot && AotCacheHasAnyDylib(state_dir)) {
    ExecPythonFallback(root_dir, argc, argv);
  }

  int mem_mb = -1;
  if (opt_mem) {
    mem_mb = ParseMemMb(opt_mem);
    if (mem_mb <= 0) ExecPythonFallback(root_dir, argc, argv);
  }

  /* Create lightweight container scratch directory: 0 base-image files cloned! */
  char ctrs_dir[PATH_MAX], ctr_dir[PATH_MAX], upper_dir[PATH_MAX], upper_tmp[PATH_MAX], pgids_file[PATH_MAX];
  snprintf(ctrs_dir, sizeof(ctrs_dir), "%s/containers", state_dir);
  snprintf(ctr_dir, sizeof(ctr_dir), "%s/%s", ctrs_dir, name_buf);
  snprintf(upper_dir, sizeof(upper_dir), "%s/upper", ctr_dir);
  snprintf(upper_tmp, sizeof(upper_tmp), "%s/tmp", upper_dir);
  snprintf(pgids_file, sizeof(pgids_file), "%s/.%s.pgids.json", ctrs_dir, name_buf);

  (void)mkdir(ctrs_dir, 0755);
  RemoveTreeFast(ctr_dir);
  (void)mkdir(ctr_dir, 0755);
  (void)mkdir(upper_dir, 0755);
  (void)mkdir(upper_tmp, 01777);
  (void)chmod(upper_tmp, 01777);

  /* Materialize directory mounts into ORBI_VOLUMES & single-file mounts into upper_dir */
  char vols_env[8192] = "";
  size_t vpos = 0;
  for (int v = 0; v < n_vol_specs; ++v) {
    if (vol_is_dir[v]) {
      vpos += (size_t)snprintf(vols_env + vpos, sizeof(vols_env) - vpos, "%s%s|%s|%s",
                               vpos ? "\n" : "", vol_hosts[v], vol_guests[v], vol_modes[v]);
    } else {
      char dst[PATH_MAX];
      snprintf(dst, sizeof(dst), "%s%s", upper_dir, vol_guests[v]);
      MkdirParents(dst);
      (void)unlink(dst);
      if (clonefile(vol_hosts[v], dst, 0) != 0) {
        int sfd = open(vol_hosts[v], O_RDONLY);
        int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (sfd >= 0 && dfd >= 0) {
          char b[32768];
          ssize_t r;
          while ((r = read(sfd, b, sizeof(b))) > 0) (void)!write(dfd, b, (size_t)r);
        }
        if (sfd >= 0) close(sfd);
        if (dfd >= 0) close(dfd);
      }
      if (strcmp(vol_modes[v], "ro") == 0) (void)chmod(dst, 0444);
    }
  }

  /* Inject architecture-matched guest CUDA driver (`libcuda.so.1`) when `--gpu` is set */
  if (flag_gpu) {
    char cuda_so[PATH_MAX];
    snprintf(cuda_so, sizeof(cuda_so), "%s/build/%s",
             root_dir, arch_kind == 2 ? "libcuda-amd64.so.1" : "libcuda.so.1");
    if (access(cuda_so, R_OK) == 0) {
      char dst[PATH_MAX];
      snprintf(dst, sizeof(dst), "%s/usr/lib/libcuda.so.1", upper_dir);
      MkdirParents(dst);
      (void)unlink(dst);
      (void)clonefile(cuda_so, dst, 0);
      (void)chmod(dst, 0444);
    }
  }

  char ipc_dir[PATH_MAX], proc_shm[PATH_MAX], warp_shm[PATH_MAX] = "";
  ResolveIpcDir(ipc_dir);
  snprintf(proc_shm, sizeof(proc_shm), "%s/proc-%s.shm", ipc_dir, name_buf);

  /* Build clean isolated container environment */
  struct EnvKV env_kv[160];
  int n_env = 0;
  SetEnvKV(env_kv, &n_env, 160, "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
  SetEnvKV(env_kv, &n_env, 160, "HOME", "/root");
  SetEnvKV(env_kv, &n_env, 160, "USER", "root");
  SetEnvKV(env_kv, &n_env, 160, "LOGNAME", "root");
  SetEnvKV(env_kv, &n_env, 160, "LANG", "C.UTF-8");
  const char *hterm = getenv("TERM");
  SetEnvKV(env_kv, &n_env, 160, "TERM", (hterm && hterm[0]) ? hterm : "xterm-256color");
  SetEnvKV(env_kv, &n_env, 160, "LD_LIBRARY_PATH", "/usr/local/lib:/usr/lib:/lib");

  for (int e = 0; e < n_env_specs; ++e) {
    const char *eq = strchr(env_specs[e], '=');
    if (eq) {
      char kbuf[128];
      size_t kl = (size_t)(eq - env_specs[e]);
      if (kl >= sizeof(kbuf)) kl = sizeof(kbuf) - 1;
      memcpy(kbuf, env_specs[e], kl);
      kbuf[kl] = '\0';
      SetEnvKV(env_kv, &n_env, 160, kbuf, eq + 1);
    } else {
      const char *hv = getenv(env_specs[e]);
      if (hv) SetEnvKV(env_kv, &n_env, 160, env_specs[e], hv);
    }
  }

  SetEnvKV(env_kv, &n_env, 160, "ORBI_SANDBOX", "1");
  SetEnvKV(env_kv, &n_env, 160, "ORBI_UPPER_DIR", upper_dir);
  SetEnvKV(env_kv, &n_env, 160, "ORBI_PROC_SHM", proc_shm);
  if (arch_kind == 2) {
    /* Prevent macOS libsystem_malloc from mapping MALLOC_NANO at 0x600000000000 */
    SetEnvKV(env_kv, &n_env, 160, "MallocNanoZone", "0");
  }
  if (opt_port) SetEnvKV(env_kv, &n_env, 160, "ORBI_PORT", opt_port);
  if (mem_mb > 0) {
    char mbuf[32];
    snprintf(mbuf, sizeof(mbuf), "%d", mem_mb);
    SetEnvKV(env_kv, &n_env, 160, "ORBI_MEM_MB", mbuf);
  }
  if (flag_allow_net) SetEnvKV(env_kv, &n_env, 160, "ORBI_ALLOW_NET", "1");
  if (vols_env[0]) SetEnvKV(env_kv, &n_env, 160, "ORBI_VOLUMES", vols_env);
  if (opt_workdir) SetEnvKV(env_kv, &n_env, 160, "ORBI_WORKDIR", opt_workdir);
  if (flag_chaos || flag_chaos_stats) SetEnvKV(env_kv, &n_env, 160, "ORBI_CHAOS", "1");
  if (flag_chaos_stats) SetEnvKV(env_kv, &n_env, 160, "ORBI_CHAOS_STATS", "1");
  if (flag_gpu) SetEnvKV(env_kv, &n_env, 160, "ORBI_GPU", "1");
  if (flag_broker) SetEnvKV(env_kv, &n_env, 160, "ORBI_BROKER", "1");
  if (opt_time_warp) SetEnvKV(env_kv, &n_env, 160, "ORBI_TIME_WARP", opt_time_warp);
  if (opt_record) {
    char ap[PATH_MAX];
    AbsPath(opt_record, ap);
    SetEnvKV(env_kv, &n_env, 160, "ORBI_RECORD", ap);
  }
  if (opt_replay) {
    char ap[PATH_MAX];
    AbsPath(opt_replay, ap);
    SetEnvKV(env_kv, &n_env, 160, "ORBI_REPLAY", ap);
  }
  if (flag_weak_mem) SetEnvKV(env_kv, &n_env, 160, "ORBI_WEAK_MEMORY", "1");
  if (opt_time_warp || opt_record || opt_replay || flag_weak_mem) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    snprintf(warp_shm, sizeof(warp_shm), "%s/warp-%d-%lld.shm",
             ipc_dir, (int)getpid(), (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec);
    SetEnvKV(env_kv, &n_env, 160, "ORBI_WARP_SHM", warp_shm);
  }
  if (opt_pod) {
    char pod_p[PATH_MAX];
    if (strchr(opt_pod, '/')) AbsPath(opt_pod, pod_p);
    else snprintf(pod_p, sizeof(pod_p), "%s/pod-%s.shm", ipc_dir, opt_pod);
    SetEnvKV(env_kv, &n_env, 160, "ORBI_POD_SHM", pod_p);
  }

  char **cenv = calloc((size_t)n_env + 1, sizeof(char *));
  for (int e = 0; e < n_env; ++e) {
    size_t l = strlen(env_kv[e].key) + strlen(env_kv[e].val) + 2;
    cenv[e] = malloc(l);
    snprintf(cenv[e], l, "%s=%s", env_kv[e].key, env_kv[e].val);
  }
  cenv[n_env] = NULL;

  char runtime_bin[PATH_MAX];
  snprintf(runtime_bin, sizeof(runtime_bin), "%s/bin/%s",
           root_dir, arch_kind == 1 ? "orbi-linux-arm64" : "orbi-linux-x86_64");

  char **cargv = calloc((size_t)guest_argc + 4, sizeof(char *));
  cargv[0] = runtime_bin;
  cargv[1] = "-C";
  cargv[2] = real_img;
  for (int k = 0; k < guest_argc; ++k) cargv[k + 3] = guest_argv[k];
  cargv[guest_argc + 3] = NULL;

  /* Install signal handlers BEFORE spawn so SIGTERM always cleans up --rm */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = OnTermSignal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGHUP, &sa, NULL);

  posix_spawnattr_t sattr;
  posix_spawnattr_init(&sattr);
  posix_spawnattr_setflags(&sattr, POSIX_SPAWN_SETPGROUP);
  posix_spawnattr_setpgroup(&sattr, 0);

  pid_t cpid = -1;
  int sp_rc = posix_spawn(&cpid, runtime_bin, NULL, &sattr, cargv, cenv);
  posix_spawnattr_destroy(&sattr);

  if (sp_rc != 0 || cpid <= 0) {
    RemoveTreeFast(ctr_dir);
    fprintf(stderr, "[orbi] spawn failed: %s\n", strerror(sp_rc));
    return 127;
  }

  /* Record PGID + transient metadata for `orbi ps` / `orbi stop` while running */
  char meta_file[PATH_MAX];
  snprintf(meta_file, sizeof(meta_file), "%s/.%s.json", ctrs_dir, name_buf);
  int pfd = open(pgids_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (pfd >= 0) {
    char pbuf[64];
    int pl = snprintf(pbuf, sizeof(pbuf), "[%d]\n", (int)cpid);
    if (pl > 0) (void)!write(pfd, pbuf, (size_t)pl);
    close(pfd);
  }
  int mfd = open(meta_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (mfd >= 0) {
    char mbuf[2048];
    int ml = snprintf(mbuf, sizeof(mbuf),
        "{\"name\":\"%s\",\"image\":\"%s\",\"os\":\"linux\",\"arch\":\"%s\","
        "\"rootfs\":\"%s\",\"pid\":%d,\"port\":%s}\n",
        name_buf, image, arch_kind == 1 ? "arm64" : "x86_64",
        ctr_dir, (int)cpid, opt_port ? opt_port : "null");
    if (ml > 0) (void)!write(mfd, mbuf, (size_t)ml);
    close(mfd);
  }

  int status = 0;
  int exit_rc = 1;
  for (;;) {
    if (g_caught_sig) {
      int sig = (int)g_caught_sig;
      KillPgidTree(cpid);
      (void)waitpid(cpid, &status, WNOHANG);
      exit_rc = 128 + sig;
      break;
    }
    pid_t wr = waitpid(cpid, &status, 0);
    if (wr == cpid) {
      if (WIFEXITED(status)) exit_rc = WEXITSTATUS(status);
      else if (WIFSIGNALED(status)) exit_rc = 128 + WTERMSIG(status);
      else exit_rc = 1;
      break;
    }
    if (wr < 0 && errno != EINTR) {
      exit_rc = 1;
      break;
    }
  }

  KillPgidTree(cpid);
  WipeAndRemoveFile(proc_shm);
  if (warp_shm[0]) WipeAndRemoveFile(warp_shm);
  (void)unlink(pgids_file);
  (void)unlink(meta_file);
  RemoveTreeFast(ctr_dir);
  return exit_rc;
}
