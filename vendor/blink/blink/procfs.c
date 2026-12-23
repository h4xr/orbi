/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Trung Nguyen                                                  │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "procfs.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include "atomic.h"
#include "bus.h"
#include "errno.h"
#include "log.h"
#include "machine.h"
#include "pml4t.h"
#include "timespec.h"
#include "util.h"
#include "vfs.h"
#include "x86.h"

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#endif

#ifdef __CYGWIN__
#include <windows.h>
#include <winternl.h>
#endif

#if defined(__APPLE__) || defined(__NetBSD__)
#define st_atim st_atimespec
#define st_ctim st_ctimespec
#define st_mtim st_mtimespec
#endif

#ifdef __APPLE__
#include <libproc.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#endif
#include "orbi_sandbox.h"

#ifndef DISABLE_VFS

#define PROCFS_NAME_MAX 16
#define PROCFS_READ_LEN 16384
#define PROCFS_DELETED  " (deleted)"

struct ProcfsInfo {
  u64 ino;
  u32 mode;
  u32 uid;
  u32 gid;
  u32 type;
  i32 pid;
  char name[PROCFS_NAME_MAX];
  struct timespec time;
  union {
    _Atomic(struct ProcfsOpenFile *) openfile;
    _Atomic(struct ProcfsOpenDir *) opendir;
  };
  union {
    int (*readdir)(struct VfsInfo *, struct dirent *);
    ssize_t (*readlink)(struct VfsInfo *, char **);
    int (*read)(struct VfsInfo *, struct ProcfsOpenFile *);
  };
};

struct ProcfsOpenFile {
  pthread_mutex_t_ lock;
  size_t index;
  off_t offset;
  int openflags;
  size_t readbufstart;
  size_t readbufend;
  char readbuf[PROCFS_READ_LEN];
};

struct ProcfsOpenDir {
  pthread_mutex_t_ lock;
  size_t index;
};

struct ProcfsDevice {
  struct timespec mounttime;
};

enum {
  PROCFS_NULL_INO,
  PROCFS_ROOT_INO,
  PROCFS_FILESYSTEMS_INO,
  PROCFS_MEMINFO_INO,
  PROCFS_MOUNTS_INO,
  PROCFS_SELF_INO,
  PROCFS_SYS_INO,
  PROCFS_UPTIME_INO,
  PROCFS_CPUINFO_INO,
  PROCFS_LOADAVG_INO,

  PROCFS_FIRST_PID_INO
};

enum {
  PROCFS_ROOT_TYPE,
  PROCFS_MEMINFO_TYPE,
  PROCFS_FILESYSTEMS_TYPE,
  PROCFS_MOUNTS_TYPE,
  PROCFS_SELF_TYPE,
  PROCFS_SYS_TYPE,
  PROCFS_UPTIME_TYPE,
  PROCFS_CPUINFO_TYPE,
  PROCFS_LOADAVG_TYPE,

  PROCFS_PIDDIR_TYPE,
  PROCFS_PIDDIR_EXE_TYPE,
  PROCFS_PIDDIR_CWD_TYPE,
  PROCFS_PIDDIR_ROOT_TYPE,
  PROCFS_PIDDIR_MOUNTS_TYPE,
  PROCFS_PIDDIR_STATUS_TYPE,
  PROCFS_PIDDIR_STAT_TYPE,
  PROCFS_PIDDIR_STATM_TYPE,
  PROCFS_PIDDIR_CMDLINE_TYPE,
  PROCFS_PIDDIR_ENVIRON_TYPE,
  PROCFS_PIDDIR_MAPS_TYPE,
  PROCFS_PIDDIR_FDDIR_TYPE,
  PROCFS_PIDDIR_TASK_TYPE,
  PROCFS_PIDDIR_LAST_TYPE = PROCFS_PIDDIR_TASK_TYPE,
  PROCFS_PIDDIR_FDENTRY_TYPE
};

static int ProcfsRootReaddir(struct VfsInfo *, struct dirent *);
static ssize_t ProcfsSelfReadlink(struct VfsInfo *, char **);
static ssize_t ProcfsToSelfReadlink(struct VfsInfo *, char **);
static int ProcfsMeminfoRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsUptimeRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsCpuinfoRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsLoadavgRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsFilesystemsRead(struct VfsInfo *, struct ProcfsOpenFile *);

static int ProcfsPiddirReaddir(struct VfsInfo *, struct dirent *);
static ssize_t ProcfsPiddirExeReadlink(struct VfsInfo *, char **);
static ssize_t ProcfsPiddirCwdReadlink(struct VfsInfo *, char **);
static ssize_t ProcfsPiddirRootReadlink(struct VfsInfo *, char **);
static int ProcfsPiddirMountsRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirStatusRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirStatRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirStatmRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirCmdlineRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirEnvironRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirMapsRead(struct VfsInfo *, struct ProcfsOpenFile *);
static int ProcfsPiddirFddirReaddir(struct VfsInfo *, struct dirent *);
static ssize_t ProcfsPiddirFdEntryReadlink(struct VfsInfo *, char **);
static int ProcfsPiddirTaskReaddir(struct VfsInfo *, struct dirent *);

static struct ProcfsInfo g_defaultinfos[] = {
    [PROCFS_ROOT_INO] = {PROCFS_ROOT_INO, S_IFDIR | 0555, 0, 0,
                         PROCFS_ROOT_TYPE, 0, "", .readdir = ProcfsRootReaddir},
    [PROCFS_FILESYSTEMS_INO] = {PROCFS_FILESYSTEMS_INO, S_IFREG | 0444, 0, 0,
                                PROCFS_FILESYSTEMS_TYPE, 0, "filesystems",
                                .read = ProcfsFilesystemsRead},
    [PROCFS_MEMINFO_INO] = {PROCFS_MEMINFO_INO, S_IFREG | 0444, 0, 0,
                            PROCFS_MEMINFO_TYPE, 0, "meminfo",
                            .read = ProcfsMeminfoRead},
    [PROCFS_MOUNTS_INO] = {PROCFS_MOUNTS_INO, S_IFLNK | 0777, 0, 0,
                           PROCFS_MOUNTS_TYPE, 0, "mounts",
                           .readlink = ProcfsToSelfReadlink},
    [PROCFS_SELF_INO] = {PROCFS_SELF_INO, S_IFLNK | 0777, 0, 0,
                         PROCFS_SELF_TYPE, 0, "self",
                         .readlink = ProcfsSelfReadlink},
    [PROCFS_SYS_INO] = {PROCFS_SYS_INO, S_IFDIR | 0555, 0, 0, PROCFS_SYS_TYPE,
                        0, "sys"},
    [PROCFS_UPTIME_INO] = {PROCFS_UPTIME_INO, S_IFREG | 0444, 0, 0,
                           PROCFS_UPTIME_TYPE, 0, "uptime",
                           .read = ProcfsUptimeRead},
    [PROCFS_CPUINFO_INO] = {PROCFS_CPUINFO_INO, S_IFREG | 0444, 0, 0,
                            PROCFS_CPUINFO_TYPE, 0, "cpuinfo",
                            .read = ProcfsCpuinfoRead},
    [PROCFS_LOADAVG_INO] = {PROCFS_LOADAVG_INO, S_IFREG | 0444, 0, 0,
                            PROCFS_LOADAVG_TYPE, 0, "loadavg",
                            .read = ProcfsLoadavgRead},
};

static struct ProcfsInfo g_piddirinfos[] = {
    [PROCFS_PIDDIR_TYPE -
     PROCFS_PIDDIR_TYPE] = {0, S_IFDIR | 0555, 0, 0, PROCFS_PIDDIR_TYPE, 0, "",
                            .readdir = ProcfsPiddirReaddir},
    [PROCFS_PIDDIR_EXE_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFLNK | 0777, 0, 0, PROCFS_PIDDIR_EXE_TYPE,
                               0, "exe", .readlink = ProcfsPiddirExeReadlink},
    [PROCFS_PIDDIR_CWD_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFLNK | 0777, 0, 0, PROCFS_PIDDIR_CWD_TYPE,
                               0, "cwd", .readlink = ProcfsPiddirCwdReadlink},
    [PROCFS_PIDDIR_ROOT_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFLNK | 0777, 0, 0, PROCFS_PIDDIR_ROOT_TYPE,
                               0, "root", .readlink = ProcfsPiddirRootReadlink},
    [PROCFS_PIDDIR_MOUNTS_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0444, 0, 0,
                               PROCFS_PIDDIR_MOUNTS_TYPE, 0, "mounts",
                               .read = ProcfsPiddirMountsRead},
    [PROCFS_PIDDIR_STATUS_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0444, 0, 0,
                               PROCFS_PIDDIR_STATUS_TYPE, 0, "status",
                               .read = ProcfsPiddirStatusRead},
    [PROCFS_PIDDIR_STAT_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0444, 0, 0,
                               PROCFS_PIDDIR_STAT_TYPE, 0, "stat",
                               .read = ProcfsPiddirStatRead},
    [PROCFS_PIDDIR_STATM_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0444, 0, 0,
                               PROCFS_PIDDIR_STATM_TYPE, 0, "statm",
                               .read = ProcfsPiddirStatmRead},
    [PROCFS_PIDDIR_CMDLINE_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0444, 0, 0,
                               PROCFS_PIDDIR_CMDLINE_TYPE, 0, "cmdline",
                               .read = ProcfsPiddirCmdlineRead},
    [PROCFS_PIDDIR_ENVIRON_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0400, 0, 0,
                               PROCFS_PIDDIR_ENVIRON_TYPE, 0, "environ",
                               .read = ProcfsPiddirEnvironRead},
    [PROCFS_PIDDIR_MAPS_TYPE -
        PROCFS_PIDDIR_TYPE] = {0, S_IFREG | 0444, 0, 0,
                               PROCFS_PIDDIR_MAPS_TYPE, 0, "maps",
                               .read = ProcfsPiddirMapsRead},
    [PROCFS_PIDDIR_FDDIR_TYPE - PROCFS_PIDDIR_TYPE] = {0, S_IFDIR | 0500, 0, 0,
                                                       PROCFS_PIDDIR_FDDIR_TYPE,
                                                       0, "fd",
                                                       .readdir = ProcfsPiddirFddirReaddir},
    [PROCFS_PIDDIR_TASK_TYPE - PROCFS_PIDDIR_TYPE] = {0, S_IFDIR | 0555, 0, 0,
                                                      PROCFS_PIDDIR_TASK_TYPE,
                                                      0, "task",
                                                      .readdir = ProcfsPiddirTaskReaddir},
};

////////////////////////////////////////////////////////////////////////////////

static int ProcfsCreateInfo(struct ProcfsInfo **info) {
  *info = malloc(sizeof(struct ProcfsInfo));
  if (*info == NULL) {
    return enomem();
  }
  (*info)->ino = 0;
  (*info)->mode = 0;
  (*info)->type = 0;
  (*info)->name[0] = '\0';
  (*info)->openfile = NULL;
  return 0;
}

static int ProcfsCreateDefaultInfo(struct ProcfsInfo **info,
                                   struct ProcfsDevice *device, u64 ino) {
  *info = malloc(sizeof(struct ProcfsInfo));
  if (*info == NULL) {
    return enomem();
  }
  **info = g_defaultinfos[ino];
  (*info)->time = device->mounttime;
  return 0;
}

static int ProcfsCreatePiddirInfo(struct ProcfsInfo **info,
                                  struct ProcfsInfo *parent, i32 pid,
                                  u32 type) {
  *info = malloc(sizeof(struct ProcfsInfo));
  if (*info == NULL) {
    return enomem();
  }
  if (parent == NULL) {
    **info = g_piddirinfos[0];
    (*info)->ino = PROCFS_FIRST_PID_INO + (u64)pid * 32ULL;
    (*info)->pid = pid;
    snprintf((*info)->name, sizeof((*info)->name), "%d", pid);
    (*info)->uid = getuid();
    (*info)->gid = getgid();
    (*info)->time = GetTime();
  } else {
    **info = g_piddirinfos[type - PROCFS_PIDDIR_TYPE];
    (*info)->ino = parent->ino + (type - PROCFS_PIDDIR_TYPE);
    (*info)->pid = parent->pid;
    (*info)->uid = parent->uid;
    (*info)->gid = parent->gid;
    (*info)->time = GetTime();
  }
  return 0;
}

static int ProcfsFreeInfo(void *info) {
  if (info == NULL) {
    return 0;
  }
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info;
  if (S_ISDIR(procinfo->mode)) {
    free(procinfo->opendir);
  } else if (S_ISREG(procinfo->mode)) {
    free(procinfo->openfile);
  }
  free(info);
  return 0;
}

static int ProcfsFreeDevice(void *device) {
  free(device);
  return 0;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsInit(const char *source, u64 flags, const void *data,
                      struct VfsDevice **device, struct VfsMount **mount) {
  struct ProcfsDevice *procdevice = NULL;
  struct ProcfsInfo *procinfo = NULL;
  procdevice = malloc(sizeof(struct ProcfsDevice));
  if (procdevice == NULL) {
    return enomem();
  }
  procdevice->mounttime = GetTime();
  *device = NULL;
  if (VfsCreateDevice(device) == -1) {
    goto cleananddie;
  }
  (*device)->data = procdevice;
  (*device)->ops = &g_procfs.ops;
  *mount = malloc(sizeof(struct VfsMount));
  if (*mount == NULL) {
    goto cleananddie;
  }
  if (ProcfsCreateDefaultInfo(&procinfo, procdevice, PROCFS_ROOT_INO) == -1) {
    goto cleananddie;
  }
  if (VfsCreateInfo(&(*mount)->root) == -1) {
    goto cleananddie;
  }
  unassert(!VfsAcquireDevice(*device, &(*mount)->root->device));
  (*mount)->root->data = procinfo;
  (*mount)->root->mode = S_IFDIR;
  (*mount)->root->ino = 1;
  // Weak reference.
  (*device)->root = (*mount)->root;
  VFS_LOGF("Mounted a procfs device");
  return 0;
cleananddie:
  if (*device) {
    unassert(!VfsFreeDevice(*device));
  } else {
    free(procdevice);
  }
  if (*mount) {
    if ((*mount)->root) {
      unassert(!VfsFreeInfo((*mount)->root));
    } else {
      unassert(!ProcfsFreeInfo(procinfo));
    }
    free(*mount);
  }
  return -1;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsReadmountentry(struct VfsDevice *device, char **spec,
                                char **type, char **mntops) {
  *spec = strdup("proc");
  if (*spec == NULL) {
    return enomem();
  }
  *type = strdup("proc");
  if (*type == NULL) {
    free(*spec);
    return enomem();
  }
  *mntops = NULL;
  return 0;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsFinddir(struct VfsInfo *parent, const char *raw_name,
                         struct VfsInfo **output) {
  struct ProcfsInfo *procparent = (struct ProcfsInfo *)parent->data;
  struct ProcfsInfo *procoutput = NULL;
  char clean_name[VFS_NAME_MAX];
  snprintf(clean_name, sizeof(clean_name), "%s", raw_name);
  size_t cnlen = strlen(clean_name);
  bool had_trailing_slash = false;
  while (cnlen > 1 && clean_name[cnlen - 1] == '/') {
    clean_name[--cnlen] = '\0';
    had_trailing_slash = true;
  }
  const char *name = clean_name;
  int i, pid;
  VFS_LOGF("ProcfsFinddir(parent=%p (%s), name=\"%s\", output=%p)", parent,
           parent->name, name, output);
  if (strcmp(name, ".") == 0) {
    unassert(!VfsAcquireInfo(parent, output));
    return 0;
  }
  *output = NULL;
  switch (procparent->type) {
    case PROCFS_ROOT_TYPE:
      for (i = PROCFS_ROOT_INO + 1; i < PROCFS_FIRST_PID_INO; ++i) {
        if (!strcmp(name, g_defaultinfos[i].name)) {
          if (ProcfsCreateDefaultInfo(
                  &procoutput, (struct ProcfsDevice *)parent->device->data,
                  i) == -1) {
            goto cleananddie;
          }
          break;
        }
      }
      if (procoutput == NULL) {
        char endc = 0;
        pid = -1;
        if (sscanf(name, "%d%c", &pid, &endc) == 1 && pid > 0) {
          bool alive = (pid == getpid());
#ifdef __APPLE__
          if (!alive && (kill(pid, 0) == 0 || errno == EPERM)) {
            alive = true;
          }
#endif
          if (alive) {
            if (ProcfsCreatePiddirInfo(&procoutput, NULL, pid,
                                       PROCFS_PIDDIR_TYPE) == -1) {
              goto cleananddie;
            }
          }
        }
      }
      // TODO(trungnt): PID-specific directories of other processes.
      break;
    case PROCFS_PIDDIR_TYPE:
      for (i = 1; i <= PROCFS_PIDDIR_LAST_TYPE - PROCFS_PIDDIR_TYPE; ++i) {
        if (!strcmp(name, g_piddirinfos[i].name)) {
          if (ProcfsCreatePiddirInfo(&procoutput, procparent, -1,
                                     i + PROCFS_PIDDIR_TYPE) == -1) {
            goto cleananddie;
          }
          break;
        }
      }
      break;
    case PROCFS_PIDDIR_FDDIR_TYPE: {
      char endc = 0;
      int gfd = -1;
      if (sscanf(name, "%d%c", &gfd, &endc) == 1 && gfd >= 0 &&
          g_machine && g_machine->system) {
        bool exists = false;
        LOCK(&g_machine->system->fds.lock);
        exists = (GetFd(&g_machine->system->fds, gfd) != NULL);
        UNLOCK(&g_machine->system->fds.lock);
        if (exists) {
          if (ProcfsCreateInfo(&procoutput) == -1) goto cleananddie;
          procoutput->ino = procparent->ino + 1024ULL + (u64)gfd;
          procoutput->mode = S_IFLNK | 0700;
          procoutput->uid = procparent->uid;
          procoutput->gid = procparent->gid;
          procoutput->type = PROCFS_PIDDIR_FDENTRY_TYPE;
          procoutput->pid = gfd;
          snprintf(procoutput->name, sizeof(procoutput->name), "%d", gfd);
          procoutput->time = GetTime();
          procoutput->readlink = ProcfsPiddirFdEntryReadlink;
        }
      }
      break;
    }
  }
  if (procoutput == NULL) {
    enoent();
    goto cleananddie;
  }
  if (had_trailing_slash && !S_ISDIR(procoutput->mode) && !S_ISLNK(procoutput->mode)) {
    enotdir();
    goto cleananddie;
  }
  if (VfsCreateInfo(output) == -1) {
    goto cleananddie;
  }
  (*output)->data = procoutput;
  (*output)->ino = procoutput->ino;
  (*output)->mode = procoutput->mode;
  unassert(!VfsAcquireDevice(parent->device, &(*output)->device));
  unassert(!VfsAcquireInfo(parent, &(*output)->parent));
  (*output)->name = strdup(procoutput->name);
  if ((*output)->name == NULL) {
    goto cleananddie;
  }
  (*output)->namelen = strlen((*output)->name);
  return 0;
cleananddie:
  if (*output) {
    unassert(!VfsFreeInfo(*output));
  } else {
    unassert(!ProcfsFreeInfo(procoutput));
  }
  return -1;
}

////////////////////////////////////////////////////////////////////////////////

static ssize_t ProcfsReadlink(struct VfsInfo *info, char **output) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  VFS_LOGF("ProcfsReadlink(info=%p (%s), output=%p)", info, info->name, output);
  if (!S_ISLNK(procinfo->mode)) {
    return einval();
  }
  if (!procinfo->readlink) {
    return eperm();
  }
  return procinfo->readlink(info, output);
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsAccessImpl(struct ProcfsInfo *procinfo, mode_t mode) {
  uid_t uid;
  gid_t gid;
  int ret = 0;
  if (procinfo->ino < PROCFS_FIRST_PID_INO) {
    // Get fresher info as some files might have been chmod/chown'ed.
    procinfo = &g_defaultinfos[procinfo->ino];
  }
  if (mode != F_OK) {
    uid = getuid();
    // This implementation is incomplete as a user can be in multiple groups.
    gid = getgid();
    if (mode & R_OK) {
      if (uid == 0) {
        if (!(procinfo->mode & (S_IRUSR | S_IRGRP | S_IROTH))) {
          ret = eacces();
        }
      } else if (uid == procinfo->uid) {
        if (!(procinfo->mode & S_IRUSR)) {
          ret = eacces();
        }
      } else if (gid == procinfo->gid) {
        if (!(procinfo->mode & S_IRGRP)) {
          ret = eacces();
        }
      } else if (!(procinfo->mode & S_IROTH)) {
        ret = eacces();
      }
    }
    if (mode & W_OK) {
      if (uid == 0) {
        if (!(procinfo->mode & (S_IWUSR | S_IWGRP | S_IWOTH))) {
          ret = eacces();
        }
      } else if (uid == procinfo->uid) {
        if (!(procinfo->mode & S_IWUSR)) {
          ret = eacces();
        }
      } else if (gid == procinfo->gid) {
        if (!(procinfo->mode & S_IWGRP)) {
          ret = eacces();
        }
      } else if (!(procinfo->mode & S_IWOTH)) {
        ret = eacces();
      }
    }
    if (mode & X_OK) {
      if (uid == 0) {
        if (!(procinfo->mode & (S_IXUSR | S_IXGRP | S_IXOTH))) {
          ret = eacces();
        }
      } else if (uid == procinfo->uid) {
        if (!(procinfo->mode & S_IXUSR)) {
          ret = eacces();
        }
      } else if (gid == procinfo->gid) {
        if (!(procinfo->mode & S_IXGRP)) {
          ret = eacces();
        }
      } else if (!(procinfo->mode & S_IXOTH)) {
        ret = eacces();
      }
    }
  }
  return ret;
}

static int ProcfsAccess(struct VfsInfo *parent, const char *name, mode_t mode,
                        int flags) {
  struct VfsInfo *info = NULL;
  struct ProcfsInfo *procinfo;
  int ret = 0;
  if (ProcfsFinddir(parent, name, &info) == -1) {
    return -1;
  }
  procinfo = (struct ProcfsInfo *)info->data;
  ret = ProcfsAccessImpl(procinfo, mode);
  unassert(!VfsFreeInfo(info));
  return ret;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsOpen(struct VfsInfo *parent, const char *name, int flags,
                      int mode, struct VfsInfo **output) {
  struct ProcfsInfo *procoutput = NULL;
  if (ProcfsFinddir(parent, name, output) == -1) {
    return -1;
  }
  procoutput = (struct ProcfsInfo *)(*output)->data;
  if (S_ISDIR(procoutput->mode)) {
    procoutput->opendir = malloc(sizeof(struct ProcfsOpenDir));
    if (procoutput->opendir == NULL) {
      enomem();
      goto cleananddie;
    }
    procoutput->opendir->index = 0;
    unassert(!pthread_mutex_init(&procoutput->opendir->lock, NULL));
  } else if (S_ISREG(procoutput->mode)) {
    if (flags & O_RDWR || flags & O_RDONLY) {
      if (ProcfsAccessImpl(procoutput, R_OK) == -1) {
        goto cleananddie;
      }
    }
    if (flags & O_RDWR || flags & O_WRONLY) {
      if (ProcfsAccessImpl(procoutput, W_OK) == -1) {
        goto cleananddie;
      }
    }
    procoutput->openfile = malloc(sizeof(struct ProcfsOpenFile));
    if (procoutput->openfile == NULL) {
      enomem();
      goto cleananddie;
    }
    procoutput->openfile->offset = 0;
    procoutput->openfile->index = 0;
    procoutput->openfile->openflags = flags;
    procoutput->openfile->readbufstart = procoutput->openfile->readbufend = 0;
    unassert(!pthread_mutex_init(&procoutput->openfile->lock, NULL));
  } else {
    einval();
    goto cleananddie;
  }
  return 0;
cleananddie:
  if (procoutput) {
    if (S_ISDIR(procoutput->mode)) {
      free(procoutput->opendir);
      procoutput->opendir = NULL;
    } else if (S_ISREG(procoutput->mode)) {
      free(procoutput->openfile);
      procoutput->openfile = NULL;
    }
  }
  unassert(!VfsFreeInfo(*output));
  return -1;
}

static int ProcfsClose(struct VfsInfo *info) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  void *opendata;
  if (S_ISDIR(procinfo->mode)) {
    opendata = atomic_exchange(&procinfo->opendir, NULL);
  } else if (S_ISREG(procinfo->mode)) {
    opendata = atomic_exchange(&procinfo->openfile, NULL);
  } else {
    return 0;
  }
  LOCK((pthread_mutex_t_ *)opendata);
  UNLOCK((pthread_mutex_t_ *)opendata);
  unassert(!pthread_mutex_destroy((pthread_mutex_t_ *)opendata));
  free(opendata);
  return 0;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsStatImpl(struct VfsDevice *device, struct ProcfsInfo *info,
                          struct stat *st) {
  st->st_dev = device->dev;
  st->st_ino = info->ino;
  st->st_mode = info->mode;
  st->st_nlink = 1;
  if (info->ino < PROCFS_FIRST_PID_INO) {
    st->st_uid = g_defaultinfos[info->type].uid;
    st->st_gid = g_defaultinfos[info->type].gid;
  } else {
    st->st_uid = info->uid;
    st->st_gid = info->gid;
  }
  st->st_uid = info->uid;
  st->st_gid = info->gid;
  st->st_rdev = 0;
  st->st_size = 0;
  st->st_blksize = PROCFS_READ_LEN;
  st->st_blocks = 0;
  st->st_atim = st->st_mtim = st->st_ctim = info->time;
  return 0;
}

static int ProcfsStat(struct VfsInfo *parent, const char *name, struct stat *st,
                      int flags) {
  struct VfsInfo *info;
  int ret;
  if (ProcfsFinddir(parent, name, &info) == -1) {
    return -1;
  }
  ret = ProcfsStatImpl(parent->device, (struct ProcfsInfo *)info->data, st);
  unassert(!VfsFreeInfo(info));
  return ret;
}

static int ProcfsFstat(struct VfsInfo *parent, struct stat *st) {
  return ProcfsStatImpl(parent->device, (struct ProcfsInfo *)parent->data, st);
}

////////////////////////////////////////////////////////////////////////////////

// On Linux, it is actually possible to chmod/chown some files in procfs.
// It is NOT possible to do so for files in pid-specific directories.
// We try to emulate it here, but this emulation suffers from the same
// limitations as the mount tables at the time of writing: It does not
// propagate to sibling and parent processes.

static int ProcfsFchmod(struct VfsInfo *info, mode_t mode) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  if (procinfo->ino >= PROCFS_FIRST_PID_INO) {
    return eperm();
  } else {
    procinfo->mode = (procinfo->mode & ~07777) | (mode & 07777);
    g_defaultinfos[procinfo->type].mode = procinfo->mode;
    return 0;
  }
}

static int ProcfsChmod(struct VfsInfo *parent, const char *name, mode_t mode,
                       int flags) {
  struct VfsInfo *info;
  int ret;
  // When we reach here all necessary symlink dereferences have already been
  // conducted.
  if (ProcfsFinddir(parent, name, &info) == -1) {
    return -1;
  }
  ret = ProcfsFchmod(info, mode);
  unassert(!VfsFreeInfo(info));
  return ret;
}

static int ProcfsFchown(struct VfsInfo *info, uid_t uid, gid_t gid) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  if (procinfo->ino >= PROCFS_FIRST_PID_INO) {
    return eperm();
  } else {
    if (uid != -1) {
      procinfo->uid = uid;
      g_defaultinfos[procinfo->type].uid = uid;
    }
    if (gid != -1) {
      procinfo->gid = gid;
      g_defaultinfos[procinfo->type].gid = gid;
    }
    return 0;
  }
}

static int ProcfsChown(struct VfsInfo *parent, const char *name, uid_t uid,
                       gid_t gid, int flags) {
  struct VfsInfo *info;
  int ret;
  if (ProcfsFinddir(parent, name, &info) == -1) {
    return -1;
  }
  ret = ProcfsFchown(info, uid, gid);
  unassert(!VfsFreeInfo(info));
  return ret;
}

////////////////////////////////////////////////////////////////////////////////

static ssize_t ProcfsReadImpl(struct VfsInfo *info, void *buf, size_t len,
                              off_t off, bool copy) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  struct ProcfsOpenFile tmpopenfile = *(procinfo->openfile);
  ssize_t ret = 0;
  size_t bytestoread = 0;
  if (off != -1) {
    tmpopenfile.readbufstart = tmpopenfile.readbufend = 0;
    tmpopenfile.index = 0;
    tmpopenfile.offset = 0;
  }
  while ((off > 0 || len > 0) &&
         tmpopenfile.readbufend <= sizeof(tmpopenfile.readbuf)) {
    // All bytes from the buffer has been consumed.
    if (tmpopenfile.readbufstart == tmpopenfile.readbufend) {
      if (!procinfo->read) {
        ret = eperm();
        break;
      }
      if (procinfo->read(info, &tmpopenfile) == -1) {
        ret = -1;
        break;
      }
    }
    if (off > 0) {
      bytestoread = MIN(off, tmpopenfile.readbufend - tmpopenfile.readbufstart);
      tmpopenfile.readbufstart += bytestoread;
      tmpopenfile.offset += bytestoread;
      off -= bytestoread;
    } else {
      bytestoread = MIN(len, tmpopenfile.readbufend - tmpopenfile.readbufstart);
      memcpy(buf, tmpopenfile.readbuf + tmpopenfile.readbufstart, bytestoread);
      tmpopenfile.readbufstart += bytestoread;
      tmpopenfile.offset += bytestoread;
      buf = (void *)((char *)buf + bytestoread);
      len -= bytestoread;
      ret += bytestoread;
    }
  }
  if (copy || (off == -1 && ret != -1)) {
    *(procinfo->openfile) = tmpopenfile;
  }
  return ret;
}

static ssize_t ProcfsPreadv(struct VfsInfo *info, const struct iovec *iov,
                            int iovcnt, off_t off) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  size_t len = 0;
  ssize_t ret;
  if (!S_ISREG(procinfo->mode) || procinfo->openfile == NULL) {
    return einval();
  }
  if (off < 0)
    return einval();
  LOCK(&procinfo->openfile->lock);
  for (int i = 0; i < iovcnt; ++i) {
    len += iov[i].iov_len;
    if (len > SSIZE_MAX)
      return einval();
  }
  len = 0;
  for (int i = 0; i < iovcnt; ++i) {
    ret = ProcfsReadImpl(info, iov[i].iov_base, iov[i].iov_len, off, false);
    if (ret == -1) {
      if (len == 0)
        len = -1;
      break;
    }
    len += ret;
    off += ret;
    procinfo->openfile->offset += ret;
    if (ret < iov[i].iov_len) {
      break;
    }
  }
  UNLOCK(&procinfo->openfile->lock);
  return len;
}

static ssize_t ProcfsReadv(struct VfsInfo *info, const struct iovec *iov,
                           int iovcnt) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  size_t len = 0;
  ssize_t ret;
  if (!S_ISREG(procinfo->mode) || procinfo->openfile == NULL) {
    return einval();
  }
  LOCK(&procinfo->openfile->lock);
  for (int i = 0; i < iovcnt; ++i) {
    len += iov[i].iov_len;
    if (len > SSIZE_MAX)
      return einval();
  }
  len = 0;
  for (int i = 0; i < iovcnt; ++i) {
    ret = ProcfsReadImpl(info, iov[i].iov_base, iov[i].iov_len, -1, false);
    if (ret == -1) {
      if (len == 0)
        len = -1;
      break;
    }
    len += ret;
    if (ret < iov[i].iov_len) {
      break;
    }
  }
  UNLOCK(&procinfo->openfile->lock);
  return len;
}

static ssize_t ProcfsPread(struct VfsInfo *info, void *buf, size_t len,
                           off_t off) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  ssize_t ret;
  if (!S_ISREG(procinfo->mode) || procinfo->openfile == NULL) {
    return einval();
  }
  if (off < 0)
    return einval();
  LOCK(&procinfo->openfile->lock);
  ret = ProcfsReadImpl(info, buf, len, off, false);
  UNLOCK(&procinfo->openfile->lock);
  return ret;
}

static ssize_t ProcfsRead(struct VfsInfo *info, void *buf, size_t len) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  ssize_t ret;
  if (!S_ISREG(procinfo->mode) || procinfo->openfile == NULL) {
    return einval();
  }
  LOCK(&procinfo->openfile->lock);
  ret = ProcfsReadImpl(info, buf, len, -1, false);
  UNLOCK(&procinfo->openfile->lock);
  return ret;
}

static ssize_t ProcfsWrite(struct VfsInfo *, const void *, size_t);
static ssize_t ProcfsPwrite(struct VfsInfo *, const void *, size_t, off_t);
static ssize_t ProcfsWritev(struct VfsInfo *, const struct iovec *, int);
static ssize_t ProcfsPwritev(struct VfsInfo *, const struct iovec *, int,
                             off_t);

////////////////////////////////////////////////////////////////////////////////

static off_t ProcfsSeekImpl(struct VfsInfo *info, off_t off, int whence) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  off_t newoff = 0;
  if (S_ISDIR(procinfo->mode)) {
    if (procinfo->opendir == NULL) {
      return einval();
    }
    switch (whence) {
      case SEEK_SET:
        if (off < 0)
          return einval();
        procinfo->opendir->index = off;
        break;
      case SEEK_CUR:
        if (off < 0 && -off > procinfo->opendir->index)
          return einval();
        procinfo->opendir->index += off;
        break;
      case SEEK_END:
        return einval();
    }
    return procinfo->opendir->index;
  } else if (S_ISREG(procinfo->mode)) {
    if (procinfo->openfile == NULL) {
      return einval();
    }
    switch (whence) {
      case SEEK_SET:
        newoff = off;
        break;
      case SEEK_CUR:
        newoff = procinfo->openfile->offset + off;
        break;
      case SEEK_END:
        return einval();
    }
    if (newoff < 0) {
      return einval();
    }
    if (newoff == 0) {
      procinfo->openfile->index = 0;
      procinfo->openfile->offset = 0;
      procinfo->openfile->readbufstart = 0;
      procinfo->openfile->readbufend = 0;
      return 0;
    }
    if (procinfo->openfile->readbufend <= sizeof(procinfo->openfile->readbuf) &&
        procinfo->openfile->offset / PROCFS_READ_LEN ==
            newoff / PROCFS_READ_LEN) {
      // We're still in the cached region.
      procinfo->openfile->readbufstart += newoff - procinfo->openfile->offset;
      procinfo->openfile->offset = newoff;
    } else {
      if ((procinfo->openfile->offset / PROCFS_READ_LEN >
           newoff / PROCFS_READ_LEN) ||
          (procinfo->openfile->readbufend >
           sizeof(procinfo->openfile->readbuf))) {
        // Reset the file if it has already ended or we're going back before the
        // buffer.
        procinfo->openfile->index = 0;
        procinfo->openfile->offset = 0;
        procinfo->openfile->readbufstart = procinfo->openfile->readbufend = 0;
      }
      ProcfsReadImpl(info, NULL, 0, newoff - procinfo->openfile->offset, true);
      procinfo->openfile->offset = newoff;
    }
    return procinfo->openfile->offset;
  } else {
    return einval();
  }
  return einval();
}

static off_t ProcfsSeek(struct VfsInfo *info, off_t off, int whence) {
  off_t ret;
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  LOCK(&procinfo->openfile->lock);
  ret = ProcfsSeekImpl(info, off, whence);
  UNLOCK(&procinfo->openfile->lock);
  return ret;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsDup(struct VfsInfo *info, struct VfsInfo **newinfo) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data, *newprocinfo;
  u32 openflags = 0;
  *newinfo = NULL;
  if (S_ISREG(info->mode)) {
    openflags = procinfo->openfile->openflags & ~(O_CREAT | O_EXCL | O_TRUNC);
  } else if (S_ISDIR(info->mode)) {
    openflags = O_DIRECTORY;
  } else {
    return einval();
  }
  if (ProcfsOpen(info->parent, info->name, openflags, 0, newinfo) == -1) {
    return -1;
  }
  newprocinfo = (struct ProcfsInfo *)(*newinfo)->data;
  if (S_ISDIR(info->mode)) {
    memcpy(newprocinfo->opendir, procinfo->opendir,
           sizeof(*newprocinfo->opendir));
  } else if (S_ISREG(info->mode)) {
    memcpy(newprocinfo->openfile, procinfo->openfile,
           sizeof(*newprocinfo->openfile));
  }
  unassert(!pthread_mutex_init((pthread_mutex_t *)newprocinfo->openfile, NULL));
  return 0;
}

#ifdef HAVE_DUP3
static int ProcfsDup3(struct VfsInfo *info, struct VfsInfo **newinfo, int wut) {
  // O_CLOEXEC is already handled by the syscall layer.
  return ProcfsDup(info, newinfo);
}
#endif

////////////////////////////////////////////////////////////////////////////////

static int ProcfsOpendir(struct VfsInfo *info, struct VfsInfo **output) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  if (!S_ISDIR(procinfo->mode) && !procinfo->opendir) {
    return einval();
  }
  unassert(!VfsAcquireInfo(info, output));
  return 0;
}

static void ProcfsSeekdir(struct VfsInfo *info, long offset) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  if (!S_ISDIR(procinfo->mode) && !procinfo->opendir) {
    einval();
    return;
  }
  procinfo->opendir->index = offset;
}

#ifdef HAVE_SEEKDIR
static long ProcfsTelldir(struct VfsInfo *info) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  if (!S_ISDIR(procinfo->mode) && !procinfo->opendir) {
    return einval();
  }
  return procinfo->opendir->index;
}
#endif

static struct dirent *ProcfsReaddir(struct VfsInfo *info) {
  static _Thread_local char buf[sizeof(struct dirent) + VFS_NAME_MAX];
  struct dirent *de = (struct dirent *)buf;
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  if (!S_ISDIR(procinfo->mode) && !procinfo->opendir) {
    einval();
    return NULL;
  }
  if (procinfo->readdir) {
    if (procinfo->readdir(info, de) == -1) {
      return NULL;
    }
    return de;
  }
  return NULL;
}

static void ProcfsRewinddir(struct VfsInfo *info) {
  ProcfsSeekdir(info, 0);
}

static int ProcfsClosedir(struct VfsInfo *info) {
  unassert(!VfsFreeInfo(info));
  return ProcfsClose(info);
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsUtime(struct VfsInfo *info, const char *name,
                       const struct timespec times[2], int flags) {
  return einval();
}

static int ProcfsFutime(struct VfsInfo *info, const struct timespec times[2]) {
  return einval();
}

////////////////////////////////////////////////////////////////////////////////

struct VfsInfo *g_selfexeinfo = NULL;
static char *g_procfs_cmdline = NULL;
static size_t g_procfs_cmdline_len = 0;
static char *g_procfs_environ = NULL;
static size_t g_procfs_environ_len = 0;

static char *g_procfs_exe_guest = NULL;

void ProcfsRefreshSelfInProcTable(void) {
  const char *exe = g_procfs_exe_guest ? g_procfs_exe_guest : "/bin/exe";
  OrbiProcTableUpdateSelf(exe, g_procfs_cmdline, g_procfs_cmdline_len,
                          g_procfs_environ, g_procfs_environ_len);
}

void ProcfsSetCmdlineEnviron(char **args, char **vars) {
  size_t clen = 0, elen = 0;
  if (args) {
    for (int i = 0; args[i]; ++i) clen += strlen(args[i]) + 1;
  }
  free(g_procfs_cmdline);
  g_procfs_cmdline = clen ? (char *)malloc(clen) : NULL;
  g_procfs_cmdline_len = 0;
  if (g_procfs_cmdline && args) {
    for (int i = 0; args[i]; ++i) {
      size_t l = strlen(args[i]) + 1;
      memcpy(g_procfs_cmdline + g_procfs_cmdline_len, args[i], l);
      g_procfs_cmdline_len += l;
    }
  }
  if (vars) {
    for (int i = 0; vars[i]; ++i) {
      if (strncmp(vars[i], "ORBI_", 5) == 0 &&
          strncmp(vars[i], "ORBI_TELEPORT_", 14) != 0 &&
          strncmp(vars[i], "ORBI_CAPABILITY_PROXY=", 22) != 0) {
        continue;
      }
      elen += strlen(vars[i]) + 1;
    }
  }
  free(g_procfs_environ);
  g_procfs_environ = elen ? (char *)malloc(elen) : NULL;
  g_procfs_environ_len = 0;
  if (g_procfs_environ && vars) {
    for (int i = 0; vars[i]; ++i) {
      if (strncmp(vars[i], "ORBI_", 5) == 0 &&
          strncmp(vars[i], "ORBI_TELEPORT_", 14) != 0 &&
          strncmp(vars[i], "ORBI_CAPABILITY_PROXY=", 22) != 0) {
        continue;
      }
      size_t l = strlen(vars[i]) + 1;
      memcpy(g_procfs_environ + g_procfs_environ_len, vars[i], l);
      g_procfs_environ_len += l;
    }
  }
  ProcfsRefreshSelfInProcTable();
  OrbiProcTableNoteExec();
}

int ProcfsRegisterExe(i32 pid, const char *path) {
  struct VfsInfo *newinfo, *tmp;
  unassert(pid == getpid());
  unassert(!VfsTraverse(path, &newinfo, true));
  tmp = g_selfexeinfo;
  g_selfexeinfo = newinfo;
  unassert(!VfsFreeInfo(tmp));
  free(g_procfs_exe_guest);
  g_procfs_exe_guest = NULL;
  char *built = NULL;
  if (VfsPathBuildFull(g_selfexeinfo, NULL, &built) != -1 && built) {
    g_procfs_exe_guest = built;
  } else if (path) {
    g_procfs_exe_guest = strdup(path);
  }
  return 0;
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsInfoToDirent(struct ProcfsInfo *info, struct dirent *de) {
  de->d_ino = info->ino;
#ifdef DT_UNKNOWN
  if (S_ISDIR(info->mode)) {
    de->d_type = DT_DIR;
  } else if (S_ISREG(info->mode)) {
    de->d_type = DT_REG;
  } else if (S_ISLNK(info->mode)) {
    de->d_type = DT_LNK;
  } else {
    de->d_type = DT_UNKNOWN;
  }
#endif
  strcpy(de->d_name, info->name);
  return 0;
}

static int ProcfsRootReaddir(struct VfsInfo *info, struct dirent *de) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  struct ProcfsOpenDir *dir = procinfo->opendir;
  int ret = 0;
  LOCK(&dir->lock);
  // The index value reserves two numbers for .. and .
  // The PROCFS_*_INO on the other hand uses the first two numbers
  // for the NULL node and the ROOT node.
  if (dir->index == 0) {
    de->d_ino = info->parent->ino;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, "..");
    ret = 0;
  } else if (dir->index == 1) {
    de->d_ino = info->ino;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, ".");
    ret = 0;
  } else if (dir->index >= PROCFS_FIRST_PID_INO) {
    int32_t pids[64];
    int npids = OrbiProcTableListPids(pids, 64);
    size_t pid_idx = dir->index - PROCFS_FIRST_PID_INO;
    if (pid_idx < (size_t)npids) {
      de->d_ino = PROCFS_FIRST_PID_INO + (u64)pids[pid_idx] * 32ULL;
#ifdef DT_DIR
      de->d_type = DT_DIR;
#endif
      sprintf(de->d_name, "%d", (int)pids[pid_idx]);
    } else {
      ret = enoent();
    }
  } else {
    if (ProcfsInfoToDirent(&g_defaultinfos[dir->index], de) == -1) {
      ret = -1;
    }
    ret = 0;
  }
  ++dir->index;
  UNLOCK(&dir->lock);
  return ret;
}

static int ProcfsPiddirReaddir(struct VfsInfo *info, struct dirent *de) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  struct ProcfsOpenDir *dir = procinfo->opendir;
  int ret = 0;
  LOCK(&dir->lock);
  if (dir->index == 0) {
    de->d_ino = info->parent->ino;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, "..");
    ret = 0;
  } else if (dir->index == 1) {
    de->d_ino = info->ino;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, ".");
    ret = 0;
  } else if ((dir->index - 1) >
             (PROCFS_PIDDIR_LAST_TYPE - PROCFS_PIDDIR_TYPE)) {
    ret = enoent();
  } else {
    if (ProcfsInfoToDirent(&g_piddirinfos[dir->index - 1], de) == -1) {
      ret = -1;
    }
    ret = 0;
  }
  ++dir->index;
  UNLOCK(&dir->lock);
  return ret;
}

////////////////////////////////////////////////////////////////////////////////

static ssize_t ProcfsSelfReadlink(struct VfsInfo *info, char **buf) {
  *buf = malloc(16);
  if (!*buf) {
    return enomem();
  }
  snprintf(*buf, 16, "%d", getpid());
  return strlen(*buf);
}

static ssize_t ProcfsToSelfReadlink(struct VfsInfo *info, char **buf) {
  size_t len = strlen(info->name) + sizeof("self/");
  *buf = malloc(len);
  if (!*buf) {
    return enomem();
  }
  strcpy(*buf, "self/");
  strcpy(*buf + sizeof("self/") - 1, info->name);
  return len - 1;
}

static ssize_t ProcfsPiddirExeReadlink(struct VfsInfo *info, char **buf) {
  ssize_t len;
  char *tmp;
  struct stat st;
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  VFS_LOGF("ProcfsPiddirExeReadlink(%p (%s), %p)", info, info->name, buf);
  if (pinfo && pinfo->pid > 0 && pinfo->pid != getpid()) {
    char other_exe[256];
    if (OrbiProcTableLookup(pinfo->pid, NULL, NULL, other_exe, NULL, NULL, NULL, NULL)) {
      *buf = strdup(other_exe);
      if (!*buf) return enomem();
      return (ssize_t)strlen(*buf);
    }
  }
  if ((len = VfsPathBuildFull(g_selfexeinfo, NULL, buf)) == -1) {
    return -1;
  }
  if (VfsStat(AT_FDCWD, *buf, &st, 0) == -1) {
    len += sizeof(PROCFS_DELETED) - 1;
    tmp = realloc(*buf, len + 1);
    if (!tmp) {
      free(*buf);
      return enomem();
    }
    *buf = tmp;
    memcpy(*buf + len, PROCFS_DELETED, sizeof(PROCFS_DELETED));
  }
  return len;
}

static ssize_t ProcfsPiddirCwdReadlink(struct VfsInfo *info, char **buf) {
  return VfsPathBuildFull(g_cwdinfo, NULL, buf);
}

static ssize_t ProcfsPiddirRootReadlink(struct VfsInfo *info, char **buf) {
  return VfsPathBuildFull(g_rootinfo, g_actualrootinfo, buf);
}

////////////////////////////////////////////////////////////////////////////////

static int ProcfsMeminfoRead(struct VfsInfo *info,
                             struct ProcfsOpenFile *openfile) {
#ifdef __linux__
  int fd = open("/proc/meminfo", O_RDONLY);
  ssize_t bytesread;
  int ret = 0;
  if (fd == -1) {
    return -1;
  }
  if ((bytesread = pread(fd, openfile->readbuf, sizeof(openfile->readbuf),
                         openfile->index)) == -1) {
    ret = -1;
  }
  close(fd);
  if (ret != -1) {
    if (bytesread != 0) {
      openfile->index += bytesread;
      openfile->readbufstart = 0;
      openfile->readbufend = bytesread;
    } else {
      openfile->readbufstart = sizeof(openfile->readbuf) + 1;
      openfile->readbufend = sizeof(openfile->readbuf) + 1;
    }
  }
  return ret;
#else
  u64 memtotal = 0, memfree = 0;
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
#if defined(__CYGWIN__)
  MEMORYSTATUSEX memstat;
  memstat.dwLength = sizeof(memstat);
  if (!GlobalMemoryStatusEx(&memstat)) {
    return -1;
  }
  memtotal = memstat.ullTotalPhys;
  memfree = memstat.ullAvailPhys;
#elif defined(__APPLE__)
  size_t msz = sizeof(memtotal);
  if (g_orbi_mem_limit_bytes > 0) {
    memtotal = g_orbi_mem_limit_bytes;
  } else {
    sysctlbyname("hw.memsize", &memtotal, &msz, NULL, 0);
  }
  u64 used_bytes = (g_machine && g_machine->system)
      ? (u64)atomic_load_explicit(&g_machine->system->rss, memory_order_relaxed) * 4096ULL
      : 0;
  memfree = (memtotal > used_bytes) ? (memtotal - used_bytes) : 0;
#endif
  openfile->readbufstart = 0;
  openfile->readbufend = snprintf(
      openfile->readbuf, sizeof(openfile->readbuf),
      "MemTotal:       %8llu kB\n"
      "MemFree:        %8llu kB\n"
      "MemAvailable:   %8llu kB\n"
      "Buffers:               0 kB\n"
      "Cached:                0 kB\n"
      "SwapTotal:             0 kB\n"
      "SwapFree:              0 kB\n",
      (unsigned long long)(memtotal / 1024),
      (unsigned long long)(memfree / 1024),
      (unsigned long long)(memfree / 1024));
  openfile->index = 1;
  return 0;
#endif
}

static void ProcfsQueryPidMetrics(i32 pid, i32 *out_pid, i32 *out_ppid,
                                  u64 *out_rss_kb, u64 *out_hwm_kb,
                                  u64 *out_vss_kb, u64 *out_vss_peak_kb,
                                  int *out_threads, char out_comm[32]) {
  i32 rpid = (pid > 0) ? pid : getpid();
  *out_pid = rpid;
  *out_ppid = getppid();
  *out_threads = 1;
  snprintf(out_comm, 32, "%s",
           (g_selfexeinfo && g_selfexeinfo->name && g_selfexeinfo->name[0])
               ? g_selfexeinfo->name
               : "app");
  int32_t shm_ppid = 0;
  char shm_comm[32] = "";
  bool has_shm = OrbiProcTableLookup(rpid, &shm_ppid, shm_comm, NULL, NULL, NULL, NULL, NULL);
  if (has_shm && shm_comm[0]) {
    snprintf(out_comm, 32, "%s", shm_comm);
    if (shm_ppid > 0) *out_ppid = shm_ppid;
  }

  if (rpid == getpid() && g_machine && g_machine->system) {
    struct System *s = g_machine->system;
    long rss_p = atomic_load_explicit(&s->rss, memory_order_relaxed);
    if (rss_p < 1) rss_p = 1;
    long hwm_p = atomic_load_explicit(&g_orbi_rss_hwm_pages, memory_order_relaxed);
    if (hwm_p < rss_p) hwm_p = rss_p;
    long vss_p = s->vss;
    if (vss_p < rss_p) vss_p = rss_p;

    *out_rss_kb = (u64)rss_p * 4ULL;
    *out_hwm_kb = (u64)hwm_p * 4ULL;
    *out_vss_kb = (u64)vss_p * 4ULL;
    *out_vss_peak_kb = (*out_vss_kb > *out_hwm_kb) ? *out_vss_kb : *out_hwm_kb;

    int nth = 0;
    LOCK(&s->machines_lock);
    for (struct Dll *e = dll_first(s->machines); e; e = dll_next(s->machines, e)) {
      ++nth;
    }
    UNLOCK(&s->machines_lock);
    if (nth > 0) *out_threads = nth;
    return;
  }

#ifdef __APPLE__
  struct proc_taskallinfo tai;
  if (proc_pidinfo(rpid, PROC_PIDTASKALLINFO, 0, &tai, sizeof(tai)) == (int)sizeof(tai)) {
    *out_ppid = (i32)tai.pbsd.pbi_ppid;
    *out_rss_kb = tai.ptinfo.pti_resident_size / 1024ULL;
    *out_hwm_kb = *out_rss_kb;
    *out_vss_kb = tai.ptinfo.pti_virtual_size / 1024ULL;
    *out_vss_peak_kb = *out_vss_kb;
    *out_threads = tai.ptinfo.pti_threadnum > 0 ? tai.ptinfo.pti_threadnum : 1;
    if (!has_shm && tai.pbsd.pbi_comm[0]) {
      snprintf(out_comm, 32, "%s", tai.pbsd.pbi_comm);
    }
    return;
  }
#endif
  *out_rss_kb = 1024;
  *out_hwm_kb = 1024;
  *out_vss_kb = 4096;
  *out_vss_peak_kb = 4096;
}

static int ProcfsPiddirStatusRead(struct VfsInfo *info,
                                  struct ProcfsOpenFile *openfile) {
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  i32 pid = 0, ppid = 0;
  u64 rss_kb = 0, hwm_kb = 0, vss_kb = 0, vss_peak_kb = 0;
  int threads = 1;
  char comm[32];
  ProcfsQueryPidMetrics(pinfo->pid, &pid, &ppid, &rss_kb, &hwm_kb, &vss_kb,
                        &vss_peak_kb, &threads, comm);
  uid_t uid = getuid(), euid = geteuid();
  gid_t gid = getgid(), egid = getegid();

  openfile->readbufstart = 0;
  openfile->readbufend = snprintf(
      openfile->readbuf, sizeof(openfile->readbuf),
      "Name:\t%s\n"
      "Umask:\t0022\n"
      "State:\tR (running)\n"
      "Tgid:\t%d\n"
      "Ngid:\t0\n"
      "Pid:\t%d\n"
      "PPid:\t%d\n"
      "TracerPid:\t0\n"
      "Uid:\t%u\t%u\t%u\t%u\n"
      "Gid:\t%u\t%u\t%u\t%u\n"
      "FDSize:\t256\n"
      "Groups:\t%u\n"
      "VmPeak:\t%8llu kB\n"
      "VmSize:\t%8llu kB\n"
      "VmLck:\t       0 kB\n"
      "VmPin:\t       0 kB\n"
      "VmHWM:\t%8llu kB\n"
      "VmRSS:\t%8llu kB\n"
      "RssAnon:\t%8llu kB\n"
      "RssFile:\t       0 kB\n"
      "RssShmem:\t       0 kB\n"
      "VmData:\t%8llu kB\n"
      "VmStk:\t     132 kB\n"
      "VmExe:\t     512 kB\n"
      "VmLib:\t    2048 kB\n"
      "VmPTE:\t      64 kB\n"
      "VmSwap:\t       0 kB\n"
      "Threads:\t%d\n"
      "SigPnd:\t0000000000000000\n"
      "ShdPnd:\t0000000000000000\n"
      "SigBlk:\t0000000000000000\n"
      "SigIgn:\t0000000000000000\n"
      "SigCgt:\t0000000000000000\n"
      "CapInh:\t0000000000000000\n"
      "CapPrm:\t0000000000000000\n"
      "CapEff:\t0000000000000000\n"
      "CapBnd:\t0000003fffffffff\n"
      "Seccomp:\t0\n"
      "voluntary_ctxt_switches:\t1\n"
      "nonvoluntary_ctxt_switches:\t1\n"
      "OrbiHwTSO:\t%d\n"
      "OrbiWeakMemory:\t%d\n"
      "OrbiChaosHits:\t%llu\n"
      "OrbiChaosDelays:\t%llu\n"
      "OrbiChaosSites:\t%llu\n",
      comm, pid, pid, ppid,
      uid, euid, uid, euid,
      gid, egid, gid, egid,
      gid,
      (unsigned long long)vss_peak_kb,
      (unsigned long long)vss_kb,
      (unsigned long long)hwm_kb,
      (unsigned long long)rss_kb,
      (unsigned long long)rss_kb,
      (unsigned long long)rss_kb,
      threads,
      g_orbi_weak_memory ? 0 : 1,
      g_orbi_weak_memory ? 1 : 0,
      (unsigned long long)atomic_load_explicit(&g_orbi_chaos_hits, memory_order_relaxed),
      (unsigned long long)atomic_load_explicit(&g_orbi_chaos_delays, memory_order_relaxed),
      (unsigned long long)atomic_load_explicit(&g_orbi_chaos_sites, memory_order_relaxed));
  openfile->index = 1;
  return 0;
}

static int ProcfsPiddirStatmRead(struct VfsInfo *info,
                                 struct ProcfsOpenFile *openfile) {
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  i32 pid = 0, ppid = 0;
  u64 rss_kb = 0, hwm_kb = 0, vss_kb = 0, vss_peak_kb = 0;
  int threads = 1;
  char comm[32];
  ProcfsQueryPidMetrics(pinfo->pid, &pid, &ppid, &rss_kb, &hwm_kb, &vss_kb,
                        &vss_peak_kb, &threads, comm);
  openfile->readbufstart = 0;
  openfile->readbufend = snprintf(
      openfile->readbuf, sizeof(openfile->readbuf),
      "%llu %llu 0 128 0 %llu 0\n",
      (unsigned long long)(vss_kb / 4ULL),
      (unsigned long long)(rss_kb / 4ULL),
      (unsigned long long)(rss_kb / 4ULL));
  openfile->index = 1;
  return 0;
}

static int ProcfsPiddirStatRead(struct VfsInfo *info,
                                struct ProcfsOpenFile *openfile) {
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  i32 pid = 0, ppid = 0;
  u64 rss_kb = 0, hwm_kb = 0, vss_kb = 0, vss_peak_kb = 0;
  int threads = 1;
  char comm[32];
  ProcfsQueryPidMetrics(pinfo->pid, &pid, &ppid, &rss_kb, &hwm_kb, &vss_kb,
                        &vss_peak_kb, &threads, comm);
  u64 utime_jiffies = 0, stime_jiffies = 0;
#ifdef __APPLE__
  struct rusage hr = {0};
  if ((pinfo->pid <= 0 || pinfo->pid == getpid()) && getrusage(RUSAGE_SELF, &hr) == 0) {
    utime_jiffies = (u64)hr.ru_utime.tv_sec * 100ULL + (u64)hr.ru_utime.tv_usec / 10000ULL;
    stime_jiffies = (u64)hr.ru_stime.tv_sec * 100ULL + (u64)hr.ru_stime.tv_usec / 10000ULL;
  }
#endif
  openfile->readbufstart = 0;
  openfile->readbufend = snprintf(
      openfile->readbuf, sizeof(openfile->readbuf),
      "%d (%s) R %d %d %d 0 -1 4194304 0 0 0 0 %llu %llu 0 0 20 0 %d 0 1 %llu %llu "
      "18446744073709551615 4194304 4202496 140737488355328 0 0 0 0 0 0 0 0 0 "
      "17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
      pid, comm, ppid, pid, pid,
      (unsigned long long)utime_jiffies,
      (unsigned long long)stime_jiffies,
      threads,
      (unsigned long long)(vss_kb * 1024ULL),
      (unsigned long long)(rss_kb / 4ULL));
  openfile->index = 1;
  return 0;
}

static ssize_t ProcfsPiddirFdEntryReadlink(struct VfsInfo *info, char **buf) {
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  int gfd = pinfo ? pinfo->pid : -1;
  char *path = NULL;
  if (gfd >= 0 && g_machine && g_machine->system) {
    LOCK(&g_machine->system->fds.lock);
    struct Fd *f = GetFd(&g_machine->system->fds, gfd);
    if (f) {
      if (f->path && f->path[0]) {
        path = strdup(f->path);
      } else {
        char anon[64];
        snprintf(anon, sizeof(anon), "anon_inode:[fd:%d]", gfd);
        path = strdup(anon);
      }
    }
    UNLOCK(&g_machine->system->fds.lock);
  }
  if (!path) return enoent();
  *buf = path;
  return (ssize_t)strlen(path);
}

static int ProcfsPiddirFddirReaddir(struct VfsInfo *info, struct dirent *de) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  struct ProcfsOpenDir *dir = procinfo->opendir;
  int ret = 0;
  LOCK(&dir->lock);
  if (dir->index == 0) {
    de->d_ino = info->parent ? info->parent->ino : 1;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, "..");
  } else if (dir->index == 1) {
    de->d_ino = info->ino;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, ".");
  } else if (g_machine && g_machine->system) {
    size_t target_idx = dir->index - 2;
    size_t cur_idx = 0;
    int found_fd = -1;
    LOCK(&g_machine->system->fds.lock);
    for (struct Dll *e = dll_first(g_machine->system->fds.list); e;
         e = dll_next(g_machine->system->fds.list, e)) {
      struct Fd *f = FD_CONTAINER(e);
      if (cur_idx == target_idx) {
        found_fd = f->fildes;
        break;
      }
      ++cur_idx;
    }
    UNLOCK(&g_machine->system->fds.lock);
    if (found_fd >= 0) {
      de->d_ino = info->ino + 1024ULL + (u64)found_fd;
#ifdef DT_LNK
      de->d_type = DT_LNK;
#endif
      snprintf(de->d_name, sizeof(de->d_name), "%d", found_fd);
    } else {
      ret = enoent();
    }
  } else {
    ret = enoent();
  }
  if (ret == 0) ++dir->index;
  UNLOCK(&dir->lock);
  return ret;
}

static int ProcfsPiddirTaskReaddir(struct VfsInfo *info, struct dirent *de) {
  struct ProcfsInfo *procinfo = (struct ProcfsInfo *)info->data;
  struct ProcfsOpenDir *dir = procinfo->opendir;
  int ret = 0;
  LOCK(&dir->lock);
  if (dir->index == 0) {
    de->d_ino = info->parent ? info->parent->ino : 1;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, "..");
  } else if (dir->index == 1) {
    de->d_ino = info->ino;
#ifdef DT_DIR
    de->d_type = DT_DIR;
#endif
    strcpy(de->d_name, ".");
  } else if (g_machine && g_machine->system) {
    size_t target_idx = dir->index - 2;
    size_t cur_idx = 0;
    int found_tid = -1;
    LOCK(&g_machine->system->machines_lock);
    for (struct Dll *e = dll_first(g_machine->system->machines); e;
         e = dll_next(g_machine->system->machines, e)) {
      struct Machine *om = MACHINE_CONTAINER(e);
      if (om->is_vm_tracer) continue;
      if (cur_idx == target_idx) {
        found_tid = om->tid;
        break;
      }
      ++cur_idx;
    }
    UNLOCK(&g_machine->system->machines_lock);
    if (found_tid > 0) {
      de->d_ino = (u64)found_tid;
#ifdef DT_DIR
      de->d_type = DT_DIR;
#endif
      snprintf(de->d_name, sizeof(de->d_name), "%d", found_tid);
    } else {
      ret = enoent();
    }
  } else {
    ret = enoent();
  }
  if (ret == 0) ++dir->index;
  UNLOCK(&dir->lock);
  return ret;
}

static int ProcfsPiddirCmdlineRead(struct VfsInfo *info,
                                   struct ProcfsOpenFile *openfile) {
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  if (pinfo && pinfo->pid > 0 && pinfo->pid != getpid()) {
    const char *ocmd = NULL;
    size_t oclen = 0;
    if (OrbiProcTableLookup(pinfo->pid, NULL, NULL, NULL, &ocmd, &oclen, NULL, NULL) && ocmd) {
      size_t off = openfile->index;
      if (off >= oclen) {
        openfile->readbufstart = sizeof(openfile->readbuf) + 1;
        openfile->readbufend = sizeof(openfile->readbuf) + 1;
        return 0;
      }
      size_t chunk = MIN(oclen - off, sizeof(openfile->readbuf));
      memcpy(openfile->readbuf, ocmd + off, chunk);
      openfile->readbufstart = 0;
      openfile->readbufend = chunk;
      openfile->index = off + chunk;
      return 0;
    }
  }
  if (g_procfs_cmdline && g_procfs_cmdline_len > 0) {
    size_t off = openfile->index;
    if (off >= g_procfs_cmdline_len) {
      openfile->readbufstart = sizeof(openfile->readbuf) + 1;
      openfile->readbufend = sizeof(openfile->readbuf) + 1;
      return 0;
    }
    size_t chunk = MIN(g_procfs_cmdline_len - off, sizeof(openfile->readbuf));
    memcpy(openfile->readbuf, g_procfs_cmdline + off, chunk);
    openfile->readbufstart = 0;
    openfile->readbufend = chunk;
    openfile->index = off + chunk;
    return 0;
  }
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  const char *name = (g_selfexeinfo && g_selfexeinfo->name) ? g_selfexeinfo->name : "app";
  size_t len = strlen(name) + 1;
  if (len > sizeof(openfile->readbuf)) len = sizeof(openfile->readbuf);
  memcpy(openfile->readbuf, name, len);
  openfile->readbufstart = 0;
  openfile->readbufend = len;
  openfile->index = 1;
  return 0;
}

static int ProcfsPiddirEnvironRead(struct VfsInfo *info,
                                   struct ProcfsOpenFile *openfile) {
  struct ProcfsInfo *pinfo = (struct ProcfsInfo *)info->data;
  if (pinfo && pinfo->pid > 0 && pinfo->pid != getpid()) {
    const char *oenv = NULL;
    size_t oelen = 0;
    if (OrbiProcTableLookup(pinfo->pid, NULL, NULL, NULL, NULL, NULL, &oenv, &oelen) && oenv) {
      size_t off = openfile->index;
      if (off >= oelen) {
        openfile->readbufstart = sizeof(openfile->readbuf) + 1;
        openfile->readbufend = sizeof(openfile->readbuf) + 1;
        return 0;
      }
      size_t chunk = MIN(oelen - off, sizeof(openfile->readbuf));
      memcpy(openfile->readbuf, oenv + off, chunk);
      openfile->readbufstart = 0;
      openfile->readbufend = chunk;
      openfile->index = off + chunk;
      return 0;
    }
  }
  size_t off = openfile->index;
  if (!g_procfs_environ || off >= g_procfs_environ_len) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  size_t chunk = MIN(g_procfs_environ_len - off, sizeof(openfile->readbuf));
  memcpy(openfile->readbuf, g_procfs_environ + off, chunk);
  openfile->readbufstart = 0;
  openfile->readbufend = chunk;
  openfile->index = off + chunk;
  return 0;
}

static size_t EmitAmd64MapLine(char *buf, size_t pos, size_t cap,
                               u64 start, u64 end, int prot, const char *vpath) {
  if (pos + 320 >= cap) return pos;
  char r = (prot & 1) ? 'r' : '-';
  char w = (prot & 2) ? 'w' : '-';
  char x = (prot & 4) ? 'x' : '-';
  if (vpath && vpath[0]) {
    pos += (size_t)snprintf(buf + pos, cap - pos,
        "%012llx-%012llx %c%c%cp 00000000 00:00 0          %s\n",
        (unsigned long long)start, (unsigned long long)end, r, w, x, vpath);
  } else {
    pos += (size_t)snprintf(buf + pos, cap - pos,
        "%012llx-%012llx %c%c%cp 00000000 00:00 0\n",
        (unsigned long long)start, (unsigned long long)end, r, w, x);
  }
  return pos;
}

static int ProcfsPiddirMapsRead(struct VfsInfo *info,
                                struct ProcfsOpenFile *openfile) {
  (void)info;
  if (!g_machine || !g_machine->system || !g_machine->system->cr3) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  struct System *s = g_machine->system;
  size_t cap = 262144;
  char *mbuf = (char *)malloc(cap);
  if (!mbuf) return enomem();
  size_t mlen = 0;

  LOCK(&s->mmap_lock);
  u64 cur_start = 0, cur_end = 0;
  int cur_prot = -1;
  const char *cur_path = NULL;
  u8 *p0 = GetPageAddress(s, s->cr3, true);
  for (u64 i0 = 0; p0 && i0 < 256; ++i0) {
    u64 e0 = LoadPte(p0 + i0 * 8);
    if (!(e0 & PAGE_V)) continue;
    u8 *p1 = GetPageAddress(s, e0, false);
    for (u64 i1 = 0; p1 && i1 < 512; ++i1) {
      u64 e1 = LoadPte(p1 + i1 * 8);
      if (!(e1 & PAGE_V)) continue;
      u8 *p2 = GetPageAddress(s, e1, false);
      for (u64 i2 = 0; p2 && i2 < 512; ++i2) {
        u64 e2 = LoadPte(p2 + i2 * 8);
        if (!(e2 & PAGE_V)) continue;
        u8 *p3 = GetPageAddress(s, e2, false);
        for (u64 i3 = 0; p3 && i3 < 512; ++i3) {
          u64 pte = LoadPte(p3 + i3 * 8);
          if (!(pte & PAGE_V) || !(pte & PAGE_U)) continue;
          u64 va = (i0 << 39) | (i1 << 30) | (i2 << 21) | (i3 << 12);
          int prot = 1 | ((pte & PAGE_RW) ? 2 : 0) | ((!(pte & PAGE_XD)) ? 4 : 0);
          struct FileMap *fm = (pte & PAGE_FILE) ? GetFileMap(s, (i64)va) : NULL;
          const char *vp = fm ? fm->path : NULL;
          bool same_p = (cur_path == vp) || (cur_path && vp && strcmp(cur_path, vp) == 0);
          if (cur_prot == prot && va == cur_end && same_p) {
            cur_end = va + 4096;
          } else {
            if (cur_prot != -1) {
              mlen = EmitAmd64MapLine(mbuf, mlen, cap, cur_start, cur_end, cur_prot, cur_path);
            }
            cur_start = va;
            cur_end = va + 4096;
            cur_prot = prot;
            cur_path = vp;
          }
        }
      }
    }
  }
  if (cur_prot != -1) {
    mlen = EmitAmd64MapLine(mbuf, mlen, cap, cur_start, cur_end, cur_prot, cur_path);
  }
  UNLOCK(&s->mmap_lock);

  size_t off = openfile->index;
  if (off >= mlen) {
    free(mbuf);
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  size_t chunk = MIN(mlen - off, sizeof(openfile->readbuf));
  memcpy(openfile->readbuf, mbuf + off, chunk);
  free(mbuf);
  openfile->readbufstart = 0;
  openfile->readbufend = chunk;
  openfile->index = off + chunk;
  return 0;
}

static int ProcfsUptimeRead(struct VfsInfo *info,
                            struct ProcfsOpenFile *openfile) {
  double uptime = 0, idletime = 0;
  int ret = 0;
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
#ifdef __linux__
  FILE *fp = fopen("/proc/uptime", "r");
  if (!fp) {
    return -1;
  }
  if (!fp) {
    return -1;
  }
  if (fscanf(fp, "%lf %lf", &uptime, &idletime) != 2) {
    ret = -1;
  }
  fclose(fp);
#elif defined(__CYGWIN__)
  SYSTEM_PERFORMANCE_INFORMATION spi;
  SYSTEM_TIMEOFDAY_INFORMATION sti;
  if (!NT_SUCCESS(NtQuerySystemInformation(SystemPerformanceInformation, &spi,
                                           sizeof(spi), NULL))) {
    ret = -1;
  } else if (!NT_SUCCESS(NtQuerySystemInformation(SystemTimeOfDayInformation,
                                                  &sti, sizeof(sti), NULL))) {
    ret = -1;
  } else {
    uptime = (sti.CurrentTime.QuadPart - sti.BootTime.QuadPart) / 10000000.0;
    idletime = spi.IdleTime.QuadPart / 10000000.0;
  }
#elif defined(__APPLE__)
  struct timespec uts;
  if (OrbiRrClockGettime(ORBI_CLK_MONOTONIC, CLOCK_UPTIME_RAW, &uts) == 0) {
    uptime = (double)uts.tv_sec + (double)uts.tv_nsec / 1e9;
    idletime = uptime * 0.5;
  }
#elif defined(__EMSCRIPTEN__)
  uptime = EM_ASM_DOUBLE(return performance.now() / 1000);
#endif
  if (ret != -1) {
    openfile->readbufstart = 0;
    openfile->readbufend =
        snprintf(openfile->readbuf, sizeof(openfile->readbuf), "%.2f %.2f\n",
                 uptime, idletime);
    openfile->index = 1;
  }
  return ret;
}

static int ProcfsCpuinfoRead(struct VfsInfo *info,
                             struct ProcfsOpenFile *openfile) {
  (void)info;
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  unsigned ncpu = GetCpuCount();
  if (ncpu < 1) ncpu = 1;
  if (ncpu > 32) ncpu = 32;
  size_t pos = 0;
  for (unsigned i = 0; i < ncpu; ++i) {
    int n = snprintf(
        openfile->readbuf + pos, sizeof(openfile->readbuf) - pos,
        "processor\t: %u\n"
        "vendor_id\t: GenuineIntel\n"
        "cpu family\t: 6\n"
        "model\t\t: 151\n"
        "model name\t: Orbi Virtual x86_64 CPU @ 4.00GHz\n"
        "stepping\t: 2\n"
        "cpu MHz\t\t: 4000.000\n"
        "cache size\t: 16384 KB\n"
        "physical id\t: 0\n"
        "siblings\t: %u\n"
        "core id\t\t: %u\n"
        "cpu cores\t: %u\n"
        "apicid\t\t: %u\n"
        "fpu\t\t: yes\n"
        "cpuid level\t: 13\n"
        "wp\t\t: yes\n"
        "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov "
        "pat pse36 clflush mmx fxsr sse sse2 ht syscall nx rdtscp lm constant_tsc "
        "rep_good nopl nonstop_tsc cpuid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 "
        "movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm fsgsbase bmi1 "
        "avx2 bmi2 erms rdseed adx\n"
        "bogomips\t: 8000.00\n"
        "clflush size\t: 64\n"
        "address sizes\t: 48 bits physical, 48 bits virtual\n\n",
        i, ncpu, i, ncpu, i);
    if (n <= 0 || (size_t)n >= sizeof(openfile->readbuf) - pos) break;
    pos += (size_t)n;
  }
  openfile->readbufstart = 0;
  openfile->readbufend = pos;
  openfile->index = 1;
  return 0;
}

static int ProcfsLoadavgRead(struct VfsInfo *info,
                             struct ProcfsOpenFile *openfile) {
  (void)info;
  if (openfile->index > 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
    return 0;
  }
  double avg[3] = {0.0, 0.0, 0.0};
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
  (void)getloadavg(avg, 3);
#endif
  int nth = 1;
  if (g_machine && g_machine->system) {
    int c = 0;
    LOCK(&g_machine->system->machines_lock);
    for (struct Dll *e = dll_first(g_machine->system->machines); e;
         e = dll_next(g_machine->system->machines, e)) {
      ++c;
    }
    UNLOCK(&g_machine->system->machines_lock);
    if (c > 0) nth = c;
  }
  unsigned ncpu = GetCpuCount();
  if ((int)ncpu < nth) ncpu = (unsigned)nth;
  openfile->readbufstart = 0;
  openfile->readbufend = snprintf(
      openfile->readbuf, sizeof(openfile->readbuf),
      "%.2f %.2f %.2f 1/%u %d\n",
      avg[0], avg[1], avg[2], ncpu, (int)getpid());
  openfile->index = 1;
  return 0;
}

static int ProcfsFilesystemsRead(struct VfsInfo *info,
                                 struct ProcfsOpenFile *openfile) {
  size_t byteswritten = 0;
  size_t bytesleft = sizeof(openfile->readbuf);
  size_t ret;
  struct Dll *e = NULL;
  int i;
  if (openfile->readbufend > sizeof(openfile->readbuf)) {
    return 0;
  }
  LOCK(&g_vfs.lock);
  for (i = 0, e = dll_first(g_vfs.systems); e;
       e = dll_next(g_vfs.systems, e), ++i) {
    struct VfsSystem *system = VFS_SYSTEM_CONTAINER(e);
    if (i < openfile->index)
      continue;
    ret = snprintf(openfile->readbuf + byteswritten, bytesleft, "%-8s%s\n",
                   system->nodev ? "nodev" : "", system->name);
    if (ret > bytesleft) {
      break;
    }
    byteswritten += ret;
    bytesleft -= ret;
    ++openfile->index;
  }
  UNLOCK(&g_vfs.lock);
  if (e == NULL && byteswritten == 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
  } else {
    openfile->readbufstart = 0;
    openfile->readbufend = byteswritten;
  }
  return 0;
}

static int ProcfsMountsStringEscape(char **str) {
  size_t len, len1;
  char *tmp;
  for (len = 0, len1 = 0; (*str)[len]; ++len) {
    len1 += ((*str)[len] == ' ') || ((*str)[len] == '\t');
  }
  if (len1) {
    len1 = len + len1 * 3;
    tmp = realloc((*str), len1 + 1);
    if (!tmp) {
      return enomem();
    }
    (*str) = tmp;
    tmp = NULL;
    (*str)[len1] = '\0';
    for (; len > 0; --len) {
      if ((*str)[len - 1] == ' ') {
        (*str)[len1 - 1] = '0';
        (*str)[len1 - 2] = '4';
        (*str)[len1 - 3] = '0';
        (*str)[len1 - 4] = '\\';
        len1 -= 4;
      } else if ((*str)[len - 1] == '\t') {
        (*str)[len1 - 1] = '1';
        (*str)[len1 - 2] = '1';
        (*str)[len1 - 3] = '0';
        (*str)[len1 - 4] = '\\';
        len1 -= 4;
      } else {
        (*str)[len1 - 1] = (*str)[len - 1];
        --len1;
      }
    }
  }
  return 0;
}

static int ProcfsPiddirMountsRead(struct VfsInfo *info,
                                  struct ProcfsOpenFile *openfile) {
  size_t byteswritten = 0;
  size_t bytesleft = sizeof(openfile->readbuf);
  size_t ret, len, len1;
  struct Dll *e = NULL;
  char *spec, *file, *vfstype, *mntops, *mntops1, *tmp;
  int freq = 0, passno = 0;
  int i;
  if (openfile->readbufend > sizeof(openfile->readbuf)) {
    return 0;
  }
  LOCK(&g_vfs.lock);
  for (i = 0, e = dll_first(g_vfs.devices); e;
       e = dll_next(g_vfs.devices, e), ++i) {
    struct VfsDevice *device = VFS_DEVICE_CONTAINER(e);
    if (i < openfile->index)
      continue;
    spec = file = vfstype = mntops = mntops1 = tmp = NULL;
    ret = 0;
    // Probably the root device.
    if (device->root == NULL) {
      goto cleanandcontinue;
    }
    if (VfsPathBuildFull(device->root, NULL, &file) == -1) {
      goto cleanandcontinue;
    }
    mntops = strdup("defaults");
    if (!mntops) {
      goto cleanandcontinue;
    }
    if (!device->ops->Readmountentry ||
        device->ops->Readmountentry(device, &spec, &vfstype, &mntops1) == -1) {
      goto cleanandcontinue;
    }
    if (mntops1) {
      len = strlen(mntops);
      len1 = strlen(mntops1);
      tmp = realloc(mntops, len + 1 + len1 + 1);
      if (!tmp) {
        goto cleanandcontinue;
      }
      mntops = tmp;
      tmp = NULL;
      mntops[len] = ',';
      memcpy(mntops + len + 1, mntops1, len1 + 1);
    }
    if (spec) {
      if (ProcfsMountsStringEscape(&spec) == -1) {
        goto cleanandcontinue;
      }
    }
    if (file) {
      if (ProcfsMountsStringEscape(&file) == -1) {
        goto cleanandcontinue;
      }
    }
    ret = snprintf(openfile->readbuf + byteswritten, bytesleft,
                   "%s %s %s %s %d %d\n", spec, file, vfstype, mntops, freq,
                   passno);
  cleanandcontinue:
    free(spec);
    free(file);
    free(vfstype);
    free(mntops);
    free(mntops1);
    free(tmp);
    if (ret > bytesleft) {
      break;
    }
    byteswritten += ret;
    bytesleft -= ret;
    ++openfile->index;
  }
  UNLOCK(&g_vfs.lock);
  if (e == NULL && byteswritten == 0) {
    openfile->readbufstart = sizeof(openfile->readbuf) + 1;
    openfile->readbufend = sizeof(openfile->readbuf) + 1;
  } else {
    openfile->readbufstart = 0;
    openfile->readbufend = byteswritten;
  }
  return 0;
}

////////////////////////////////////////////////////////////////////////////////

struct VfsSystem g_procfs = {.name = "proc",
                             .nodev = true,
                             .ops = {
                                 .Init = ProcfsInit,
                                 .Freeinfo = ProcfsFreeInfo,
                                 .Freedevice = ProcfsFreeDevice,
                                 .Readmountentry = ProcfsReadmountentry,
                                 .Finddir = ProcfsFinddir,
                                 .Readlink = ProcfsReadlink,
                                 .Mkdir = NULL,
                                 .Mkfifo = NULL,
                                 .Open = ProcfsOpen,
                                 .Access = ProcfsAccess,
                                 .Stat = ProcfsStat,
                                 .Fstat = ProcfsFstat,
                                 .Chmod = ProcfsChmod,
                                 .Fchmod = ProcfsFchmod,
                                 .Chown = ProcfsChown,
                                 .Fchown = ProcfsFchown,
                                 .Ftruncate = NULL,
                                 .Close = ProcfsClose,
                                 .Link = NULL,
                                 .Unlink = NULL,
                                 .Read = ProcfsRead,
                                 //.Write = ProcfsWrite,
                                 .Pread = ProcfsPread,
                                 //.Pwrite = ProcfsPwrite,
                                 .Readv = ProcfsReadv,
                                 //.Writev = ProcfsWritev,
                                 .Preadv = ProcfsPreadv,
                                 //.Pwritev = ProcfsPwritev,
                                 .Seek = ProcfsSeek,
                                 .Fsync = NULL,
                                 .Fdatasync = NULL,
                                 .Flock = NULL,
                                 .Dup = ProcfsDup,
#ifdef HAVE_DUP3
                                 .Dup3 = ProcfsDup3,
#endif
                                 .Poll = NULL,
                                 .Opendir = ProcfsOpendir,
#ifdef HAVE_SEEKDIR
                                 .Seekdir = ProcfsSeekdir,
                                 .Telldir = ProcfsTelldir,
#endif
                                 .Readdir = ProcfsReaddir,
                                 .Rewinddir = ProcfsRewinddir,
                                 .Closedir = ProcfsClosedir,
                                 .Bind = NULL,
                                 .Connect = NULL,
                                 .Connectunix = NULL,
                                 .Accept = NULL,
                                 .Listen = NULL,
                                 .Shutdown = NULL,
                                 .Recvmsg = NULL,
                                 .Sendmsg = NULL,
                                 .Recvmsgunix = NULL,
                                 .Sendmsgunix = NULL,
                                 .Getsockopt = NULL,
                                 .Setsockopt = NULL,
                                 .Getsockname = NULL,
                                 .Getpeername = NULL,
                                 .Rename = NULL,
                                 .Utime = ProcfsUtime,
                                 .Futime = ProcfsFutime,
                                 .Symlink = NULL,
                                 .Mmap = NULL,
                                 .Munmap = NULL,
                                 .Mprotect = NULL,
                                 .Msync = NULL,
                                 .Pipe = NULL,
#ifdef HAVE_PIPE2
                                 .Pipe2 = NULL,
#endif
                                 .Socket = NULL,
                                 .Socketpair = NULL,
                                 .Tcgetattr = NULL,
                                 .Tcsetattr = NULL,
                                 .Tcflush = NULL,
                                 .Tcdrain = NULL,
                                 .Tcsendbreak = NULL,
                                 .Tcflow = NULL,
                                 .Tcgetsid = NULL,
                                 .Tcgetpgrp = NULL,
                                 .Tcsetpgrp = NULL,
#ifdef HAVE_SOCKATMARK
                                 .Sockatmark = NULL,
#endif
                                 .Fexecve = NULL,
                             }};

#endif /* DISABLE_VFS */
