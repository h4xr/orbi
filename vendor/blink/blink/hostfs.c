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
#include "hostfs.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include "assert.h"
#include "errno.h"
#include "log.h"
#include "macros.h"
#include "syscall.h"
#include "vfs.h"

#ifndef DISABLE_VFS

#ifdef __APPLE__
extern int clonefile(const char *src, const char *dst, int flags);
#endif

struct HostfsDevice {
  const char *source;
  size_t sourcelen;
  const char *upper;
  size_t upperlen;
};

static void HostfsOverlayMkdirParents(const char *fullpath, size_t prefixlen) {
  char tmp[VFS_PATH_MAX];
  size_t len = strlen(fullpath);
  if (len >= sizeof(tmp)) return;
  memcpy(tmp, fullpath, len + 1);
  for (size_t i = prefixlen + 1; i < len; ++i) {
    if (tmp[i] == '/') {
      tmp[i] = '\0';
      (void)mkdir(tmp, 0755);
      tmp[i] = '/';
    }
  }
}

static bool HostfsOverlayWhiteoutPath(const char *upper, size_t upperlen,
                                      const char *rel, char wh[VFS_PATH_MAX]) {
  const char *slash = strrchr(rel, '/');
  if (!slash || !slash[1]) return false;
  size_t dirlen = (size_t)(slash - rel);
  int n = snprintf(wh, VFS_PATH_MAX, "%.*s%.*s/.wh.%s",
                   (int)upperlen, upper, (int)dirlen, rel, slash + 1);
  return n > 0 && n < VFS_PATH_MAX;
}

static bool HostfsIsLowerHidden(struct HostfsDevice *hd, const char *rel,
                                bool check_self_opq) {
  if (!hd->upper || !rel || !rel[0]) return false;
  if (strcmp(rel, "/") == 0) {
    if (!check_self_opq) return false;
    char ropq[VFS_PATH_MAX];
    struct stat st;
    snprintf(ropq, VFS_PATH_MAX, "%.*s/.wh..wh..opq", (int)hd->upperlen, hd->upper);
    return lstat(ropq, &st) == 0;
  }
  size_t len = strlen(rel);
  char pref[VFS_PATH_MAX];
  if (len >= sizeof(pref)) return false;
  for (size_t i = 1; i <= len; ++i) {
    if (rel[i] == '/' || rel[i] == '\0') {
      bool is_self = (rel[i] == '\0');
      memcpy(pref, rel, i);
      pref[i] = '\0';
      char up[VFS_PATH_MAX], wh[VFS_PATH_MAX], opq[VFS_PATH_MAX];
      struct stat ust, whst, opqst;
      snprintf(up, VFS_PATH_MAX, "%.*s%s", (int)hd->upperlen, hd->upper, pref);
      bool up_exists = (lstat(up, &ust) == 0);
      if (!up_exists && HostfsOverlayWhiteoutPath(hd->upper, hd->upperlen, pref, wh) &&
          lstat(wh, &whst) == 0) {
        return true;
      }
      if ((!is_self || check_self_opq) && up_exists && S_ISDIR(ust.st_mode)) {
        snprintf(opq, VFS_PATH_MAX, "%s/.wh..wh..opq", up);
        if (lstat(opq, &opqst) == 0) return true;
      }
    }
  }
  return false;
}

static bool HostfsIsMergedDirEmpty(struct HostfsDevice *hd, const char *rel) {
  const char *rsub = (strcmp(rel, "/") == 0) ? "" : rel;
  char upath[VFS_PATH_MAX], lpath[VFS_PATH_MAX];
  snprintf(upath, VFS_PATH_MAX, "%.*s%s", (int)hd->upperlen, hd->upper, rsub);
  snprintf(lpath, VFS_PATH_MAX, "%.*s%s", (int)hd->sourcelen, hd->source, rsub);

  DIR *ud = opendir(upath);
  if (ud) {
    struct dirent *de;
    while ((de = readdir(ud)) != NULL) {
      if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
      if (strncmp(de->d_name, ".wh.", 4) == 0) continue;
      closedir(ud);
      return false;
    }
    closedir(ud);
  }
  if (!HostfsIsLowerHidden(hd, rel, true)) {
    DIR *ld = opendir(lpath);
    if (ld) {
      struct dirent *de;
      while ((de = readdir(ld)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char whc[VFS_PATH_MAX];
        struct stat st;
        snprintf(whc, VFS_PATH_MAX, "%.*s%s/.wh.%s",
                 (int)hd->upperlen, hd->upper, rsub, de->d_name);
        if (lstat(whc, &st) != 0) {
          closedir(ld);
          return false;
        }
      }
      closedir(ld);
    }
  }
  return true;
}

static void HostfsCleanWhInUpperDir(const char *upath) {
  DIR *ud = opendir(upath);
  if (!ud) return;
  struct dirent *de;
  while ((de = readdir(ud)) != NULL) {
    if (strncmp(de->d_name, ".wh.", 4) == 0) {
      char fp[VFS_PATH_MAX];
      snprintf(fp, VFS_PATH_MAX, "%s/%s", upath, de->d_name);
      (void)unlink(fp);
    }
  }
  closedir(ud);
}

static void HostfsOverlayCopyFile(const char *src, const char *dst, mode_t mode) {
#ifdef __APPLE__
  if (clonefile(src, dst, 0) == 0) return;
#endif
  struct stat st;
  if (lstat(src, &st) == 0 && S_ISLNK(st.st_mode)) {
    char lbuf[VFS_PATH_MAX];
    ssize_t ln = readlink(src, lbuf, sizeof(lbuf) - 1);
    if (ln >= 0) {
      lbuf[ln] = '\0';
      (void)symlink(lbuf, dst);
    }
    return;
  }
  int sfd = open(src, O_RDONLY);
  if (sfd < 0) return;
  int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode & 07777);
  if (dfd >= 0) {
    char buf[32768];
    ssize_t r;
    while ((r = read(sfd, buf, sizeof(buf))) > 0) {
      (void)!write(dfd, buf, (size_t)r);
    }
    close(dfd);
  }
  close(sfd);
}

static ssize_t HostfsBuildRelPath(struct VfsInfo *dir, const char *name,
                                  char rel[VFS_PATH_MAX]) {
  ssize_t len1 = VfsPathBuild(dir, dir->device->root, true, rel);
  if (len1 == -1) return -1;
  if (name == NULL || name[0] == '\0' || !strcmp(name, ".") || !strcmp(name, "/")) {
    return len1;
  }
  size_t len2 = strlen(name);
  bool need_slash = (len1 == 0 || rel[len1 - 1] != '/');
  if ((size_t)len1 + (need_slash ? 1 : 0) + len2 >= VFS_PATH_MAX) {
    return enametoolong();
  }
  if (need_slash) rel[len1++] = '/';
  memcpy(rel + len1, name, len2 + 1);
  return len1 + (ssize_t)len2;
}

static ssize_t HostfsResolveOverlay(struct VfsInfo *dir, const char *name,
                                    bool for_write, bool copy_up_existing,
                                    bool clear_wh, int *hostfd,
                                    char hostname[VFS_PATH_MAX]) {
  struct HostfsDevice *hd = (struct HostfsDevice *)dir->device->data;
  char rel[VFS_PATH_MAX], upath[VFS_PATH_MAX], lpath[VFS_PATH_MAX], wh[VFS_PATH_MAX];
  struct stat ust, lst, whst;
  ssize_t rlen = HostfsBuildRelPath(dir, name, rel);
  if (rlen == -1) return -1;
  *hostfd = AT_FDCWD;
  const char *rsub = (strcmp(rel, "/") == 0) ? "" : rel;
  if (snprintf(upath, VFS_PATH_MAX, "%.*s%s", (int)hd->upperlen, hd->upper, rsub) >= VFS_PATH_MAX ||
      snprintf(lpath, VFS_PATH_MAX, "%.*s%s", (int)hd->sourcelen, hd->source, rsub) >= VFS_PATH_MAX) {
    return enametoolong();
  }
  bool has_wh = HostfsOverlayWhiteoutPath(hd->upper, hd->upperlen, rel, wh) &&
                lstat(wh, &whst) == 0;
  bool lower_hidden = HostfsIsLowerHidden(hd, rel, false);
  bool has_up = (lstat(upath, &ust) == 0);

  if (!for_write) {
    if (rsub[0] != '\0' && has_up) {
      size_t ulen = strlen(upath);
      memcpy(hostname, upath, ulen + 1);
      return (ssize_t)ulen;
    }
    if (rsub[0] != '\0' && lower_hidden) {
      /* Return nonexistent upper path so openat/fstatat yields ENOENT cleanly */
      size_t ulen = strlen(upath);
      memcpy(hostname, upath, ulen + 1);
      return (ssize_t)ulen;
    }
    size_t llen = strlen(lpath);
    memcpy(hostname, lpath, llen + 1);
    return (ssize_t)llen;
  }

  HostfsOverlayMkdirParents(upath, hd->upperlen);
  if (!has_up && !lower_hidden && copy_up_existing && lstat(lpath, &lst) == 0) {
    if (S_ISDIR(lst.st_mode)) {
      (void)mkdir(upath, lst.st_mode & 07777);
    } else {
      HostfsOverlayCopyFile(lpath, upath, lst.st_mode);
    }
  }
  if (has_wh && clear_wh) {
    (void)unlink(wh);
  }
  size_t ulen = strlen(upath);
  memcpy(hostname, upath, ulen + 1);
  return (ssize_t)ulen;
}

static u64 HostfsHash(u64 parent, const char *data, size_t size);

static u64 HostfsComputeIno(struct VfsInfo *dir, const char *name,
                            const struct stat *st) {
  struct HostfsDevice *hd = (struct HostfsDevice *)dir->device->data;
  if (hd->upper != NULL && S_ISDIR(st->st_mode)) {
    char rel[VFS_PATH_MAX];
    if (HostfsBuildRelPath(dir, name, rel) != -1) {
      return HostfsHash(1, rel, strlen(rel));
    }
  }
  return HostfsHash(st->st_dev, (const char *)&st->st_ino, sizeof(st->st_ino));
}

static u64 HostfsHash(u64 parent, const char *data, size_t size) {
  u64 hash;
  if (data == NULL) {
    efault();
    return 0;
  }
  hash = parent;
  while (size--) {
    hash = *data++ + (hash << 6) + (hash << 16) - hash;
  }
  return hash;
}

int HostfsInit(const char *source, u64 flags, const void *data,
               struct VfsDevice **device, struct VfsMount **mount) {
  struct HostfsDevice *hostdevice;
  struct HostfsInfo *hostfsrootinfo;
  struct stat st;
  if (source == NULL) {
    return efault();
  }
  if (stat(source, &st) == -1) {
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    return enotdir();
  }
  hostdevice = NULL;
  hostfsrootinfo = NULL;
  *device = NULL;
  *mount = NULL;
  hostdevice = (struct HostfsDevice *)malloc(sizeof(struct HostfsDevice));
  if (hostdevice == NULL) {
    return enomem();
  }
  hostdevice->source = realpath(source, NULL);
  if (hostdevice->source == NULL) {
    goto cleananddie;
  }
  hostdevice->sourcelen = strlen(hostdevice->source);
  if (hostdevice->source[hostdevice->sourcelen - 1] == '/') {
    hostdevice->sourcelen--;
  }
  hostdevice->upper = NULL;
  hostdevice->upperlen = 0;
  if (data != NULL && ((const char *)data)[0] != '\0') {
    hostdevice->upper = realpath((const char *)data, NULL);
    if (hostdevice->upper != NULL) {
      hostdevice->upperlen = strlen(hostdevice->upper);
      if (hostdevice->upperlen > 0 &&
          hostdevice->upper[hostdevice->upperlen - 1] == '/') {
        hostdevice->upperlen--;
      }
    }
  }
  if (VfsCreateDevice(device) == -1) {
    goto cleananddie;
  }
  (*device)->data = hostdevice;
  (*device)->ops = &g_hostfs.ops;
  *mount = (struct VfsMount *)malloc(sizeof(struct VfsMount));
  if (*mount == NULL) {
    goto cleananddie;
  }
  if (VfsCreateInfo(&(*mount)->root) == -1) {
    goto cleananddie;
  }
  unassert(!VfsAcquireDevice(*device, &(*mount)->root->device));
  if (HostfsCreateInfo(&hostfsrootinfo) == -1) {
    goto cleananddie;
  }
  (*mount)->root->data = hostfsrootinfo;
  hostfsrootinfo->mode = st.st_mode;
  (*mount)->root->mode = st.st_mode;
  (*mount)->root->ino = hostdevice->upper
      ? HostfsHash(1, "/", 1)
      : HostfsHash(st.st_dev, (const char *)&st.st_ino, sizeof(st.st_ino));
  // Weak reference.
  (*device)->root = (*mount)->root;
  VFS_LOGF("Mounted a hostfs device for \"%s\"", source);
  return 0;
cleananddie:
  if (*device) {
    unassert(!VfsFreeDevice(*device));
  } else {
    if (hostdevice) {
      free((void *)hostdevice->source);
      free(hostdevice);
    }
  }
  if (*mount) {
    if ((*mount)->root) {
      unassert(!VfsFreeInfo((*mount)->root));
    } else {
      free(hostfsrootinfo);
    }
    free(*mount);
  }
  return -1;
}

int HostfsReadmountentry(struct VfsDevice *device, char **spec, char **type,
                         char **mntops) {
  struct HostfsDevice *hostfsdevice = (struct HostfsDevice *)device->data;
  *spec = strdup(hostfsdevice->source);
  if (*spec == NULL) {
    return enomem();
  }
  *type = strdup("hostfs");
  if (*type == NULL) {
    free(*spec);
    return enomem();
  }
  *mntops = NULL;
  return 0;
}

int HostfsFreeInfo(void *info) {
  struct HostfsInfo *hostfsinfo = (struct HostfsInfo *)info;
  if (info == NULL) {
    return 0;
  }
  VFS_LOGF("HostfsFreeInfo(%p)", info);
  if (S_ISDIR(hostfsinfo->mode)) {
    if (hostfsinfo->lower_dirstream) {
      unassert(!closedir(hostfsinfo->lower_dirstream));
      hostfsinfo->lower_dirstream = NULL;
    }
    if (hostfsinfo->dirstream) {
      unassert(!closedir(hostfsinfo->dirstream));
    } else if (hostfsinfo->filefd != -1) {
      unassert(!close(hostfsinfo->filefd));
    }
  } else if (S_ISSOCK(hostfsinfo->mode)) {
    if (hostfsinfo->filefd != -1) {
      unassert(!close(hostfsinfo->filefd));
    }
    free(hostfsinfo->socketaddr);
    free(hostfsinfo->socketpeeraddr);
  } else {
    if (hostfsinfo->filefd != -1) {
      unassert(!close(hostfsinfo->filefd));
    }
  }
  free(hostfsinfo->overlay_rel);
  free(info);
  return 0;
}

int HostfsFreeDevice(void *device) {
  struct HostfsDevice *hostfsdevice = (struct HostfsDevice *)device;
  if (device == NULL) {
    return 0;
  }
  VFS_LOGF("HostfsFreeDevice(%p)", device);
  free((void *)hostfsdevice->source);
  free((void *)hostfsdevice->upper);
  free(hostfsdevice);
  return 0;
}

int HostfsCreateInfo(struct HostfsInfo **output) {
  *output = (struct HostfsInfo *)malloc(sizeof(struct HostfsInfo));
  if (!*output) {
    return 0;
  }
  (*output)->mode = 0;
  (*output)->socketfamily = 0;
  (*output)->filefd = -1;
  (*output)->dirstream = NULL;
  (*output)->lower_dirstream = NULL;
  (*output)->overlay_rel = NULL;
  (*output)->reading_lower = false;
  (*output)->socketaddr = NULL;
  (*output)->socketaddrlen = 0;
  (*output)->socketpeeraddr = NULL;
  (*output)->socketpeeraddrlen = 0;
  return 0;
}

static ssize_t HostfsGetHostPath(struct VfsInfo *info,
                                 char output[VFS_PATH_MAX]) {
  struct HostfsDevice *hostfsdevice;
  ssize_t ret = -1;
  size_t pathlen, sourcelen;
  if (info == NULL) {
    efault();
    return -1;
  }
  hostfsdevice = (struct HostfsDevice *)info->device->data;
  if (hostfsdevice->upper != NULL) {
    int dummyfd;
    return HostfsResolveOverlay(info, "", false, false, false, &dummyfd, output);
  }
  if ((pathlen = VfsPathBuild(info, info->device->root, true, output)) == -1) {
    return -1;
  }
  sourcelen = hostfsdevice->sourcelen;
  if (sourcelen && hostfsdevice->source[sourcelen - 1] == '/') {
    --sourcelen;
  }
  pathlen += sourcelen;
  if (pathlen + 1 >= VFS_PATH_MAX) {
    ret = enametoolong();
  } else {
    memmove(output + sourcelen, output, pathlen - sourcelen);
    memcpy(output, hostfsdevice->source, sourcelen);
    output[pathlen] = '\0';
    ret = pathlen;
  }
  return ret;
}

static ssize_t HostfsGetOptimalDirFdName(struct VfsInfo *dir, const char *name,
                                         int *hostfd,
                                         char hostpath[VFS_PATH_MAX]) {
  struct VfsInfo *currentdir;
  struct HostfsDevice *hostdevice;
  int ret = -1;
  ssize_t len1, len2;
  VFS_LOGF("HostfsGetOptimalDirFdName(%p, \"%s\", %p, %p)", dir, name, hostfd,
           hostpath);
  if (!S_ISDIR(dir->mode)) {
    enotdir();
    return -1;
  }
  hostdevice = (struct HostfsDevice *)dir->device->data;
  if (hostdevice->upper != NULL) {
    return HostfsResolveOverlay(dir, name, false, false, false, hostfd, hostpath);
  }
  currentdir = dir;
  if (!strcmp(name, "/")) {
    name = ".";
  }
  while (currentdir && currentdir->dev == dir->dev) {
    if (currentdir->data &&
        ((struct HostfsInfo *)currentdir->data)->filefd != -1) {
      *hostfd = ((struct HostfsInfo *)currentdir->data)->filefd;
      if (dir != currentdir) {
        if ((len1 = VfsPathBuild(dir, currentdir, false, hostpath)) == -1) {
          ret = -1;
        }
        len2 = strlen(name);
        if (hostpath[len1 - 1] == '/') {
          --len1;
        }
        if (len1 + 1 + len2 >= VFS_PATH_MAX) {
          ret = enametoolong();
        } else {
          hostpath[len1] = '/';
          memcpy(hostpath + len1 + 1, name, len2);
          hostpath[len1 + 1 + len2] = '\0';
          ret = len1 + 1 + len2;
        }
        break;
      } else {
        len1 = strlen(name);
        if (len1 >= VFS_PATH_MAX) {
          ret = enametoolong();
        } else {
          memcpy(hostpath, name, len1 + 1);
          ret = len1;
        }
        break;
      }
    }
    currentdir = currentdir->parent;
  }
  if (ret == -1 && (!currentdir || currentdir->dev != dir->dev)) {
    *hostfd = AT_FDCWD;
    if ((len1 = VfsPathBuild(dir, dir->device->root, true, hostpath)) == -1) {
      ret = -1;
    } else {
      len2 = strlen(name);
      hostdevice = (struct HostfsDevice *)dir->device->data;
      ret = hostdevice->sourcelen + len1 +
            // add a slash if the host path doesn't end with one
            ((len2 == 0) ? 0 : len2 + (hostpath[len1 - 1] != '/'));
      if (ret + 1 >= VFS_PATH_MAX) {
        ret = enametoolong();
      } else {
        memmove(hostpath + hostdevice->sourcelen, hostpath, len1);
        memcpy(hostpath, hostdevice->source, hostdevice->sourcelen);
        if (len2 != 0) {
          if (hostpath[hostdevice->sourcelen + len1 - 1] != '/') {
            hostpath[hostdevice->sourcelen + len1] = '/';
            ++len1;
          }
          memcpy(hostpath + hostdevice->sourcelen + len1, name, len2 + 1);
        }
        hostpath[ret] = '\0';
      }
    }
  }
  VFS_LOGF("HostfsGetOptimalDirFdName: output=\"%s\"", hostpath);
  return ret;
}

int HostfsFinddir(struct VfsInfo *parent, const char *name,
                  struct VfsInfo **output) {
  struct HostfsInfo *outputinfo;
  struct stat st;
  int hostfd;
  char hostname[VFS_PATH_MAX];
  VFS_LOGF("HostfsFinddir(%p, \"%s\", %p)", parent, name, output);
  if (parent == NULL || name == NULL || output == NULL) {
    efault();
    return -1;
  }
  if (!S_ISDIR(parent->mode)) {
    enotdir();
    return -1;
  }
  *output = NULL;
  outputinfo = NULL;
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  if (fstatat(hostfd, hostname, &st, AT_SYMLINK_NOFOLLOW) == -1) {
    VFS_LOGF("HostfsFinddir: fstatat(%d, \"%s\", %p, AT_SYMLINK_NOFOLLOW) "
             "failed (%d)",
             hostfd, hostname, &st, errno);
    goto cleananddie;
  }
  if (HostfsCreateInfo(&outputinfo) == -1) {
    goto cleananddie;
  }
  outputinfo->mode = st.st_mode;
  outputinfo->filefd = -1;
  if (VfsCreateInfo(output) == -1) {
    goto cleananddie;
  }
  bool self_dot = (!strcmp(name, ".") ||
                   (!strcmp(name, "/") &&
                    (parent == parent->device->root ||
                     parent->ino == parent->device->root->ino)));
  if (self_dot) {
    (*output)->name = parent->name ? strdup(parent->name) : NULL;
    (*output)->namelen = parent->namelen;
  } else {
    (*output)->name = strdup(name);
    if ((*output)->name == NULL) {
      enomem();
      goto cleananddie;
    }
    (*output)->namelen = strlen(name);
  }
  (*output)->data = outputinfo;
  unassert(!VfsAcquireDevice(parent->device, &(*output)->device));
  (*output)->dev = parent->dev;
  (*output)->ino = self_dot ? parent->ino : HostfsComputeIno(parent, name, &st);
  (*output)->mode = st.st_mode;
  (*output)->refcount = 1;
  if (self_dot) {
    if (parent->parent) unassert(!VfsAcquireInfo(parent->parent, &(*output)->parent));
  } else {
    unassert(!VfsAcquireInfo(parent, &(*output)->parent));
  }
  return 0;
cleananddie:
  if (*output) {
    unassert(!VfsFreeInfo(*output));
  } else {
    unassert(!HostfsFreeInfo(outputinfo));
  }
  return -1;
}

int HostfsTraverse(struct VfsInfo **dir, const char **path,
                   struct VfsInfo *root) {
  char hostpath[VFS_PATH_MAX];
  struct VfsInfo *next, *original;
  struct HostfsInfo *nexthost;
  const char *currentpath = *path, *nextpath;
  struct stat st;
  ssize_t hostpathlen, currentnamelen;
  u32 currentdev;
  int hostfd;
  VFS_LOGF("HostfsTraverse(%s, \"%s\", %p)", (*dir)->name, *path, root);
  if ((hostpathlen = HostfsGetOptimalDirFdName(*dir, "", &hostfd, hostpath)) ==
      -1) {
    return -1;
  }
  if (hostpathlen > 0 && hostpath[hostpathlen - 1] != '/') {
    if (hostpathlen + 1 >= VFS_PATH_MAX) {
      return enametoolong();
    }
    hostpath[hostpathlen] = '/';
    ++hostpathlen;
  }
  VFS_LOGF("HostfsTraverse: hostpath=\"%s\", hostfd=%d", hostpath, hostfd);
  original = *dir;
  next = NULL;
  nexthost = NULL;
  currentdev = (*dir)->dev;
  while (*currentpath) {
    while (*currentpath == '/') {
      ++currentpath;
    }
    nextpath = currentpath;
    while (*nextpath && *nextpath != '/') {
      ++nextpath;
    }
    if (nextpath == currentpath) {
      break;
    }
    currentnamelen = nextpath - currentpath;
    if (currentnamelen == 1 && currentpath[0] == '.') {
      currentpath = nextpath;
      continue;
    } else if (currentnamelen == 2 && currentpath[0] == '.' &&
               currentpath[1] == '.') {
      currentpath = nextpath;
      if (*dir == root ||
          ((*dir)->dev == root->dev && (*dir)->ino == root->ino) ||
          (*dir)->parent == NULL) {
        continue;
      }
      unassert(!VfsAcquireInfo((*dir)->parent, &next));
      unassert(!VfsFreeInfo(*dir));
      *dir = next;
      if (next->dev != currentdev) {
        *path = currentpath;
        return 0;
      }
      if (((struct HostfsDevice *)(*dir)->device->data) == NULL ||
          ((struct HostfsDevice *)(*dir)->device->data)->upper == NULL) {
        hostpathlen = HostfsGetOptimalDirFdName(*dir, "", &hostfd, hostpath);
        if (hostpathlen == -1) return -1;
        if (hostpathlen > 0 && hostpath[hostpathlen - 1] != '/') {
          hostpath[hostpathlen++] = '/';
          hostpath[hostpathlen] = '\0';
        }
      }
      continue;
    }
    if (currentnamelen >= VFS_NAME_MAX) {
      enametoolong();
      goto cleananddie;
    }
    if (((struct HostfsDevice *)(*dir)->device->data)->upper != NULL) {
      char segbuf[VFS_NAME_MAX];
      memcpy(segbuf, currentpath, currentnamelen);
      segbuf[currentnamelen] = '\0';
      if (HostfsResolveOverlay(*dir, segbuf, false, false, false, &hostfd,
                               hostpath) == -1 ||
          fstatat(hostfd, hostpath, &st, AT_SYMLINK_NOFOLLOW) == -1) {
        if (original != *dir) {
          *path = currentpath;
          return 0;
        } else {
          return enoent();
        }
      }
    } else {
      if (currentnamelen + hostpathlen + 1 >= VFS_PATH_MAX) {
        enametoolong();
        goto cleananddie;
      }
      memcpy(hostpath + hostpathlen, currentpath, currentnamelen);
      hostpath[hostpathlen + currentnamelen] = '\0';
      VFS_LOGF("HostfsTraverse: fstatat(%d, \"%s\", %p, AT_SYMLINK_NOFOLLOW)",
               hostfd, hostpath, &st);
      if (fstatat(hostfd, hostpath, &st, AT_SYMLINK_NOFOLLOW) == -1) {
        if (original != *dir) {
          *path = currentpath;
          return 0;
        } else {
          return enoent();
        }
      }
      hostpath[hostpathlen + currentnamelen] = '/';
      hostpath[hostpathlen + currentnamelen + 1] = '\0';
      hostpathlen += currentnamelen + 1;
    }
    if (HostfsCreateInfo(&nexthost) == -1) {
      goto cleananddie;
    }
    nexthost->mode = st.st_mode;
    nexthost->filefd = -1;
    if (VfsCreateInfo(&next) == -1) {
      unassert(!HostfsFreeInfo(nexthost));
      goto cleananddie;
    }
    next->name = strndup(currentpath, currentnamelen);
    if (next->name == NULL) {
      unassert(!VfsFreeInfo(next));
      unassert(!HostfsFreeInfo(nexthost));
      enomem();
      goto cleananddie;
    }
    next->namelen = currentnamelen;
    next->data = nexthost;
    unassert(!VfsAcquireDevice((*dir)->device, &next->device));
    next->dev = currentdev;
    next->ino = HostfsComputeIno(*dir, next->name, &st);
    next->mode = st.st_mode;
    next->refcount = 1;
    next->parent = *dir;
    *dir = next;
    currentpath = nextpath;
    VFS_LOGF("HostfsTraverse: Changed current path to \"%s\"", currentpath);
    if (!S_ISDIR(st.st_mode)) {
      break;
    }
  }
  *path = currentpath;
  return 0;
cleananddie:
  while (original != *dir) {
    unassert(!VfsAcquireInfo((*dir)->parent, &next));
    unassert(!VfsFreeInfo(*dir));
    *dir = next;
  }
  return -1;
}

ssize_t HostfsReadlink(struct VfsInfo *info, char **output) {
  struct HostfsInfo *hostinfo;
  char *buf;
  char name[VFS_PATH_MAX];
  ssize_t len, reallen;
  int fd;
  VFS_LOGF("HostfsReadlink(%p, %p)", info, output);
  if (info == NULL || output == NULL) {
    efault();
    return -1;
  }
  if (!S_ISLNK(info->mode)) {
    einval();
    return -1;
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo->filefd != -1) {
    fd = hostinfo->filefd;
    name[0] = '\0';
  } else {
    fd = -1;
    if (HostfsGetHostPath(info, name) == -1) {
      return -1;
    }
  }
  len = VFS_PATH_MAX;
  buf = (char *)malloc(len);
  if (buf == NULL) {
    enomem();
    goto cleananddie;
  }
  while (true) {
    reallen = readlinkat(fd, name, buf, len);
    if (reallen == -1) {
      goto cleananddie;
    }
    if (reallen < len) {
      break;
    }
    len *= 2;
    buf = (char *)realloc(buf, len);
    if (buf == NULL) {
      enomem();
      goto cleananddie;
    }
  }
  buf[reallen] = '\0';
  *output = buf;
  if (fd != -1) {
    unassert(!close(fd));
  }
  return reallen;
cleananddie:
  if (fd != -1) {
    unassert(!close(fd));
  }
  free(buf);
  return -1;
}

int HostfsMkdir(struct VfsInfo *parent, const char *name, mode_t mode) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)parent->device->data;
  VFS_LOGF("HostfsMkdir(%p, \"%s\", %d)", parent, name, mode);
  if (hd->upper != NULL) {
    char existing[VFS_PATH_MAX], rel[VFS_PATH_MAX], lpath[VFS_PATH_MAX];
    struct stat est, lst;
    if (HostfsResolveOverlay(parent, name, false, false, false, &hostfd, existing) != -1 &&
        lstat(existing, &est) == 0) {
      return eexist();
    }
    if (HostfsResolveOverlay(parent, name, true, false, true, &hostfd, hostname) == -1) {
      return -1;
    }
    if (mkdirat(hostfd, hostname, mode) == -1) {
      return -1;
    }
    if (HostfsBuildRelPath(parent, name, rel) != -1) {
      const char *rsub = (strcmp(rel, "/") == 0) ? "" : rel;
      snprintf(lpath, VFS_PATH_MAX, "%.*s%s", (int)hd->sourcelen, hd->source, rsub);
      if (lstat(lpath, &lst) == 0 && S_ISDIR(lst.st_mode)) {
        char opq[VFS_PATH_MAX];
        snprintf(opq, VFS_PATH_MAX, "%s/.wh..wh..opq", hostname);
        int ofd = open(opq, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (ofd >= 0) close(ofd);
      }
    }
    return 0;
  }
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return mkdirat(hostfd, hostname, mode);
}

int HostfsMkfifo(struct VfsInfo *parent, const char *name, mode_t mode) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)parent->device->data;
  VFS_LOGF("HostfsMkfifo(%p, \"%s\", %d)", parent, name, mode);
  if (hd->upper != NULL) {
    if (HostfsResolveOverlay(parent, name, true, false, true, &hostfd, hostname) == -1) {
      return -1;
    }
    return mkfifoat(hostfd, hostname, mode);
  }
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return mkfifoat(hostfd, hostname, mode);
}

int HostfsOpen(struct VfsInfo *parent, const char *name, int flags, int mode,
               struct VfsInfo **output) {
  struct HostfsInfo *outputinfo;
  struct HostfsDevice *hd;
  struct stat st;
  int hostfd;
  char hostname[VFS_PATH_MAX];
  VFS_LOGF("HostfsOpen(%p, \"%s\", %d, %d, %p)", parent, name, flags, mode,
           output);
  if (parent == NULL || name == NULL || output == NULL) {
    return efault();
  }
  if (!S_ISDIR(parent->mode)) {
    return enotdir();
  }
  *output = NULL;
  outputinfo = NULL;
  hd = (struct HostfsDevice *)parent->device->data;
  if (hd->upper != NULL) {
    bool is_wr = (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0;
    if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
      char existing[VFS_PATH_MAX];
      struct stat est;
      if (HostfsResolveOverlay(parent, name, false, false, false, &hostfd, existing) != -1 &&
          lstat(existing, &est) == 0) {
        return eexist();
      }
    }
    if (HostfsResolveOverlay(parent, name, is_wr,
                             is_wr && !(flags & O_TRUNC),
                             (flags & O_CREAT) != 0,
                             &hostfd, hostname) == -1) {
      return -1;
    }
  } else if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  if (HostfsCreateInfo(&outputinfo) == -1) {
    goto cleananddie;
  }
  outputinfo->filefd = openat(hostfd, hostname, flags, mode);
  VFS_LOGF("HostfsOpen: openat(%d, \"%s\", %d, %d) -> %d, %s", hostfd, hostname,
           flags, mode, outputinfo->filefd, strerror(errno));
  if (outputinfo->filefd == -1) {
    goto cleananddie;
  }
  unassert(fstat(outputinfo->filefd, &st) != -1);
  outputinfo->mode = st.st_mode;
  if (VfsCreateInfo(output) == -1) {
    goto cleananddie;
  }
  (*output)->data = outputinfo;
  bool self_dot = (!strcmp(name, ".") ||
                   (!strcmp(name, "/") &&
                    (parent == parent->device->root ||
                     parent->ino == parent->device->root->ino)));
  if (self_dot) {
    (*output)->name = parent->name ? strdup(parent->name) : NULL;
    (*output)->namelen = parent->namelen;
  } else {
    (*output)->name = strdup(name);
    if ((*output)->name == NULL) {
      enomem();
      goto cleananddie;
    }
    (*output)->namelen = strlen(name);
  }
  unassert(!VfsAcquireDevice(parent->device, &(*output)->device));
  (*output)->dev = parent->dev;
  (*output)->ino = self_dot ? parent->ino : HostfsComputeIno(parent, name, &st);
  (*output)->mode = outputinfo->mode;
  (*output)->refcount = 1;
  if (self_dot) {
    if (parent->parent) unassert(!VfsAcquireInfo(parent->parent, &(*output)->parent));
  } else {
    unassert(!VfsAcquireInfo(parent, &(*output)->parent));
  }
  return 0;
cleananddie:
  if (*output) {
    unassert(!VfsFreeInfo(*output));
  } else {
    unassert(!HostfsFreeInfo(outputinfo));
  }
  return -1;
}

int HostfsAccess(struct VfsInfo *parent, const char *name, mode_t mode,
                 int flags) {
  int hostfd;
  struct stat st;
  char hostname[VFS_PATH_MAX];
  VFS_LOGF("HostfsAccess(%p, \"%s\", %d, %d)", parent, name, mode, flags);
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  if (fstatat(hostfd, hostname, &st,
              (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0) == -1) {
    return -1;
  }
  if ((mode & W_OK) && (parent->device->flags & MS_RDONLY_LINUX)) {
    errno = EROFS;
    return -1;
  }
  if ((mode & X_OK) && !S_ISDIR(st.st_mode) && !(st.st_mode & 0111)) {
    return eacces();
  }
  return 0;
}

int HostfsStat(struct VfsInfo *parent, const char *name, struct stat *st,
               int flags) {
  int hostfd, ret;
  char hostname[VFS_PATH_MAX];
  VFS_LOGF("HostfsStat(%p, \"%s\", %p, %d)", parent, name, st, flags);
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  ret = fstatat(hostfd, hostname, st, flags);
  if (ret != -1) {
    st->st_ino = HostfsComputeIno(parent, name, st);
    st->st_dev = parent->dev;
  }
  return ret;
}

int HostfsFstat(struct VfsInfo *info, struct stat *st) {
  struct HostfsInfo *hostinfo;
  struct HostfsDevice *hd;
  int ret;
  VFS_LOGF("HostfsFstat(%p, %p)", info, st);
  if (info == NULL || st == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  hd = info->device ? (struct HostfsDevice *)info->device->data : NULL;
  ret = fstat(hostinfo->filefd, st);
  if (ret != -1) {
    if (hd && hd->upper != NULL && S_ISDIR(st->st_mode)) {
      st->st_ino = info->ino;
    } else {
      st->st_ino =
          HostfsHash(st->st_dev, (const char *)&st->st_ino, sizeof(st->st_ino));
    }
    st->st_dev = info->dev;
  }
  return ret;
}

int HostfsChmod(struct VfsInfo *parent, const char *name, mode_t mode,
                int flags) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)parent->device->data;
  VFS_LOGF("HostfsChmod(%p, \"%s\", %d)", parent, name, mode);
  if (hd->upper != NULL) {
    if (HostfsResolveOverlay(parent, name, true, true, false, &hostfd, hostname) == -1)
      return -1;
    return fchmodat(hostfd, hostname, mode, flags);
  }
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return fchmodat(hostfd, hostname, mode, flags);
}

int HostfsFchmod(struct VfsInfo *info, mode_t mode) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFchmod(%p, %d)", info, mode);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return fchmod(hostinfo->filefd, mode);
}

int HostfsChown(struct VfsInfo *parent, const char *name, uid_t uid, gid_t gid,
                int flags) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)parent->device->data;
  VFS_LOGF("HostfsChown(%p, \"%s\", %d, %d)", parent, name, uid, gid);
  if (hd->upper != NULL) {
    if (HostfsResolveOverlay(parent, name, true, true, false, &hostfd, hostname) == -1)
      return -1;
    return fchownat(hostfd, hostname, uid, gid, flags);
  }
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return fchownat(hostfd, hostname, uid, gid, flags);
}

int HostfsFchown(struct VfsInfo *info, uid_t uid, gid_t gid) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFchown(%p, %d, %d)", info, uid, gid);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return fchown(hostinfo->filefd, uid, gid);
}

int HostfsFtruncate(struct VfsInfo *info, off_t length) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFtruncate(%p, %ld)", info, length);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return ftruncate(hostinfo->filefd, length);
}

int HostfsClose(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  int ret;
  VFS_LOGF("HostfsClose(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  ret = close(hostinfo->filefd);
  hostinfo->filefd = -1;
  return ret;
}

int HostfsLink(struct VfsInfo *oldparent, const char *oldname,
               struct VfsInfo *newparent, const char *newname, int flags) {
  int oldhostfd, newhostfd;
  char oldhostname[VFS_PATH_MAX], newhostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)newparent->device->data;
  VFS_LOGF("HostfsLink(%p, \"%s\", %p, \"%s\")", oldparent, oldname, newparent,
           newname);
  if (hd->upper != NULL) {
    if (HostfsResolveOverlay(oldparent, oldname, true, true, false, &oldhostfd, oldhostname) == -1)
      return -1;
    if (HostfsResolveOverlay(newparent, newname, true, false, true, &newhostfd, newhostname) == -1)
      return -1;
    return linkat(oldhostfd, oldhostname, newhostfd, newhostname, flags);
  }
  if (HostfsGetOptimalDirFdName(oldparent, oldname, &oldhostfd, oldhostname) ==
      -1) {
    return -1;
  }
  if (HostfsGetOptimalDirFdName(newparent, newname, &newhostfd, newhostname) ==
      -1) {
    return -1;
  }
  return linkat(oldhostfd, oldhostname, newhostfd, newhostname, flags);
}

int HostfsUnlink(struct VfsInfo *parent, const char *name, int flags) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)parent->device->data;
  VFS_LOGF("HostfsUnlink(%p, \"%s\")", parent, name);
  if (hd->upper != NULL) {
    char rel[VFS_PATH_MAX], upath[VFS_PATH_MAX], lpath[VFS_PATH_MAX], wh[VFS_PATH_MAX];
    char merged[VFS_PATH_MAX];
    struct stat mst, ust, lst;
    if (HostfsBuildRelPath(parent, name, rel) == -1) return -1;
    if (HostfsResolveOverlay(parent, name, false, false, false, &hostfd, merged) == -1 ||
        lstat(merged, &mst) == -1) {
      return -1;
    }
    const char *rsub = (strcmp(rel, "/") == 0) ? "" : rel;
    snprintf(upath, VFS_PATH_MAX, "%.*s%s", (int)hd->upperlen, hd->upper, rsub);
    snprintf(lpath, VFS_PATH_MAX, "%.*s%s", (int)hd->sourcelen, hd->source, rsub);
    bool rmdir_mode = (flags & AT_REMOVEDIR) != 0;
    if (rmdir_mode) {
      if (!S_ISDIR(mst.st_mode)) return enotdir();
      if (strcmp(rel, "/") == 0) { errno = EBUSY; return -1; }
      if (!HostfsIsMergedDirEmpty(hd, rel)) { errno = ENOTEMPTY; return -1; }
      if (lstat(upath, &ust) == 0 && S_ISDIR(ust.st_mode)) {
        HostfsCleanWhInUpperDir(upath);
        if (rmdir(upath) == -1) return -1;
      }
      if (lstat(lpath, &lst) == 0 &&
          HostfsOverlayWhiteoutPath(hd->upper, hd->upperlen, rel, wh)) {
        HostfsOverlayMkdirParents(wh, hd->upperlen);
        int wfd = open(wh, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (wfd >= 0) close(wfd);
      }
      return 0;
    } else {
      if (S_ISDIR(mst.st_mode)) return eisdir();
      if (lstat(upath, &ust) == 0) {
        if (unlink(upath) == -1) return -1;
      }
      if (lstat(lpath, &lst) == 0 &&
          HostfsOverlayWhiteoutPath(hd->upper, hd->upperlen, rel, wh)) {
        HostfsOverlayMkdirParents(wh, hd->upperlen);
        int wfd = open(wh, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (wfd >= 0) close(wfd);
      }
      return 0;
    }
  }
  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return unlinkat(hostfd, hostname, flags);
}

ssize_t HostfsRead(struct VfsInfo *info, void *buf, size_t size) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsRead(%p, %p, %ld)", info, buf, size);
  if (info == NULL || buf == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return read(hostinfo->filefd, buf, size);
}

ssize_t HostfsWrite(struct VfsInfo *info, const void *buf, size_t size) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsWrite(%p, %p, %ld)", info, buf, size);
  if (info == NULL || buf == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return write(hostinfo->filefd, buf, size);
}

ssize_t HostfsPread(struct VfsInfo *info, void *buf, size_t size,
                    off_t offset) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsPread(%p, %p, %ld, %ld)", info, buf, size, offset);
  if (info == NULL || buf == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return pread(hostinfo->filefd, buf, size, offset);
}

ssize_t HostfsPwrite(struct VfsInfo *info, const void *buf, size_t size,
                     off_t offset) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsPwrite(%p, %p, %ld, %ld)", info, buf, size, offset);
  if (info == NULL || buf == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return pwrite(hostinfo->filefd, buf, size, offset);
}

ssize_t HostfsReadv(struct VfsInfo *info, const struct iovec *iov, int iovcnt) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsReadv(%p, %p, %d)", info, iov, iovcnt);
  if (info == NULL || iov == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return readv(hostinfo->filefd, iov, iovcnt);
}

ssize_t HostfsWritev(struct VfsInfo *info, const struct iovec *iov,
                     int iovcnt) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsWritev(%p, %p, %d)", info, iov, iovcnt);
  if (info == NULL || iov == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return writev(hostinfo->filefd, iov, iovcnt);
}

ssize_t HostfsPreadv(struct VfsInfo *info, const struct iovec *iov, int iovcnt,
                     off_t offset) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsPreadv(%p, %p, %d, %ld)", info, iov, iovcnt, offset);
  if (info == NULL || iov == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return preadv(hostinfo->filefd, iov, iovcnt, offset);
}

ssize_t HostfsPwritev(struct VfsInfo *info, const struct iovec *iov, int iovcnt,
                      off_t offset) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsPwritev(%p, %p, %d, %ld)", info, iov, iovcnt, offset);
  if (info == NULL || iov == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return pwritev(hostinfo->filefd, iov, iovcnt, offset);
}

off_t HostfsSeek(struct VfsInfo *info, off_t offset, int whence) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsLseek(%p, %ld, %d)", info, offset, whence);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return lseek(hostinfo->filefd, offset, whence);
}

int HostfsFsync(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFsync(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return fsync(hostinfo->filefd);
}

int HostfsFdatasync(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFdatasync(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
#ifdef HAVE_FDATASYNC
  return fdatasync(hostinfo->filefd);
#else
  return fsync(hostinfo->filefd);
#endif
}

int HostfsFlock(struct VfsInfo *info, int operation) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFlock(%p, %d)", info, operation);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return flock(hostinfo->filefd, operation);
}

int HostfsFcntl(struct VfsInfo *info, int cmd, va_list args) {
  struct HostfsInfo *hostinfo;
  int rc;
  VFS_LOGF("HostfsFcntl(%p, %d, ...)", info, cmd);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo == NULL) {
    return enoent();
  }
  if (cmd == F_GETFD || cmd == F_GETFL || cmd == F_GETOWN
#ifdef F_GETSIG
      || cmd == F_GETSIG
#endif
#ifdef F_GETLEASE
      || cmd == F_GETLEASE
#endif
#ifdef F_GETPIPE_SZ
      || cmd == F_GETPIPE_SZ
#endif
#ifdef F_GET_SEALS
      || cmd == F_GET_SEALS
#endif
  ) {
    rc = fcntl(hostinfo->filefd, cmd);
  } else if (cmd == F_SETFD || cmd == F_SETFL || cmd == F_SETOWN
#ifdef F_SETSIG
             || cmd == F_SETSIG
#endif
#ifdef F_SETLEASE
             || cmd == F_SETLEASE
#endif
#ifdef F_NOTIFY
             || cmd == F_NOTIFY
#endif
#ifdef F_SETPIPE_SZ
             || cmd == F_SETPIPE_SZ
#endif
#ifdef F_ADD_SEALS
             || cmd == F_ADD_SEALS
#endif
  ) {
    rc = fcntl(hostinfo->filefd, cmd, va_arg(args, int));
  } else if (cmd == F_SETLK || cmd == F_SETLKW || cmd == F_GETLK
#ifdef F_OFD_SETLK
             || cmd == F_OFD_SETLK || cmd == F_OFD_SETLKW || cmd == F_OFD_GETLK
#endif
  ) {
    rc = fcntl(hostinfo->filefd, cmd, va_arg(args, struct flock *));
#ifdef F_GETOWN_EX
  } else if (cmd == F_GETOWN_EX || cmd == F_SETOWN_EX) {
    rc = fcntl(hostinfo->filefd, cmd, va_arg(args, struct f_owner_ex *));
#endif
#ifdef F_GET_RW_HINT
  } else if (cmd == F_GET_RW_HINT || cmd == F_SET_RW_HINT ||
             cmd == F_GET_FILE_RW_HINT || cmd == F_SET_FILE_RW_HINT) {
    rc = fcntl(hostinfo->filefd, cmd, va_arg(args, uint64_t *));
#endif
  } else {
    rc = einval();
  }

  return rc;
}

int HostfsIoctl(struct VfsInfo *info, unsigned long request, const void *arg) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsIoctl(%p, %lu, %p)", info, request, arg);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return ioctl(hostinfo->filefd, request, arg);
}

int HostfsDup(struct VfsInfo *info, struct VfsInfo **newinfo) {
  struct HostfsInfo *hostinfo, *newhostinfo;
  VFS_LOGF("HostfsDup(%p, %p)", info, newinfo);
  if (info == NULL || newinfo == NULL) {
    return efault();
  }
  *newinfo = NULL;
  newhostinfo = NULL;
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo == NULL) {
    return enoent();
  }
  if (HostfsCreateInfo(&newhostinfo) == -1) {
    return -1;
  }
  newhostinfo->filefd = dup(hostinfo->filefd);
  if (newhostinfo->filefd == -1) {
    goto cleananddie;
  }
  newhostinfo->mode = hostinfo->mode;
  if (S_ISSOCK(hostinfo->mode) && hostinfo->socketaddr != NULL) {
    newhostinfo->socketaddr =
        (struct sockaddr *)malloc(hostinfo->socketaddrlen);
    if (newhostinfo->socketaddr != NULL) {
      memcpy(newhostinfo->socketaddr, hostinfo->socketaddr,
             hostinfo->socketaddrlen);
      newhostinfo->socketaddrlen = hostinfo->socketaddrlen;
    }
  } else if (S_ISDIR(hostinfo->mode) && hostinfo->dirstream != NULL) {
    newhostinfo->dirstream = fdopendir(newhostinfo->filefd);
    if (newhostinfo->dirstream == NULL) {
      goto cleananddie;
    }
  }
  if (VfsCreateInfo(newinfo) == -1) {
    goto cleananddie;
  }
  if (info->name != NULL) {
    (*newinfo)->name = strdup(info->name);
    if ((*newinfo)->name == NULL) {
      goto cleananddie;
    }
    (*newinfo)->namelen = info->namelen;
  }
  (*newinfo)->data = newhostinfo;
  (*newinfo)->dev = info->dev;
  unassert(!VfsAcquireDevice(info->device, &(*newinfo)->device));
  (*newinfo)->ino = info->ino;
  (*newinfo)->mode = info->mode;
  unassert(!VfsAcquireInfo(info->parent, &(*newinfo)->parent));
  (*newinfo)->refcount = 1;
  return 0;
cleananddie:
  unassert(!HostfsFreeInfo(newhostinfo));
  unassert(!VfsFreeInfo(*newinfo));
  return -1;
}

#ifdef HAVE_DUP3
int HostfsDup3(struct VfsInfo *info, struct VfsInfo **newinfo, int flags) {
  struct HostfsInfo *hostinfo, *newhostinfo;
  VFS_LOGF("HostfsDup3(%p, %p, %i)", info, newinfo, flags);
  if (info == NULL || newinfo == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo == NULL) {
    return enoent();
  }
  if (HostfsCreateInfo(&newhostinfo) == -1) {
    return -1;
  }
  newhostinfo->filefd =
      dup3(hostinfo->filefd, open("/dev/null", O_RDONLY), flags);
  if (newhostinfo->filefd == -1) {
    goto cleananddie;
  }
  if (VfsCreateInfo(newinfo) == -1) {
    goto cleananddie;
  }
  if (info->name != NULL) {
    (*newinfo)->name = strdup(info->name);
    if ((*newinfo)->name == NULL) {
      goto cleananddie;
    }
    (*newinfo)->namelen = info->namelen;
  }
  if (VfsCreateInfo(newinfo) == -1) {
    goto cleananddie;
  }
  (*newinfo)->data = newhostinfo;
  (*newinfo)->dev = info->dev;
  unassert(!VfsAcquireDevice(info->device, &(*newinfo)->device));
  (*newinfo)->ino = info->ino;
  (*newinfo)->mode = info->mode;
  unassert(!VfsAcquireInfo(info->parent, &(*newinfo)->parent));
  (*newinfo)->refcount = 1;
  return 0;
cleananddie:
  unassert(!HostfsFreeInfo(newhostinfo));
  unassert(!VfsFreeInfo(*newinfo));
  return -1;
}
#endif

int HostfsPoll(struct VfsInfo **infos, struct pollfd *fds, nfds_t nfds,
               int timeout) {
  int rc;
  int oldfd;
  VFS_LOGF("HostfsPoll(%p, %lli, %i)", infos, (long long)nfds, timeout);
  if (infos == NULL) {
    return efault();
  }
  // Same reason as in VfsPoll above
  unassert(nfds == 1);
  oldfd = fds->fd;
  fds->fd = ((struct HostfsInfo *)infos[0]->data)->filefd;
  rc = poll(fds, nfds, timeout);
  fds->fd = oldfd;
  return rc;
}

int HostfsOpendir(struct VfsInfo *info, struct VfsInfo **output) {
  struct HostfsInfo *hostinfo;
  struct HostfsDevice *hd;
  DIR *dirstream;
  VFS_LOGF("HostfsOpendir(%p)", info);
  if (info == NULL || output == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  hd = (struct HostfsDevice *)info->device->data;
  unassert(hostinfo->filefd != -1);
  dirstream = fdopendir(hostinfo->filefd);
  if (dirstream == NULL) {
    return -1;
  }
  hostinfo->dirstream = dirstream;
  if (hd->upper != NULL) {
    char rel[VFS_PATH_MAX], upath[VFS_PATH_MAX], lpath[VFS_PATH_MAX];
    if (HostfsBuildRelPath(info, "", rel) != -1) {
      const char *rsub = (strcmp(rel, "/") == 0) ? "" : rel;
      snprintf(upath, VFS_PATH_MAX, "%.*s%s", (int)hd->upperlen, hd->upper, rsub);
      snprintf(lpath, VFS_PATH_MAX, "%.*s%s", (int)hd->sourcelen, hd->source, rsub);
      struct stat ust, lst;
      if (rsub[0] == '\0' && stat(upath, &ust) == 0 && S_ISDIR(ust.st_mode)) {
        DIR *ud = opendir(upath);
        if (ud) {
          hostinfo->overlay_rel = strdup("");
          if (!HostfsIsLowerHidden(hd, "/", true)) {
            hostinfo->lower_dirstream = hostinfo->dirstream;
          } else {
            closedir(hostinfo->dirstream);
            hostinfo->lower_dirstream = NULL;
          }
          hostinfo->dirstream = ud;
        }
      } else if (stat(upath, &ust) == 0 && S_ISDIR(ust.st_mode)) {
        hostinfo->overlay_rel = strdup(rsub);
        if (!HostfsIsLowerHidden(hd, rsub, true) &&
            stat(lpath, &lst) == 0 && S_ISDIR(lst.st_mode)) {
          hostinfo->lower_dirstream = opendir(lpath);
        }
      }
    }
  }
  unassert(!VfsAcquireInfo(info, output));
  return 0;
}

#ifdef HAVE_SEEKDIR
void HostfsSeekdir(struct VfsInfo *info, long loc) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsSeekdir(%p, %ld)", info, loc);
  if (info == NULL) {
    efault();
    return;
  }
  hostinfo = (struct HostfsInfo *)info->data;
  DIR *ds = (hostinfo->reading_lower && hostinfo->lower_dirstream)
                ? hostinfo->lower_dirstream
                : hostinfo->dirstream;
  if (ds) seekdir(ds, loc);
}

long HostfsTelldir(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTelldir(%p)", info);
  if (info == NULL) {
    efault();
    return -1;
  }
  hostinfo = (struct HostfsInfo *)info->data;
  DIR *ds = (hostinfo->reading_lower && hostinfo->lower_dirstream)
                ? hostinfo->lower_dirstream
                : hostinfo->dirstream;
  return ds ? telldir(ds) : 0;
}
#endif

struct dirent *HostfsReaddir(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  struct HostfsDevice *hd;
  struct dirent *de;
  VFS_LOGF("HostfsReaddir(%p)", info);
  if (info == NULL) {
    efault();
    return NULL;
  }
  hostinfo = (struct HostfsInfo *)info->data;
  hd = (struct HostfsDevice *)info->device->data;
  if (hd->upper == NULL || hostinfo->overlay_rel == NULL) {
    return readdir(hostinfo->dirstream);
  }
  if (!hostinfo->reading_lower) {
    while (hostinfo->dirstream && (de = readdir(hostinfo->dirstream)) != NULL) {
      if (strncmp(de->d_name, ".wh.", 4) == 0) continue;
      return de;
    }
    hostinfo->reading_lower = true;
  }
  while (hostinfo->lower_dirstream &&
         (de = readdir(hostinfo->lower_dirstream)) != NULL) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
    if (strncmp(de->d_name, ".wh.", 4) == 0) continue;
    char ucand[VFS_PATH_MAX], whcand[VFS_PATH_MAX];
    struct stat st;
    snprintf(ucand, VFS_PATH_MAX, "%.*s%s/%s",
             (int)hd->upperlen, hd->upper, hostinfo->overlay_rel, de->d_name);
    snprintf(whcand, VFS_PATH_MAX, "%.*s%s/.wh.%s",
             (int)hd->upperlen, hd->upper, hostinfo->overlay_rel, de->d_name);
    if (lstat(ucand, &st) == 0 || lstat(whcand, &st) == 0) continue;
    return de;
  }
  return NULL;
}

void HostfsRewinddir(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsRewinddir(%p)", info);
  if (info == NULL) {
    efault();
    return;
  }
  hostinfo = (struct HostfsInfo *)info->data;
  hostinfo->reading_lower = false;
  if (hostinfo->dirstream) rewinddir(hostinfo->dirstream);
  if (hostinfo->lower_dirstream) rewinddir(hostinfo->lower_dirstream);
}

int HostfsClosedir(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsClosedir(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo->lower_dirstream) {
    closedir(hostinfo->lower_dirstream);
    hostinfo->lower_dirstream = NULL;
  }
  if (hostinfo->dirstream && closedir(hostinfo->dirstream) == -1) {
    return -1;
  }
  hostinfo->dirstream = NULL;
  hostinfo->filefd = -1;
  unassert(!VfsFreeInfo(info));
  return 0;
}

int HostfsBind(struct VfsInfo *info, const struct sockaddr *addr,
               socklen_t addrlen) {
  struct HostfsInfo *hostinfo;
  struct sockaddr_un *hostun;
  struct stat st;
  char hostpath[VFS_PATH_MAX];
  size_t len;
  int ret;
  VFS_LOGF("HostfsBind(%p, %p, %i)", info, addr, addrlen);
  if (info == NULL || addr == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (addr->sa_family != AF_UNIX) {
    ret = bind(hostinfo->filefd, addr, addrlen);
    if (ret == 0) {
      hostinfo->socketfamily = addr->sa_family;
    }
  } else {
    if (HostfsGetHostPath(info, hostpath) == -1) {
      ret = -1;
    } else {
      len = strlen(hostpath) + 1 + offsetof(struct sockaddr_un, sun_path);
      hostun = (struct sockaddr_un *)malloc(len);
      if (hostun == NULL) {
        ret = -1;
      } else {
        hostun->sun_family = AF_UNIX;
        strcpy(hostun->sun_path, hostpath);
        ret = bind(hostinfo->filefd, (struct sockaddr *)hostun, len);
        if (ret == 0) {
          hostinfo->socketfamily = AF_UNIX;
          unassert(!fstat(hostinfo->filefd, &st));
          info->dev = info->parent->dev;
          info->ino = HostfsHash(st.st_dev, (const char *)&st.st_ino,
                                 sizeof(st.st_ino));
          info->mode = st.st_mode;
          hostinfo->socketaddr = (struct sockaddr *)malloc(addrlen);
          if (hostinfo->socketaddr != NULL) {
            memcpy(hostinfo->socketaddr, addr, addrlen);
            hostinfo->socketaddrlen = addrlen;
          }
        }
        free(hostun);
      }
    }
  }
  return ret;
}

int HostfsConnect(struct VfsInfo *info, const struct sockaddr *addr,
                  socklen_t addrlen) {
  struct HostfsInfo *hostinfo;
  int ret;
  VFS_LOGF("HostfsConnect(%p, %p, %i)", info, addr, addrlen);
  if (info == NULL || addr == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  ret = connect(hostinfo->filefd, addr, addrlen);
#ifdef __APPLE__
  if (ret == -1 && errno == EADDRNOTAVAIL &&
      (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
    bool is_loop = false;
    uint16_t dport_net = 0;
    if (addr->sa_family == AF_INET) {
      const struct sockaddr_in *d4 = (const struct sockaddr_in *)addr;
      is_loop = ((ntohl(d4->sin_addr.s_addr) >> 24) == 127U);
      dport_net = d4->sin_port;
    } else {
      const struct sockaddr_in6 *d6 = (const struct sockaddr_in6 *)addr;
      const uint8_t *b = d6->sin6_addr.s6_addr;
      static const uint8_t v4m[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
      static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
      is_loop = (memcmp(b, v4m, 12) == 0 && b[12] == 127) || (memcmp(b, lo6, 16) == 0);
      dport_net = d6->sin6_port;
    }
    struct sockaddr_storage loc_ss;
    socklen_t llen = sizeof(loc_ss);
    uint16_t lport = 1;
    memset(&loc_ss, 0, sizeof(loc_ss));
    if (getsockname(hostinfo->filefd, (struct sockaddr *)&loc_ss, &llen) == 0) {
      lport = (loc_ss.ss_family == AF_INET6)
                  ? ((struct sockaddr_in6 *)&loc_ss)->sin6_port
                  : ((struct sockaddr_in *)&loc_ss)->sin_port;
    }
    if (is_loop && lport == 0) {
      static _Atomic uint32_t s_eph_cur = 0;
      uint32_t exp0 = 0;
      uint32_t init_seed = (((uint32_t)getpid() * 2654435761U) % 38000U) + 1U;
      atomic_compare_exchange_strong(&s_eph_cur, &exp0, init_seed);
      int one = 1;
      (void)setsockopt(hostinfo->filefd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      (void)setsockopt(hostinfo->filefd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
      for (int tr = 0; tr < 4096; ++tr) {
        uint32_t idx = atomic_fetch_add_explicit(&s_eph_cur, 1U, memory_order_relaxed) % 38000U;
        uint16_t p = (uint16_t)(10240U + idx);
        if (htons(p) == dport_net) continue;
        int brc = -1;
        if (addr->sa_family == AF_INET) {
          struct sockaddr_in b4;
          memset(&b4, 0, sizeof(b4));
          b4.sin_len = sizeof(b4);
          b4.sin_family = AF_INET;
          b4.sin_addr.s_addr = ((const struct sockaddr_in *)addr)->sin_addr.s_addr;
          b4.sin_port = htons(p);
          brc = bind(hostinfo->filefd, (struct sockaddr *)&b4, sizeof(b4));
        } else {
          struct sockaddr_in6 b6;
          memset(&b6, 0, sizeof(b6));
          b6.sin6_len = sizeof(b6);
          b6.sin6_family = AF_INET6;
          b6.sin6_addr = ((const struct sockaddr_in6 *)addr)->sin6_addr;
          b6.sin6_port = htons(p);
          brc = bind(hostinfo->filefd, (struct sockaddr *)&b6, sizeof(b6));
        }
        if (brc == 0) {
          ret = connect(hostinfo->filefd, addr, addrlen);
          break;
        }
      }
    }
  }
#endif
  if (ret == 0 || (ret == -1 && errno == EINPROGRESS)) {
    hostinfo->socketfamily = addr->sa_family;
  }
  return ret;
}

int HostfsConnectUnix(struct VfsInfo *sock, struct VfsInfo *info,
                      const struct sockaddr_un *addr, socklen_t addrlen) {
  struct HostfsInfo *hostinfo;
  struct sockaddr_un *hostun;
  socklen_t hostlen;
  char hostpath[VFS_PATH_MAX];
  size_t hostpathlen;
  int ret;
  VFS_LOGF("HostfsConnectUnix(%p, %p, %p, %i)", sock, info, addr, addrlen);
  if (sock == NULL || info == NULL || addr == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (HostfsGetHostPath(sock, hostpath) == -1) {
    return -1;
  }
  hostpathlen = strlen(hostpath);
  hostlen = hostpathlen + 1 + offsetof(struct sockaddr_un, sun_path);
  hostun = (struct sockaddr_un *)malloc(hostlen);
  if (hostun == NULL) {
    return enomem();
  }
  hostun->sun_family = AF_UNIX;
  memcpy(hostun->sun_path, hostpath, hostpathlen + 1);
  ret = connect(hostinfo->filefd, (struct sockaddr *)hostun, hostlen);
  free(hostun);
  if (ret != -1) {
    hostinfo->socketpeeraddr = (struct sockaddr *)malloc(addrlen);
    if (hostinfo->socketpeeraddr != NULL) {
      memcpy(hostinfo->socketpeeraddr, addr, addrlen);
      hostinfo->socketpeeraddrlen = addrlen;
    }
  }
  return ret;
}

int HostfsAccept(struct VfsInfo *info, struct sockaddr *addr,
                 socklen_t *addrlen, struct VfsInfo **output) {
  struct HostfsInfo *hostinfo, *newhostinfo;
  int ret;
  VFS_LOGF("HostfsAccept(%p, %p, %p)", info, addr, addrlen);
  if (info == NULL || output == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (HostfsCreateInfo(&newhostinfo) == -1) {
    return -1;
  }
  if (VfsCreateInfo(output) == -1) {
    unassert(!HostfsFreeInfo(newhostinfo));
    return -1;
  }
  (*output)->data = newhostinfo;
  unassert(!VfsAcquireDevice(info->device, &(*output)->device));
  ret = accept(hostinfo->filefd, addr, addrlen);
  if (ret != -1) {
    newhostinfo->filefd = ret;
    newhostinfo->socketfamily = hostinfo->socketfamily;
    (*output)->ino = info->ino;
    (*output)->dev = info->dev;
    (*output)->mode = info->mode;
    unassert(!VfsFreeInfo((*output)->parent));
    unassert(!VfsAcquireInfo(info->parent, &(*output)->parent));
    (*output)->refcount = 1;
    ret = 0;
  } else {
    unassert(!VfsFreeInfo(*output));
  }
  return ret;
}

int HostfsListen(struct VfsInfo *info, int backlog) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsListen(%p, %i)", info, backlog);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return listen(hostinfo->filefd, backlog);
}

int HostfsShutdown(struct VfsInfo *info, int how) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsShutdown(%p, %i)", info, how);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return shutdown(hostinfo->filefd, how);
}

ssize_t HostfsRecvmsg(struct VfsInfo *info, struct msghdr *msg, int flags) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsRecvmsg(%p, %p, %i)", info, msg, flags);
  if (info == NULL || msg == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return recvmsg(hostinfo->filefd, msg, flags);
}

ssize_t HostfsSendmsg(struct VfsInfo *info, const struct msghdr *msg,
                      int flags) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsSendmsg(%p, %p, %i)", info, msg, flags);
  if (info == NULL || msg == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return sendmsg(hostinfo->filefd, msg, flags);
}

ssize_t HostfsRecvmsgUnix(struct VfsInfo *sock, struct VfsInfo *info,
                          struct msghdr *msg, int flags) {
  struct HostfsInfo *hostinfo;
  struct sockaddr_un *hostun, *oldun;
  socklen_t hostlen, oldlen;
  char hostpath[VFS_PATH_MAX];
  size_t hostpathlen;
  int ret;
  VFS_LOGF("HostfsRecvmsgUnix(%p, %p, %p, %i)", sock, info, msg, flags);
  if (sock == NULL || info == NULL || msg == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (HostfsGetHostPath(sock, hostpath) == -1) {
    return -1;
  }
  hostpathlen = strlen(hostpath);
  hostlen = hostpathlen + 1 + offsetof(struct sockaddr_un, sun_path);
  hostun = (struct sockaddr_un *)malloc(hostlen);
  if (hostun == NULL) {
    return enomem();
  }
  hostun->sun_family = AF_UNIX;
  memcpy(hostun->sun_path, hostpath, hostpathlen + 1);
  oldun = (struct sockaddr_un *)msg->msg_name;
  oldlen = msg->msg_namelen;
  msg->msg_name = hostun;
  msg->msg_namelen = hostlen;
  ret = recvmsg(hostinfo->filefd, msg, flags);
  free(hostun);
  msg->msg_name = oldun;
  msg->msg_namelen = oldlen;
  return ret;
}

ssize_t HostfsSendmsgUnix(struct VfsInfo *sock, struct VfsInfo *info,
                          const struct msghdr *msg, int flags) {
  struct HostfsInfo *hostinfo;
  struct msghdr newmsg;
  struct sockaddr_un *hostun;
  socklen_t hostlen;
  char hostpath[VFS_PATH_MAX];
  size_t hostpathlen;
  int ret;
  VFS_LOGF("HostfsSendmsgUnix(%p, %p, %p, %i)", sock, info, msg, flags);
  if (sock == NULL || info == NULL || msg == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (HostfsGetHostPath(sock, hostpath) == -1) {
    return -1;
  }
  hostpathlen = strlen(hostpath);
  hostlen = hostpathlen + 1 + offsetof(struct sockaddr_un, sun_path);
  hostun = (struct sockaddr_un *)malloc(hostlen);
  if (hostun == NULL) {
    return enomem();
  }
  hostun->sun_family = AF_UNIX;
  memcpy(hostun->sun_path, hostpath, hostpathlen + 1);
  memcpy(&newmsg, msg, sizeof(struct msghdr));
  newmsg.msg_name = hostun;
  newmsg.msg_namelen = hostlen;
  ret = sendmsg(hostinfo->filefd, &newmsg, flags);
  free(hostun);
  return ret;
}

int HostfsGetsockopt(struct VfsInfo *info, int level, int optname, void *optval,
                     socklen_t *optlen) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsGetsockopt(%p, %i, %i, %p, %p)", info, level, optname, optval,
           optlen);
  if (info == NULL || optval == NULL || optlen == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return getsockopt(hostinfo->filefd, level, optname, optval, optlen);
}

int HostfsSetsockopt(struct VfsInfo *info, int level, int optname,
                     const void *optval, socklen_t optlen) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsSetsockopt(%p, %i, %i, %p, %i)", info, level, optname, optval,
           optlen);
  if (info == NULL || optval == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return setsockopt(hostinfo->filefd, level, optname, optval, optlen);
}

int HostfsGetsockname(struct VfsInfo *info, struct sockaddr *addr,
                      socklen_t *addrlen) {
  struct HostfsInfo *hostinfo;
  struct sockaddr_un *un;
  char *path;
  VFS_LOGF("HostfsGetsockname(%p, %p, %p)", info, addr, addrlen);
  if (info == NULL || addr == NULL || addrlen == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo->socketfamily != AF_UNIX) {
    return getsockname(hostinfo->filefd, addr, addrlen);
  }
  if (hostinfo->socketaddr) {
    memcpy(addr, hostinfo->socketaddr, MIN(*addrlen, hostinfo->socketaddrlen));
    *addrlen = hostinfo->socketaddrlen;
  } else {
    if (info->parent == NULL) {
      return getsockname(hostinfo->filefd, addr, addrlen);
    }
    un = (struct sockaddr_un *)addr;
    if (VfsPathBuildFull(info, NULL, &path) == -1) {
      return -1;
    }
    un->sun_family = AF_UNIX;
    strncpy(un->sun_path, path,
            *addrlen - offsetof(struct sockaddr_un, sun_path));
    *addrlen = strlen(path) + offsetof(struct sockaddr_un, sun_path);
  }
  return 0;
}

int HostfsGetpeername(struct VfsInfo *info, struct sockaddr *addr,
                      socklen_t *addrlen) {
  struct HostfsInfo *hostinfo;
  struct sockaddr_un *hostun;
  socklen_t hostlen = sizeof(*hostun);
  char *s;
  VFS_LOGF("HostfsGetpeername(%p, %p, %p)", info, addr, addrlen);
  if (info == NULL || addr == NULL || addrlen == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (hostinfo->socketfamily != AF_UNIX) {
    return getpeername(hostinfo->filefd, addr, addrlen);
  } else {
    if (hostinfo->socketpeeraddr) {
      memcpy(addr, hostinfo->socketpeeraddr,
             MIN(*addrlen, hostinfo->socketpeeraddrlen));
      *addrlen = hostinfo->socketpeeraddrlen;
      return 0;
    }
    hostun = (struct sockaddr_un *)malloc(hostlen + 1);
    if (hostun == NULL) {
      return enomem();
    }
    memset(hostun, 0, hostlen + 1);
    if (getpeername(hostinfo->filefd, (struct sockaddr *)hostun, &hostlen) ==
        -1) {
      return -1;
    } else {
      // As we don't manage the socket connections, this is the best we can do.
      // For relative names we don't know where it's relative from, and for
      // absolute names we don't know which device it lives on.
      // VFS_SYSTEM_ROOT_MOUNT may have been unmounted by the user.
      if (hostun->sun_path[0] == '/') {
        s = (char *)malloc(sizeof(VFS_SYSTEM_ROOT_MOUNT) + hostlen -
                           offsetof(struct sockaddr_un, sun_path));
        if (s == NULL) {
          free(hostun);
          return enomem();
        }
        strcpy(s, VFS_SYSTEM_ROOT_MOUNT);
        strncat(s, hostun->sun_path,
                hostlen - offsetof(struct sockaddr_un, sun_path));
        addr->sa_family = AF_UNIX;
        strncpy(addr->sa_data, s,
                *addrlen - offsetof(struct sockaddr_un, sun_path));
        *addrlen = strlen(s) + offsetof(struct sockaddr_un, sun_path);
        free(s);
      } else {
        // This also includes abstract names, where sun_path[0] == '\0'.
        addr->sa_family = AF_UNIX;
        strncpy(addr->sa_data, hostun->sun_path,
                *addrlen - offsetof(struct sockaddr_un, sun_path));
        *addrlen =
            strlen(hostun->sun_path) + offsetof(struct sockaddr_un, sun_path);
      }
      free(hostun);
      return 0;
    }
  }
}

int HostfsRename(struct VfsInfo *oldinfo, const char *oldname,
                 struct VfsInfo *newinfo, const char *newname) {
  int oldhostfd, newhostfd;
  char oldhostname[VFS_PATH_MAX], newhostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)oldinfo->device->data;
  VFS_LOGF("HostfsRename(%p, %s, %p, %s)", oldinfo, oldname, newinfo, newname);
  if (hd->upper != NULL && oldinfo->device == newinfo->device) {
    char orel[VFS_PATH_MAX], merged[VFS_PATH_MAX], lpath[VFS_PATH_MAX], wh[VFS_PATH_MAX];
    struct stat mst, lst;
    if (HostfsBuildRelPath(oldinfo, oldname, orel) == -1) return -1;
    if (HostfsResolveOverlay(oldinfo, oldname, false, false, false, &oldhostfd, merged) == -1 ||
        lstat(merged, &mst) == -1) {
      return -1;
    }
    const char *rsub = (strcmp(orel, "/") == 0) ? "" : orel;
    snprintf(lpath, VFS_PATH_MAX, "%.*s%s", (int)hd->sourcelen, hd->source, rsub);
    if (S_ISDIR(mst.st_mode) && !HostfsIsLowerHidden(hd, orel, true) &&
        lstat(lpath, &lst) == 0 && S_ISDIR(lst.st_mode)) {
      return exdev();
    }
    if (HostfsResolveOverlay(oldinfo, oldname, true, true, false, &oldhostfd, oldhostname) == -1)
      return -1;
    if (HostfsResolveOverlay(newinfo, newname, true, false, true, &newhostfd, newhostname) == -1)
      return -1;
    if (renameat(oldhostfd, oldhostname, newhostfd, newhostname) == -1)
      return -1;
    if (lstat(lpath, &lst) == 0 && HostfsOverlayWhiteoutPath(hd->upper, hd->upperlen, orel, wh)) {
      HostfsOverlayMkdirParents(wh, hd->upperlen);
      int wfd = open(wh, O_CREAT | O_WRONLY | O_TRUNC, 0600);
      if (wfd >= 0) close(wfd);
    }
    return 0;
  }
  if (HostfsGetOptimalDirFdName(oldinfo, oldname, &oldhostfd, oldhostname) ==
      -1) {
    return -1;
  }
  if (HostfsGetOptimalDirFdName(newinfo, newname, &newhostfd, newhostname) ==
      -1) {
    unassert(!close(oldhostfd));
    return -1;
  }
  return renameat(oldhostfd, oldhostname, newhostfd, newhostname);
}

int HostfsUtime(struct VfsInfo *info, const char *name,
                const struct timespec times[2], int flags) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)info->device->data;
  VFS_LOGF("HostfsUtime(%p, %s, %p, %d)", info, name, times, flags);
  if (hd->upper != NULL) {
    if (HostfsResolveOverlay(info, name, true, true, false, &hostfd, hostname) == -1)
      return -1;
    return utimensat(hostfd, hostname, times, flags);
  }
  if (HostfsGetOptimalDirFdName(info, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return utimensat(hostfd, hostname, times, flags);
}

int HostfsFutime(struct VfsInfo *info, const struct timespec times[2]) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsFutime(%p, %p)", info, times);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  if (futimens(hostinfo->filefd, times) == -1) {
    return -1;
  }
  return 0;
}

int HostfsSymlink(const char *target, struct VfsInfo *info, const char *name) {
  int hostfd;
  char hostname[VFS_PATH_MAX];
  struct HostfsDevice *hd = (struct HostfsDevice *)info->device->data;
  VFS_LOGF("HostfsSymlink(%s, %p, %s)", target, info, name);
  if (hd->upper != NULL) {
    char existing[VFS_PATH_MAX];
    struct stat est;
    if (HostfsResolveOverlay(info, name, false, false, false, &hostfd, existing) != -1 &&
        lstat(existing, &est) == 0) {
      return eexist();
    }
    if (HostfsResolveOverlay(info, name, true, false, true, &hostfd, hostname) == -1)
      return -1;
    return symlinkat(target, hostfd, hostname);
  }
  if (HostfsGetOptimalDirFdName(info, name, &hostfd, hostname) == -1) {
    return -1;
  }
  return symlinkat(target, hostfd, hostname);
}

void *HostfsMmap(struct VfsInfo *info, void *addr, size_t len, int prot,
                 int flags, off_t offset) {
#ifdef __CYGWIN__
  struct stat st;
#endif
  void *ret;
  int fd;
  VFS_LOGF("HostfsMmap(%p, %p, %zu, %d, %d, %zd)", info, addr, len, prot, flags,
           offset);
  if (info == NULL) {
    efault();
    return MAP_FAILED;
  }
  fd = ((struct HostfsInfo *)info->data)->filefd;
#ifdef __CYGWIN__
  if (fstat(fd, &st) != -1) {
    if (offset >= st.st_size) {
      // Cygwin doesn't like mapping files with offset past the end.
      fd = -1;
      flags |= MAP_ANONYMOUS;
      offset = 0;
    }
  }
#endif
  ret = mmap(addr, len, prot, flags, fd, offset);
  VFS_LOGF("mmap(%p, %zu, %d, %d, %d, %zd) -> %p", addr, len, prot, flags, fd,
           offset, ret);
  return ret;
}

int HostfsMunmap(struct VfsInfo *info, void *addr, size_t len) {
  VFS_LOGF("HostfsMunmap(%p, %p, %zu)", info, addr, len);
  // Do nothing. The host should handle all the cleanup.
  return 0;
}

int HostfsMprotect(struct VfsInfo *info, void *addr, size_t len, int prot) {
  VFS_LOGF("HostfsMprotect(%p, %p, %zu, %d)", info, addr, len, prot);
  // Do nothing, as the host should handle the protection details.
  return 0;
}

int HostfsMsync(struct VfsInfo *info, void *addr, size_t len, int flags) {
  VFS_LOGF("HostfsMsync(%p, %p, %zu, %d)", info, addr, len, flags);
  // Do nothing, as the host should handle the syncing.
  return 0;
}

int HostfsTcgetattr(struct VfsInfo *info, struct termios *termios) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcgetattr(%p, %p)", info, termios);
  if (info == NULL || termios == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcgetattr(hostinfo->filefd, termios);
}

int HostfsTcsetattr(struct VfsInfo *info, int optional_actions,
                    const struct termios *termios) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcsetattr(%p, %d, %p)", info, optional_actions, termios);
  if (info == NULL || termios == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcsetattr(hostinfo->filefd, optional_actions, termios);
}

int HostfsTcflush(struct VfsInfo *info, int queue_selector) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcflush(%p, %d)", info, queue_selector);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcflush(hostinfo->filefd, queue_selector);
}

int HostfsTcdrain(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcdrain(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcdrain(hostinfo->filefd);
}

int HostfsTcsendbreak(struct VfsInfo *info, int duration) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcsendbreak(%p, %d)", info, duration);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcsendbreak(hostinfo->filefd, duration);
}

int HostfsTcflow(struct VfsInfo *info, int action) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcflow(%p, %d)", info, action);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcflow(hostinfo->filefd, action);
}

pid_t HostfsTcgetsid(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcgetsid(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcgetsid(hostinfo->filefd);
}

pid_t HostfsTcgetpgrp(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcgetpgrp(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcgetpgrp(hostinfo->filefd);
}

int HostfsTcsetpgrp(struct VfsInfo *info, pid_t pgrp) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsTcsetpgrp(%p, %d)", info, pgrp);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return tcsetpgrp(hostinfo->filefd, pgrp);
}

#ifdef HAVE_SOCKATMARK
int HostfsSockatmark(struct VfsInfo *info) {
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsSockatmark(%p)", info);
  if (info == NULL) {
    return efault();
  }
  hostinfo = (struct HostfsInfo *)info->data;
  return sockatmark(hostinfo->filefd);
}
#endif

int HostfsPipe(struct VfsInfo *infos[2]) {
  int i;
  int fds[2];
  VFS_LOGF("HostfsPipe(%p)", infos);
  if (infos == NULL) {
    return efault();
  }
  fds[0] = fds[1] = -1;
  infos[0] = infos[1] = NULL;
  if (pipe(fds) == -1) {
    return -1;
  }
  for (i = 0; i < 2; ++i) {
    if (HostfsWrapFd(fds[i], false, &infos[i]) == -1) {
      goto cleananddie;
    }
  }
  return 0;
cleananddie:
  for (i = 0; i < 2; ++i) {
    if (infos[i] != NULL) {
      unassert(!VfsFreeInfo(infos[i]));
    } else if (fds[i] != -1) {
      unassert(!close(fds[i]));
    }
  }
  return -1;
}

// TODO(trungnt): pipe2() should be polyfilled not partially disabled
#ifdef HAVE_PIPE2
int HostfsPipe2(struct VfsInfo *infos[2], int flags) {
  int i;
  int fds[2];
  VFS_LOGF("HostfsPipe2(%p, %d)", infos, flags);
  if (infos == NULL) {
    return efault();
  }
  fds[0] = fds[1] = -1;
  infos[0] = infos[1] = NULL;
  if (pipe2(fds, flags) == -1) {
    return -1;
  }
  for (i = 0; i < 2; ++i) {
    if (HostfsWrapFd(fds[i], false, &infos[i]) == -1) {
      goto cleananddie;
    }
  }
  return 0;
cleananddie:
  for (i = 0; i < 2; ++i) {
    if (infos[i] != NULL) {
      unassert(!VfsFreeInfo(infos[i]));
    } else if (fds[i] != -1) {
      unassert(!close(fds[i]));
    }
  }
  return -1;
}
#endif

int HostfsSocket(int domain, int type, int protocol, struct VfsInfo **output) {
  int fd;
  VFS_LOGF("HostfsSocket(%d, %d, %d, %p)", domain, type, protocol, output);
  if (output == NULL) {
    return efault();
  }
  fd = -1;
  *output = NULL;
  fd = socket(domain, type, protocol);
  if (fd == -1) {
    goto cleananddie;
  }
  if (HostfsWrapFd(fd, false, output) == -1) {
    goto cleananddie;
  }
  ((struct HostfsInfo *)(*output)->data)->socketfamily = domain;
  return 0;
cleananddie:
  if (*output != NULL) {
    unassert(!VfsFreeInfo(*output));
  } else if (fd != -1) {
    unassert(!close(fd));
  }
  return -1;
}

int HostfsSocketpair(int domain, int type, int protocol,
                     struct VfsInfo *infos[2]) {
  int i;
  int fds[2];
  VFS_LOGF("HostfsSocketpair(%d, %d, %d, %p)", domain, type, protocol, infos);
  if (infos == NULL) {
    return efault();
  }
  fds[0] = fds[1] = -1;
  infos[0] = infos[1] = NULL;
  if (socketpair(domain, type, protocol, fds) == -1) {
    return -1;
  }
  for (i = 0; i < 2; ++i) {
    if (HostfsWrapFd(fds[i], false, &infos[i]) == -1) {
      goto cleananddie;
    }
    ((struct HostfsInfo *)infos[i]->data)->socketfamily = domain;
  }
  return 0;
cleananddie:
  for (i = 0; i < 2; ++i) {
    if (infos[i] != NULL) {
      unassert(!VfsFreeInfo(infos[i]));
    } else if (fds[i] != -1) {
      unassert(!close(fds[i]));
    }
  }
  return -1;
}

int HostfsFexecve(struct VfsInfo *info, char *const *argv, char *const *envp) {
#ifndef HAVE_FEXECVE
  char path[VFS_PATH_MAX];
#endif
  VFS_LOGF("HostfsFexecve(%p, %p, %p)", info, argv, envp);
#ifdef HAVE_FEXECVE
  if (info == NULL) {
    return efault();
  }
  struct HostfsInfo *hostinfo;
  hostinfo = (struct HostfsInfo *)info->data;
  return fexecve(hostinfo->filefd, argv, envp);
#else
  if (HostfsGetHostPath(info, path) == -1) {
    return -1;
  }
  return execve(path, argv, envp);
#endif
}

struct VfsDevice g_anondevice = {
    .mounts = NULL,
    .ops = &g_hostfs.ops,
    .data = NULL,
    .dev = -1u,
    .refcount = 1u,
};

int HostfsWrapFd(int fd, bool dodup, struct VfsInfo **output) {
  struct stat st;
  struct HostfsInfo *hostinfo;
  VFS_LOGF("HostfsWrapFd(%d, %p)", fd, output);
  if (output == NULL) {
    return efault();
  }
  hostinfo = NULL;
  *output = NULL;
  if (dodup) {
    fd = dup(fd);
    if (fd == -1) {
      return -1;
    }
  }
  if (fstat(fd, &st) == -1) {
    goto cleananddie;
  }
  if (HostfsCreateInfo(&hostinfo) == -1) {
    goto cleananddie;
  }
  hostinfo->filefd = fd;
  hostinfo->mode = st.st_mode;
  if (VfsCreateInfo(output) == -1) {
    goto cleananddie;
  }
  (*output)->data = hostinfo;
  (*output)->parent = NULL;
  (*output)->dev = -1;
  (*output)->ino =
      HostfsHash(st.st_dev, (const char *)&st.st_ino, sizeof(st.st_ino));
  (*output)->mode = st.st_mode;
  (*output)->refcount = 1;
  unassert(!VfsAcquireDevice(&g_anondevice, &(*output)->device));
  return 0;
cleananddie:
  if (*output != NULL) {
    unassert(!VfsFreeInfo(*output));
  } else if (hostinfo != NULL) {
    unassert(!HostfsFreeInfo(hostinfo));
  } else if (dodup && fd != -1) {
    unassert(!close(fd));
  }
  return -1;
}

struct VfsSystem g_hostfs = {.name = "hostfs",
                             .nodev = true,
                             .ops = {
                                 .Init = HostfsInit,
                                 .Freeinfo = HostfsFreeInfo,
                                 .Freedevice = HostfsFreeDevice,
                                 .Readmountentry = HostfsReadmountentry,
                                 .Finddir = HostfsFinddir,
                                 .Traverse = HostfsTraverse,
                                 .Readlink = HostfsReadlink,
                                 .Mkdir = HostfsMkdir,
                                 .Mkfifo = HostfsMkfifo,
                                 .Open = HostfsOpen,
                                 .Access = HostfsAccess,
                                 .Stat = HostfsStat,
                                 .Fstat = HostfsFstat,
                                 .Chmod = HostfsChmod,
                                 .Fchmod = HostfsFchmod,
                                 .Chown = HostfsChown,
                                 .Fchown = HostfsFchown,
                                 .Ftruncate = HostfsFtruncate,
                                 .Close = HostfsClose,
                                 .Link = HostfsLink,
                                 .Unlink = HostfsUnlink,
                                 .Read = HostfsRead,
                                 .Write = HostfsWrite,
                                 .Pread = HostfsPread,
                                 .Pwrite = HostfsPwrite,
                                 .Readv = HostfsReadv,
                                 .Writev = HostfsWritev,
                                 .Preadv = HostfsPreadv,
                                 .Pwritev = HostfsPwritev,
                                 .Seek = HostfsSeek,
                                 .Fsync = HostfsFsync,
                                 .Fdatasync = HostfsFdatasync,
                                 .Flock = HostfsFlock,
                                 .Fcntl = HostfsFcntl,
                                 .Ioctl = HostfsIoctl,
                                 .Dup = HostfsDup,
#ifdef HAVE_DUP3
                                 .Dup3 = HostfsDup3,
#endif
                                 .Poll = HostfsPoll,
                                 .Opendir = HostfsOpendir,
#ifdef HAVE_SEEKDIR
                                 .Seekdir = HostfsSeekdir,
                                 .Telldir = HostfsTelldir,
#endif
                                 .Readdir = HostfsReaddir,
                                 .Rewinddir = HostfsRewinddir,
                                 .Closedir = HostfsClosedir,
                                 .Bind = HostfsBind,
                                 .Connect = HostfsConnect,
                                 .Connectunix = HostfsConnectUnix,
                                 .Accept = HostfsAccept,
                                 .Listen = HostfsListen,
                                 .Shutdown = HostfsShutdown,
                                 .Recvmsg = HostfsRecvmsg,
                                 .Sendmsg = HostfsSendmsg,
                                 .Recvmsgunix = HostfsRecvmsgUnix,
                                 .Sendmsgunix = HostfsSendmsgUnix,
                                 .Getsockopt = HostfsGetsockopt,
                                 .Setsockopt = HostfsSetsockopt,
                                 .Getsockname = HostfsGetsockname,
                                 .Getpeername = HostfsGetpeername,
                                 .Rename = HostfsRename,
                                 .Utime = HostfsUtime,
                                 .Futime = HostfsFutime,
                                 .Symlink = HostfsSymlink,
                                 .Mmap = HostfsMmap,
                                 .Munmap = HostfsMunmap,
                                 .Mprotect = HostfsMprotect,
                                 .Msync = HostfsMsync,
                                 .Pipe = HostfsPipe,
#ifdef HAVE_PIPE2
                                 .Pipe2 = HostfsPipe2,
#endif
                                 .Socket = HostfsSocket,
                                 .Socketpair = HostfsSocketpair,
                                 .Tcgetattr = HostfsTcgetattr,
                                 .Tcsetattr = HostfsTcsetattr,
                                 .Tcflush = HostfsTcflush,
                                 .Tcdrain = HostfsTcdrain,
                                 .Tcsendbreak = HostfsTcsendbreak,
                                 .Tcflow = HostfsTcflow,
                                 .Tcgetsid = HostfsTcgetsid,
                                 .Tcgetpgrp = HostfsTcgetpgrp,
                                 .Tcsetpgrp = HostfsTcsetpgrp,
#ifdef HAVE_SOCKATMARK
                                 .Sockatmark = HostfsSockatmark,
#endif
                                 .Fexecve = HostfsFexecve,
                             }};

#endif /* DISABLE_VFS */
