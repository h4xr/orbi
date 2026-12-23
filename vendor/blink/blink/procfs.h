#ifndef BLINK_PROCFS_H_
#define BLINK_PROCFS_H_

#include "vfs.h"

extern struct VfsSystem g_procfs;

int ProcfsRegisterExe(i32 pid, const char *path);
void ProcfsSetCmdlineEnviron(char **args, char **vars);
void ProcfsRefreshSelfInProcTable(void);

#endif  // BLINK_PROCFS_H_
