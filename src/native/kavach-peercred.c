// Kernel-verified identity for a Core connection.
//
// The Core needs to know who is on the other end without asking it. Darwin
// exposes that only through getsockopt on the connected socket, which Node does
// not, so the resolved fd is handed to this helper.
//
// Usage:
//   kavach-peercred <fd>        -> "uid=<u> pid=<p> start=<usec> ppid=<pp>"
//   kavach-peercred --pid <pid> -> "uid=<u> pid=<p> start=<usec> ppid=<pp>"
//
// start is the process start time in microseconds since the epoch. pid alone is
// reusable; pid + start is not, which is what makes it safe to key a session on.
//
// Exit: 0 ok, 2 no such process, 3 unsupported socket, 4 bad arguments.
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <signal.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static int identity_of(pid_t pid, struct proc_bsdinfo *info) {
  int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info, sizeof(*info));
  if (n == sizeof(*info)) return 0;
  // proc_pidinfo is restricted for other-uid processes on macOS 27 (a Core
  // probing its root spawner always lands here). The process table via sysctl
  // is the same kernel identity — it is what `ps` reads — and it answers
  // across uids. Role identities have real == effective uid by the drop
  // contract, so the real uid here matches the socket's effective uid.
  struct kinfo_proc kp;
  size_t len = sizeof(kp);
  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
  if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp) || kp.kp_proc.p_pid != pid) return -1;
  memset(info, 0, sizeof(*info));
  info->pbi_uid = kp.kp_eproc.e_pcred.p_ruid;
  info->pbi_pid = kp.kp_proc.p_pid;
  info->pbi_ppid = kp.kp_eproc.e_ppid;
  info->pbi_start_tvsec = kp.kp_proc.p_starttime.tv_sec;
  info->pbi_start_tvusec = kp.kp_proc.p_starttime.tv_usec;
  return 0;
}

static int print_identity(uid_t uid, pid_t pid) {
  struct proc_bsdinfo info;
  if (identity_of(pid, &info) != 0) return 2;
  unsigned long long start = (unsigned long long)info.pbi_start_tvsec * 1000000ULL + info.pbi_start_tvusec;
  if (start == 0) return 2;
  printf("uid=%u pid=%d start=%llu ppid=%d\n", (unsigned)uid, (int)pid, start, (int)info.pbi_ppid);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "--pid") == 0) {
    pid_t pid = (pid_t)strtol(argv[2], NULL, 10);
    if (pid <= 0) return 4;
    // Report the uid of the process being asked about, not this process's uid.
    // The socket path already gets the peer uid from the kernel; --pid is used
    // for the launcher's own children and must not assume it is the same user.
    struct proc_bsdinfo info;
    if (identity_of(pid, &info) != 0) return 2;
    return print_identity(info.pbi_uid, pid);
  }

  if (argc != 2) {
    fprintf(stderr, "usage: kavach-peercred <fd> | --pid <pid>\n");
    return 4;
  }

  int fd = (int)strtol(argv[1], NULL, 10);
  if (fd < 0) return 4;

  struct xucred cred;
  socklen_t len = sizeof(cred);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) != 0) {
    fprintf(stderr, "peercred: LOCAL_PEERCRED: %s\n", strerror(errno));
    return 3;
  }

  pid_t pid = 0;
  len = sizeof(pid);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) != 0 || pid <= 0) {
    fprintf(stderr, "peercred: LOCAL_PEERPID: %s\n", strerror(errno));
    return 3;
  }

  return print_identity(cred.cr_uid, pid);
}
