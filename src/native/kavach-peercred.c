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
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static unsigned long long start_usec_of(pid_t pid) {
  struct proc_bsdinfo info;
  int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info));
  if (n != sizeof(info)) return 0;
  return (unsigned long long)info.pbi_start_tvsec * 1000000ULL + info.pbi_start_tvusec;
}

static int print_identity(uid_t uid, pid_t pid) {
  unsigned long long start = start_usec_of(pid);
  if (start == 0) return 2;
  struct proc_bsdinfo info;
  int ppid = -1;
  if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) == sizeof(info)) {
    ppid = (int)info.pbi_ppid;
  }
  printf("uid=%u pid=%d start=%llu ppid=%d\n", (unsigned)uid, (int)pid, start, ppid);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "--pid") == 0) {
    pid_t pid = (pid_t)strtol(argv[2], NULL, 10);
    if (pid <= 0) return 4;
    if (kill(pid, 0) != 0 && errno == ESRCH) return 2;
    return print_identity(getuid(), pid);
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
