// Race-resistant file reader for the KAVACH ReadBroker.
//
// Walks `root` -> `relpath` one component at a time using openat(2) with
// O_NOFOLLOW on every component, so a directory or file swapped for a symlink
// at any point is refused instead of followed. Content is written to stdout
// from the fd that was actually opened, so the bytes returned are the bytes
// that passed the walk.
//
// Usage: kavach-openat <root> <relative-path> <max-bytes>
// Exit:  0 ok, 2 outside/refused, 3 not a regular file, 4 too large, 5 open failed
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define EXIT_REFUSED 2
#define EXIT_NOTFILE 3
#define EXIT_TOOLARGE 4
#define EXIT_OPENFAIL 5

int main(int argc, char **argv) {
  if (argc != 4) return EXIT_REFUSED;

  const char *root = argv[1];
  const char *rel = argv[2];
  long max = strtol(argv[3], NULL, 10);
  if (max <= 0) return EXIT_REFUSED;

  // The root itself must be a real directory, not a symlink.
  int dirfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  if (dirfd < 0) return EXIT_OPENFAIL;

  // Split the relative path and walk it, one openat per component.
  char buf[PATH_MAX];
  if (strlen(rel) >= sizeof(buf)) { close(dirfd); return EXIT_REFUSED; }
  strcpy(buf, rel);

  char *saveptr = NULL;
  char *part = strtok_r(buf, "/", &saveptr);
  if (part == NULL) { close(dirfd); return EXIT_REFUSED; }

  int fd = -1;
  while (part != NULL) {
    if (strcmp(part, ".") == 0 || strcmp(part, "..") == 0) {
      // realpath() upstream already resolved these; seeing one means the path
      // was not canonical and we refuse rather than guess.
      close(dirfd);
      if (fd >= 0) close(fd);
      return EXIT_REFUSED;
    }
    char *next = strtok_r(NULL, "/", &saveptr);
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    if (next != NULL) flags |= O_DIRECTORY;

    int child = openat(dirfd, part, flags);
    close(dirfd);
    if (child < 0) return EXIT_OPENFAIL;
    dirfd = child;
    part = next;
  }

  fd = dirfd;

  struct stat st;
  if (fstat(fd, &st) != 0) { close(fd); return EXIT_OPENFAIL; }
  if (!S_ISREG(st.st_mode)) { close(fd); return EXIT_NOTFILE; }

  char *out = malloc((size_t)max + 1);
  if (!out) { close(fd); return EXIT_OPENFAIL; }

  size_t total = 0;
  while (total < (size_t)max + 1) {
    ssize_t n = read(fd, out + total, (size_t)max + 1 - total);
    if (n < 0) { if (errno == EINTR) continue; free(out); close(fd); return EXIT_OPENFAIL; }
    if (n == 0) break;
    total += (size_t)n;
  }
  close(fd);

  if (total > (size_t)max) { free(out); return EXIT_TOOLARGE; }

  size_t off = 0;
  while (off < total) {
    ssize_t n = write(STDOUT_FILENO, out + off, total - off);
    if (n < 0) { if (errno == EINTR) continue; free(out); return EXIT_OPENFAIL; }
    off += (size_t)n;
  }
  free(out);
  return 0;
}
