// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <asm-generic/ioctls.h>

_Static_assert(CHAR_BIT == 8 && sizeof(int) == 4 && sizeof(long) == 8,
               "requires the x86-64 LP64 userspace ABI");
_Static_assert(TIOCGPTN == 0x80045430U, "TIOCGPTN number");
_Static_assert(TIOCSPTLCK == 0x40045431U, "TIOCSPTLCK number");
_Static_assert(TIOCGPTLCK == 0x80045439U, "TIOCGPTLCK number");
_Static_assert(TIOCGPTPEER == 0x00005441U, "TIOCGPTPEER number");

struct guarded_word {
    uint32_t before;
    int arg;
    uint32_t after;
};

_Static_assert(offsetof(struct guarded_word, arg) == 4 &&
               offsetof(struct guarded_word, after) == 8,
               "argument must have adjacent canaries");

static void check(int ok, const char *condition, int line)
{
    if (!ok) {
        fprintf(stderr, "line %d: %s (errno=%d)\n", line, condition, errno);
        exit(EXIT_FAILURE);
    }
}

#define CHECK(condition) check((condition), #condition, __LINE__)

static long pty_ioctl(int fd, unsigned long request, unsigned long arg)
{
    errno = 0;
    return syscall(SYS_ioctl, fd, request, arg);
}

static void use_word(int fd, unsigned long request, int in, int expected, int *read)
{
    struct guarded_word w = {0x581f9228U, in, 0xe223d0baU};

    CHECK(pty_ioctl(fd, request, (unsigned long)(uintptr_t)&w.arg) == 0);
    CHECK(w.before == 0x581f9228U && w.after == 0xe223d0baU);
    if (read != NULL)
        *read = w.arg;
    else
        CHECK(w.arg == expected);
}

static void expect_peer_locked(int fd)
{
    CHECK(pty_ioctl(fd, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC) == -1 &&
          errno == EIO);
}

static void fixture(void)
{
    int a = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int b = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int number_a, number_b;
    struct stat peer_stat, a_stat, b_stat;
    struct guarded_word refused = {0xaf973aadU, -1, 0xa7ede44dU};
    unsigned long wrong_direction = _IOW('T', 0x39, int);

    CHECK(a >= 0 && b >= 0 && a != b);
    CHECK(fstat(a, &a_stat) == 0 && fstat(b, &b_stat) == 0);
    use_word(a, TIOCGPTN, -1, 0, &number_a);
    use_word(b, TIOCGPTN, -1, 0, &number_b);
    CHECK(number_a >= 0 && number_b >= 0 && number_a != number_b);
    use_word(a, TIOCGPTLCK, -1, 1, NULL);
    use_word(b, TIOCGPTLCK, -1, 1, NULL);
    expect_peer_locked(a);
    expect_peer_locked(b);

    CHECK(pty_ioctl(a, wrong_direction, (unsigned long)(uintptr_t)&refused.arg) == -1 &&
          errno == ENOTTY);
    CHECK(refused.before == 0xaf973aadU && refused.arg == -1 &&
          refused.after == 0xa7ede44dU);

    use_word(a, TIOCSPTLCK, 0, 0, NULL);
    use_word(a, TIOCGPTLCK, -1, 0, NULL);
    use_word(b, TIOCGPTLCK, -1, 1, NULL);
    expect_peer_locked(b);
    int peer = (int)pty_ioctl(a, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);

    CHECK(peer >= 0 && peer != a && peer != b);
    CHECK(fstat(peer, &peer_stat) == 0 && S_ISCHR(peer_stat.st_mode));
    CHECK(peer_stat.st_rdev != a_stat.st_rdev && peer_stat.st_rdev != b_stat.st_rdev);
    CHECK(minor(peer_stat.st_rdev) == (unsigned int)number_a);
    CHECK(fcntl(peer, F_GETFD) == FD_CLOEXEC);
    int peer_status = fcntl(peer, F_GETFL);
    CHECK(peer_status >= 0 && (peer_status & O_ACCMODE) == O_RDWR);

    use_word(a, TIOCSPTLCK, 1, 1, NULL);
    use_word(a, TIOCGPTLCK, -1, 1, NULL);
    expect_peer_locked(a);
    CHECK(fstat(peer, &peer_stat) == 0);
    CHECK(close(peer) == 0 && close(b) == 0 && close(a) == 0);
}

int main(void)
{
    for (unsigned int i = 0; i < 64; ++i)
        fixture();
    puts("PASS: 64 isolated PTY pairs; four requests plus wrong-direction refusal");
    return 0;
}
