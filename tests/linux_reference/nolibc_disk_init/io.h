/* SPDX-License-Identifier: GPL-2.0 */
/* A common writable argument page for both host and guest. The guest
 * maps it at startup. On Linux, request the same address without replacing
 * an existing mapping. Both programs then use this page for their stack. */
#define IO_START \
    "mov $9,%eax\nmov $0x600000,%edi\nmov $4096,%esi\nmov $3,%edx\n" \
    "mov $0x100022,%r10d\nmov $-1,%r8\nxor %r9d,%r9d\nsyscall\n" \
    "mov $0x600ff0,%esp\n"
#define INT_MAX 2147483647
#define STDIN_FILENO 0
#define ENOTDIR 20
#define POLLOUT 4
struct pollfd { int fd; short events, revents; };
struct timeval { long tv_sec, tv_usec; };
typedef unsigned long fd_set;
#define FD_ZERO(set) (*(set) = 0)
#define FD_SET(n,set) (*(set) |= 1ul << (n))
#define kill(pid,sig) syscall(62,pid,sig)
#define poll(p,n,t) syscall(7,p,n,t)
#define select(n,r,w,x,t) syscall(23,n,r,w,x,t)
#define stat(p,buf) syscall(4,p,buf)
#define readv(fd,iov,n) syscall(19,fd,iov,n)
#define writev(fd,iov,n) syscall(20,fd,iov,n)
