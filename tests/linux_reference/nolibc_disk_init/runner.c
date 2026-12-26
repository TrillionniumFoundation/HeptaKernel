/* SPDX-License-Identifier: GPL-2.0 */
/* Adapt the selected upstream expressions to a freestanding static executable.
 * Two status bits per ID provide four observations per exit(2) status. */
#define NULL ((void *)0)
#define ESRCH 3
#define EBADF 9
#define EFAULT 14
#define ENOSYS 38
#define PR_SET_NAME 15
#define SEEK_SET 0
#define __NR_getpid 39
#define __NR_statx 332
#define has_gettid 1
#define is_nolibc 1

__asm__(".text\n.globl _start\n_start:\n"
        "andq $-16,%rsp\ncall run_selected\nmov %eax,%edi\n"
        "mov $60,%eax\nsyscall\nud2\n");

static inline long direct(long n, long a, long b, long c, long d, long e)
{
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "+a"(n)
                     : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory", "cc");
    return n;
}

static inline long checked(long value, int *err)
{
    if ((unsigned long)value >= (unsigned long)-4095) {
        *err = -value;
        return -1;
    }
    return value;
}

#define direct5(n,a,b,c,d,e,...) direct(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e))
#define _syscall(...) direct5(__VA_ARGS__,0,0,0,0,0)
#define syscall(...) checked(_syscall(__VA_ARGS__), &err)
#define getpid() syscall(39)
#define getppid() syscall(110)
#define gettid() syscall(186)
#define getpgid(pid) syscall(121,pid)
#define close(fd) syscall(3,fd)
#define dup(fd) syscall(32,fd)
#define dup2(fd,other) syscall(33,fd,other)
#define dup3(fd,other,flags) syscall(292,fd,other,flags)
#define fchdir(fd) syscall(81,fd)
#define lseek(fd,offset,mode) syscall(8,fd,offset,mode)
#define prctl(...) syscall(157,__VA_ARGS__)
#define read(fd,buf,size) syscall(0,fd,buf,size)
#define write(fd,buf,size) syscall(1,fd,buf,size)
#define uname(ptr) syscall(63,ptr)
#define sched_yield() syscall(24)

#define CASE_TEST(name) case id_##name:
#define RESULT(cond, expr, check) do { \
    if (!(cond)) { status = 2; break; } \
    long value = (expr); \
    status = (check) ? 0 : ((err == ENOSYS || value == -ENOSYS) ? 3 : 1); \
} while (0)
#define EXPECT_SYSNE(c,x,v) RESULT(c,x,value != (v))
#define EXPECT_SYSEQ(c,x,v) RESULT(c,x,value == (v))
#define EXPECT_SYSZR(c,x) RESULT(c,x,value == 0)
#define EXPECT_SYSER(c,x,v,e) RESULT(c,x,value == (v) && err == (e))

/* The generated enum follows the exact upstream file order. */
#include "ids.h"
int run_selected(void)
{
    unsigned int result = 0;
    for (int i = START; i < START + 4; ++i) {
        int err = 0, status = 2, tmp = 0;
        switch (i) {
#include "cases.inc"
        }
        result |= (unsigned int)status << (2 * (i - START));
    }
    return result;
}
