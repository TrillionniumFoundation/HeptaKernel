/* Ordinary freestanding user-mode termination only, not a kernel interface test. */
extern int ordinary_consume(void);
__attribute__((noreturn)) void _start(void) {
    register unsigned long status __asm__("o0")=(unsigned long)ordinary_consume();
    register unsigned long nr __asm__("g1")=1;
    __asm__ volatile("ta 0x6d" : : "r"(status), "r"(nr) : "memory");
    __builtin_unreachable();
}
