# Explicit UML i386 Kconfig
Actual first i386_defconfig on host-default SUBARCH=x86 resolved X86_64 and
64BIT, and was rejected. The pinned arch/x86/um/Kconfig original default is
SUBARCH != i386. This separate actual lane explicitly sets SUBARCH=i386 with
ARCH=um, preserving that original semantic distinction. Both independent fresh
outputs use named i386_defconfig, syncconfig, and original 21/21 testconfig.
Actual GCC -m32 and ld -m elf_i386 produce true ELF32 little-endian x86
objects. Both original raw config/auto.conf/dependencies agree. The initial
wrong-profile config and normalized guard are retained as real failed evidence;
wrong SUBARCH guard and changed auto.conf additionally reject. Run python3
replay.py for offline archive verification. No UML kernel build, boot, runtime,
actual syscall invocation, or added physical source architecture claimed.
