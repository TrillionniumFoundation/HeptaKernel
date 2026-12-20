# Runtime103 loader-retirement image

The explicitly selected `disk-init-loader-retire-start-runtime` target extends
the complete runtime102 object graph with the existing import-free HIA
loader-retirement owner. The previous 102 objects remain present and are
verified through their original compiler, object, graph and metadata gates.
Two reproducible empty-PATH compiler invocations produce the added object with
the already released kernel compiler. The original 17 retirement functions are
checked as an identical native region inside the wrapper.

The resulting image has 103 native objects and 29 assembly call sites. The
original retirement call and its two boot-observation calls become one HIA
owner call. The original request, six-page table slab, 64-byte receipt and
16-byte observation retain their actual writable addresses. Source and ELF
checks bind the four argument registers, full-width status guard, successful
ELF-fill boundary and subsequent anonymous-memory and stack setup. The existing
runtime102 source, transport checkers, compiler locks and default targets remain
unchanged.

## Complete image obligations

The builder creates a same-build runtime102 comparison image through its
unchanged builder. It then links all 103 objects into both the ELF64 image and
the ELF32 loader view. Every object text range, ordinary ABI contribution,
bootcall contribution and timercall contribution is rebound against those
actual images. The new object contributes no ABI metadata or relocations.

All four original image-bound analyzers run again: boot, fault, syscall-exit and
callback-finish. They bind the original four stack reservations: 65,536-byte
boot, 16,384-byte fault, 262,144-byte syscall and 262,144-byte IRQ storage. The
original factor-three margin and 4,096-byte reserve remain in force. The new
retirement call's actual boot caller debt is included; a standalone component
bound is not accepted in place of the complete graph proof.

The guest adapter retains the fourteen original PC/Q35 cases and eighteen
snapshots and adds explicit checks for the HIA retirement observation. Source,
build and saved verification do not count as guest execution. A successful
normal guest campaign also does not replace the complete runtime regression
matrix or Linux-wide compatibility acceptance.

## Commands

```sh
make check-disk-init-loader-retire-start-runtime-source PYTHON=python3
make disk-init-loader-retire-start-runtime PYTHON=python3 \
  HEPTA_COMPILER=/qualified/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/qualified/subviews \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/qualified/disjoint \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/qualified/capture \
  HEPTA_USER_FRAME_COMPILER_DIR=/qualified/frame \
  HEPTA_IRQ_USER_COMPILER_DIR=/qualified/irq \
  HEPTA_VM_VIEWS_COMPILER_DIR=/qualified/vm-views \
  HEPTA_USER_VIEWS_COMPILER_DIR=/qualified/user-views \
  HEPTA_ANONCALL_COMPILER_DIR=/qualified/anoncall \
  HEPTA_BOOTCALL_COMPILER_DIR=/qualified/bootcall \
  HEPTA_COMPACT_COMPILER_DIR=/qualified/compact \
  HEPTA_TIMERCALL_COMPILER_DIR=/qualified/timercall
make test-disk-init-loader-retire-start-normal PYTHON=python3 \
  QEMU=/qualified/run-qemu QEMU_BINARY=/qualified/qemu-system-x86_64
```

An existing **103-object** native report can be supplied through
`DISK_INIT_LOADER_RETIRE_START_NATIVE_REPORT`. It is fully reread and must match
the current source inputs. This mode explicitly claims no new native object
compilation. It cannot substitute an old 102-object report or relabel its source
commit. A fresh output directory is required for each attempt.

Whole-Linux acceptance, live task scheduling and physical workspace activation
remain separate open requirements. `runtime_qualified` stays false in build and
structural verification reports.
