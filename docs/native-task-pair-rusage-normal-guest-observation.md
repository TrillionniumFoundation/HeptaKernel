# Resource-accounting normal guest observation

The observer uses the original read-only QMP transport and exact register
persistence. It reads live registers, observes the normal halted endpoint,
stops the emulator and captures the complete kernel, user program and both
owned memory regions. It never writes registers or guest memory.

The independent resource model predicts every authority and private staging
byte. The original bounded user interpreter predicts every instruction,
register and defined flag. The original complete page-table, GDT, TSS, IDT,
CR3 and one-real-PIT checks are retained. Undefined AF after logical
instructions is the only observational flag input; RF is predicted from the
pinned emulator semantics.

The full plan is sixteen source cases on two boards. Expected totals are
240 authority entries, 32 initialization calls, 32 actual PIT entries,
176 syscall entries, 112 completed syscall returns and 208 populated trace
rows. Complete fixed-capacity trace comparisons cover 13,230,080 bytes;
final authorities cover 276,224 bytes. Both owned regions cover 786,432 bytes.
Actual rusage copyout totals 2,304 bytes in the sixteen non-NULL guests.
Every trace includes before and after values of all 8,632 authority bytes,
including private scratch. Repeated wait must leave the parent's accumulated
resources unchanged.

The complete observed matrix is followed by independent replay of all saved
raw observations with zero new native or guest execution. Filtering one case
or board produces a development smoke result and cannot qualify the matrix.
Supplied resource values are bound to real normal child exit; they do not
qualify CPU sampling or default syscall adoption.
