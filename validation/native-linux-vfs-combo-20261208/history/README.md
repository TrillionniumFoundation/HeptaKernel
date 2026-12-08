# Rejected initial payload

The first isolated construction produced 3903 bytes and correctly failed the
unchanged 3840-byte ELF admission bound before guest execution. These files
retain that failed report and exact ELF/assembly. The final r2 encoding
uses balanced PUSH/POP/BTS for short syscall numbers and is 3839 bytes, with
all argument, RSP, flags, canary and actual Linux/guest checks retained.
The current qualification counts include only the final r2 six guest runs.
