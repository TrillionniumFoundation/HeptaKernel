# Pending current-MM: original compiler readback

The frozen 13,482-byte HIA source (SHA-256 1b1e933a824b1f802a97793682517c37f6c574467d697df230544254cc04f935) was passed twice to the original selected disjoint compiler. Both actual processes returned 0, with empty stderr and identical 13,168-byte ELF output (SHA-256 96de6c29f942206a77e25c9faa961c7e3fd21fab44a729c77ee1bafa79a695bc).

This checkpoint retains both complete stdin/stdout/stderr sets, commands, environment, timeouts, exit values, the copied-compiler identity, the orchestration sources, and the top-level process streams. The original selected compiler is 853,923 bytes, SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07, restored from recovery daa8571e5ba70ca364e7f53d357fcb9f7952687c. Its bytes were copied and fully compared before use; they remain in that original capsule rather than being duplicated in this checkpoint.

No produced object was executed. No native subject, guest, hardware publication or physical-memory action occurred. Independent ABI/link/whole-graph stack and pending source/data results are not established by this compiler checkpoint. The source ABI qualification flags remain false. The original first-exec lease and live-context responsibilities are unchanged.
