# Original mlock-future compilation with effect 8

The dedicated fixed-component checker compiles the frozen mlock-future HIA source through the original released scalar compiler. It preserves the existing effect-0 common checker and the data, mmap-hint, and brk-preflight wrappers unchanged.

Two independent empty-PATH compilations produced the same 2,144-byte object, SHA256 5ecad57efa7d635fec1e5b4830420c86a9babcc4302a820619ae012da45fc07e. Complete observed metadata is HIALNK01, one export, five u64 parameters, u64 return, effect mask 8, and zero imports or external relocations. Static linking retained all 1,035 text bytes and the full 352-byte ABI record unchanged.

The source checker binds both checked shifts to the literal count 12 and retains the declared trap effect. That source reasoning does not claim observed native trap behavior. It also preserves truncation before unsigned page addition, equality admission, and the absence of an infinity shortcut. Canonical Boolean facts remain a transport requirement, not capability authentication.

The complete 13 source inputs, 26 compiler inputs, three tool snapshots, 50 artifacts, and original compiler/linker streams were reread. The helper and bootstrap modules are loaded from their verified original Python bytes. Native compilations numbered two and static linker invocations one; subject entries, native libraries, privileged paths, and guests were not executed.

An independent reviewer checked the five source files, both new gate files, seventeen fixed semantic and repository bases, AST/YAML/shell syntax, complete ABI matching, and receipt cleanup. Root also reviewed and statically checked the exact candidate before this local compilation.

The new CI workflow requires its own remote run. Live permissions, process resource ownership, synchronized accounting, real memory locking, syscall integration, and complete Linux acceptance remain open.
