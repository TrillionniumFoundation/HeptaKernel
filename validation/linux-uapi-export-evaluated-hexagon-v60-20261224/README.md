# Actual original Linux Hexagon UAPI export, explicit v60 target

Actual original pinned Linux ARCH=hexagon LLVM=1 headers_install (991
installed headers; 964 physical and 27 Kbuild-generated input paths)
and independent cold raw export pass. The genuine explicit target
consumer uses only the exported headers, clang --target=hexagon-linux-musl
-mv60, emits ELF164/32-bit LE, and verifies actual original read syscall
constant 63 plus statx/utsname/u64 layout assertions.
The actual compiler macro __HEXAGON_ARCH__=60 matches all previously
preserved explicit Kconfig v60 profile macro observations. Consumer object
and header tree cold bytes agree. The same actual LLVM compiler and cold
headers with original v2 -mv2 rejects the option, returns exit 1 and
creates no target object. Raw macro outputs and actual refusal are saved.

Status: PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT_HEXAGON_EXPLICIT_V60,
separate from the twenty-one original target-qualified UAPI requests.
Actual original v2 Kconfig target HOLD remains unchanged; no runtime
syscall, ABI execution or kernel/HIA implementation claim.

Replay: python3 validation/linux-uapi-export-evaluated-hexagon-v60-20261224/replay.py.
