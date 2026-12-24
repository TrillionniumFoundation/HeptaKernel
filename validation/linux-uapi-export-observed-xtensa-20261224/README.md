# Actual original Xtensa UAPI headers_install observation; FSF core HOLD

The actual original pinned Linux ARCH=xtensa headers_install was executed
with the genuine already identified target tool identity (kernel.org
GCC14.2/binutils2.42) and native HOSTCC. It exported 989 UAPI headers,
974 physically tracked original inputs and 15 original generated inputs.
The independent cold export has exact traced source paths, installed header
bytes and generated input bytes. The original pinned Xtensa syscall table
read row 12 is physically bound as source, not runtime execution evidence.

No wrong-core target consumer was compiled or executed. The original
Kconfig FSF/GNU-tool core mismatch remains HOLD; the observation command
returns exit 2 with OBSERVED_ORIGINAL_XTENSA_UAPI_HEADERS_TARGET_CORE_HOLD.
The original 21 target-qualified UAPI requests strictly reject this scope.
No runtime syscall, ABI behavior, kernel boot or HIA claim.

Replay: python3 validation/linux-uapi-export-observed-xtensa-20261224/replay.py.
