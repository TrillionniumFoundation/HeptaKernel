# Joint exec path: 22-object static checkpoint

This checkpoint adds a distinct static builder and stack reader for the complete joint eight-page exec reservation graph. It replaces the earlier six-page caller, frame owner and binder with their joint variants, and adds the private shadow-table constructor. It does not change the earlier 21-object tools or their results.

The complete new graph was actually compiled and linked on AI395. The subsequent independent stack reader completed for both diagnostic capacities. The full underlying build and proof files remain on that host; this commit preserves the complete tool-returned observations and the exact small padding review. The remote execution service then timed out across agents, before the new rejection-control launch returned a job identity. **The full evidence capsule and rejection controls are pending.** This checkpoint must not be represented as a completed replayable evidence release.

## Fixed source and actual observations

| Item | Actual result |
| --- | --- |
| Project source inventory | 418 declared inputs; source preflight and actual build readback succeeded |
| Original selected compiler executions | 44, two per object |
| Object count | 22 |
| External rel32 bindings | 29 |
| Closed public exports | 30 |
| Linked ELF | 720,704 bytes |
| ELF SHA-256 | `f9163fc4f0355079bd56bff32f2578eb32e92dad3a97a6379c014ca72d90873b` |
| Complete text | 691,987 bytes, SHA-256 `6a9aef4be07631e66730f9a33f4ae2cd977306d96751f2332548247aee85bd6b` |
| Complete decoded instructions | 107,640, including 24 object-gap NOPs |
| Export-reachable native functions / instructions | 393 / 107,616 |
| Independent largest invocation | 34,384 bytes |
| Existing margin calculation | `3 * 34384 + 4096 = 107248` bytes |
| 65,536-byte diagnostic | `MARGIN_INSUFFICIENT`, exit 1; deficit 41,712 bytes |
| 262,144-byte diagnostic | `STATIC_STACK_PASS`, exit 0; margin 154,896 bytes |
| Generated-code execution / runtime adoption | 0 / false |

The numerical result was calculated from the complete new ELF. It was not imported from the prior 21-object graph, even though the observed aggregate happens to be equal. Each public export is analyzed independently with the original Analyzer. Separate invocation bounds are not added together. The complete per-export table and longest paths will be published from the original proof reports when remote read access recovers.

The 65,536-byte value is a standalone diagnostic. The existing syscall and IRQ capacities are 262,144 bytes, and the fault capacity is separately 16,384 bytes. This work changes no configured capacity and does not qualify a live caller, interrupt or exception path.

## Preserved first failure and exact correction

The first reader returned `FAIL`, before calculating a bound:

```
Non-padding instruction outside objects at 0xa6999:
0f1f8000000000 nop DWORD PTR [rax+0x0]
```

The complete original decoder output was reread without another decoder invocation. Its 107,640 instructions concatenated to exactly the 691,987 text bytes, with the SHA-256 above. All instruction boundaries were checked against the 22 object spans.

The seven bytes occupy the whole gap `[0xa6999, 0xa69a0)`: the joint binder ends at its lower boundary and the shadow provider begins at its upper boundary. The source correction adds only literal `0f1f8000000000` to the exact NOP byte set. The check that every padding byte lies outside every native object is unchanged. No disassembly spelling is accepted as a substitute for byte equality.

The original 59,003-byte reader is retained as `checkpoint/initial-checker.py`. The corrected reader is 59,020 bytes, SHA-256 `f2b33ee3e46c72b3e960b040b59c28573effb6f7a585e7deff8fd8d94098e3cd`. The original `FAIL` remains separate from the later genuine capacity result.

A data-only 17-case control suite has been written. Its two padding mutations target this exact seven-byte gap: a real XOR instruction, and an instruction crossing into the following object. Other cases cover source identity, compiler stdin/stdout, original process records and exits, complete text, and mandatory ordinary/user ABI metadata. The remote launch timed out without returning a job identity. No control is reported as passed, and the uncertain launch has not been repeated.

## Replay interfaces

```sh
python3 -I -S -B tools/build_disk_init_exec_joint_path_reserve_static_v1.py \
  --toolchain-root /absolute/original-selected-toolchains \
  --output /absolute/fresh-build

python3 -I -S -B tools/check_disk_init_exec_joint_path_reserve_stack_v1.py \
  --evidence-root /absolute/fresh-build \
  --output /absolute/fresh-stack-65536 \
  --candidate-bytes 65536

python3 -I -S -B tools/check_disk_init_exec_joint_path_reserve_stack_v1.py \
  --evidence-root /absolute/fresh-build \
  --output /absolute/fresh-stack-262144 \
  --candidate-bytes 262144
```

The builder schema is `heptakernel.disk-init-exec-joint-path-reserve-static-link.v1`. The reader schema is `heptakernel.disk-init-exec-joint-path-reserve-stack-proof.v1`. A genuine completed capacity result uses exit 0 with `STATIC_STACK_PASS` or exit 1 with `MARGIN_INSUFFICIENT`. An exception is `FAIL`; exit 1 alone cannot distinguish it from insufficient margin.

The reader accepts a relocated complete build directory. It binds the complete frozen source inventory, original compiler process records and streams, object bytes, selected builder identity, mixed and ordinary ABI contracts, all external relocations, and the linked text. It invokes only the admitted decoder. The ordinary-only joint providers must have exactly `.hia.abi`; the original mixed reader still requires the original user-view metadata.

## Qualification boundary

The graph contains private prepare, joint reserve, bind and rollback, the original PMM provider, and private shadow-table bytes. It does not execute generated code, load a generated library, copy to physical memory, publish page tables, transfer hardware control, or admit a default exec path.

The stack result assumes exclusive synchronous stack ownership, the original calling convention and the source/ABI root and ownership contracts. The 522,800-byte workspace is external storage, not charged as a native stack array. A unique authoritative lease is required; copied phase-1 bytes do not create another owner, and phase-2 ownership cannot be aborted.

UD2 terminates a modeled synchronous path. Any fault-handler, IRQ, NMI, asynchronous consumer or concurrent mutation remains outside this numerical proof. Local stack depth and references do not establish arbitrary memory safety or compiler correctness. Full Linux acceptance remains HOLD.

## Evidence in this checkpoint

The sibling `validation/exec-joint-path-reserve-static-v1-20261231/checkpoint/` directory contains the original complete tool-returned stdout/stderr for source preflight, the actual build, the first failed reader and the corrected two-capacity reader; the exact whole padding-review JSON; all outer launch scripts; the initial reader source; and a machine-readable status file. These files are explicitly tool observations, not replacements for the complete original build and proof directories.

Source recovery: `5676b715d33d701e13ecb6703e2df9d774b58721`. The complete builder and corrected reader were both read back byte-for-byte from Git before this checkpoint was prepared.
