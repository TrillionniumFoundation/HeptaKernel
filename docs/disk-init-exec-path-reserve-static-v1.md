# Complete private exec reservation graph: static build v1

The exact 21-object private pathname/prepare/reserve/bind graph has been compiled and linked with the original selected HIA compilers. The recorded build performed 42 real compiler invocations, bound all 28 external rel32 calls and all 29 public exports, and compared every object's complete linked text and both HIA metadata sections. No generated object or library was executed.

The builder is `tools/build_disk_init_exec_path_reserve_static_v1.py`; its report schema is `heptakernel.disk-init-exec-path-reserve-static-link.v1`. It requires the original selected toolchain root and a fresh absolute output outside the checkout.

```sh
python3 -I -S -B tools/build_disk_init_exec_path_reserve_static_v1.py \
  --toolchain-root /absolute/original-selected-toolchains \
  --output /absolute/fresh-exec-reserve-static-build
```

## Exact object graph

The linker retains the previous 18-object order, replaces its first object with the new caller, and appends three ordinary objects. The caller contains all 20 original capture/prepare functions by exact inverse renaming.

| Position | Role | Compiler profile |
| ---: | --- | --- |
| 0 | caller | user-views |
| 1 | ownership | views |
| 2 | plan | disjoint |
| 3 | transfer | kernel |
| 4 | root_stat | views |
| 5 | capture_adapter | disjoint |
| 6 | prepare | disjoint |
| 7 | joint | disjoint |
| 8 | image | disjoint |
| 9 | fd_plan | disjoint |
| 10 | fd_close | disjoint |
| 11 | metadata | views |
| 12 | layout | views |
| 13 | pages | disjoint |
| 14 | fill | views |
| 15 | vectors | disjoint |
| 16 | nonblock | disjoint |
| 17 | return_frame | disjoint |
| 18 | frame_owner | disjoint |
| 19 | pmm_pages | views |
| 20 | frame_bind | disjoint |

Every object is compiled twice through stdin with `PATH=""`; both complete outputs must match. Original capture providers and all thirteen prepare-provider adaptations retain their original checks and whole-provider pins. The PMM body reverses exactly after its public-name/profile adaptation.

The fixed 68610-byte caller has SHA-256 `38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292`. The final reserve owner remains `d8703712…`, and the binder remains `2aecd9d6…`. All authored contracts and retained helper inverses are checked before building and after linking.

The old `ordinary_sources`, `compile_ordinary`, and `retain_timed_out_process` function ASTs remain identical. The original mixed-profile `linked_bindings` reader remains unchanged; both `.hia.abi` and `.hia.uabi` are required and compared. The ordinary-only two-object reader is not used for mixed linkage.

## Complete ABI and linkage

The new caller has two exports, seven imports, and eight external call sites. The main entry is `[readbuf, mutbuf, mutbuf] -> u64`, six machine argument words, effects 30. Explicit abort is `[mutbuf, mutbuf] -> u64`, four words, effects 14.

Six ordinary imports bind the original planner, path-stat, capture-prepare adapter, frame reserve, frame abort, and binder. Abort has two actual call sites. The sole privileged import remains the original usercopy transfer, with its original provider hash and allowlist checks.

The owner/PMM pair retains five exact ordinary ABI records. The binder has one export: `[u64, u64, readbuf, mutbuf] -> u64`, six words, effects 14. Every ordinary import matches its provider's parameters, result, effects, and register-word count.

The report keeps the original three keys under `graph.ordinary_import_binding`: `original_provider_imports`, `joining_owner_imports`, and `complete_ordinary_export_names`. New exact owner/binder records are under `graph.frame_abi_binding`.

The linker consumes immutable sealed object descriptors in the fixed order with `-shared -Bsymbolic --no-undefined -z noexecstack`. Original object bytes are checked after linkage. Text intervals must be disjoint, only declared rel32 fields may change, and every resolved target must belong to the closed graph. Both metadata sections must equal their exact concatenated object records. The full 29-export set must match the actual symbols.

## Static isolation and original process results

The process disables legacy `ctypes` and `mmap` interfaces before importing original helper closures. A single non-callable Python `object()` token represents the unused `ctypes.c_uint64` default in a legacy function definition. It is not a foreign type. Attempts to access native transport or mapping operations raise immediately.

Original helper files remain unchanged and are retained in the consumed source closure. The separate execution audit admits only fixed selected compiler paths and constrained original `nm`, `objcopy`, and sealed `ld` commands. Generated-library loading, shell/exec escapes, and network operations are forbidden. Successful output requires both blocked-operation inventories to be empty.

Some original compile helpers save streams and assert exit zero without a separate exit record. The new side recorder therefore retains each actual original `subprocess.run` result while preserving its arguments, return object, and exception. It restores the original process function in `finally`.

Each `processes/command-NNNN.json` records argv, environment argument, cwd, timeout, completion state, and actual return code. Provided stdin and captured stdout/stderr are complete separate binary files. Timeout output contains only bytes actually captured. Missing streams are marked absent, and incomplete calls never gain a zero exit.

The build recorded 45 process results: 42 compiler invocations and three original support commands. Every result matched the independent launch audit and had an actual exit of zero. All stream bytes and hashes were read back independently.

`tests/test_disk_init_exec_path_reserve_static_log_v1.py` extracts only the recorder definition. Five synthetic result cases passed: completed zero and nonzero exits, keyword argv, arbitrary binary output, partial/absent timeout streams, and a launch exception. They preserve the original result/exception identity and restore the original function. These controls execute no process and do not count as compiler invocations.

## Actual build and full readback

The actual builder finished with `STATIC_LINKED` and process exit zero. Its 699480-byte linked ELF has SHA-256:

```text
dc9cc4de0ff0644b5d0e3b816bc1c23b740e2a327181b3490cb1777f8554c583
```

The original 692018-byte report has SHA-256:

```text
625f77d5f3e94c38b3ebb1c87862d32c9b1320e36ca4d39ec935b6347b43a7ce
```

Independent readback checked all 405 consumed source inputs, totaling 8164046 bytes, against their original files and captured copies. It checked all 736 artifacts, totaling 15252262 bytes, and required the exact artifact set plus the unmodified report. Every recorded process stdin/stdout/stderr and actual exit was checked again.

`validation/exec-path-reserve-static-v1-20261231/` retains the complete build, original report, all objects and linked ELF, complete streams, source closure, source checks, diagnostic controls, and durable job records. It preserves every original precheck refusal: early FFI initialization was blocked; a harmless legacy default needed an inert token; missing frozen catalogs/docs were restored by fixed identity; and a stdin probe lacked a real source filename. Those prechecks executed no compiler or generated subject.

The initial source-copy inventory describes a larger discovery checkout. Only the 405 consumed source files constitute this build closure; the capsule does not claim to contain every discovery-checkout file. Original selected compiler binaries retain their existing locked capsule identities and are not duplicated here. Evidence copies have their capture modes recorded; the original build and checkout are never chmodded or rewritten for packaging.

## Qualification boundary

This result establishes compilation, complete ordinary ABI binding, the unchanged privileged import target, sealed linkage, all object text/metadata comparisons, and full input/output retention for this exact graph. It does not inherit an older graph's stack bound. A separate independent checker must analyze this linked image and every public entry.

The caller's return remains private preparation/reservation status. It does not publish FD state, change a page-table parent, materialize physical data pages, transfer the lease to a hardware terminal, reclaim the old image, or return successful live syscall 59. Separate shadow-table resources and a failure-safe terminal remain required.

The report keeps `runtime_qualified=false`, `default_runtime_adopted=false`, zero generated-subject/guest/physical-copy/native-admission executions, and `full_linux_acceptance=HOLD`.
