# Prepared shared-VM cold caller

The three-root HIA caller carries the accepted ELF into ordinary boot metadata
preparation, then calls the exact prepared shared initializer on views borrowed
from the same system allocation. It retains the original anonymous-start
observation format: a wrapping 64-bit attempt count followed by the full last
private result.

| Root | Direction | Extent |
| --- | --- | ---: |
| Accepted ELF | Read-only | 176..65,536 bytes |
| System owner | Mutable | 65,600 bytes |
| Observation | Mutable | 16 bytes |

All three extents are checked before any root is read or written. A shape
refusal preserves all roots. After shape admission, the caller increments the
observation count and calls `native_disk_init_brk_boot_prepare_v1` with the
original image and system views. Every nonzero result is recorded and returned
at full width before any privileged initializer call.

On ordinary success, the caller borrows `system[40960:53248]` as the pool,
`system[53312:65600]` as the claim, and `system[0:40960]` as the mutable context.
It calls `native_disk_init_prepared_shared_anon_init_v1` and ends context, claim
and pool loans before recording the result. The caller preserves the complete
initializer result and performs no outer rollback or replacement publication.

This interface occupies six machine argument words. Its isolated profile is
`hepta.hia.program.panoncall.v1`, with `.hia.pabi`, `HIAPAW01` and contract 11.
The expected object contains three metadata records and two external call
relocations. The ordinary import is four words with read/write/trap effects;
the exact prepared initializer is six words with privilege/read/write/trap
effects. Existing AnonCall and VMViews profiles retain their original
privileged-import sets.

## Qualification boundaries

The source campaign covers 17 complete-root cases and detects five incorrect
source variants. It executes the ordinary boot producer's HIA source and uses
the original policy's separate byte-level model. The privileged initializer is
an explicit fixture that checks exact view identities and records a designated
context mutation. This verifies source order, same-owner subviews, complete
loan ending, ordinary refusal before privileged dispatch, full-width status
propagation, observation preservation and counter wrap. It performs no native
subject or privileged calls.

```sh
python3 -I -S -B tools/author_disk_init_prepared_anon_start_v1.py --check
python3 -I -S -B tests/test_disk_init_prepared_anon_start_v1_source.py \
  --output /fresh/prepared-cold-caller-source.json
```

The independently released prepared-AnonCall compiler produced the same
5,632-byte caller object twice with an empty PATH. The structural reader bound
its ordinary import to the actual cold boot producer object and its exact
privileged import to the actual prepared coordinator object. These are two
provider bindings across contracts 11 to 1 and 11 to 3. The caller object
retains three records and two external relocations. This compilation/binding
campaign makes no native subject calls.

```sh
python3 -I -S -B tests/disk_init_prepared_anon_start_v1_build_support.py \
  --prepared-anoncall-compiler-dir /qualified/prepared-anoncall \
  --vm-build-report /complete/prepared-vm/report.json \
  --boot-build-report /complete/brk-boot/report.json \
  --output /fresh/prepared-cold-caller
```

`check_disk_init_prepared_anon_start_v1_stack.py` composes the real ordinary
providers, prepare/capture/rlimit chain, cold boot producer, prepared VM
coordinator, and original physical zero and heap publisher objects. The
ordinary subgraph alone is admitted by the unchanged native contract-one
gate. The final analysis link retains the separate ordinary, VMViews and
prepared-AnonCall metadata. Its complete input text and every declared call
relocation are bound through the final ELF's executable load segment.

The analyzer checks the cold entry and prepared initializer against the
existing 65,536-byte boot capacity, and both prepared syscall entries against
the existing 262,144-byte syscall capacity. It keeps the original capacity
multiplier and reserve. These bounds include every reachable provider call
and return address from the selected entries. They do not include the outer
boot or syscall caller's existing stack debt, interrupts or exceptions. The
analysis ELF is not loaded or executed; only the ordinary admission helper
loads its ordinary-only library, with zero subject entry calls.

## Actual boot argument source

The current runtime109 boot already retains the accepted image in `elf_file`
and its admitted byte length at `runtime_state+160`. Those are the image and
length consumed by the preceding original ELF preparation and page-loading
sequence. The current anonymous initialization point follows successful
loader-alias retirement and shared-owner configuration.

A final candidate must bind the new call to those exact final-ELF addresses,
`system_context` and `anon_init_state`, preserve the existing success guards,
and select shared-v2 configuration. The same candidate must also compose the
prepared coordinator, combined ownership, both shared usercopy paths and their
common epoch. The complete native graph, real terminals, physical ownership,
stack policy and guest semantics require their own observed results. The
current default runtime is unchanged by this source package.
