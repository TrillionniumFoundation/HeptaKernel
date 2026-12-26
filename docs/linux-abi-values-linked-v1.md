# Unified ordinary native ABI-value provider replay (v1)

The seven separately qualified pure HIA source objects from branch head
`4cbf84a116b45ec646711dc3d1cbaff8c2c7e4a3` are compiled independently using
the same SHA-pinned ordinary disjoint selfhost compiler and physically linked
into one ELF shared provider. This is an independent qualification lane,
not adoption by default runtime, kernel syscall entry, or permission policy.

Source lock binds the exact prior seven HIA sources, tests, authors, receipts,
and six original source locks (34 repository files); all 36 distinct
original upstream files must match their actual byte and Git blob identities
at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
All seven individual native object identities match the previously published
receipts. The shared provider must have exactly 40 public exports with no
extra or missing names, no undefined object symbols or dependency entries,
and two separately compiled/linked copies with byte-identical contents.

## Real original-suite replay

The unified runner invokes the seven **unchanged original test modules**
with their existing full sources, C/generator references, independent models,
corpora, no-write tests and mutant compilers. It substitutes only the positive
native function loader, so the test operations actually call the functions of
the joint shared provider rather than their former isolated objects.
The old mutant paths still compile their original negative candidates.
The two original pair-link suites necessarily report a distinct shared-object
identity because the new provider includes all seven objects. Every other
receipt field must match the previous exact standalone receipt; all seven
original transcript hashes must match without normalization.

| Source scope | Original case groups per linked provider | Guards |
|---|---:|---:|
| x32 number | 44,340 | 322 |
| compat sysinfo | 13,344 | 48 |
| sysinfo native stage / compat | 13,344 chains + 4,096 direct post | 95 |
| x64/i386 number / x32 linked pair | 86,120 + 43,060 pair | 354 |
| rlimit ABI | 35,676 | 54 |
| statfs ABI | 11,790 (including 4,688 overflow refusals) | 36 |
| timespec/itimerspec ABI | 20,870 | 120 |
| Total | 272,640 case groups | 1,029 |

These are existing full test groups, **not** unique cases across different
scope definitions, nor a claim of syscall implementations. Chain and pair
groups have multiple actual native calls. All existing compiled mutants and
the actual original ILP32 witness negative controls also rerun. Original
32-bit C execution remains under the same signed-and-SHA-pinned QEMU i386
10.0.13; no physical IA32 claim.

Additional actual negative controls reject wrong compiler, wrong QEMU,
wrong repository source, wrong original Linux source, and a real linked
provider missing the statfs object. A genuinely compiled wrong x32
range mutant is linked with all the other objects: its exported name roster is
identical to the correct provider, but its object/shared bytes differ and its
boundary behavior differs, so the exact provider identity gate rejects it.
Name roster equality alone is insufficient.

No real clock/device/task/user-address/FS acquisition, true usercopy or
target API syscall execution is added. This only replays already qualified
pure numerical exports in one ordinary native link.

```sh
python3 tests/test_linux_abi_values_linked_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/abi-linked-qualification
```

Actual full qualification receipt:
`compatibility/linux-abi-values-linked-v1-local-receipt.json`.
