# Prepared shared VM frame with its real providers

The prepared VM frame now links with the original VFS closure, prepared cold
caller, ordinary ownership providers and real publication/zeroing terminals.
The component contains 49 native objects, 56 unique exports and 73 bound rel32
calls. Every object is read from a qualified component or the retained
runtime105 inventory and matched by its complete bytes.

## Composition

| Object group | Objects | Binding |
| --- | ---: | --- |
| Prepared ordinary providers | 13 | Original prepared-cold component |
| VFS and its complete ordinary dependencies | 32 | Original runtime105 slots 0–31 |
| Real heap publisher and original zero terminal | 2 | Original privileged object bytes |
| Combined prepared coordinator and public VM frame | 1 | VM-view contract 3 |
| Prepared cold caller | 1 | Prepared-caller contract 11 |

The combined frame supplies the three prepared coordinator exports as well as
`native_disk_init_vm_frame`. The standalone coordinator is omitted, so each
export and the combined ownership provider has one definition. The retained
VFS inventory includes the combined ELF plan/pages object. Its actual native
gate observes 32 objects, 70 ABI records and 47 relocations under the unchanged
32-object policy.

Ordinary import signatures are compared against their real exports. The VM
frame's ten ordinary bindings and the cold caller's ordinary/VM transitions
are checked against their respective metadata. The two privileged terminals
retain their original instruction bodies and separate admission rules.

The linker consumes immutable sealed file descriptors. Complete relocated
object text, every metadata section, all imports and call targets are bound to
the resulting ELF and its actual executable load segments. Each object's text
starts on its own page. The publication and zeroing terminal page intervals
are disjoint from every other object, allowing a host observer to remove
execute permission before invoking a safe path through the real frame.

## Complete component stack

The existing instruction analyzer follows all reachable direct calls. The
unchanged stack policy requires three times the measured depth, including one
external return address, plus a 4,096-byte reserve.

| Entry | Measured depth including return | Required capacity | Fixed available capacity |
| --- | ---: | ---: | ---: |
| Prepared cold caller | 18,736 | 60,304 | 65,536 |
| Prepared anonymous initialization | 17,280 | 55,936 | 65,536 |
| Prepared anonymous syscall | 24,176 | 76,624 | 262,144 |
| Prepared brk syscall | 23,536 | 74,704 | 262,144 |
| Public VM frame including VFS fallback | 38,176 | 118,624 | 262,144 |

The public-frame analysis reaches 815 functions and 217,963 instructions. All
five entries have resolved direct calls and zero unknown stack mutations,
recursive calls or indirect calls. The complete boot/interrupt/syscall caller
will add its own stack use when the final image is qualified.

## Build and saved readback

The checker accepts the exact retained cold-component receipt and runtime105
extraction manifest pinned in its source, together with the current compiled
prepared frame. It rereads the retained report's recursive file identities,
current source snapshots, all 105 original inventory objects, the selected
49 objects, tool identities, gate observations and final ELF. The extraction
manifest preserves original runtime105 paths and hashes; source and report
paths are kept in their original form.

```sh
make check-prepared-shared-vm-component \
  PREPARED_SHARED_VM_COLD_COMPONENT_REPORT=/qualified/cold-component/report.json \
  PREPARED_SHARED_VM_NATIVE_OUTPUT=/qualified/prepared-frame \
  PREPARED_SHARED_VM_RETAINED105_MANIFEST=/retained/runtime105/manifest.json \
  PREPARED_SHARED_VM_COMPONENT_OUTPUT=/fresh/prepared-frame-component

make verify-prepared-shared-vm-component \
  PREPARED_SHARED_VM_COMPONENT_OUTPUT=/fresh/prepared-frame-component
```

Saved verification reconstructs object selection, complete ELF bindings and
every stack result. It creates no new subject calls or guest execution credit.
The recorded native gate executes its ordinary admission library; the mixed
component library is retained without being loaded during this static stage.

## Integration state

This result establishes the real component graph and its five entry bounds.
The public-frame host campaign uses the page-isolated real terminals to check
safe paths. Final-image qualification also requires the prepared boot,
shared configuration, public shared usercopy service, runtime109 umask
providers, complete outer stacks and actual guest behavior. Default runtime
adoption remains separate and full Linux acceptance remains **HOLD**.
