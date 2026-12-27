# Direct IST1 transfers from HIA vector stubs

Add `--direct-traps` to the [fault-gate build](disk-init-faultgate.md).
This option requires `--faultgate-compiler` and keeps `--trap-stubs`.
Omitting the option preserves the existing shared-jump profile.

The pinned disjoint compiler builds a host tool from
`src/disk_init_trap_direct.hepta`. The HIA code takes the vector base
and the exported native stop address as read-only input. It validates
that both lie inside the fixed executable region and that the target
follows the code array. Invalid layouts fail before the first write.

Every stub supplies its vector number and supplies a synthetic zero
only when the processor does not save an error code. Each ends with
a fixed-width, PC-relative JMP straight to the native export. This
adds 45 bytes for the previous short branches and removes the shared
five-byte assembly jump. No assembly status handler or synthetic
transfer label remains. A 514-byte directory locates the 256 entries
and their exclusive end. Only the 2,668 bytes of code enter the guest.

The initial link reserves the exact array size. The final link uses the
HIA-produced displacements. Both ELF classes are checked against the
same directory, exported target, per-vector instruction layout and
loaded bytes. The fault proof walks from the real native export after
the 56-byte normalized frame. It records all 256 distinct incoming jump
sites, each with zero return-address debt. Vector 32 remains assigned
to the timer IRQ handler in the descriptor table.

Run the generator controls, then the standard guest campaign, replay
and negative controls. Also run the separate distinct-register checks
in the fault-gate instructions against this build.

```sh
python3 -I -S -B tests/test_disk_init_trap_direct.py \
    --bootstrap-compiler "$BOOTSTRAP_COMPILER"
```

On a CPL3 UD2 the required trace goes from vector 6 to the native
stop entry and the IST1 branch. The shared-jump observation disappears.
The distinct-register checks now alter 90 register observations and
210 paired slot permutations across PC and Q35. The other vectors
have static coverage only. The remaining assembly entry transfers
still select the boot and callback owners.
