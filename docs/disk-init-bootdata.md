# Native data layout for disk init

Use the [relocatable exception vector](disk-init-trapbank.md) profile and add
`--with-bootdata` to its compiler rebuild. Check the resulting executable.

```sh
python3 -I -S -B tests/test_disk_init_bootdata.py \
    --bootdata-compiler "$OUTPUT/bootdata/compiler-rebuilt-2"
```

Pass `--bootdata-compiler "$OUTPUT/bootdata/compiler-rebuilt-2"` to the
image builder as well. Omitting it preserves the prior assembler path.

The HIA source declares the initialized regions and storage, 157 local
labels and 11 public labels. The 32-bit entry and 256 exception vectors
remain separate HIA objects. A native compiler reads the layout and five
sets of little-endian words from the HIA constructors. It emits a data-only
ELF64 relocatable object with no relocations. Its first link supplies
addresses for the final descriptor and argument records. Neither link
uses an assembled runtime object. The previous profile's text is still
composed in memory to check that its boundary has not drifted.

For both passes the binder compares all 14,971 input bytes with their
destinations and verifies every other object byte against the blank
object digest. After linking it also compares every initialized byte and
label in ELF64 and ELF32, including storage boundaries, binding and
the truncated high alias. The boot proof and guest replay require the
same inputs, object and contract 38. A runtime.S file fails this profile.
The host still uses the system linker and ELF utilities. The compiler
driver links host-side HIA shared libraries for the constructors.

Run the complete PC and Q35 guest, replay and refusal tests, including
the register-specific UD2 cases. This option changes no default or
full Linux acceptance claim.
