# Binding the disk-init caller to HIA outputs

With `--source-runtime` the build skips the assembly caller composition,
including its historical startup, callback and stop text transformations.
The HIA data layout supplies the caller digest. The older construction
path still uses its original assembly input and composition checks.

The source path rebinds the final guest executable against every actual
code provider and the populated HIA layout object. It checks the complete
text span, relocations, symbols and metadata, then checks the boot and
trap objects against both guest images. The direct long-mode entry,
callback, stop continuation and 256 vector targets must agree with their
stack and transfer reports. The data layout contributes zero executable
bytes.

## Reproduction

Use a kernel-link build with the HIA entry, trap bank and data layout.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_native_transport.py --image "$BUILD/image"
```

The 125-provider snapshot-copy build covered 128 objects including the
three architecture inputs. Its 2,583,611 text bytes, 591 symbols and 479
relocations matched the final ELF64 executable. The ELF32 text and
transfers matched as well.

## Remaining source dependencies

The immutable stack checkers still fingerprint five historical assembly
files. Their source inventories are part of the retained proofs. A full
verification checkout must include these files even though none supplies
code or data for the source-runtime link. The existing toolchain and
inspection requirements remain in place. Full Linux acceptance is on hold.
