# Resident boot views

Use the [direct long-mode boot](disk-init-bootroot.md) configuration.
Add `--with-bootview` to the compiler rebuild. Check the host compiler.

```sh
python3 -I -S -B tests/test_disk_init_boot_view.py \
    --bootview-compiler "$OUTPUT/bootview/compiler-rebuilt-2"
```

Replace `--bootroot-compiler` in the guest build with
`--bootview-compiler "$OUTPUT/bootview/compiler-rebuilt-2"`.
This is compatible with the native startup, vector, data and constructor
options. Omitting the new compiler leaves the previous profiles intact.

Contract 39 retains the selector and direct entry address convention.
RDI carries a pointer to sixteen read-only words until the private
function loads them. RSI points at a disjoint result on the stack.
The wrapper saves only the pointer to the terminal stop words. With
the saved frame pointer, results and alignment it uses 64 bytes
before the private call. HIA now borrows the two ranges for the image
preparation call in the main function and ends both loans before
choosing the user stack.

The boot proof checks the private loads, call spills, transfers and
result reads. Both ELF images retain the same code and ABI data. The
guest checks RDI, RSI, the stop pointer, the stack addresses, the
image call and subsequent validation directly against CPU traces.
The ordinary 120-provider configuration used 17,888 boot stack bytes
at maximum, down from 18,400. The configured boot extent and stack
policy remain unchanged. Other provider combinations require their
own measurement.

Run the full PC and Q35 cases, replay, mutation tests and distinct
register fault campaign. This option does not change default boot
selection or full Linux acceptance.
