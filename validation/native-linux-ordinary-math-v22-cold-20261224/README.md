# Cold source-only ordinary numerical math library

The independently qualified v22 alternate pack is now reconstructable
without a pre-existing original pack, object file, generated header,
catalog, or ELF. It remains a narrow ordinary x86-64 SysV numerical
library, not a Linux kernel native backend or production replacement.

Inputs: the exact #442 tree at commit
0c7ef2f340ec8437a763d118ea18b0c9e75742b1, tree
b611a2975a0b6fdb6cee36dc754d5af0903c8443, and the one exact external
ordinary bit-scan provider from #434 commit
9f21a045f7edf197d29d37674004d01aa7546d84
(src/linux_bit_scan_v1.hepta, blob
f64c03a973f19778d7dfe33166de4872fdf054fc), plus ordinary compiler
SHA256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07.

From a Git checkout with the fixed commit available, use:
```
python validation/native-linux-ordinary-math-v22-cold-20261224/materialize.py \
  --checkout . --external-source /path/to/exact-bit-scan.hepta --out /path/new-sources
python validation/native-linux-ordinary-math-v22-cold-20261224/build.py \
  --source-dir /path/new-sources \
  --external-source /path/new-sources/external/pr434/src/linux_bit_scan_v1.hepta \
  --compiler /path/to/exact-ordinary-compiler --out /path/new-pack
```
All selected source Git blobs and SHA256, 92 objects, every actual 508
typed relocation site, 217 typed edges, 221 exported signatures, and
both output ELF hashes are checked. The C header and typed catalog
are regenerated from source declarations, independently compared with
their exact historical hashes. Both links are dependency-free. Input
and output directories must be distinct and output absent.

Actual two independent cold builds used only a minimal 92-source
materialization, verified against the fixed remote tree. A third cold
build used exact Git object content directly (91 selected objects
read by ID, plus the exact external provider). Sequential lazy Git
object fetches were slow; a batched exact-ID fetch returned an ordinary
Git revision error while downloading most of the objects. The complete
sequential materialization finished, checked all selected blobs and
SHA256, and reproduced the same pack. No working-tree source or old
object used by the third build. All three receipts are byte-identical.
Six input preflight refusal controls (source, external, missing external,
compiler, lock, existing output) leave no output or staging residue.
Existing-output sentinel retained. The first negative-control script
attempt had a filename collision between the changed compiler input
and chosen output name; corrected the test filename, not any guard.

From that third cold output, unchanged original conservative arithmetic
analysis independently replayed both link orders using only selected
sources plus original receipt data. The forward static receipt exactly
matches previous proof; reverse has same 221 per-export raw bounds,
maximum4080 -> 16360 on original 16KiB conservative gate.
Actual GCC O0/O2/UBSan C consumers each reference all221 exports and
execute 291 ordinary calls, including valid and exact malformed
no-write packets: 1746 positive calls across both orders and six
profiles, all zero exit, two independent bad expected cases exit1.
Forward C receipt identical to previous result. Underlying HIA code
itself is not UBSan-instrumented. Independent #434 final mixed-lane
312-entry actual C host proof is separately fixed in commit
bbf594866c6dec7240f71f882b79ae03e45636da.

No real kernel memory, addresses, hardware, state, privileged operation,
kernel stack theorem or production caller affected.
