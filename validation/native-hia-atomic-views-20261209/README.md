# Native HIA shared atomic views: bounded host qualification

**PASS for the explicit shared-atomic host contract. Full Linux acceptance remains HOLD.**

Source: [`work/hia-atomic-views-20261209`](https://github.com/TrillionniumFoundation/HeptaKernel/tree/work/hia-atomic-views-20261209),
qualified source commit `307a53cad11102ccd4128958767bbc3d9b75a481`.
The complete contract and open kernel integration work are described in
[`docs/native-hia-atomic-shared-views.md`](../../docs/native-hia-atomic-shared-views.md).

## Results

- Four identical native compiler generations, 833,770 bytes each, SHA-256
  `c157b973545fd3619a0035b961910ad5d0d29517444bad69ade2cd6eed79b46a`.
- 154 actual native full-value/full-mapping observations, including all 12
  six-register-word atomic/scalar shapes, imported calls, internal calls, CFG
  transfers, shared aliases, and self-tail calls.
- 53 rejected programs; 20 pre-LOCK geometry guards; 29 exact old-profile
  comparisons; 12 guarded dirty-workspace reuse observations.
- 31 native gate observations, with old/new ABI isolation, wrong geometry,
  types/effects/contracts/signatures/relocations, and 16/17-object bounds.
- Two real competing-process campaigns, 40,000 increments each, including u64
  wrap and differently based overlapping descriptors. Every returned ticket
  and every surrounding accessible byte was checked.
- 1,000 native two-process store-buffering iterations: (0,1)=686, (1,0)=224,
  (1,1)=90, (0,0)=0. This is finite host evidence, not a universal SMP proof.
- All 17 native-compiled wrong-compiler variants and all four native wrong-gate
  variants detected. The no-LOCK candidate returned normally from 100,000
  calls yet produced only 99,717 unique tickets and a final count of 99,717.
- All 36 runtime source inputs and all tool hashes reread unchanged.

The trusted external caller still owns memory allocation, mapping lifetime,
ordinary-WB memory authority, initialization, publication and reclamation.
Atomic descriptors cannot be mixed with ordinary buffers in this profile.
No guest, scheduler, lock-free progress guarantee, kernel ownership bridge,
or full Linux concurrency closure is claimed.

## Evidence files

`qualification-summary.json` preserves every original report field except the
large duplicated `payload_hex` observer strings. Its `complete_report_sha256`
binds the unmodified report in the raw archive. `receipt.json` is the smaller
review receipt. `bootstrap-report.json` retains the four-generation source and
producer chain. `source-binding.json` binds all 13 owned source files and all
36 runtime inputs. `wiring.json` records actual local Make expansion and YAML
checks; no hosted workflow execution is claimed. `host-environment.json` was
collected after the completed campaign and does not claim bare-metal hardware.

`native-hia-atomic-views-raw.tar.xz` retains **1,410 files**, **108,223,494
uncompressed bytes**, including native compiler executables, all authored HIA,
original objects, sealed-input bundles, linked libraries, disassembly, gate
inputs/outputs/workspaces, process ticket logs, SC observations, compiler and
gate controls, copied frozen inputs, and stdout/stderr. Every archive member was
reread and checked against `raw-manifest.json`.

Archive: 902,536 bytes; SHA-256
`75d7b4ad98ffaf2359a4a79c4a1cea5fac617cbb747e6564ed488e125aa007cd`.
Successful full report: SHA-256
`f96a0a0cdb42cf620be33beb10096be0cae907ac7defe7e617105707c40e4db0`.

The first host attempt is retained as FAIL. Its observer supplied a hash map to
an existing sealed-object API that requires an ordered list, so linking stopped
before target execution. The second attempt corrects that observer argument and
passes the complete campaign. No compiler, gate, source lock, or native target
lowering changed between those attempts.

The old compiler locks and old 16-/24-object gate sources remain unchanged.
The new gate is a separate HIALAS01 / HIALAV01 contract-2 / HIALAO01 profile;
its signature/relocation admission is not a proof of arbitrary machine code or
of an integer descriptor's ownership authority.
