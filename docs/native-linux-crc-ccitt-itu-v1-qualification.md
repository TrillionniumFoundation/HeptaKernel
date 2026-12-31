# Native CCITT and ITU-T checksum qualification

This campaign exercises the existing four HIA checksum exports as actual
x86-64 machine code. The implementation, public ABI, original Linux files and
source provenance locks remain unchanged. The native harness accepts existing
qualified HIA and original-C builds, or creates fresh builds using the same
fixed compiler and reference machinery.

## Semantics and coverage

The HIA bulk ABI takes a read-only byte view, a full-u64 logical byte count and
a full-u64 initial CRC. Successful results are zero-extended 16-bit values;
the scalar byte update also narrows its raw byte to eight bits. Empty inputs
return the initial low16 value without reading the pointer or requiring an
accessible view. A nonempty count exceeding the captured view length returns
the full-width encoding of `-22` before loading data.

The independent model uses the two exact original Linux tables, while HIA uses
eight bit steps per byte. Each profile covers all 65,536 initial CRC values
on bytes 0, 0x96 and 255, all 256 bytes for eight raw CRCs, and high-bit byte
narrowing patterns. Actual original-C calls check every scalar result.

Bulk inputs cover offset views, short and long prefixes, complete extents,
full-u64 refusal counts and empty metadata. The harness checks every owner byte
immediately after HIA and after original C, and saves complete owners around
each paired observation, including unused suffixes and surrounding guards.
Six retained streams carry the actual HIA result and the
actual C result independently into the next call, then compare each completed
stream with new whole-input native and original-C calls.

Child processes execute valid reads on read-only pages and empty/refused
operations on `PROT_NONE` pages. Separate admitted-read fault witnesses confirm
that the page protection is active. A native return is counted only when the
child completed the call; the two expected faults have their own count.

Four separately compiled incorrect HIA modules change each direction's
polynomial or incorrectly reject an exactly fitting byte extent. Every control
must produce a concrete wrong result. Saved replay requires the exact ordered
ordinary, streaming and protected schedules and every unique compiled variant.
Loaded HIA text, original-C text and both original const tables are captured
before and after execution and checked against the verified ELF bytes.

## Run and replay

Use a fresh absolute output directory outside the checkout when a new original
C build is needed. Existing complete build reports can be reused explicitly:

```sh
LC_ALL=C LANG=C /usr/bin/python3 -I -S -B \
  tests/test_linux_crc_ccitt_itu_v1_native.py \
  --native-build-report /absolute/hia-build/report.json \
  --reference-report /absolute/original-c-build/report.json \
  --output /absolute/fresh/ccitt-itu-campaign
/usr/bin/python3 -I -S -B tests/replay_linux_crc_ccitt_itu_v1.py \
  --report /absolute/fresh/ccitt-itu-campaign/report.json
```

For a fresh HIA build, replace `--native-build-report` with `--core-compiler`
and `--disjoint-compiler-dir`. Omitting `--reference-report` builds the isolated
original C reference twice under the fresh campaign directory.

The records retain the original execution paths and complete source identities.
Their counts qualify host component behavior; default-runtime adoption, kernel
caller integration and whole-Linux acceptance remain separate.
