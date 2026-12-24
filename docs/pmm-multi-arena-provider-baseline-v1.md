# Original current default multi-arena provider baseline

The default disk-init owner imports `native_disk_init_pmm_pages`, not the
legacy single-arena `f0`. This is a separate qualification of its actual
existing provider before any new serialization candidate. The source
`src/pmm_multi_arena.hepta` (64,581 bytes, SHA-256
`d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c`)
was also read at current main f4113c532949b4673af53295927d7eaf39285ca5
and matched the local source byte-for-byte.

The existing disk-init build support's `adapted_source("pages")` performs
the original public-name and link-views profile adaptation, preserving the
body exactly. Its actual typed ABI record declares one six-register
`native_disk_init_pmm_pages(readbuf,mutbuf,mutbuf)->u32` export with
no imports. The hosted test library gives it a linker symbol alias `f0`
solely for the unchanged independent original test harness; no machine
instruction bytes change. The original Core and actual link-views binary
texts are individually bound and are not assumed identical.

```sh
python3 -I -S -B tests/pmm_multi_arena_provider_baseline_v1.py \
  --core-compiler /path/to/qualified/core \
  --views-compiler-dir /path/to/qualified/views \
  --output /path/to/new-output
```

The [actual receipt](evidence/pmm-multi-arena-provider-baseline-actual.json)
records duplicate empty-PATH compilations of each source, unchanged exact
loaded-library text gates, no undefined symbols or relocations, and
the original unchanged independent tests. Each arm passed 7,753 model
cases, all eight statuses, 32 seeds/5,120 trace steps, 314 actual guard
page cases (288 read-only state), two original single-arena interoperability
calls, the maximum 32-arenas/65,536-pages/264,480-byte packed state, and
the original error precedence. The original Core run additionally executed
all four original compiled native mutants (later validation, overlap,
bitmap validation and missing bitmap write) and detected each.

This is original existing exclusive-owner behavior. The future serialized
multi-arena candidate must retain these original gates and actual provider
body and add independent concurrent owner validation. No default or
production switch, dynamic physical publication, actual TLB coherence or
full Linux acceptance is claimed.
