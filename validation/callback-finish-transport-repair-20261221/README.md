# Retained callback-finish transport repair

The current default runtime101 invokes `native_disk_init_callback_dispatch`.
The separate direct-finish host transport must instead exercise the unchanged
runtime100 suffix retained in `disk_init_loader_alias_start_boot.S`. Selecting
that fixture through the default `runtime.BOOT` caused the callback-finish
workflow to fail after building the runtime (Actions run `50839625994`, job
`156908870612`).

The repair binds the complete retained boot source to the existing callback
dispatch derivation's original SHA-256. It keeps the original direct call,
machine-code checks, register restoration, result publication, guarded roots
and branch exclusions. It does not change a production HIA object or select
the direct-finish suffix as the current default.

## Fresh observations

The operator campaign ran from an isolated checkout on `ai395` using the
unchanged, qualified Core and disjoint compiler locks. The HIA owner was
compiled twice, admitted by its original one-object native gate, and checked
against its full standalone stack requirement before the host transport ran.

| Observation | Result |
| --- | --- |
| New source/assembly regression tests | 6 passed |
| Existing runtime consumer tests | 31 passed |
| Actual normal HIA finish-owner entries | 96 passed |
| Terminal/fatal wrapper branches that exclude that owner | 5 passed |
| Guarded runtime/frame bytes and full-width return values | All checked |
| Guest executions added by this repair | 0 |

The 5 excluded wrapper branches are not additional HIA-owner invocations.
The source test performs a real GNU assembly and undefined-symbol check; it
does not execute the HIA owner. The initial remote source-test attempt failed
because GCC's default temporary filesystem had exhausted its quota. That
attempt is retained. The successful attempt used a task-owned `TMPDIR` without
changing the test or its expected result.

The workflow now runs the source regression before its expensive runtime
build. Its final receipt requires `preserved-runtime100-direct-finish`, the
exact retained boot identity, and explicit false values for current-default
transport selection and callback-dispatch qualification.

## Retained evidence

`native-report.json.gz` and `transport-report.json.gz` are complete original
reports. `evidence.tar.gz` contains all 206 retained native/transport files,
including the original input snapshots, compiler streams, gate buffers,
linked host libraries, full traces and command outputs. `manifest.json`
records every original path, archive member, size and digest. Every member
was reread and checked after transfer to this repository. The original
compiler qualification directories are referenced by the native report;
they are not included in this component archive.

`source-regressions.json` and the four local test logs record the independent
6-test and 31-test runs against the exact changed files. `receipt.json`
identifies the archive and separates owner calls from excluded wrapper paths.
These are operator observations, not a newly successful GitHub Actions run.

This closes the transport-version selection defect. Full current-image
guest qualification and whole-Linux acceptance remain separate obligations.
Full Linux acceptance remains **HOLD**.
