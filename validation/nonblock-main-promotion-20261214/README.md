# Standalone NONBLOCK promotion review

## Exact-file result

The minimum overlay contains **16 new paths: 7 component/workflow/documentation
files and 9 evidence files**. None overwrites an existing path on either
checked main revision. All existing dependencies are present and identical
to the passed source. No original provider, compiler, gate, stack policy,
architecture file, runtime builder/test, Makefile, or full-runtime workflow
needs replacement for this standalone component.

The requested base was
[`3322e1658d95ce4ba53b291298b7e5a349095d04`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3322e1658d95ce4ba53b291298b7e5a349095d04)
(tree `257381257c3e830ff24002b5cdd28c229fc095d0`).
The later compact main
[`f10586433f5e8f315de89fba6a7479e9fab17f0b`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/f10586433f5e8f315de89fba6a7479e9fab17f0b)
(tree `e808dd83718181d329d8de28218181a862f66826`) changes none of the measured
dependencies. This review neither applies the overlay nor moves a ref.

The tested source is
[`506516d3af60f22a36f3b9a797a5c1bb312c3b2c`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/506516d3af60f22a36f3b9a797a5c1bb312c3b2c).
Observed docs and evidence come from
[`32bb7b0b527281235fb60e36ff2fc0c0fd33425c`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/32bb7b0b527281235fb60e36ff2fc0c0fd33425c).

## Proposed inventory

[overlay.json](overlay.json) records the tested-source blobs, file roles,
absence on both main revisions, and integration limits.

| Path | Blob from evidence revision 32bb7b0b |
| --- | --- |
| `src/disk_init_nonblock.hepta` | `595b3d9a7d1da5ab57aeaac93b7704d5b020986c` |
| `compatibility/disk-init-nonblock-abi.json` | `e25d625a4d79b729f6fce0f8741a63e2cb642f72` |
| `tests/disk_init_nonblock_build_support.py` | `acc5088943881bec6590301fc70130d1e36a49ca` |
| `tests/test_disk_init_nonblock.py` | `e16418a38e7bdebe0099663b56ca867a882d9b8c` |
| `docs/native-disk-init-nonblock.md` | `142c4f64d8bb5b2ec3b6eb4e7448609111c390d4` |
| `docs/native-disk-init-nonblock-host.md` | `69058b3db14b1a9623a740fe3e09b2fbe5cf7bb3` |
| `.github/workflows/native-hia-nonblock-host.yml` | `89b973b3535ce43fe46919bf767d1e045226dfd3` |
| `validation/nonblock-host-20261214/README.md` | `d41cbef04cc02db37674e9e33ee99fabfa81891c` |
| `validation/nonblock-host-20261214/artifacts.json` | `46583a562207140df495d80b564cc7d3d0badd8b` |
| `validation/nonblock-host-20261214/ci-receipt.json` | `e97d4c961989304db2f13278e4b12b90acfcf64b` |
| `validation/nonblock-host-20261214/job-151603270300.log` | `db1b436c873c103dfed993f75b1bd8fa10586c67` |
| `validation/nonblock-host-20261214/jobs.json` | `6fa4ea02622bf6a34d6bafc1b0ba8c226bdb4790` |
| `validation/nonblock-host-20261214/manifest.json` | `8bd59b55ae7aa5945dc82c2920d8c115c766daec` |
| `validation/nonblock-host-20261214/printed-json-observations.json` | `64a31e326946c6c7b51adcaf16628d4b691508de` |
| `validation/nonblock-host-20261214/run.json` | `579c81f21aed276b3820e2dcc0224f744fdf0be8` |
| `validation/nonblock-host-20261214/source-commit.json` | `995020d331406b1ea68ea449955ef53fbe3f510a` |

The HIA source, ABI, builder, and host test exactly match the successful
source. Host blob `e16418a38e7bdebe0099663b56ca867a882d9b8c` contains the
passed original-router fixture initialization; do not substitute the earlier
failed host test.

The existing Linux reference files need no copying:

- `tests/linux_ofd_nonblock_reference.py`:
  `98cbc0dd6fbc1a024387eb91663eb82d385a0131`.
- `tests/linux_reference/ofd_nonblock_init.c`:
  `a7f5f7394f4d68b46a7330f44fd76baafa9703a5`.

Both blobs are identical at the tested source and both checked main revisions.

## Original artifact and complete dependency check

Artifact `16749880388` was read into memory. The full ZIP independently
matched **114,199,275 bytes** and SHA256
`3121caed0860ca2ad97bc94d7d91ce584c3e4a659f0248e7b3d842b8bfced92d`.
It has 4,536 unique members. Only its two existing JSON reports were read;
no archive member was executed and no ZIP was saved to disk.

Their complete original identities matched the CI receipt before parsing:

| Member | Bytes | SHA256 |
| --- | ---: | --- |
| `build/nonblock-host/report.json` | 2,707,793 | `5f84ad8e10404d5df2116ef43834cae332995ac58f84e05629f3e76f39d36516` |
| `build/nonblock-native/report.json` | 69,328 | `574b31df0188eba20e217d4f311e011ae9c0390846609f29e601726db014c5f0` |

[artifact-readback.json](artifact-readback.json) preserves their exact
`source_inputs` field values and complete-member identities. It does not
embed the full report bodies; those remain in the identified artifact.
The original evidence commit accurately describes its earlier API/log-only
collection. This later read adds independent ZIP and JSON-member verification.

The host report has **186 inputs**. Its **181 existing dependencies** have
identical Git blobs on main3322, mainf105, and the tested source. The five
missing inputs are only this component's HIA, ABI, builder, host test, and host
Markdown. The native report's 181 inputs are a subset of the host inventory;
all **178 existing native dependencies** also match both main revisions.

Every one of the 186 pinned-source files was independently reread and checked
against its report byte count and SHA256: 145 Python files and 41 other files.
All 15 original-provider source pins and all 16 flat toolchain locks match.
[dependency-comparison.json](dependency-comparison.json) retains all per-file
report identities, Git blobs, and proposed post-overlay identities.

The f105 compact update does not expand this closure. None of its four new
module names appears in any of the 145 Python inputs. Its nested
`compatibility/hia-compact/toolchain-lock.json` does not match the existing
nonrecursive `compatibility/*toolchain-lock.json` expansion; the same 16
flat locks remain unchanged.

## Explicit integration differences

Updated observed-result documentation changes exactly **one of the 186
frozen input files**, `docs/native-disk-init-nonblock-host.md`:

| Revision | Bytes | SHA256 |
| --- | ---: | --- |
| Passed 506516d3 | 11,907 | `b9b4271872987f34f0f73e5e70b1276eac43cb59724fd0646a5a39f997898d7d` |
| Observed doc 32bb7b0b | 13,992 | `0f14fc8fe90695b28ed346f9af6515610babbd90354db1298315df2edd0e33f0` |

The second updated component Markdown is outside that host input inventory.
The historical PASS remains attributed to 506516d3; an integrated main
revision needs its own report for the new input identity.

The passed workflow only triggers on `codex/hia-nonblock-host-*` pushes.
Root separately owns replacing its `on` section to add main/PR/manual and
broaden paths to `src/**`, `tests/**`, `tools/**`, `compatibility/**`,
the workflow itself, and component docs. This includes the previously omitted
Linux reference Python dependency. The suffix beginning at `permissions`
is to remain byte-identical: existing permissions, concurrency, jobs,
60-minute timeout, commands, assertions, and artifact retention.
This audit modifies no workflow.

## Avoid unrelated overwrites

GitHub's three-dot compare shows nine branch changes, including two old
foundation/VFS scope files already identical at main. It is not a complete
two-tip snapshot comparison.

Direct tree comparison finds **49 different existing paths** outside the
seven new component paths, including main's runtime87 assembly/build/check
files, full-runtime workflow, concurrency updates, README, and status.
Main3322 also contains **167 files absent from the candidate source tip**.
A whole candidate snapshot would discard newer work. The allowlisted
16-file overlay replaces none of it and introduces no candidate96 runtime
or ancestry. The default main runtime stays at 87 objects.

## Evidence boundary and last CI observation

The existing PASS qualifies only the ordinary host component: 36,459 original
owner entries plus 27 compiled source controls, 16,396 original router calls,
and 1,208 tested Linux calls. Replaying 87,424 saved records adds no execution.
Privileged calls and guest executions remain zero; callback/runtime
qualification remains false and full Linux acceptance remains **HOLD**.

This audit executed no native or host test. It read API/source/archive data
and checked identities.

At `2026-12-14 12:31:21 UTC`, 96 run
[49278690906](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906)
was in progress after released compiler step 21, running physical-transport
step 22. Baseline run
[49277751023](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49277751023)
was in progress after the complete 86-object image build, running its legacy
callback/47-control proof. Neither had a final conclusion. Callback-finish
[49280465069](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49280465069),
source `6e5de5476182f28f3dc0e12403233e09acdf5975`, was still queued.
