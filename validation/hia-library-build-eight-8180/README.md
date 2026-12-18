# Eight ordinary HIA library components: frozen source and request

This package extends the ordinary library entry from five components to eight.
The new build and its validation fixture have not been executed. ROOT owns
publication and the three commands in [exact-execution-request.json](exact-execution-request.json).

## Changes and retained behavior

The builder has three exact context changes: raise the selection limit from
five to eight and update its two matching diagnostics. The complete canonical
ELF parser, direct Popen flow, input checks, resource limits and first-failure
retention remain byte-identical. The manifest preserves all five original
component blocks and every other original field, then appends bitrev, gcd and
int-sqrt. Removing those three rows restores the complete original JSON.

Four documentation contexts add the inventory and distinguish pending build
validation from existing native qualification. All other documentation,
including the original successful five-component run, remains unchanged.
The Make module and all eight HIA sources are unchanged. There is no added
import support, external relocation support or build dependency.

## Existing objects and expected new output

| New identifier | Object bytes | Text bytes | Metadata bytes | Existing qualification |
| --- | ---: | ---: | ---: | --- |
| bitrev | 4,456 | 2,625 | 992 | Original object and separate 790,752-entry native PASS |
| gcd | 3,888 | 2,803 | 352 | Two original compiler calls and canonical data PASS; expanded native pending at binding |
| int-sqrt | 2,848 | 1,766 | 352 | Two original compiler calls and canonical data PASS; expanded native pending at binding |

The three saved objects were decoded completely. The data review independently
re-encoded all 1,696 metadata bytes and checked full text and metadata identities
against the original canonical reports. No object was executed by this review.
The complete ELF layout checks remain bound to those original reports.

A successful new full build is expected to produce eight objects and 14 exports:
38,160 source bytes, 45,632 object bytes, 34,657 text bytes and 4,736 metadata bytes.
It will have sixteen compiler calls, two per component. These are expectations;
this campaign currently has zero compiler calls.

The prior actual run at commit
`68b19799eb8d92937ea0c83b5083b2ae2a4e8ba1` remains five components, nine exports
and ten original compiler calls. Its command is not replayed here.

## Fourteen fixture cases

The original seven prelaunch rejections and four simulated-failure cases are
retained. The four simulated branches are byte-identical and still create five
in-process Popen test doubles with zero real child processes. Three selector
cases add acceptance of all eight identifiers and rejection of nine through
both all and explicit selection. The synthetic ninth identifier is selector
data, not a ninth qualified source or a complete manifest record.

These fourteen cases are prepared source; none has yet been executed against
the candidate builder. Simulated failures and PID-zero sentinels are never
treated as actual compiler calls or real OS-process cleanup evidence.

## Observed preparation

A fresh isolated task directory was created:
`/tmp/heptakernel-hia-library-build-eight-8180-01`.
Old temporary tasks were not restored or reused.

Own source writes, complete hash reads and AST parsing completed with no
candidate import or execution. Preparation terminal `45d2fe` exited 0; the full
saved catalog was independently read back in `992db0`, also exit 0.
The catalog pins 38 inputs: 32 source/control files and six original executable
paths. The compiler remains the 810,457-byte original with SHA-256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.

Physical inventory is 9,838,592 bytes. Adding 85,983,232 bytes of conservative
reserved growth gives 95,821,824 bytes, below the 134,217,728-byte ceiling.
Available task filesystem space at preparation was 2,232,786,944 bytes.
Later request/receipt files use the included 2 MiB control reserve.
This admission accounting is not a runtime filesystem quota.

Both future output directories were absent. ROOT rechecks their freshness and
every fixed input identity/mode immediately before dispatch.

## Future commands and preservation

1. List eight components through the dedicated Make module, with no compiler.
2. Run fourteen in-process fixture cases, with no real subprocess.
3. Build the eight sources through the same Make module, with at most sixteen compiler calls.

Dispatch each command once and proceed only after its genuine zero outer
terminal and complete expected output. Retain the first real failure and all
streams/reports. Never replay a started or unknown command. Keep original
initial and terminal tool payloads apart from simulated fixture reports.

Each compiler retains a 120-second communicate timeout, CPU limit 120 seconds,
address space 2 GiB, individual regular file size 1 MiB and zero core files.
Process ownership remains direct-child communicate/kill/wait. No independent
outer supervisor, descendant sandbox or complete host SDK is claimed.
No GCC, native fixture, boot or guest is requested. Full Linux acceptance
remains HOLD.
