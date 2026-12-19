# PIT elapsed arithmetic: original compilation result

The new HIA source compiled twice with the pinned ordinary views assembler.
Both invocations returned 0 with empty stderr and produced identical complete
3,056-byte ELF objects. The original observer terminal is ddf21a, exit 0.
[original-terminal.json](original-terminal.json) preserves its launch and
complete output. [report.json](report.json), blob
db59997f607d96530bd9228a3cf5c00d130114f6, is the unchanged 5,768-byte result.

## Inputs and complete object checks

The sole new compilation subject is
src/net_pit_elapsed_timespec64.hepta.in, blob
1a98880b51f4113e8b719c85857a0e7aba2820b9. Provider source, source ABI and the
canonical verifier were pinned data inputs. The provider was not rebuilt.
The 810,457-byte assembler is blob 56a78bd57f33313b8ecbec3a87cf10794940956f.
The observer is tools/observe_pit_elapsed_compilation.py, blob
17443e363713c830bbadaa2d143c289bbf1884fc.

| Object data | Complete observed value |
| --- | --- |
| Object | 3,056 B; e75bdda9de06b0757b94945324afdb736cdac9fd |
| HIA text | 1,540 B; 0669636d4d3d6ba5f10158915cf18dda9ad719ea |
| HIA metadata | 672 B; e4c18e9c7704306285fc24a16ca98b540dc6d62d |
| Export | native_pit_epoch_elapsed_lower_timespec64 |
| Export span | original text offset 1,449; 91 B |
| Import | native_linux_ns_to_timespec64 |
| Sole relocation | offset 1,333; symbol 3; PLT32 type 4; addend -4 |

Export metadata is logical parameters [7,1,1,1], u32 result 3, effects 12 and
borrowed-view contract 1. The import is [7,1], result 3, effects 12, contract 1 and
one call site. The complete ELF header, eight section records, padding,
string tables, symbols, export spans, metadata and relocation records were
checked. The call opcode and zero displacement placeholder match the canonical
producer layout. An observed offset is not a general source-to-machine proof.

The observer installs exactly three unmodified pure functions and four struct
constants from fixed builder 9409ff448da41343935c761ab458cefb1dce706a.
The original builder module and its execution entry points are not imported.
Each compiler call has a 45s wall bound, 30s CPU bound, 512 MiB address-space bound
and 1 MiB stream bound. All complete inputs, compiler bytes and output streams
were reread before success. No generated object was linked or entered here.

## Full original data

The complete archive contains all eight original output-directory files:
compiler, observer, HIA source, two objects, two stderr streams and report.
Their combined payload is 838,412 B. The manifest preserves whole SHA256/Git
identities and original modes; nanosecond stat values are decimal strings.

[original-files.tar.gz.base64.txt](original-files.tar.gz.base64.txt) is 230,485 B,
blob 63e4a81a3e70857cdf404647f49d06580e447f24,
SHA256 a57b834e74a55d6c744b621ce2f9f136c153b803ae9993e7a097f8ab13d5f004.
[candidate.o.base64.txt](candidate.o.base64.txt) also retains the complete
first object separately, identical to the second output.

The saved data-only method created USTAR with preserved modes and zero
owner/group/mtime, compressed and base64-encoded it, then completely decoded
it in memory and compared every member and mode to the originals. It reread
all originals after verification. It did not extract or execute archive
members. The preservation terminal 4645ab exited 0 with zero compiler/target
calls. This is archive verification, not a second independent ELF review.

Ordinary C composition, finite native behavior, clock observation provenance,
actual kernel caller adoption and Linux time syscalls are separate stages.
The prepared recipe and source-only ABI retain their historical status.
No old queued, unknown or stopped job was replayed.
