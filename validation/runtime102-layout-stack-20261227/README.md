# Actual runtime102 ELF-layout and initial-stack qualification

The two unchanged original consumer mains completed on ai395, followed by a separate successful saved-data replay. The original frozen-open wrapper used its original 101-object report; the outer adapter bound every whole boot/ordinary graph object into both forms of the actual 102-object candidate image. Neither original verifier nor historical report was rewritten.

| Actual producer | Native calls | HIA compiler processes | Linker processes |
| --- | ---: | ---: | ---: |
| ELF layout | 27 | 0 | 0 |
| Initial stack, including six compiled controls | 64 | 12 | 6 |
| Total | 91 | 12 | 6 |

The independent replay checks 85 complete ordinary payload cases and all 463,865 saved payload bytes. Six compiled controls retain exact mutation sources, both compiler outputs, complete object/native text and the original output hashes. Their saved output hashes are recomputed from the independent model. The original mains checked live canaries; saved canary bytes and saved compiled-control payloads are absent and receive no replay credit. There are zero guest boots and zero additional native calls during replay.

## Retained material

- `report.json` is the compact delivery result. The complete unmodified producer report is `run/report.json` inside the archive.
- `raw/layout-stack-producer-r2.tar.xz` retains 1,303 regular files and 49,837,090 uncompressed bytes, including the complete producer corpus, executing sources, original/independent process logs, both selected reports, candidate ELF image and two original native libraries.
- `MANIFEST.json` inside the archive maps every retained original file to its absolute source, byte count and SHA-256. Every archived byte was independently read and compared against this manifest; all 1,272 producer artifact entries and all seven executing source files were also checked locally.
- `producer-replay-process.json` retains the successful durable job state. The separate producer and replay command/stdout/stderr/exit files preserve attribution.
- `failed-r1-*` plus `failed-execution-r1/` inside the archive retain the initial failure caused by missing declared Linux reference source files. The successful run materialized all eight exact retained files without modifying any observer or verifier.

The archive contains the complete new producer corpus and selected inputs. Full execution replay also needs the original absolute dependency paths identified in the retained reports. It is not a relocated self-contained kernel build. The original main bodies ran; the Make recipes were checked but were not invoked by Make.

Full Linux acceptance remains `HOLD`. This bounded qualification establishes ELF-layout and initial-stack owner behavior on the selected graph; complete ELF admission and real CPL3 entry retain their own obligations.
