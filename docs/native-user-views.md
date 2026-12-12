# Native user-buffer caller profile

The isolated `hepta.hia.program.userviews.v1` profile lets HIA coordinate an
owned-buffer copy and the existing VM-frame router. It adds precisely two
privileged import signatures. The original VM, kernel, ordinary borrowed-view,
IRQ, syscall and other compiler locks remain unchanged.

This compiler qualification establishes source admission, metadata, native
argument/result transport, reproducible compiler images and preservation of
selected ordinary outputs. It executes **no privileged implementation** and
does not by itself qualify user memory ownership, copying or Linux syscalls.
Full Linux acceptance remains **HOLD**.

## Exact interface

| Import | Parameters | Result | Effects |
| --- | --- | --- | --- |
| `native_disk_init_usercopy` | `readbuf, readbuf, mutbuf` | `u64` | privilege, read, write, trap |
| `native_disk_init_vm_frame` | `mutbuf, mutbuf, mutbuf` | `u32` | privilege, read, write, trap |

Each parameter pair occupies two scalar register words. Signature, width,
arity and effects must match exactly. Other imported functions must have no
privilege effect; old anonymous publish/zero and raw usercopy imports are not
added to this profile. Raw hardware operations are not admitted. View lifetime,
disjointness and transitive-effect rules remain those of the inherited
borrowed-view language.

Metadata uses `.hia.uabi`, magic `HIAUVW01` and contract 4. The structural
observer compares every record, symbol and relocation with independently
supplied signatures. Both the original VM metadata and ordinary `.hia.abi`
remain separate. The unchanged ordinary native gate rejects the new format,
including a new-format object with no privileged imports. This is not a mixed
privileged/ordinary native linker proof.

The payload instruction limit remains 8,192. The separate compiler-source
profile is `hepta.hia.userview-compiler.v1`, with a 10,240-instruction limit;
older compiler-source profiles retain their 10,000-instruction limit.

## Native production and qualification

`tools/hia_user_views_overlay.py` reuses the released VM overlay strictly as
source authoring code. It selects a distinct profile, exact import signatures
and metadata, and adjusts only the admitted frame router's result to `u32`.
Python authors HIA text; it does not emit executable machine instructions.

The pinned kernel compiler produces a compiler-only bridge. That bridge
reproduces itself and produces the user-view compiler. Three native successor
rebuilds produce four byte-identical user-view executables. Every native
compiler invocation runs with an empty `PATH`; the bridge and full compiler
have separate source and executable identities.

The initial release passes:

- 95 malformed source and older-compiler refusal checks.
- Eight instruction-capacity refusal checks, paired with admitted boundaries.
- Six selected unchanged ordinary-profile object comparisons and an exact
  rebuild of the released disjoint compiler.
- 43 metadata/relocation rejection controls; altered objects are not executed.
- 16 host calls through native arithmetic-only terminal doubles, checking all
  six argument words, distinct `u32`/`u64` results, complete ordinary buffers
  and 192 guard bytes per call.
- Native gate admission of an ordinary provider and rejection of both new
  metadata examples without modifying the gate or its capacity.

The terminal doubles perform arithmetic only. They are explicitly separate
from the actual privileged copy and VM implementations. Runtime builds must
independently bind those implementations and all relocated text bytes; guest
tests must establish actual copying, mapping admission and syscall behavior.

## Reproduce

Use the same clean, pinned Core source checkout and existing released
compilers described in [the build guide](build.md):

```sh
python3 -B tools/bootstrap_hia_user_views.py \
  --root /absolute/path/to/pinned-core-hepta \
  --kernel-compiler-dir /absolute/path/to/kernel-compiler \
  --views-compiler-dir /absolute/path/to/link-views-compiler \
  --subviews-compiler-dir /absolute/path/to/link-subviews-compiler \
  --disjoint-compiler-dir /absolute/path/to/link-disjoint-compiler \
  --core-compiler /absolute/path/to/native-compiler \
  --output /absolute/path/to/new-user-views-directory
```

The output directory must be new. The command reruns qualification and requires
an exact match with `compatibility/hia-user-views-toolchain-lock.json` before
marking the compiler released. `--candidate` produces a proposed lock in a
new output directory and does not qualify that output as the released compiler.

The accepted standalone compiler SHA-256 is
`8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a`.
The source, complete native generations and independent qualification outputs
are retained in `validation/native-user-views-toolchain-20261212/`.
