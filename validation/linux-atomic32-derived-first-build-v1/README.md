# Atomic32 derived first build

The fixed six-function HIA source was compiled twice with the recovered, already qualified CAS32 r2 provider. Both compiler commands ran with an empty PATH and produced identical 3,152-byte ELF objects. All seven build commands exited zero. The linked library exports f0 through f5 and contains six DWORD locked cmpxchg sites with six following mov eax,eax normalizations; there are no undefined symbols.

Actual work in this increment: 2 HIA compiler invocations, 2 optimization-mode rejections, 0 C reference compilations, 0 native subject calls, 0 guest executions, and 0 new provider qualification invocations. Native comparison remains pending. Full Linux acceptance remains HOLD.

## Fixed artifacts

- HIA source: 5628cc8de56091fe0b61c2796bb2aa0e024fa4e7.
- Builder: 79628eb1952fb4f04bdd37bae8b50e2276663493.
- Build report: c639255971368450d0dad37104e30ff05b1758b1, 1,270,107 original bytes.
- Object SHA256: 852a2a253272bf1db35b7c2ac85b940dcfbdb34321717940d6f83124f4b04878.
- Library SHA256: 8ac21b3b824819fba601549a677dc80ba9f26495b2d6f7ee63848eeaca380680.
- Complete archive SHA256: 557d21eeaabd27065b8abb31a2924928152a65dff7864aaff6d300df4d981a48.

The archive contains all 1,827 files and 88 directories (34,966,261 payload bytes), including the complete copied provider, tools, source, raw command streams, object, linked library, build report, and outer operation records. Every archived member's bytes and mode was checked against archive-index.json. Original read-only provider modes are retained. The archive itself is 755,072 bytes, split into 16 ordered Git blobs; archive-parts.json records each identity.

## Reassemble the retained data

From the repository root, use a new destination file:

```sh
python3 -I -S -B - <<'PY'
import hashlib, json
from pathlib import Path
root = Path.cwd()
p = root / "validation/linux-atomic32-derived-first-build-v1"
m = json.loads((p / "archive-parts.json").read_bytes())
chunks = []
for i, part in enumerate(m["parts"]):
    assert part["ordinal"] == i
    b = (root / part["path"]).read_bytes()
    assert len(b) == part["bytes"]
    assert hashlib.sha256(b).hexdigest() == part["sha256"]
    assert hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest() == part["git_blob_sha1"]
    chunks.append(b)
b = b"".join(chunks)
assert len(b) == m["archive"]["bytes"]
assert hashlib.sha256(b).hexdigest() == m["archive"]["sha256"]
assert hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest() == m["archive"]["git_blob_sha1"]
with Path("atomic32-derived-first-build.tar.xz").open("xb") as f:
    f.write(b)
print("archive data identity PASS")
PY
```

Reassembly reads data only and does not execute any retained program. The builder specialization diff, original command recorder, raw build report, outer execution.json, and archive retention script accompany the archive. The original core builder differs only in component names and paths, six instead of 23 exports, and six instead of 12 CAS sites; complete provider admission and final retained-input checks remain in place.
