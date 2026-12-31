# Private pathname caller: complete source/data and resource evidence

This capsule preserves the actual caller source/data run and its author, compiler, ABI-reader and resource-layout observations. The HIA source is fixed by commit 6139caa06bf8bb7b54d0343b80fe79d606d12d26 and SHA-256 38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292.

## Results and scope

| Observation | Actual result |
| --- | --- |
| Exact HIA compilation | Two exit-zero calls; identical 54088-byte objects |
| Read-only object inspection | Nine ABI records and eight external rel32 sites |
| Full composed source/data suite | 35 fixed-source cases plus two weakening controls |
| Original PMM source calls in full suite | 122 interpreted calls |
| Separate smoke | One case, eight interpreted PMM calls |
| Original resource layout | Both ELF classes; all 643 symbols and all context bytes |
| Archive | 776 files; 135793322 uncompressed payload bytes |
| Restoration | Complete bytes, modes, XZ ending and tar ending passed |

The privileged prepare boundary is an explicit current-root synthetic packet model. Caller, reserve/abort/handoff, binder and original PMM source are actually interpreted. No generated native subject, privileged capture, physical-frame access or guest executes in this capsule. No default runtime adoption or full Linux acceptance is claimed. The complete 21-object graph is separate evidence.

Every case retains complete raw/context/workspace before and after bytes, ordered writes, loan observations and provider request/reply trace. The source-control failures are checked for their specific observed reasons, rather than accepting an unrelated failure.

The original runtime105 report remains BUILT and unqualified. The retained resource check proves original image geometry, not current allocator state, dedicated runtime workspace, exclusion or residency. Its initial failure and exact checker source are retained. The successful correction handles only the original explicitly declared absolute HIGH_ALIAS conversion; the expected set of 643 symbols remains intact.

The initial remote Git archive copy timed out with exit 124 and was never consumed. The actual local source selection and complete host process records are preserved. Only evidence copies are normalized to mode 0600; original modes are recorded, and original files are unchanged.

## Restore the complete capsule

Run from a repository checkout. The commands below perform byte restoration only and require fresh output paths.

~~~sh
python3 -I -S -B - <<'PY'
from pathlib import Path
import hashlib, json
base = Path("validation/exec-path-reserve-source-v1-20261231")
index = json.loads((base / "transport.json").read_text())
pieces = []
for row in index["parts"]:
    raw = (base / row["path"]).read_bytes()
    assert len(raw) == row["bytes"]
    assert hashlib.sha256(raw).hexdigest() == row["sha256"]
    pieces.append(raw)
raw = b"".join(pieces)
assert len(raw) == index["archive"]["bytes"]
assert hashlib.sha256(raw).hexdigest() == index["archive"]["sha256"]
out = Path("out/exec-path-reserve-source-v1")
out.mkdir(parents=True, exist_ok=False)
(out / "evidence.tar.xz").write_bytes(raw)
PY
python3 -I -S -B tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py \
  --archive out/exec-path-reserve-source-v1/evidence.tar.xz \
  --manifest validation/exec-path-reserve-source-v1-20261231/manifest.json \
  --output out/exec-path-reserve-source-v1/restored
~~~

The unchanged original restorer checks every manifest member, byte count, hash, mode and final restored file. The producer additionally checked complete XZ and tar termination; its source and actual restoration commands/results are included.

## Reproduce source/data or resource reads

The restored inputs tree contains complete selected helper inputs and the actual caller test. The first command below performs source interpretation over Python-owned bytes. The second only reads the preserved report, ELF and symbol bytes.

~~~sh
python3 -I -S -B out/exec-path-reserve-source-v1/restored/inputs/tests/test_disk_init_exec_path_reserve_source_v1.py \
  --output out/exec-path-reserve-data-replay
python3 -I -S -B out/exec-path-reserve-source-v1/restored/inputs/tools/check_disk_init_exec_path_reserve_resources_v1.py \
  --caller-root out/exec-path-reserve-source-v1/restored/inputs \
  --reference out/exec-path-reserve-source-v1/restored/resource-reference \
  --output out/exec-path-reserve-resource-replay
~~~

Original actual compiler bytes and streams remain evidence; these replay instructions do not execute those objects. The original resource provenance capsule is [runtime105-resource-bindings-20261231](../runtime105-resource-bindings-20261231/README.md).
