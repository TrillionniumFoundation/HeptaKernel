# Domain bootstrap v2 native and equivalence qualification

The additive ordinary coordinator reduces the unchanged stack-policy requirement
from **65,248 to 61,840 bytes**. All 446 original cases are byte-identical when
both complete real native graphs execute on the same actual guarded buffers:
446 v1 calls plus 446 v2 calls, 892 actual ordinary subject calls in total.
The original sources, providers, receipts and stack policy remain unchanged.

## Published evidence

| File | Contents |
| --- | --- |
| `summary.json` | Complete release counts, scope and file identities |
| `native-report.json` | Four whole objects, 17 records, nine rel32 calls and all nine stack bounds |
| `host-report.json` | Full same-address lifetime, restoration and output replay |
| `independent-review.json` | Independent saved review; zero new subject/compiler/guest executions |
| `archive-manifest.json` | Every raw member, original path, bytes, mode and SHA256 |
| `native-host-raw.tar.xz` | All original v1 capsule members plus complete v2 and independent-review evidence |

The raw capsule is **2,248,276 bytes**, SHA256
`27fca903af249b54b75d95d77eacd42eeada69571ea78011bf4e6a9d4a968520`.
All 2,057 regular members, totaling 53,995,810 uncompressed bytes, were reopened
and checked. All 1,580 predecessor capsule members remain present. The package
includes actual compiler stdout/stderr, complete objects/libraries and gate
bytes, full guarded attempts, both outputs and restored inputs, retirements,
loaded text images, source snapshots, Make command logs and the complete peer
review work directory. Packaging executes no compiler, gate, subject or guest.

## Inspect or replay

Extract into a new isolated staging directory when inspecting the tar. Its
`files/` members preserve the recorded absolute path with the first slash
removed; `raw-inventory.json` maps those paths and authenticates every member.
Do not extract over unrelated files. The saved reports retain original path
bindings and require the qualified host tools; this archive is not a complete
operating-system image or a path-independent executable environment.

On the retained qualified workspace, from the repository root:

```sh
python3 -I -S -B tests/test_default_task_domain_bootstrap_v2_host.py \
  --verify-report build/domain-bootstrap-v2-host-637657-r1/report.json
```

The Make gate is:

```sh
make -f tools/default_task_domain_bootstrap_v2.mk \
  default-task-domain-bootstrap-v2-verify \
  DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_HOST=build/domain-bootstrap-v2-host-637657-r1
```

Both original and v2 complete native graphs, the frozen v1 saved campaign and
all new actual records are rechecked without new subject or guest calls.

The separate ordinary proof does not qualify an outer pair caller's stack,
physical bundle placement, ownership grant, table activation or runtime
integration. Those require their own complete measurements and evidence.
**Full Linux acceptance remains HOLD.** See
`docs/native-default-task-domain-bootstrap-v2.md` for the source transformation
and exact boundary.
