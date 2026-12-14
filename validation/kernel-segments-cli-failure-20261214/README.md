# Selector workflow producer-argument failure — observed 2026-12-14

Source `3f654b62f878aff82aed160ee8c8de17d1d4fc44` failed in [run 49315655962](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49315655962), [job 151744860580](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49315655962/job/151744860580), from 2026-12-14T15:05:05Z to 2026-12-14T15:06:11Z.

At **15:06:03 UTC**, the existing syscall-capture bootstrap rejected its command line:

```text
bootstrap_hia_syscall_capture.py: error: the following arguments are required: --base-compiler-dir
```

The workflow omitted that required argument when invoking `tools/bootstrap_hia_syscall_capture.py`. Its argparse declaration is preserved through the complete source-file identity and exact excerpt in `failure.json`. The exit code was **2**. This is a workflow argument error, before the new selector compiler and selector read campaign.

The preceding unchanged kernel bootstrap emitted its own PASS receipt; that original receipt is retained in `json-observations.json`. The new selector reproduction/read step and final selector receipt step were **skipped**. Therefore this CI run establishes **zero new selector-subject calls** and **zero independent selector-oracle calls**. The separately reported local selector qualification is not attributed to this GitHub run.

Root's later source `255acdad0c90665aed593d09d1b59eef508be33a` adds the required producer directory and strengthens the final manifest and upstream-pin readback. The workflow was independently compared byte for byte and differs only by those three edits. Its CI outcome is separate.

## Retained identities

The complete decoded log is **116951 bytes**, SHA-256 `43951ee76b65899bd5bbaff227e88ebd632523dea8823c9b6f08bc51c52e8fb1`.

Artifact [16767482380](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49315655962/artifacts/16767482380) is **5,984,362 bytes**, SHA-256 `22759849cb5ad0b2eed3e3920900a9cab0e98eddb7e1eb76fc34f2badea14ea8`, and expires **2026-12-21T15:06:04Z**. Its API identity matches the upload log. The ZIP was not downloaded or executed, and its contents were not independently re-read.

This commit preserves logs, JSON and Markdown only. No source, test, workflow or ref was changed. **No selector CI qualification, no complete TLS snapshot/commit qualification, runtime_qualified=false, full_linux_acceptance=HOLD.**
