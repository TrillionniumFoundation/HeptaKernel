# Qualified validation ZIP archive

This workflow retains six exact original GitHub Actions ZIPs from five successful source runs. The reviewed inventory is in [manifest.json](manifest.json): 1,115,179,398 original ZIP bytes in total. The archive is an evidence-only **draft**, not a kernel release. Full Linux acceptance remains **HOLD**, and `full_rewrite_complete=false`.

## Included scope

| Source | Qualification scope |
| --- | --- |
| `a6f491fa473afb929d18c99bce1bcbc4cdea35a3` | 86-object kernel runtime campaign and its qualified QEMU artifact |
| `660bfe4802204c5a51925c9beae6884d68326a2c` | Conditional first non-reentrant IST1 fault-stack proof, without guest execution |
| `6269aa2dd635d5a525b1f58d4f91dac57c6dcb44` | SHA-256 compression host component |
| `61f788482f3f7e8d6c77dd99bf93a8756770ff5b` | Exit-publication host component; runtime integration remains pending |
| `352df88559d0770b0de112276ca815c4ab6c51a0` | SHA-256 one-shot digest host component |

The original artifacts currently expire on 2026-12-21 UTC. Their metadata, source and log receipts have been retained separately in Git. This additional workflow preserves complete original ZIP bytes, including reports and intermediate build inputs, outside source Git history.

## Verification and destination

The job validates each original run's repository, source commit, push event, completed status and success conclusion. It checks the original artifact ID, name, run ID, source, byte length, SHA-256 and expiration state, then streams the ZIP to its own workspace. It checks actual downloaded byte length and SHA-256 before accepting the file. It never extracts or executes archived content.

Only after all six original ZIPs pass can it create or reuse the exact draft `validation-evidence-2026-12-14-r1`. Reference main commit: `69ca8b327eb163db7d09ffdca33ffbe85c0bd18e`; each component retains its separate source identity. It uploads six ZIPs and the exact manifest. Every uploaded asset must have the expected name, state, size and server-reported SHA-256. A final asset listing must contain precisely those seven assets. The release must remain a draft, have no publication time and retain its exact scope and reference commit.

Unrelated release data, mismatched assets or tag targets cause refusal. The script does not publish releases, delete assets, overwrite artifacts, move branches, rewrite tags or modify source runs. The final receipt is printed in the CI log and uploaded as a small separate Actions artifact; absence of that receipt is not an archive PASS.

The workflow runs only on this repository's `codex/hia-evidence-archive-*` pushes. Its Actions credential has `actions: read` and `contents: write` permissions for original downloads and draft asset storage. Checkout does not persist credentials. Authenticated requests go only to this fixed repository on GitHub's API or upload origin. Download redirects use separate unauthenticated HTTPS requests to expected GitHub storage origins. Signed locations and credentials are never logged.

This authored plan does not claim successful retention. Completion requires the actual workflow receipt and independently retrieved release/asset identity. Original runtime and component acceptance limits continue to apply.
