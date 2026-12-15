# Domain owner and paging: local Python model verification

Both first attempts completed **MODEL_ONLY_PASS** on 2026-12-15 UTC. Each campaign was invoked once using `python3 -I -S -B`. This is a design self-consistency result for ordinary Python byte models. It provides no native component, compiler, hardware, guest or full Linux qualification.

| Campaign | Model rows | Entry counts | Reused model roots | Distinct model roots | Duration | Exit |
|---|---:|---|---:|---:|---:|---:|
| Owner | 2381 | init93, check2137, pair151 | 232 | 4681 | 1.699 s | 0 |
| Paging | 4724 | init653, check4071 | 6730 | 7442 | 15.167 s | 0 |

Owner generated 4913 root arguments and paging generated 14172. Reuse means a previous model result was carried to the next model row with the same logical root identifier; no native allocation or hardware observation is implied.

## What actually ran

The local driver first read and SHA256/Git-blob checked all six model source files against fixed identities, saved exact source copies, and parsed their import declarations. It admitted only those six modules and Python standard library imports, refusing build-support modules, ctypes, subprocess/process creation and native loading. No repo runner was imported.

Each campaign executed its literal result, category, entry and inventory assertions. The driver then recomputed every returned row using the corresponding independent oracle, verified full-u64 results, complete root lengths, readonly/refusal preservation, allocation tails and logical retained-root continuity, and wrote a complete per-row hash inventory. Source files and saved copies were reread afterward and all six remained byte-identical.

The actual interpreter is Python 3.12.16, SHA256 `ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796`. The complete command arrays are in [commands.json](commands.json). The checked driver is retained unchanged as [run_model_only.py](run_model_only.py).

## Results and original output

Owner model return counts were success 657, EINVAL 804, EBUSY 52 and EIO 868. Paging model counts were success 410, EINVAL 422, EOPNOTSUPP 328, EBUSY 64 and EIO 3500. Every stored result is the exact unsigned 64-bit representation.

Paging's 4338 owner-import paths are **model attribution only**. There was no independently observed provider call, no actual HIA caller and no physical address dereference.

Each attempt retains its full report, design, seed, complete recomputed inventory, before/after source manifests and six original source copies. Sibling `.stdout`, `.stderr` and `.exit-code.txt` files preserve the original process streams and exit status. Both stderr files are empty. The complete aggregate is [summary.json](summary.json).

- [Owner report](owner-attempt-1/report.json), [original stdout](owner-attempt-1.stdout), [original stderr](owner-attempt-1.stderr).
- [Paging report](paging-attempt-1/report.json), [original stdout](paging-attempt-1.stdout), [original stderr](paging-attempt-1.stderr).

No production HIA, ABI, model source or original case assertion was changed. The only added repo execution driver is the explicit model-only recorder in this directory. There were 0 compiler executions, 0 native subject calls, 0 ctypes loads, 0 guests and 0 physical accesses. Native/host/runtime qualification remains false and full Linux acceptance remains HOLD. The GitHub API quota pause was preserved; no API request or ref update was made.
