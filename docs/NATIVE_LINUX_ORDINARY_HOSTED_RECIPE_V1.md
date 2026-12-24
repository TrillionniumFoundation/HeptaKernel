# Hosted-ready ordinary numeric qualification recipe

This is an explicit standalone recipe, not a new GitHub Actions workflow,
required check, dispatch or production build. A hosted job can run the same
command after obtaining the exact already-qualified compiler artifacts and
locked host tools:

```
python3 -B tools/ordinary_hosted_acceptance_recipe.py \
  --core-compiler /absolute/qualified/native-compiler-rebuilt-2 \
  --disjoint-dir /absolute/qualified/hia-link-disjoint \
  --output /absolute/new/evidence
```

The fixed source/host/native compiler lock is
`compatibility/native-linux-ordinary-hosted-recipe-v1-lock.json`.
The recipe checks eight actual host executable identities, eleven selected
GCC build-object identities and the qualified native compiler hashes. It
rechecks the original existing disjoint qualification and actually executes
three new empty-PATH native successor generations with its exact pinned
self-source; all reproduce the fixed compiler bytes. This is deliberately
not an initial seed bootstrap, a full compiler/OS dependency distribution,
or a fresh qualification of the kernel/privileged profile.

The materializer fetches the exact public Linux commit via an isolated
depth-one filtered Git repository, verifies each of twenty required
source paths against the fixed tree and then fetches and verifies only
missing required source blobs. The clean ordinary pack is independently
rebuilt from its pinned GitHub commit and historical anchors using the
existing separate clean-remote recipe. It must reproduce all 104 locked
binary artifacts. The integrated standalone entry then actually executes
17 original numerical test bodies (15 direct native-backed, two bounded
host compositions), the separate C-only compile/input checks, and 124
direct C ABI imports across the two link orders. The native caller binary
must match the already frozen cold consumer SHA. The recipe does not
request an actual kernel boot or any production/privileged action.

The exact same command has **actually passed locally on Dot** with
20 source blobs individually verified, three native compiler successor
rebuilds, 104 binary artifact matches and 9,982 direct C ABI corpus calls.
Wrong native compiler, synthetic wrong host-tool path and pre-existing
output were actually refused before new work. No active workflow or
required check has been changed or triggered. **Hosted acceptance remains
pending/not observed**; a runner without the exact host/compiler artifacts
must refuse rather than substitute or relax a gate. The fixed-tool
qualification is not a claim that every host with a different GCC/libc
installation can reproduce the same ELF. No whole-kernel acceptance,
retirement or default switch.
