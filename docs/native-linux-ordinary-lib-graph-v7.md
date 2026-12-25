# Consolidated ordinary native Linux library graph v7

The historical v7 ordinary selection extends the exact v6 graph
with scaled decimal parsing, four 8/16-bit narrow wrappers and
eight LP64 internal/header aliases, and additionally selects the
existing main strict signed64 and bool provider sources. Existing
core sources are unchanged. Of the 114 distinct candidate exports,
109 are new exports from this line and five were already present
in main. This is not 114 new original C symbols; the selected
native provider interfaces and adapters are explicitly counted.
Later independently qualified hex pack and glob modules and their
new selected variants are not retroactively included.

All 40 native modules are compiled twice, with exact selected
source/object identity and real ABI import records. All 87
PLT32 call relocations resolve; the final repeatable native image
contains zero relocations, unresolved imports or external dependencies.
Each required provider omission fails linkage. A new reusable
ordinary graph builder holds this validation without modifying any
v1-v6 historical scripts or source selections.

The complete historical v6 streams plus the new ordinary conversion
corpora replay through the same selected native image: 3,691,798
native calls or sequence steps and 10,947,788 original C comparisons,
all prior result bytes exact, and 114 real export boundary calls.
The existing main signed64 provider directly replays 12,764 main
cases with 38,016 original C comparisons (92 adapter-only rows);
the existing bool provider replays 66,052 main cases and 198,036
original C comparisons (40 adapter-only rows). Both exact result
streams match their independently executed native baselines.
Prior three strict main provider replays remain included.

Three separately compiled common provider mutants are exercised
in otherwise identical whole linked images: ctype changes actual
results in eight consumer modules, permissive numeric source changes
actual match_token/minus and match_int/saturation results, and an
incorrect existing signed64 range limit changes both the actual
narrow signed8 and LP64 signed64 alias consumers. In each wrong
provider graph all other 39 native objects are byte-identical.

The source-derived kstrtox coverage states the original explicit
18 definitions: all 13 ordinary global function profiles have
ordinary LP64 candidates (five existing main strict/bool, eight
new narrow/decimal/internal wrappers), while four internal
radix/digit/strict/decimal helpers have ordinary semantic coverage.
Six ordinary header aliases have actual native profiles. The
explicit kstrtobool_from_user, ten macro-generated user-pointer
functions and four from_user header aliases remain HOLD.
Those paths are not read or executed by these tests.

Replay:
```sh
python3 -B tests/linux_ordinary_lib_graph_v7.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Zero original production kernel symbols replaced. Actual production
dispatch, 32-bit long and other architecture profiles, user-pointer,
allocation, device/configuration, privilege and whole Linux remain
HOLD.
