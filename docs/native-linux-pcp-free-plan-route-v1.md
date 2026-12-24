# Copied PCP free-count decision route

This independent HIA typed composition implements only the original
numeric decision tail of Linux 7.3.4 `free_frozen_page_commit`,
locked to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
the `FPI_NOLOCK` early return, actual `nr_pcp_high` threshold,
count<threshold return, and actual `nr_pcp_free` count proposal.
It starts **after** any prior page/counter preparation and stops
at the numeric `to_free` value, before any original bulk free
loop. No page/list processing, PCP state, zone flags, allocation,
lock, trace, CPU, physical pages or production path is accessed or
changed. The original C fixture contains the exact numeric tail
and the exact original high and free functions on private copied
fields, with recording wrappers around those two functions solely
to expose local proposal values; no real free routine exists in it.

The typed caller receives an immutable 88-byte original
`nr_pcp_high` request whose internal mode must be 0 (threshold),
and two separate u64 words: copied nolock (0/1) and output mode
(0 action, 1 amount, 2 threshold, 3 validity). Action=0 nolock,
1 threshold prevents a free count, 2 original free-count
proposal computed; this is **not** a claim that any page was
freed. Amount is zero if not evaluated. Threshold is zero if
nolock. Validity returns one for a valid reached path. UINT64_MAX
refuses malformed shape or reached provider-domain error.
The nolock path intentionally does not evaluate or validate
skipped high/free values after the mandatory mode word, as the
original numeric tail returns first. For normal path a true
count<threshold returns before the free provider. Otherwise
the exact already validated `nr_pcp_free` receives count,
batch, returned threshold, signed-short free-count storage,
free-high and scale. The returned threshold is not silently
replaced with the proposed PCP-high field. All signed-domain
and reached-shift checks remain in the two exact providers.

Reproduce:
```sh
python3 -I -S -B tests/linux_pcp_free_plan_route_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-pcp-free-plan-route-v1.json):
four complete upstream source blobs and three new exact excerpts
plus both inherited source locks. Independent fresh replay of the
two existing provider sources matched the previous exact
object/library and 100,948/56,548 scalar/provider cases; actual
typed gate24 admitted three objects, five ABI records and two
relocations. 161,603 native route calls matched 111,408 original
C calls across seven independently compiled nonrecovering UBSan
profiles, and 50,195 adapter refusals. There were 26,940 valid
nolock, 27,036 below-threshold and 57,432 actual to_free proposals.
9,408 nolock cases deliberately bypassed a high input that would
otherwise be refused, while 3,360 reached free-shift overflows
were refused at the second provider. Thirty actual guard cases
include four inaccessible suffix probes demonstrating nolock does
not read skipped inputs. Four invalid graph controls retained
output canaries. Eight typed caller mutants and two admitted
wrong-provider semantic mutants were detected. The first full
replay correctly failed a missing reached wrong-free mutant;
a precise source-valid reverse-clamp case was added and now
detects original 5 versus mutated 10.

The independently protected actual 16KiB host pthread replayed
every 161,603 route cases with a verified 4KiB caller reserve and
two actual guard faults. Linked native raw stack 7112 yields
conservative 25456 bytes; it fails the unchanged 16384-byte gate
and remains **HOLD** for actual kernel/IRQ deployment, not a
production PCP operation.
