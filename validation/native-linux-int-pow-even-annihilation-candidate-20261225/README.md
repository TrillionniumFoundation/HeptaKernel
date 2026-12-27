# Independent even-base modular annihilation candidate
Exact original source b8a97610c723f7e6e5aaf26137be15cdfa1606c3,
object fc8174c2bcf3eae18119ac58959d2dcc6c7dfa57bc33a2a0ae3edc4b477a7d4d.
For even unsigned base b=2k and unsigned e>=64, b^e is a multiple
of 2^64 and the original modular u64 result is zero. For all other
inputs the exact original exponentiation-by-squaring loop is retained
(including exponent zero result one). Checked 16-byte/8-byte adapter,
read/write, length and exponent width refusal order unchanged.
Actual both export ABI records byte-identical. No other implementation
or source change.

Original full replay 48142 rows, three C profiles O0/O2/UBSan, original
Python modular oracle and exact old digest, 104 native no-write refusals
and three original compiled mutants. Two cold objects identical.
Additional compiled threshold63 mutant produces wrong zero for (2,63).
Two cold old and two cold new actual guards, both scalar and checked
buffer entry on all original rows: 385136 calls zero differences,
original16KiB+4KiB reserve and both guard faults in each; original
conservative scalar7528/buffer10552 -> scalar7816/buffer10840 both pass.

Same caller signature and full original corpus, plus byte-identical
prior representative 16384-row benchmark corpus (verified old digest).
Annihilation applies to 15061 /48142 and 4236 /16384 rows respectively.
ABBA/BAAB process pairs, 32 loops each, actual preflight, equal checksum,
overheads included equally; 33037312 timed calls.
Full: new/old 0.6597–0.6808, new/C 1.8689–2.4239.
Prior: new/old 0.5503–0.7531, new/C 1.6420–1.9049.
All paired blocks improved relative to old HIA, but none reaches C
speed. These are local corpus-dependent observations; no general
speed, production replacement or kernel qualification claim.
Old graph, ABI source and every previous HOLD unchanged. No further tuning.

Reproduction: author.py ORIGINAL_SOURCE; replay.py ROOT REPORT;
cost.py ROOT. No actual kernel or system state, only copied anonymous
ordinary numeric inputs.
