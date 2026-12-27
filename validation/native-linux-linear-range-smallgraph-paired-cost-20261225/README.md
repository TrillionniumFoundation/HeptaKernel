# Existing ordinary numerical linear-range three-object cost
No new implementation or production change. Exact parent a9960bad9d0aaa9714109a10ae68895ab1f0c365
historical source and object lock from root linear-kunit-stage.
Three original source/object pairs: div_u64 a254342e..., copied
fd9faaf7..., count-array f5617b0c..., 9 exports / 11 typed ABI records /
5 PLT32. Actual two independent cold builds both orders reproduce
historical ELF identities. Both graph orders pass original conservative
stack formula on all 9 entries, maximum 11944 bytes (the independent
decoder conservatively includes its complete frame cost).

Original #434 scalar 33150 and count-array 23539 numerical rows/digests
unchanged; two actual graph calls per input. Three C profiles O0/O2/UBSan
on the entire C-defined domain (30062 +21636 each). Original-C invalid
presence 3088, count array reached signed UB 1891 and adapter refusal 12
not called on C, all retained as native expected refusal. Four original
actual guard subprocesses, 113378 calls with real 16KiB + 4KiB reserve
and both guard faults in each. Independent exact original KUnit replay
all 9 profiles, 28 APIs/69 assertions per profile, historical report
byte-identical, original wrong expectation fails; no claim of stock KUnit.
All source snippets, C oracle and corpus helpers pinned against original
historical receipt.

Same external typed scalar C wrapper signatures as existing HIA,
one operation per timing process and exact same defined corpus,
128 repetitions, untimed value preflight and checksum, ABBA/BAAB.
52,938,752 timed calls. HIA/C ranges: count 1.72–1.87; max 1.48–2.15;
get 1.11–1.64; low 1.78–2.07; high 2.22–3.05; within 1.79–1.90;
array 3.75–4.20. All observed paired blocks slower; no C cost for
refusal/undefined rows. Caller dispatch and function pointer overhead
same on both arms, no identity-baseline subtraction. Only ordinary
anonymous numerical tuples, not actual hardware, configuration, device,
storage, native kernel, or production. All previous evidence and HOLD
unchanged; no new tuning on this baseline.

Run python run.py ROOT using exact previously reviewed #434 and root
fixtures; original KUnit runner separately replayed unmodified. The
stack decoder extension is restricted to existing exact register-only
setge al/0f9dc0 and setle al/0f9ec0 evidence; old formula unchanged.
