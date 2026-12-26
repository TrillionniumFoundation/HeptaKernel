# Ordinary copied Linux deadline predicates
At Linux pin `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, this isolated
userspace HIA candidate evaluates four supplied predicates:
`dl_is_implicit`, `dl_runtime_exceeded`, `dl_time_before`, and
`dl_task_is_earliest_deadline`. It uses a copied scalar input only and does not
read or write an actual task, queue, scheduler, timer, clock or CPU. No default
path is changed; no kernel function is replaced.
 
ABI: input 48 bytes, six consecutive LE u64 words (relative deadline, period,
signed runtime bit pattern, absolute deadline, earliest copied deadline, copied
number running). Number running must fit original u32. Output 32 bytes, four
u64 booleans in predicate order. Invalid length or domain returns -22 (u64 bit
pattern) without output writes. Deadline comparison follows the original
signed interpretation of unsigned wrapped subtraction; this is not a claim
of a globally transitive order over all u64 times.
 
The lock binds extracted original C and full upstream source paths. The C
oracle compiles the actual function bodies against copied field representations
at O0, O2, and O1+UBSan; a separately written Python integer model agrees on
10,240 rows, including half-range/wrap, exact equality, zero and negative
runtime and empty/nonempty queue cases. 35 shape and 3 copied count refusals
leave guards unchanged. Five changed compiled native semantics are detected.
Two cold native objects are byte-identical; fixture-only replay matches the
full-source receipt except provenance. Production remains unchanged.
 
```
python3 tests/test_linux_sched_deadline_predicates_lp64_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --fair-original /retained/fair --deadline-original /retained/deadline
```
 
This tranche is separate from the immutable V1–V10 aggregate ledger and adds
no claim of whole-kernel migration.
