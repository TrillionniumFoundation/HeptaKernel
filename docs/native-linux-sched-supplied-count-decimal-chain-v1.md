# Supplied ten-category copied count identity and decimal text sequence

The preexisting ordinary numeric count-table adapter takes at most four explicitly supplied groups of ten u32 counts. No actual CPU enumeration, interrupts, devices, interrupts control, proc or system state is accessed or modified.

For each index j let A_j be the unbounded integer sum of supplied counts over the n groups and Q=2^32. The original copied statements accumulate the full total S=sum_j A_j in u64 and each lane L_j=A_j mod Q in u32. With n<=4, S<=40(Q-1)<2^64, so the total cannot wrap. The exact relation is
`S - sum_j L_j = Q * sum_j floor(A_j/Q)`, with wrap count between zero and 10 max(0,n-1). A displayed full total therefore need not equal the sum of the displayed lane values; they are both original arithmetic, not an inconsistency to repair. Four maximal groups attain the upper bound of 30 lane wraps.

The test-only sequence binds the exact existing count adapter and original ordinary seq decimal provider closure in a shared native image. The original C reference executes the exact copied accumulate statements and the pinned original decimal sequence with its original static label, ten values and final newline, including the already-qualified original seq_put_decimal_ull, num_to_str and seq_putc functions. Native calls consume prior ordinary buffer/count; the last newline is an explicit bounded host byte operation, not a native replacement of seq_putc. An independent model compares the entire ordinary byte buffer, including partial writes, and both guard regions remain unchanged.

1,068 actual C/dual cold native comparison rows from 516 supplied raw tables; 592 rows exhibit the modular-total difference, 427 reach capacity (including exact-fit or overflow). All three original C build variants, independent arithmetic and byte references agree. The exact #438 provider lock and five compiled native source/object identities are retained with no source duplicates or actual kernel replacement. The original text label does not imply access to actual interrupt or CPU state.

Replay: `tests/test_linux_sched_supplied_count_decimal_chain_v1_native.py --compiler <pin> --build <empty-dir> --original <pinned-stat-source> --decimal-root <exact-#438-checkout>`.
