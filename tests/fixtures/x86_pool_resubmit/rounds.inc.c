    /* SPDX-License-Identifier: GPL-2.0-only */
    /* Two deadline rounds per lease. The first event holds the initial
     * and middle visits. The next one holds the terminal visit. */
    for (word r = 0; r < ROUNDS; r += 2) {
        current = r;
        struct event *e = &mine.events[r];
        e->witness = e[1].witness = witness;
        barrier(e, r, 0);
        word id = ((CPU/2) ^ ((r/2) & 1))+1;
        if (CPU == 1 || CPU == 2) {
            e->lease = reserve(POOL, id, witness);
            CHECK(id_of(e->lease) == id);
            ++mine.wins;
            execute(e, witness);
        } else {
            signal_task(e, r, witness);
            barrier(e, r, 3);
            current = r+1;
            barrier(e+1, r+1, 0);
            signal_task(e+1, r+1, witness);
        }
        CHECK(current == r+1);
        barrier(e+1, r+1, 3);
        collect_peer(e, r, witness);
        if (r+2 == ROUNDS && e->recycled) {
            word begin = 512+(id-1)*STEP;
            for (word i = begin; i < begin+STEP; ++i)
                final_state.pool[i] = ((volatile word *)pool)[i];
        }
        check_low(0);
        CHECK(anchor == CPU+1);
        mine.rounds = r+2;
    }
    if (CPU == 0)
        for (word i = 0; i < 512; ++i)
            final_state.pool[i] = ((volatile word *)pool)[i];
    mine.done = 1;
    return CPU+1;
}
#endif
