    /* SPDX-License-Identifier: GPL-2.0-only */
    for (word r = 0; r < ROUNDS; ++r) {
        current = r;
        struct event *e = &mine.events[r];
        e->witness = witness;
        barrier(e, r, 0);
        word id = CPU/2+1;
        if ((CPU & 1) == (r & 1)) {
            e->lease = reserve(POOL, id, witness);
            CHECK(id_of(e->lease) == id);
            ++mine.wins;
            execute(e, witness);
        } else {
            signal_task(e, r, witness);
        }
        barrier(e, r, 3);
        collect_peer(e, r, witness);
        /* The next round's initial barrier waits for both releases.
         * In the last round each reclaimer copies its own disjoint
         * slot before the bootstrap collects all controller returns. */
        if (r+1 == ROUNDS && e->recycled) {
            word begin = 512+(id-1)*STEP;
            for (word i = begin; i < begin+STEP; ++i)
                final_state.pool[i] = ((volatile word *)pool)[i];
        }
        check_low(0);
        CHECK(anchor == CPU+1);
        mine.rounds = r+1;
    }
    if (CPU == 0)
        for (word i = 0; i < 512; ++i)
            final_state.pool[i] = ((volatile word *)pool)[i];
    mine.done = 1;
    return CPU+1;
}
#endif
