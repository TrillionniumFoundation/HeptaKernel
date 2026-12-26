    /* SPDX-License-Identifier: GPL-2.0-only */
    /* AP1 and AP2 contend for the same four slots. A fixed controller
     * pair services each worker, whichever task IDs it receives. */
    for (word r = 0; r < ROUNDS; r += 2) {
        struct event *e = &mine.events[r];
        e[0].witness = e[1].witness = witness;
        barrier(e, r, 0);
        if (CPU == 1 || CPU == 2) {
            for (word i = 0; i < 2; ++i) {
                current = r+i;
                e[i].lease = reserve(POOL, 1, witness);
                CHECK(e[i].lease);
                ++mine.wins;
                execute(e+i, witness, 0, r);
            }
            CHECK(id_of(e[0].lease) < id_of(e[1].lease));
        }
        for (word i = 0; i < 2; ++i) {
            word round = r+i;
            barrier(e+i, round, 1-i);
            if (CPU == 0 || CPU == 3) {
                const struct event *worker = &observations[CPU ^ 1]->events[r];
                word a = id_of(worker[0].lease), b = id_of(worker[1].lease);
                word *trace = final_state.retained+32*ROUNDS+8*(round+(CPU/2)*ROUNDS);
                trace[0] = pool[447+a];
                trace[1] = pool[447+b];
                trace[2] = slot(a)[2];
                trace[3] = slot(b)[2];
                trace[4] = pool[64+(CPU ^ 1)];
                trace[5] = pool[2+CPU/2];
                trace[6] = slot(a)[7+a];
                trace[7] = slot(b)[7+b];
                CHECK((word)(trace[2] != 0)+(trace[3] != 0) == 2-i);
                CHECK(!pool[384+(CPU ^ 1)] && trace[5] == round);
            }
            CHECK(ipi_wait(CPU, round+1) == 0);
            CHECK(ipi_wait(CPU, round) == round+1);
            barrier(e+i, round, 2-i);
            if (CPU == 1 || CPU == 2) {
                word key = ap_log(CPU, round)[0];
                word index = key == e[0].lease ? 0 : 1;
                CHECK(key == e[index].lease && key == ap_log(CPU ^ 1, round)[0]);
                current = r+index;
                execute(e+index, witness, 1, round);
            }
            barrier(e+i, round, 3-i);
            check_low(0);
            CHECK(anchor == CPU+1);
            mine.rounds = round+1;
        }
        if (CPU == 0 || CPU == 3) {
            collect_peer(e, r, witness);
            collect_peer(e+1, r+1, witness);
        }
        /* Both peers must finish scrubbing before reuse or final capture. */
        barrier(e+1, r+1, 3);
    }
