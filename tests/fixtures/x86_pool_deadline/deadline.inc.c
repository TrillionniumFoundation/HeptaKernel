/* SPDX-License-Identifier: GPL-2.0-only */
extern word deadline_arm(word, word, word, word, word, word);
extern word deadline_fire(word, word, word, word, word, word);
extern word pit_tick(word, word, word, word);
extern word deadline_wait(word, word, word, word, word, word);
static void barrier(struct event *, word, unsigned);

static word *timer_log(word cpu, word r) {
    return final_state.retained+16*(cpu*ROUNDS+r);
}

__attribute__((noipa)) static word wait_cycle(struct event *e, word key,
                                              word *record, word witness) {
    word r = current;
    word id = id_of(key);
    word *p = slot(id);
    word *trace = timer_log(CPU, r);
    word future = key+(1<<24);
    word ptr = (word)(uintptr_t)record;
    record[2] = 1;
    record[3] = 1+(r & 1);
    trace[0] = 1;
    trace[1] = key;
    trace[2] = pool[2];
    trace[3] = record[3];
    trace[4] = record[0];
    trace[5] = record[1];
    trace[6] = deadline_arm(POOL, e->lease, key, ptr);
    trace[7] = p[2];
    trace[8] = p[3];
    trace[9] = p[7+id];
    CHECK(trace[6] == future && trace[7] == key && trace[8] == trace[2]+record[3]);
    CHECK(trace[9] == ((key & ~UINT64_C(0xff0000)) | 1));
    CHECK(deadline_arm(POOL, e->lease, key, ptr) == 0);
    CHECK(dispatch(POOL, e->lease, future, witness) == 0);
    CHECK(deadline_fire(POOL, e->lease, key, witness) == 0);
    barrier(e, r, 1);
    barrier(e, r, 2);
    trace[10] = pool[2];
    trace[11] = p[7+id];
    trace[12] = p[2];
    trace[13] = p[3];
    CHECK(trace[10] == trace[8] && trace[11] == (key & ~UINT64_C(0xff0000)));
    CHECK(trace[12] == 0 && trace[13] == 0);
    trace[15] = 1;
    return trace[6];
}

__attribute__((noipa)) static void signal_task(struct event *e, word r, word witness) {
    word *trace = timer_log(CPU, r);
    barrier(e, r, 1);
    const word *other = timer_log(CPU ^ 1, r);
    word key = other[1];
    word id = id_of(key);
    word *p = slot(id);
    trace[0] = 2;
    trace[1] = key;
    trace[2] = other[2];
    trace[3] = other[3];
    trace[4] = p[2];
    trace[5] = p[3];
    CHECK(trace[4] == key && trace[5] == trace[2]+trace[3]);
    if (r) {
        word stale = timer_log(CPU ^ 1, r-1)[1];
        CHECK(deadline_fire(POOL, stale, stale, witness) == 0);
    }
    if (CPU == 1) {
        trace[6] = deadline_fire(POOL, key, key, witness);
        CHECK(trace[6] == 0 && p[2] == key && pool[2] == trace[2]);
        for (word i = 0; i < trace[3]; ++i) {
            word samples = pit_tick(POOL, witness);
            trace[7+i] = samples;
            CHECK(samples > 0 && samples <= 262144 && pool[2] == trace[2]+i+1);
            if (i+1 < trace[3]) {
                trace[9] = deadline_fire(POOL, key, key, witness);
                CHECK(trace[9] == 0 && p[2] == key);
            }
        }
        trace[10] = deadline_fire(POOL, key, key, witness);
    } else {
        CHECK(CPU == 3 && pit_tick(POOL, witness) == 0);
        trace[10] = deadline_wait(POOL, key, key, witness);
    }
    trace[11] = pool[2];
    trace[12] = p[7+id];
    trace[13] = deadline_fire(POOL, key, key, witness);
    trace[14] = p[2] | p[3];
    CHECK(trace[10] == key+(1<<24) && trace[11] == trace[5]);
    CHECK(trace[12] == (key & ~UINT64_C(0xff0000)) && !trace[13] && !trace[14]);
    barrier(e, r, 2);
    trace[15] = 1;
}
