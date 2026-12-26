/* SPDX-License-Identifier: GPL-2.0-only */
extern word completion_open(word, word, word, word, word);
extern word completion_arm(word, word, word, word, word, word);
extern word completion_resolve(word, word, word, word, word, word);
extern word completion_post(word, word, word, word, word, word);
extern word pit_tick(word, word, word, word);
static void barrier(struct event *, word, unsigned);

enum { PREPOST, AT_DEADLINE, LATE, ALL_EVENTS, BEFORE_DEADLINE, CONTENDED };

static word *event_log(word cpu, word r) {
    return final_state.retained+16*(cpu*ROUNDS+r);
}

static void observe_tick(word due) {
    for (word i = 0; i < 10000000; ++i)
        if (__atomic_load_n(pool+2, __ATOMIC_SEQ_CST) == due) return;
    CHECK(0);
}

__attribute__((noipa)) static word wait_cycle(struct event *e, word key,
                                              word *record, word witness) {
    word r = current;
    word id = id_of(key);
    word *p = slot(id);
    word *cell = pool+128+4*(id-1);
    word *trace = event_log(CPU, r);
    word mode = r % 6;
    word ptr = (word)(uintptr_t)record;
    record[2] = 1;
    record[3] = 1;
    trace[0] = 1;
    trace[1] = key;
    trace[2] = pool[2];
    trace[3] = mode;
    trace[4] = completion_open(POOL, key, witness);
    CHECK(trace[4] == (key>>24) && !cell[1] && !cell[2] && !cell[3]);
    if (mode == PREPOST) {
        CHECK(completion_post(POOL, key, 1, witness) == 1);
        CHECK(completion_post(POOL, key, 1, witness) == 1);
    } else if (mode == ALL_EVENTS) {
        CHECK(completion_post(POOL, key, UINT32_MAX, witness) == 1);
    }
    trace[5] = cell[1];
    trace[6] = completion_arm(POOL, key, key, ptr);
    trace[7] = cell[2];
    trace[8] = p[3];
    trace[9] = p[7+id];
    CHECK(trace[6] == key+(1<<24) && trace[7] == key && p[2] == key);
    CHECK(trace[8] == trace[2]+1 && trace[9] == ((key & ~UINT64_C(0xff0000)) | 1));
    CHECK(dispatch(POOL, e->lease, trace[6], witness) == 0);
    barrier(e, r, 1);
    if (mode == CONTENDED) {
        observe_tick(trace[8]);
        for (unsigned i = 0; i < 8192 && !trace[10]; ++i)
            trace[10] = completion_post(POOL, key, 1, witness);
        CHECK(trace[10] == key || trace[10] == 1);
    }
    barrier(e, r, 2);
    trace[11] = cell[1];
    trace[12] = cell[2];
    trace[13] = cell[3];
    trace[14] = pool[2];
    CHECK(!p[2] && !p[3] && !cell[2] && cell[3] == key);
    CHECK(p[7+id] == (key & ~UINT64_C(0xff0000)));
    trace[15] = 1;
    return trace[6];
}

__attribute__((noipa)) static void signal_task(struct event *e, word r, word witness) {
    word *trace = event_log(CPU, r);
    barrier(e, r, 1);
    const word *other = event_log(CPU ^ 1, r);
    word key = other[1];
    word mode = other[3];
    word id = id_of(key);
    word *p = slot(id);
    trace[0] = 2;
    trace[1] = key;
    trace[2] = other[2];
    trace[3] = mode;
    trace[4] = p[2];
    trace[5] = p[3];
    CHECK(trace[4] == key && trace[5] == trace[2]+1);
    if (r) {
        word prior = event_log(CPU ^ 1, r-1)[1];
        CHECK(completion_post(POOL, prior, 1, witness) == 0);
        CHECK(completion_resolve(POOL, prior, prior, witness) == 0);
    }
    if (mode == AT_DEADLINE || mode == LATE || mode == CONTENDED) {
        if (CPU == 1) {
            CHECK(completion_resolve(POOL, key, key, witness) == 0);
            trace[7] = pit_tick(POOL, witness);
            CHECK(trace[7] > 0 && trace[7] < 262144);
        }
        observe_tick(trace[5]);
    }
    if (mode == AT_DEADLINE || mode == BEFORE_DEADLINE) {
        trace[8] = completion_post(POOL, key, 1, witness);
        CHECK(trace[8] == key);
    }
    for (unsigned i = 0; i < 8192 && !trace[10]; ++i)
        trace[10] = completion_resolve(POOL, key, key, witness);
    CHECK(trace[10] == (key | 1) || trace[10] == (key | 2));
    if (mode == LATE) {
        trace[9] = completion_post(POOL, key, 1, witness);
        CHECK(trace[9] == 1);
    }
    trace[11] = pool[2];
    trace[12] = p[7+id];
    trace[13] = completion_resolve(POOL, key, key, witness);
    trace[14] = p[2] | p[3];
    CHECK(trace[12] == (key & ~UINT64_C(0xff0000)) && !trace[13] && !trace[14]);
    barrier(e, r, 2);
    trace[15] = 1;
}
