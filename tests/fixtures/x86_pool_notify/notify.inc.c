/* SPDX-License-Identifier: GPL-2.0-only */
extern word subscribe_event(word, word, word, word, word, word);
extern word notify_event(word, word, word, word, word, word);
extern word park_task(word, word, word, word, word, word);
static void barrier(struct event *, word, unsigned);

static word *log_entry(word cpu, word r) {
    return final_state.retained+16*(cpu*ROUNDS+r);
}

enum { EARLY, LATE, CONCURRENT };

__attribute__((noipa)) static void subscribe(struct event *e, word key, word witness) {
    word r = current;
    word id = id_of(key);
    word *trace = log_entry(CPU, r);
    word kind = 1+((r/2+id) & 1);
    trace[0] = 1;
    trace[1] = kind;
    trace[2] = (r+id) % 3;
    trace[3] = key;
    trace[6] = subscribe_event(POOL, e->lease, key | kind, witness);
    trace[7] = slot(id)[7+id];
    CHECK(trace[6] == (key | (kind*4)) && trace[7] == trace[6]);
    if (trace[2] == EARLY) {
        /* Finish the peer notification before the initial switch. */
        barrier(e, r, 1);
        barrier(e, r, 2);
        CHECK(slot(id)[7+id] == (trace[6] | 16));
    }
}

__attribute__((noipa)) static word wait_cycle(struct event *e, word key,
                                              word *record, word witness) {
    word r = current;
    word id = id_of(key);
    word *p = slot(id);
    word *trace = log_entry(CPU, r);
    word future = key+(1<<24);
    word order = trace[2];
    trace[4] = record[0];
    trace[5] = record[1];
    record[2] = trace[1];
    word ptr = (word)(uintptr_t)record;
    trace[9] = p[7+id];
    CHECK(trace[9] == trace[11]);
    record[0] += 16;
    trace[14] = park_task(POOL, e->lease, key, ptr);
    CHECK(trace[14] == 0 && trace[9] == p[7+id]);
    record[0] -= 16;
    if (order == CONCURRENT)
        barrier(e, r, 1);
    trace[8] = park_task(POOL, e->lease, key, ptr);
    CHECK(trace[8] == future);
    if (order == LATE) {
        trace[12] = p[7+id];
        CHECK(trace[12] == ((trace[6] & ~UINT64_C(0xff0000)) | 32));
        CHECK(dispatch(POOL, e->lease, future, witness) == 0);
        barrier(e, r, 1);
    }
    if (order != EARLY) barrier(e, r, 2);
    trace[10] = p[7+id];
    CHECK(trace[10] == (key & ~UINT64_C(0xff0000)));
    trace[13] = park_task(POOL, e->lease, key, ptr);
    CHECK(trace[13] == 0);
    trace[15] = 1;
    return trace[8];
}

__attribute__((noipa)) static void signal_task(struct event *e, word r, word witness) {
    word *trace = log_entry(CPU, r);
    barrier(e, r, 1);
    const word *other = log_entry(CPU ^ 1, r);
    word key = other[3];
    word tag = other[6];
    word id = id_of(key);
    word *p = slot(id);
    trace[0] = 2;
    trace[1] = other[1];
    trace[2] = other[2];
    trace[3] = tag;
    trace[5] = notify_event(POOL, key, tag ^ 12, witness);
    CHECK(trace[5] == 0);
    if (r >= 2) {
        const word *old = log_entry(CPU ^ 1, r-2);
        trace[6] = notify_event(POOL, old[3], old[6], witness);
        CHECK(trace[6] == 0);
    }
    trace[8] = __atomic_load_n(p+7+id, __ATOMIC_SEQ_CST);
    trace[4] = notify_event(POOL, key, tag, witness);
    trace[9] = __atomic_load_n(p+7+id, __ATOMIC_SEQ_CST);
    CHECK(trace[4] == 1 || trace[4] == 2);
    trace[7] = notify_event(POOL, key, tag, witness);
    CHECK(trace[7] == 0);
    barrier(e, r, 2);
    trace[15] = 1;
}
