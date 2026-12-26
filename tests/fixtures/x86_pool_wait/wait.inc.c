/* SPDX-License-Identifier: GPL-2.0-only */
extern word wait_prepare(word, word, word, word, word, word);
extern word wait_commit(word, word, word, word, word, word);
extern word wait_wake(word, word, word, word, word, word);
static void barrier(struct event *, word, unsigned);

static word *wait_record(word cpu, word round) {
    /* This campaign uses the capture's unused 16 KiB tail as a wait log. */
    return final_state.retained + 16*(cpu*ROUNDS+round);
}

enum { WAKE_FIRST, COMMIT_FIRST, CONCURRENT };

__attribute__((noipa)) static word wait_cycle(struct event *e, word key,
                                              word *record, word witness) {
    word r = current;
    word id = id_of(key);
    word *trace = wait_record(CPU, r);
    word kind = 1+((r/2+id) & 1);
    word order = (r+id) % 3;
    word future = key+(1<<24);
    word *p = slot(id);
    trace[0] = 1;
    trace[1] = kind;
    trace[2] = order;
    trace[3] = key;
    trace[4] = record[0];
    trace[5] = record[1];
    record[2] = kind;
    word ptr = (word)(uintptr_t)record;
    trace[6] = wait_prepare(POOL, e->lease, key, ptr);
    trace[7] = p[7+id];
    CHECK(trace[6] == (key | kind) && trace[7] == trace[6]);
    trace[11] = dispatch(POOL, e->lease, future, witness);
    CHECK(trace[11] == 0);
    if (order == COMMIT_FIRST) {
        trace[8] = wait_commit(POOL, e->lease, key, witness);
        trace[12] = p[7+id];
        CHECK(trace[8] == future && trace[12] == (trace[6] & ~UINT64_C(0xff0000)));
        CHECK(dispatch(POOL, e->lease, future, witness) == 0);
    }
    barrier(e, r, 1);
    if (order == CONCURRENT)
        trace[8] = wait_commit(POOL, e->lease, key, witness);
    barrier(e, r, 2);
    trace[9] = p[7+id];
    if (order == WAKE_FIRST) {
        CHECK(trace[9] == key && dispatch(POOL, e->lease, future, witness) == 0);
        trace[8] = wait_commit(POOL, e->lease, key, witness);
    }
    trace[10] = p[7+id];
    CHECK(trace[8] == future && trace[10] == (key & ~UINT64_C(0xff0000)));
    trace[13] = wait_commit(POOL, e->lease, key, witness);
    CHECK(trace[13] == 0);
    trace[15] = 1;
    return trace[8];
}

__attribute__((noipa)) static void signal_task(struct event *e, word r, word witness) {
    word *trace = wait_record(CPU, r);
    barrier(e, r, 1);
    const word *other = wait_record(CPU ^ 1, r);
    word key = other[3];
    word marked = other[6];
    word id = id_of(key);
    word *p = slot(id);
    trace[0] = 2;
    trace[1] = other[1];
    trace[2] = other[2];
    trace[3] = marked;
    trace[5] = wait_wake(POOL, key, marked ^ 3, witness);
    CHECK(trace[5] == 0);
    if (r >= 2) {
        const word *old = wait_record(CPU ^ 1, r-2);
        trace[6] = wait_wake(POOL, old[3], old[6], witness);
        CHECK(trace[6] == 0);
    }
    /* The owner may concurrently commit. Read through a lock-free aligned
     * word so the two observations can straddle that transition. */
    trace[8] = __atomic_load_n(p+7+id, __ATOMIC_SEQ_CST);
    trace[4] = wait_wake(POOL, key, marked, witness);
    trace[9] = __atomic_load_n(p+7+id, __ATOMIC_SEQ_CST);
    CHECK(trace[4] == key+(1<<24));
    trace[7] = wait_wake(POOL, key, marked, witness);
    CHECK(trace[7] == 0);
    barrier(e, r, 2);
    trace[15] = 1;
}
