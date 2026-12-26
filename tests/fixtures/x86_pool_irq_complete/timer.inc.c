/* SPDX-License-Identifier: GPL-2.0-only */
extern word completion_open(word, word, word, word, word);
extern word completion_arm(word, word, word, word, word, word);
extern word completion_post(word, word, word, word, word, word);
extern void irq_enter(void);
extern word ipi_install(word, word, word);
extern word ipi_wait(word, word);
extern word ipi_ap0(word), ipi_ap1(word), ipi_ap2(word), ipi_ap3(word);

static const word *ap_log(word cpu, word r) {
    return arena+1024*cpu+512+10*r;
}

static void install_receiver(void) {
    word gate = (word)(uintptr_t)irq_enter;
    word handler = (word)(uintptr_t)(CPU == 0 ? ipi_ap0 : CPU == 1 ? ipi_ap1 :
                                    CPU == 2 ? ipi_ap2 : ipi_ap3);
    CHECK(ipi_install(CPU ^ 1, gate, handler) == 0);
    CHECK(ipi_install(CPU, 0, handler) == 0);
    CHECK(ipi_install(CPU, gate, 0) == 0);
    CHECK(ipi_wait(CPU, ROUNDS) == 0);
    CHECK(ipi_install(CPU, gate, handler) == 48+CPU);
}

static word carry(word r) {
    return ((r >> 2) ^ (r >> 3)) & 1;
}

static word delay(word r) {
    if (CPU < 2 && ((r & 1) || carry(r))) return 1;
    return CPU < 2 ? 3-(r % 3) : 1+(r % 3);
}

static void barrier(struct event *, word, unsigned);

static word *irq_log(word cpu, word r) {
    return final_state.retained+16*(cpu*ROUNDS+r);
}

__attribute__((noipa)) static word wait_cycle(struct event *e, word key,
                                              word *record, word witness) {
    word r = current;
    word id = id_of(key);
    word *p = slot(id);
    word *cell = pool+128+4*(id-1);
    word *trace = irq_log(CPU, r);
    word ptr = (word)(uintptr_t)record;
    record[2] = 1;
    record[3] = delay(r);
    trace[0] = 1;
    trace[1] = key;
    trace[2] = pool[2+CPU/2];
    trace[3] = CPU;
    trace[4] = completion_open(POOL, key, witness);
    CHECK(trace[4] == (key>>24));
    if (CPU == 1 && !(r & 1) && !carry(r))
        CHECK(completion_post(POOL, key, 1, witness) == 1);
    trace[5] = cell[1];
    if (CPU == 1 && (r & 1) && carry(r)) {
        CHECK(trace[5] == (arena[3272+r-1] == 1));
    } else {
        CHECK(trace[5] == (CPU == 1 && !(r & 1) && !carry(r)));
    }
    trace[6] = completion_arm(POOL, key, key, ptr);
    trace[7] = cell[2];
    trace[8] = p[3];
    trace[9] = p[7+id];
    CHECK(trace[6] == key+(1<<24) && trace[7] == key && p[2] == key);
    CHECK(trace[8] == trace[2]+delay(r) && trace[9] == ((key & ~UINT64_C(0xff0000)) | 1));
    CHECK(dispatch(POOL, e->lease, trace[6], witness) == 0);
    barrier(e, r, 1);
    CHECK(ipi_wait(CPU, r+1) == 0);
    CHECK(ipi_wait(CPU, r) == r+1);
    CHECK(ap_log(CPU, r)[0] == key);
    barrier(e, r, 2);
    trace[10] = p[7+id];
    trace[11] = cell[1];
    trace[12] = cell[2];
    trace[13] = cell[3];
    trace[14] = pool[2+CPU/2];
    CHECK(trace[10] == trace[6] && !p[2] && !p[3]);
    if (CPU == 1 && (r & 1) != carry(r)) {
        word posted = arena[3272+r];
        word result = ap_log(0, r)[1];
        CHECK((posted == key && result == (key | 1) && !cell[1]) ||
              (posted == 1 && result == (key | 2) && cell[1] == 1));
    } else {
        CHECK(!cell[1]);
    }
    CHECK(!cell[2] && cell[3] == key && trace[14] == trace[2]+(trace[5] ? 1 : delay(r)));
    trace[15] = 1;
    return trace[6];
}

__attribute__((noipa)) static void signal_task(struct event *e, word r, word witness) {
    (void)witness;
    word *trace = irq_log(CPU, r);
    barrier(e, r, 1);
    const word *other = irq_log(CPU ^ 1, r);
    word key = other[1];
    word id = id_of(key);
    word *p = slot(id);
    trace[0] = 2;
    trace[1] = key;
    trace[2] = other[2];
    trace[3] = CPU;
    trace[4] = p[2];
    trace[5] = p[3];
    CHECK(trace[4] == key && trace[5] == trace[2]+delay(r));
    CHECK(ipi_wait(CPU, r+1) == 0);
    trace[6] = ipi_wait(CPU, r);
    trace[7] = ap_log(CPU, r)[0];
    trace[8] = ap_log(CPU, r)[1];
    CHECK(trace[6] == r+1 && trace[7] == key);
    if (CPU == 0 && (r & 1) != carry(r)) {
        CHECK(trace[8] == (key | 1) || trace[8] == (key | 2));
    } else {
        CHECK(trace[8] == (key | (other[5] ? 1 : 2)));
    }
    trace[9] = p[2];
    trace[10] = pool[2+CPU/2];
    trace[11] = pool[128+4*(id-1)+3];
    trace[12] = p[2];
    trace[13] = p[3];
    CHECK(!trace[9] && trace[10] == trace[2]+(other[5] ? 1 : delay(r)) && trace[11] == key);
    CHECK(!trace[12] && !trace[13]);
    barrier(e, r, 2);
    trace[15] = 1;
}
