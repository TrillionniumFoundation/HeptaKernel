/* SPDX-License-Identifier: GPL-2.0-only */
extern word completion_open(word, word, word, word, word);
extern word completion_arm(word, word, word, word, word, word);
extern word completion_post(word, word, word, word, word, word);
extern word irq_wait(word, word, word, word, word, word);
extern word irq_callback(word);
extern void irq_enter(void);
extern word ipi_install(word, word, word);
extern word ipi_wait(word, word);
extern word ipi_ap1(word), ipi_ap2(word), ipi_ap3(word);

static const word *ap_log(word cpu, word r) {
    return arena+1024*cpu+512+10*r;
}

static void install_receiver(void) {
    word gate = (word)(uintptr_t)irq_enter;
    word handler = (word)(uintptr_t)(CPU == 1 ? ipi_ap1 : CPU == 2 ? ipi_ap2 : ipi_ap3);
    CHECK(ipi_install(CPU ^ 1, gate, handler) == 0);
    CHECK(ipi_install(CPU, 0, handler) == 0);
    CHECK(ipi_install(CPU, gate, 0) == 0);
    CHECK(ipi_wait(CPU, ROUNDS) == 0);
    if (CPU) CHECK(ipi_install(CPU, gate, handler) == 48+CPU);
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
    record[3] = 1;
    trace[0] = 1;
    trace[1] = key;
    trace[2] = pool[2];
    trace[3] = CPU;
    trace[4] = completion_open(POOL, key, witness);
    CHECK(trace[2] == r && trace[4] == (key>>24));
    if (CPU == 1 && !(r & 1))
        CHECK(completion_post(POOL, key, 1, witness) == 1);
    trace[5] = cell[1];
    trace[6] = completion_arm(POOL, key, key, ptr);
    trace[7] = cell[2];
    trace[8] = p[3];
    trace[9] = p[7+id];
    CHECK(trace[6] == key+(1<<24) && trace[7] == key && p[2] == key);
    CHECK(trace[8] == r+1 && trace[9] == ((key & ~UINT64_C(0xff0000)) | 1));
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
    trace[14] = pool[2];
    CHECK(trace[10] == trace[6] && !p[2] && !p[3]);
    CHECK(!cell[1] && !cell[2] && cell[3] == key && trace[14] == r+1);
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
    CHECK(trace[4] == key && trace[5] == r+1);
    word gate = (word)(uintptr_t)irq_enter;
    word handler = (word)(uintptr_t)irq_callback;
    word base_addr = (word)(uintptr_t)pool;
    if (CPU == 0) {
        CHECK(irq_wait(ROOT, 36863, CPU, gate, handler, base_addr) == 0);
        CHECK(irq_wait(ROOT, 36864, CPU, gate, handler, base_addr+4096) == 0);
        trace[6] = irq_wait(ROOT, 36864, CPU, gate, handler, base_addr);
        CHECK(trace[6] == r+1);
        trace[7] = arena[512+8*r];
        trace[8] = arena[513+8*r];
        CHECK(trace[7] == key && trace[8] == (key | ((r & 1) ? 2 : 1)));
    } else {
        CHECK(CPU == 3 && irq_wait(ROOT, 36864, CPU, gate, handler, base_addr) == 0);
        CHECK(ipi_wait(CPU, r+1) == 0);
        trace[6] = ipi_wait(CPU, r);
        trace[7] = ap_log(CPU, r)[0];
        trace[8] = ap_log(CPU, r)[1];
        CHECK(trace[6] == r+1 && trace[7] == key && trace[8] == (key | 2));
    }
    trace[9] = p[2];
    trace[10] = pool[2];
    trace[11] = pool[128+4*(id-1)+3];
    trace[12] = p[2];
    trace[13] = p[3];
    CHECK(!trace[9] && trace[10] == r+1 && trace[11] == key);
    CHECK(!trace[12] && !trace[13]);
    barrier(e, r, 2);
    trace[15] = 1;
}
