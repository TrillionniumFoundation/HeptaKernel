/* SPDX-License-Identifier: GPL-2.0-only */
/* Task selection and mailbox transitions are in HIA. AP1 consumes the
 * selected ticket and incoming stack from its interrupt callback. */
extern word owner_submit(word, word, word, word, word, word);

__attribute__((noipa)) static void execute(struct event *e, word witness, word n, word r) {
    word id = id_of(e->lease);
    word *p = slot(id);
    word *cell = pool+128+4*(id-1);
    word *trace = final_state.retained+16*current;
    struct observation *row = &e->steps[n];
    word key = row->ticket = e->lease+(n << 24);
    CHECK(dispatch(POOL, e->lease, key-(1<<24), witness) == 0);
    if (!n) {
        e->previous = history[id-1].lease;
        e->previous_end = history[id-1].ticket;
        e->reserved = p[0];
        e->prior_ready = p[7+id];
        CHECK(e->reserved == (e->lease | 1) && !p[1]);
        inspect_slot(id, 1);
        ++e->guard_checks;
        for (word i = 1024; i < 1040; ++i)
            p[i] = fence(id, i);
        p[3070] = (word)(uintptr_t)task_body;
        task_sp = e->entry = activate(POOL, e->lease, witness);
        CHECK(task_sp == top(id)-64 && p[0] == (e->lease | 2));
        CHECK(cancel_slot(POOL, e->lease, witness) == 0);
        row->selected = dispatch(POOL, e->lease, key, witness);
    } else {
        task_sp = e->steps[0].saved;
        row->selected = ap_log(CPU, r)[1];
        trace[10] = r+1;
        trace[11] = pool[64+CPU];
        trace[12] = pool[447+id];
        trace[13] = p[7+id];
        trace[14] = cell[3];
        trace[15] = row->selected;
        CHECK(ap_log(CPU, r)[0] == e->lease && trace[11] == id);
        CHECK(trace[12] == (e->lease | 4) && trace[14] == e->lease);
        CHECK(!p[2] && !p[3] && !cell[1] && !cell[2] && !pool[384+CPU]);
    }
    CHECK(row->selected == task_sp && row->selected >= base(id)+128);
    CHECK(row->selected <= top(id)-56 && p[7+id] == key);
    CHECK(dispatch(POOL, e->lease, key, witness) == 0);
    visit = n;
    arm(0, key);
    measured_switch(&control_sp, row->selected);
    live(row->control_live, 0, key);
    row->saved = task_sp;
    frame(row->task_frame, task_sp, base(id), top(id));
    CHECK(control_sp == row->control && p[7+id] == key && row->action == (n ? 128 : 3));
    inspect_slot(id, 0);
    ++e->guard_checks;
    mine.switches += 2;
    row->peak = p[328+CPU];
    CHECK(retire(POOL, e->lease, key-(1<<24), witness) == 0);
    if (!n) {
        word kind = (r/2) % 4;
        word record[4] = {row->selected, row->saved, 1, 0};
        word ptr = (word)(uintptr_t)record;
        trace[0] = key;
        trace[1] = pool[2];
        trace[2] = completion_open(POOL, key, witness);
        CHECK(trace[2] == (key>>24));
        if (kind == 1 && id == 1)
            CHECK(completion_post(POOL, key, 1, witness) == 1);
        trace[3] = cell[1];
        CHECK(owner_submit(POOL, key, key, ptr) == 0);
        trace[4] = record[3] = 1+((kind == 0 && id == 1) || (kind == 2 && id == 2));
        row->old_arg = record[0];
        trace[5] = owner_submit(POOL, key, key, ptr);
        trace[6] = pool[447+id];
        trace[7] = cell[2];
        trace[8] = p[3];
        trace[9] = p[7+id];
        CHECK(trace[5] == key+(1<<24) && trace[6] == (key | 1));
        CHECK(!pool[384+CPU] && trace[7] == key && p[2] == key);
        CHECK(trace[8] == trace[1]+trace[4] && trace[9] == ((key & ~UINT64_C(0xff0000)) | 1));
        CHECK(dispatch(POOL, key, trace[5], witness) == 0);
        CHECK(owner_submit(POOL, key, key, ptr) == 0);
        row->result = trace[5] >> 24;
        row->finished = 1;
    } else {
        e->owner_ticket = key;
        e->owner_ack = retire(POOL, e->lease, key, witness);
        row->finished = e->owner_ack == key;
        CHECK(row->finished && p[1] == key);
        CHECK(retire(POOL, e->lease, key, witness) == 0);
        CHECK(dispatch(POOL, e->lease, key, witness) == 0);
    }
    row->ready_after = p[7+id];
}

    for (word r = 0; r < ROUNDS; r += 2) {
        struct event *e = &mine.events[r];
        e[0].witness = e[1].witness = witness;
        barrier(e, r, 0);
        if (CPU == 1) {
            for (word i = 0; i < 2; ++i) {
                current = r+i;
                e[i].lease = reserve(POOL, i+1, witness);
                CHECK(id_of(e[i].lease) == i+1);
                ++mine.wins;
                execute(e+i, witness, 0, r);
            }
        }
        for (word i = 0; i < 2; ++i) {
            word round = r+i;
            if (i) barrier(e+i, round, 0);
            barrier(e+i, round, 1);
            if (CPU == 0) {
                word *trace = final_state.retained+16*ROUNDS+8*round;
                trace[0] = pool[448];
                trace[1] = pool[449];
                trace[2] = slot(1)[2];
                trace[3] = slot(2)[2];
                trace[4] = pool[65];
                trace[5] = pool[2];
                trace[6] = slot(1)[8];
                trace[7] = slot(2)[9];
                CHECK((word)(trace[2] != 0)+(trace[3] != 0) == 2-i);
                CHECK(!pool[385] && trace[5] == round);
            }
            if (CPU < 2) {
                CHECK(ipi_wait(CPU, round+1) == 0);
                CHECK(ipi_wait(CPU, round) == round+1);
            }
            barrier(e+i, round, 2);
            if (CPU == 1) {
                word id = id_of(ap_log(CPU, round)[0]);
                CHECK(ap_log(0, round)[0] == e[id-1].lease);
                current = r+id-1;
                execute(e+id-1, witness, 1, round);
            }
            barrier(e+i, round, 3);
            check_low(0);
            CHECK(anchor == CPU+1);
            mine.rounds = round+1;
        }
        if (CPU == 0) {
            collect_peer(e, r, witness);
            collect_peer(e+1, r+1, witness);
        }
    }
