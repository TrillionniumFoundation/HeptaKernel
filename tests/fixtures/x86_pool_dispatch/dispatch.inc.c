    /* SPDX-License-Identifier: GPL-2.0-only */
    /* Controller-side exercise of the combined HIA operations. The
     * record is live on the controller, never on the task's stack. */
    word key = e->lease;
    word record[2];
    word record_ptr = (word)(uintptr_t)record;
    for (word n = 0; n < 2; ++n) {
        struct observation *row = &e->steps[n];
        row->ticket = key;
        CHECK(dispatch(POOL, e->lease, key-(1<<24), witness) == 0);
        CHECK(retire(POOL, e->lease, key, witness) == 0);
        row->selected = dispatch(POOL, e->lease, key, witness);
        CHECK(row->selected == task_sp && row->selected >= base(id)+128);
        CHECK(row->selected <= top(id)-56 && p[7+id] == key);
        CHECK(dispatch(POOL, e->lease, key, witness) == 0);
        visit = n;
        arm(0, key);
        measured_switch(&control_sp, row->selected);
        live(row->control_live, 0, key);
        row->saved = task_sp;
        frame(row->task_frame, task_sp, base(id), top(id));
        CHECK(control_sp == row->control && p[7+id] == key);
        inspect_slot(id, 0);
        ++e->guard_checks;
        mine.switches += 2;
        row->peak = p[328+CPU];
        CHECK(row->action == (n ? 128 : 3));
        CHECK(retire(POOL, e->lease, key-(1<<24), witness) == 0);
        if (row->action == 3) {
            record[0] = row->selected+16;
            record[1] = row->saved;
            CHECK(suspend(POOL, e->lease, key, record_ptr) == 0);
            row->old_arg = record[0] = row->selected;
            word next = suspend(POOL, e->lease, key, record_ptr);
            row->finished = next == key+(1<<24);
            CHECK(row->finished);
            CHECK(suspend(POOL, e->lease, key, record_ptr) == 0);
            row->result = next >> 24;
            key = next;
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
