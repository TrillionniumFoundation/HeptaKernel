    /* SPDX-License-Identifier: GPL-2.0-only */
    if (n < 2) {
        word kind = (current/4+CPU/2) % 4;
        word second = current & 1;
        word record[4] = {row->selected, row->saved, 1, 0};
        word ptr = (word)(uintptr_t)record;
        if (n) trace += 32;
        trace[0] = key;
        trace[1] = pool[2+CPU/2];
        if (!n) {
            trace[2] = completion_open(POOL, e->lease, witness);
        } else {
            CHECK(!completion_open(POOL, e->lease, witness));
            trace[2] = cell[0];
        }
        CHECK(trace[2] == (e->lease>>24));
        if (!second && ((kind == 1 && n) || (kind == 3 && !n)))
            CHECK(completion_post(POOL, e->lease, 1, witness) == 1);
        trace[3] = cell[1];
        CHECK(!owner_submit(POOL, e->lease, key, ptr));
        record[3] = kind == 0 ? (second ? 1 : 3) : kind == 1 ? (second || n ? 3 : 1) :
                    kind == 2 ? 2 : (n ? 2 : 3);
        trace[4] = record[3];
        row->old_arg = record[0];
        if (n) {
            CHECK(!owner_submit(POOL, e->lease, key-(1<<24), ptr));
            CHECK(!owner_submit(POOL, key, key, ptr));
        }
        trace[5] = owner_submit(POOL, e->lease, key, ptr);
        trace[6] = pool[447+id];
        trace[7] = cell[2];
        trace[8] = p[3];
        trace[9] = p[7+id];
        CHECK(trace[5] == key+(1<<24) && trace[6] == (key | 1));
        CHECK(!pool[384+CPU] && trace[7] == key && p[2] == key);
        CHECK(trace[8] == trace[1]+trace[4] && trace[9] == ((key & ~UINT64_C(0xff0000)) | 1));
        CHECK(!dispatch(POOL, e->lease, trace[5], witness));
        CHECK(!owner_submit(POOL, e->lease, key, ptr));
        row->result = trace[5] >> 24;
        row->finished = 1;
