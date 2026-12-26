/* SPDX-License-Identifier: GPL-2.0-only */
extern word signal_waiter(word, word, word, word, word);

/* A timer controller injects an external completion after both workers
 * have parked their tasks. No task preposts its own completion. */
__attribute__((noipa)) static void inject_signal(word round, word ticket, word witness)
{
    word phase = (round/4+CPU/2) % 4;
    if (!((phase == 1 && round%4 == 1) || (phase == 3 && round%4 == 0)))
        return;
    word id = id_of(ticket);
    word *p = slot(id);
    word *cell = pool+128+4*(id-1);
    word *record = final_state.retained+66*ROUNDS+8*(round+ROUNDS*(CPU/2));
    record[0] = ticket;
    record[1] = cell[1];
    record[2] = cell[2];
    record[3] = pool[447+id];
    record[4] = p[2];
    record[5] = p[7+id];
    CHECK(!record[1] && record[2] == ticket && record[3] == (ticket | 1));
    CHECK(record[4] == ticket && record[5] == ((ticket & ~UINT64_C(0xff0000)) | 1));
    CHECK(!signal_waiter(POOL, ticket-(1<<24), witness));
    CHECK(!signal_waiter(POOL, ticket+(1<<24), witness));
    CHECK(!signal_waiter(POOL, ticket, 0));
    record[6] = signal_waiter(POOL, ticket, witness);
    record[7] = cell[1];
    CHECK(record[6] == ticket && record[7] == 1 && cell[2] == ticket);
    CHECK(!signal_waiter(POOL, ticket, witness));
}
