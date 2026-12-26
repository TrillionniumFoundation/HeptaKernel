/* SPDX-License-Identifier: GPL-2.0-only */
/* The IRQ callback publishes the receipt, without exporting a way to
 * issue one from the controller. All observations below are passive. */
extern word pending_ticket(word, word, word, word);
extern word claim_return(word, word, word, word, word);
static word return_sp;

__attribute__((noipa)) static word claim_selection(word r, word witness) {
    word key = pending_ticket(POOL, witness);
    word id = id_of(key);
    word *p = slot(id);
    word *receipt = final_state.retained+48*ROUNDS+8*((CPU/2)*ROUNDS+r);
    receipt[0] = key;
    receipt[1] = pool[384+CPU];
    receipt[2] = pool[447+id];
    receipt[3] = p[4];
    receipt[4] = p[5];
    CHECK(receipt[1] == (key | 2) && receipt[2] == (key | 1));
    CHECK(receipt[3] == (key | 2) && receipt[4] >= base(id)+128 && receipt[4] <= top(id)-56);
    CHECK(retire(POOL, key, key+(1<<24), witness) == 0);
    CHECK(claim_return(POOL, key-(1<<24), witness) == 0);
    CHECK(claim_return(POOL, key+(1<<24), witness) == 0);
    CHECK(claim_return(POOL, key, witness+1) == 0);
    CHECK(p[4] == receipt[3] && p[5] == receipt[4]);
    return_sp = receipt[5] = claim_return(POOL, key, witness);
    receipt[6] = pool[447+id];
    receipt[7] = p[7+id];
    CHECK(return_sp == receipt[4] && receipt[6] == (key | 4) && receipt[7] == key+(1<<24));
    CHECK(!pool[384+CPU] && !p[4] && !p[5]);
    CHECK(!pending_ticket(POOL, witness) && !claim_return(POOL, key, witness));
    return key;
}
