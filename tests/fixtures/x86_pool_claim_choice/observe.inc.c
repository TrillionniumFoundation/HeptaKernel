/* SPDX-License-Identifier: GPL-2.0-only */
extern word claim_choice(word, word, word, word, word, word);
static word return_sp;

__attribute__((noipa)) static word claim_selection(word r, word witness)
{
    struct event *events = &mine.events[r & ~UINT64_C(3)];
    word leases[2] = {events[0].lease, events[1].lease};
    word address = (word)(uintptr_t)leases;
    word key = pool[384+CPU] & ~UINT64_C(0xff);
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
    CHECK((p[0] & 255) == 2 && !retire(POOL, p[0]-2, key+(1<<24), witness));
    leases[1] = leases[0];
    CHECK(!claim_choice(POOL, address, 2, witness));
    leases[1] = events[1].lease-(1<<24);
    CHECK(!claim_choice(POOL, address, 2, witness));
    leases[1] = events[1].lease+(1<<24);
    CHECK(!claim_choice(POOL, address, 2, witness));
    leases[1] = events[1].lease;
    CHECK(!claim_choice(POOL, address, 2, witness+1));
    CHECK(!claim_choice(POOL, address+1, 2, witness));
    CHECK(!claim_choice(POOL, address, 0, witness));
    CHECK(p[4] == receipt[3] && p[5] == receipt[4]);
    word result = claim_choice(POOL, address, 2, witness);
    word position = (result >> 16) & 255;
    word offset = result & 65535;
    word turns = result >> 24;
    CHECK(position && position <= 2 && turns <= 1);
    word selected = leases[position-1];
    CHECK(key == selected+(turns<<24));
    return_sp = receipt[5] = (word)(uintptr_t)slot(id_of(selected))+offset;
    receipt[6] = pool[447+id];
    receipt[7] = p[7+id];
    CHECK(return_sp == receipt[4] && receipt[6] == (key | 4) && receipt[7] == key+(1<<24));
    CHECK(!pool[384+CPU] && !p[4] && !p[5]);
    CHECK(!claim_choice(POOL, address, 2, witness));
    final_state.retained[64*ROUNDS+(CPU/2)*ROUNDS+r] = selected;
    final_state.retained[82*ROUNDS+(CPU/2)*ROUNDS+r] = result;
    return result;
}

