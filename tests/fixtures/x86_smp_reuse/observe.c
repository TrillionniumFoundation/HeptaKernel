// SPDX-License-Identifier: GPL-2.0-only
/* Add one bounded lifetime after the unmodified retirement fixture. */
#ifdef PROBE
#include <stdint.h>
const uint64_t probe = PROBE;
uint64_t snapshots[2][2048] __attribute__((section(".capture")));
#else
#define guest_0 initial_0
#define guest_1 initial_1
#define guest_2 initial_2
#define guest_3 initial_3
#include "../x86_smp_reclaim/observe.c"
#undef guest_0
#undef guest_1
#undef guest_2
#undef guest_3

extern const word probe;
extern word snapshots[2][2048];
extern word reserve_slot(word, word, word, word, word, word);
extern word activate_slot(word, word, word, word, word, word);

enum { ORDINARY, STALE_TICKET, EXHAUSTED, OLD_GENERATION, OTHER_CPU };
#define BODY NAME(fresh_body, PAIR)
static _Alignas(4096) word edge_arena[4608];
static word fresh_control, fresh_sp;

struct receipt {
    word mode, cpu, prior_phase, prior_ticket, request_gen, witness, reserved, held;
    word activated, idle, committed, claimed, visits, checked, limit_phase, limit_ready;
    struct observation steps[2];
};
_Static_assert(sizeof(struct receipt) == 112*8, "receipt size");

/* The arena has six unused pages following the pair records. */
#define RECEIPT ((struct receipt *)(void *)(arena+1536+PAIR*1536))

static _Noreturn void BODY(void) {
    volatile word self[3] = {2, UINT64_C(0x5482bc77003f64d2), 0};
    word local = (word)(uintptr_t)self;
    CHECK(local >= base(0)+128 && local <= top(0)-sizeof(self));
    for (word visit = 0; visit < 2; ++visit) {
        struct observation *row = &RECEIPT->steps[visit];
        word key = row->ticket;
        CHECK(PAGE[9] == key && self[0] == 2 && self[2] == visit);
        row->control = fresh_control;
        frame(row->control_frame, fresh_control, LOW(row->owner), LOW(row->owner)+65536);
        row->local = local;
        row->marker = self[1] = advance(self[1], key);
        row->visits = ++self[2];
        row->action = visit ? 128 : 3;
        arm(2, key);
        measured_switch(&fresh_sp, fresh_control);
        CHECK(!visit && self[1] == row->marker && self[2] == 1);
        live(RECEIPT->steps[1].task_live, 2, key);
    }
    CHECK(0);
    __builtin_unreachable();
}

__attribute__((noipa)) static void run_new(word cpu, word generation) {
    struct receipt *r = RECEIPT;
    for (word visit = 0; visit < 2; ++visit) {
        struct observation *row = &r->steps[visit];
        word key = ready_take(READY, cpu, 1);
        row->owner = cpu;
        row->ticket = key;
        row->prior = PAGE[79];
        row->authorization = key-(UINT64_C(1)<<24);
        CHECK(((key >> 8) & 255) == 2 && (key >> 24) == generation+1+visit);
        ++r->claimed;
        word old = capture.rows[ROUNDS-1].ticket;
        CHECK(stack_choose(READY, TABLE, old, cpu ^ 1) == 0);
        CHECK(ready_finish(READY, old, 128) == 0);
        row->entered = stack_choose(READY, TABLE, row->authorization, cpu);
        CHECK(row->entered == 0 && ready_finish(READY, row->authorization, 3) == 0);
        if (probe == STALE_TICKET) return;
        row->selected = stack_choose(READY, TABLE, key, cpu);
        CHECK(row->selected == fresh_sp && row->selected == row->prior);
        CHECK(row->selected >= base(0)+128 && row->selected <= top(0)-FRAME_BYTES);
        row->peak = PAGE[72+256+cpu];
        arm(0, key);
        measured_switch(&fresh_control, row->selected);
        live(row->control_live, 0, key);
        CHECK(row->control == fresh_control && row->action == (visit ? 128 : 3));
        row->saved = fresh_sp;
        frame(row->task_frame, fresh_sp, base(0), top(0));
        ++r->visits;
        if (!visit) {
            row->old_arg = row->selected;
            row->result = stack_save(TABLE, key, cpu, row->selected, fresh_sp);
            CHECK(row->result == generation+2);
        }
        row->finished = ready_finish(READY, key, row->action);
        CHECK(row->finished == 1 && stack_inspect(READY, TABLE, key, cpu) == 0);
        row->ready_after = PAGE[9];
        row->recorded = PAGE[79];
    }
    CHECK(ready_take(READY, cpu, 1) == 0 && ready_wake(READY, 2, 3) == 0);
}

/* A separate, otherwise consistent terminal record models the last free
 * generation that has room for only one claim. The real record stays put. */
static void exhausted(word cpu, word generation, word witness) {
    word *slot = edge_arena+512*(PAIR+1);
    for (unsigned i = 0; i < 512; ++i) slot[i] = PAGE[i];
    slot[0] = generation*8-4;
    slot[2] = slot[3] = slot[6] = generation;
    slot[8] = (generation << 24) | 384;
    RECEIPT->limit_phase = slot[0];
    RECEIPT->limit_ready = slot[8];
    RECEIPT->reserved = reserve_slot((word)(uintptr_t)edge_arena, 36864, cpu,
                                     generation, POOL, witness);
    CHECK(RECEIPT->reserved == 0);
    for (unsigned i = 0; i < 512; ++i) {
        word expected = PAGE[i];
        if (!i) expected = generation*8-4;
        if (i == 2 || i == 3 || i == 6) expected = generation;
        if (i == 8) expected = (generation << 24) | 384;
        CHECK(slot[i] == expected);
    }
}

__attribute__((noipa)) static word sequence(word cpu) {
    word admitted = dispatch(cpu);
    CHECK(admitted == cpu+1 && rendezvous(ROOT, cpu, 2) == 2);
    if ((cpu & 1) != (probe == EXHAUSTED || probe == OTHER_CPU)) return admitted;

    volatile word anchor = cpu + 73;
    struct receipt *r = RECEIPT;
    r->mode = probe;
    r->cpu = cpu;
    r->prior_phase = PAGE[0];
    r->prior_ticket = PAGE[8];
    r->witness = (word)(uintptr_t)&anchor;
    r->request_gen = probe == EXHAUSTED ? (UINT64_C(1)<<39)-2 :
                     (probe == OLD_GENERATION ? ROUNDS-1 : ROUNDS+1);
    if (probe == EXHAUSTED)
        exhausted(cpu, r->request_gen, r->witness);
    else
        r->reserved = reserve_slot(ROOT, 36864, cpu, r->request_gen, POOL, r->witness);

    word accepted = capture.retirement.result != 0 && (probe == ORDINARY || probe == STALE_TICKET);
    CHECK(r->reserved == (accepted ? base(0) : 0));
    volatile struct stack *s = &stacks[0];
    if (accepted) {
        r->held = PAGE[6];
        CHECK(!PAGE[7] && !PAGE[9]);
        CHECK(reserve_slot(ROOT, 36864, cpu, r->request_gen, POOL, r->witness) == 0);
        for (unsigned i = 0; i < 16; ++i) s->bytes[i] = fence(2, GUARD+i);
        s->bytes[STACK_BYTES/8-2] = (word)(uintptr_t)&BODY;
        fresh_sp = top(0)-64;
        r->activated = activate_slot(ROOT, 36864, cpu, r->request_gen, POOL, r->witness);
        CHECK(r->activated == ROUNDS+2);
        r->idle = PAGE[9];
        r->committed = PAGE[6];
        CHECK(activate_slot(ROOT, 36864, cpu, r->request_gen, POOL, r->witness) == 0);
        run_new(cpu, r->request_gen);
        for (unsigned i = 0; i < 16; ++i) CHECK(s->bytes[i] == fence(2, GUARD+i));
    }
    for (unsigned i = 0; i < STACK_BYTES/8; ++i) {
        snapshots[PAIR][i] = s->bytes[i];
        if (!accepted) CHECK(snapshots[PAIR][i] == capture.retirement.after[i]);
    }
    for (unsigned i = 0; i < GUARD; ++i) {
        CHECK(s->below[i] == capture.guards[0][i]);
        CHECK(s->above[i] == capture.guards[0][GUARD+i]);
    }
    CHECK(PAGE[0] == r->prior_phase && PAGE[8] == r->prior_ticket && anchor == cpu+73);
    controller_fence(cpu, 0);
    r->checked = 1;
    return admitted;
}

#if PAIR == 0
word guest_0(void) { return sequence(0); }
word guest_1(void) { return sequence(1); }
#else
word guest_2(void) { return sequence(2); }
word guest_3(void) { return sequence(3); }
#endif
#endif
