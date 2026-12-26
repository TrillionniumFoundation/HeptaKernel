// SPDX-License-Identifier: GPL-2.0-only
/* One translation unit per pair. A single retained task alternates between
 * two controllers, then the receiver tests the fixed-pool reclaimer. */
#include <stdint.h>

enum { TASKS = 1, ROUNDS = 16, COUNT = TASKS*ROUNDS, STACK_BYTES = 16384,
       FRAME_BYTES = 56, GUARD = 512 };
enum { NORMAL, MISSING_SENDER, MISSING_RECEIVER, STALE, UNSAFE, WRONG_POOL, ACTIVE, SPLIT };
#define JOIN(a,b) a##_##b
#define NAME(a,b) JOIN(a,b)
#define capture NAME(capture, PAIR)
#define stacks (pool_stacks+PAIR)
#define POOL ((word)(uintptr_t)pool_stacks)
#define switch_input NAME(switch_input, PAIR)
#define switch_output NAME(switch_output, PAIR)
#define measured_switch NAME(measured_switch, PAIR)
typedef uint64_t word;
_Static_assert(sizeof(uintptr_t) == 8 && sizeof(word) == 8, "x86-64 required");

extern word ready_create(word, word, word);
extern word ready_wake(word, word, word, word);
extern word ready_take(word, word, word, word);
extern word ready_finish(word, word, word, word);
extern word stack_choose(word, word, word, word, word, word);
extern word stack_inspect(word, word, word, word, word, word);
extern word stack_init(word, word, word, word, word);
extern word stack_save(word, word, word, word, word, word);
extern void hia_context_switch(word *outgoing_rsp, word incoming_rsp);

extern _Noreturn void report(void);
extern word controllers_low[], arena[];
extern word bind_pool(word, word, word, word, word, word);
extern word acknowledge(word, word, word, word, word, word);
extern word reclaim(word, word, word, word, word, word);
extern word rendezvous(word, word, word);
extern word acquire(word, word, word, word);
extern word enter(word, word, word, word, word, word);
extern word publish(word, word, word, word, word, word);
extern word admit_cpu(word root, word size, word cpu);
#define ROOT ((word)(uintptr_t)arena)
#define LOW(cpu) ((word)(uintptr_t)controllers_low + (cpu)*65536)
#define PAGE (arena+512*(PAIR+1))
#define AUTH(cpu,turn) ROOT, 36864, (cpu), (turn)
extern const word scenario;

struct observation {
    word ticket, selected, control, saved, local, marker, visits;
    word old_arg, result, action, finished, ready_after, peak, depth;
    word control_frame[7], task_frame[7];
    word control_live[6], task_live[6];
    word lease, entered, published, prior, recorded, owner, watermark, authorization;
};
_Static_assert(sizeof(struct observation) == 48*8, "observation layout");

struct retirement {
    word bound, witness[2], ack[2], barrier[2], actor;
    word request_gen, request_pool, request_sp, result;
    word prior_phase, prior_ready, post_phase, post_ready;
    word prior_row[4], checked, padding[3];
    word before[STACK_BYTES/8], after[STACK_BYTES/8];
};

struct {
    word variant, status, count, error, tested, argument, rejected, checks;
    word terminal[8];
    struct observation rows[COUNT];
    word guards[TASKS][1040], low[2][16];
    struct retirement retirement;
} capture __attribute__((section(".capture")));

#define READY ((word)(uintptr_t)(PAGE+8)), 512
#define TABLE ((word)(uintptr_t)(PAGE+72)), 2560
#define CHECK(test) do { if (!(test)) { capture.error = __LINE__; report(); } } while (0)

static const word ids[TASKS] = {1};
struct stack {
    word below[GUARD];
    _Alignas(4096) word bytes[STACK_BYTES/8];
    word above[GUARD];
};
_Static_assert(sizeof(struct stack) == 24576, "slot layout");
#if PAIR == 0
struct stack pool_stacks[2];
#else
extern struct stack pool_stacks[2];
#endif
static word control_sp, task_sp[TASKS];
static volatile word active;

static word base(word pos) {
    return (word)(uintptr_t)stacks[pos].bytes;
}

static word top(word pos) {
    return base(pos) + STACK_BYTES;
}

static word position(word ticket) {
    for (word pos = 0; pos < TASKS; ++pos)
        if (ids[pos] == ((ticket >> 8) & 255))
            return pos;
    CHECK(0);
    __builtin_unreachable();
}

/* A volatile read before and write after an out-of-line call keeps six
 * independent values live. The verifier checks the linked register mapping. */
volatile word switch_input[6], switch_output[6];
__attribute__((noipa)) void measured_switch(word *save, word incoming) {
    word a = switch_input[0];
    word b = switch_input[1];
    word c = switch_input[2];
    word d = switch_input[3];
    word e = switch_input[4];
    word f = switch_input[5];
    hia_context_switch(save, incoming);
    switch_output[0] = a;
    switch_output[1] = b;
    switch_output[2] = c;
    switch_output[3] = d;
    switch_output[4] = e;
    switch_output[5] = f;
}

static word challenge(word owner, word ticket, unsigned lane) {
    return UINT64_C(0xac31000000000000) ^ (owner << 48) ^ ticket ^ (lane+1);
}

static void arm(word owner, word ticket) {
    for (unsigned i = 0; i < 6; ++i) {
        switch_input[i] = challenge(owner, ticket, i);
        switch_output[i] = 0;
    }
}

static void live(word *out, word owner, word ticket) {
    for (unsigned i = 0; i < 6; ++i) {
        out[i] = switch_output[i];
        CHECK(out[i] == challenge(owner, ticket, i));
    }
}

static void frame(word *out, word sp, word lower, word upper) {
    CHECK((sp & 15) == 8 && sp >= lower+128 && sp <= upper-FRAME_BYTES);
    const volatile word *source = (const volatile word *)(uintptr_t)sp;
    for (unsigned i = 0; i < 7; ++i)
        out[i] = source[i];
}

static word advance(word value, word key) {
    return (value ^ key) * UINT64_C(0x100000001b3) + UINT64_C(0x9e3779b97f4a7c15);
}

/* Keep four distinguishable suspended depths. Every suspended call chain
 * keeps its own volatile data live across the context switch. */
__attribute__((noipa)) static void yield_level(word pos, word ticket, unsigned depth) {
    word id = ids[pos];
    volatile word witness[17];
    for (unsigned i = 0; i < 17; ++i)
        witness[i] = advance(ticket+i, id+depth);
    if (depth) {
        yield_level(pos, ticket, depth-1);
    } else {
        arm(id, ticket);
        measured_switch(&task_sp[pos], control_sp);
        live(capture.rows[active].task_live, id, ticket);
    }
    for (unsigned i = 0; i < 17; ++i)
        CHECK(witness[i] == advance(ticket+i, id+depth));
}

static _Noreturn void task_body(void) {
    word pos = position(capture.rows[active].ticket);
    word id = ids[pos];
    volatile word self[3] = {id, UINT64_C(0x123456789abcdef0) ^ id, 0};
    word address = (word)(uintptr_t)self;
    CHECK(address >= base(pos)+128 && address <= top(pos)-sizeof(self));
    for (;;) {
        struct observation *row = &capture.rows[active];
        word key = row->ticket;
        CHECK(self[0] == id && position(key) == pos && PAGE[8] == key);
        CHECK(self[2] < ROUNDS && self[2]+2 == (key >> 24));
        row->control = control_sp;
        word low = LOW(row->owner);
        frame(row->control_frame, control_sp, low, low+65536);
        row->depth = (id + self[2]) % 4;
        row->local = address;
        row->marker = self[1] = advance(self[1], key);
        row->visits = ++self[2];
        row->action = self[2] == ROUNDS ? 128 : 3;
        yield_level(pos, key, (unsigned)row->depth);
        CHECK(self[1] == row->marker && self[2] == row->visits);
    }
}

static word fence(word id, unsigned i) {
    return UINT64_C(0x7eed19f00d000000) ^ ((word)PAIR << 48) ^ (id << 12) ^ i;
}

static void fences(word pos, unsigned init) {
    volatile struct stack *s = &stacks[pos];
    word id = ids[pos];
    for (unsigned i = 0; i < GUARD; ++i) {
        if (init) {
            s->below[i] = fence(id, i);
            s->above[i] = ~fence(id, i);
        }
        capture.guards[pos][i] = s->below[i];
        capture.guards[pos][GUARD+i] = s->above[i];
        CHECK(capture.guards[pos][i] == fence(id, i));
        CHECK(capture.guards[pos][GUARD+i] == ~fence(id, i));
    }
    for (unsigned i = 0; i < 16; ++i) {
        if (init) s->bytes[i] = fence(id, GUARD+i);
        capture.guards[pos][2*GUARD+i] = s->bytes[i];
        CHECK(capture.guards[pos][2*GUARD+i] == fence(id, GUARD+i));
    }
    ++capture.checks;
}

static void controller_fence(word cpu, unsigned init) {
    volatile word *low = (volatile word *)(uintptr_t)LOW(cpu);
    for (unsigned i = 0; i < 16; ++i) {
        if (init) low[i] = fence(64+cpu, i);
        capture.low[cpu & 1][i] = low[i];
        CHECK(capture.low[cpu & 1][i] == fence(64+cpu, i));
    }
}

/* The first changed word in a prefilled stack is a lower bound on use. */
static word touched(word pos) {
    volatile word *p = stacks[pos].bytes;
    for (unsigned i = 16; i < STACK_BYTES/8-8; ++i)
        if (p[i] != fence(ids[pos], GUARD+i))
            return STACK_BYTES - 8*i;
    return 64;
}

static void initialize(word pos) {
    word id = ids[pos];
    fences(pos, 1);
    for (unsigned i = 16; i < STACK_BYTES/8-8; ++i)
        stacks[pos].bytes[i] = fence(id, GUARD+i);
    /* Zeroed BSS provides six pristine slots plus the spare final word. */
    stacks[pos].bytes[STACK_BYTES/8-2] = (word)(uintptr_t)&task_body;
    task_sp[pos] = top(pos)-64;
    CHECK(stack_init(TABLE, id, base(pos), task_sp[pos]) == 2);
    CHECK(ready_create(READY, id) == 1);
}

static void closed(word cpu) {
    /* The first controller observes the second controller's final commit.
     * A timed-out acquire is insufficient evidence of retirement. */
    word *out = capture.terminal;
    out[0] = acquire(AUTH(cpu, ROUNDS));
    out[1] = __atomic_load_n(PAGE, __ATOMIC_ACQUIRE);
    CHECK(out[0] == 0 && out[1] == ROUNDS*8+4 && PAGE[1] == 0);
    struct observation *old = &capture.rows[ROUNDS-1];
    word hypothetical = ((word)(ROUNDS+2) << 24) | ((cpu+1) << 16) | 256;
    out[2] = ready_take(READY, cpu, 1);
    out[3] = ready_wake(READY, 1, 3);
    out[4] = stack_choose(READY, TABLE, old->ticket, cpu ^ 1);
    out[5] = enter(AUTH(cpu ^ 1, ROUNDS-1), old->ticket, old->selected);
    out[6] = enter(AUTH(cpu, ROUNDS), hypothetical, old->saved);
    for (unsigned i = 2; i <= 6; ++i) CHECK(out[i] == 0);
    out[7] = 1;
}

/* All accesses here run on controller stacks. Keep the preimage for
 * independent comparison before the receiver acknowledges retirement. */
__attribute__((noipa)) static void conclude(word cpu) {
    volatile word anchor = UINT64_C(0x714eb83d00000000) ^ cpu;
    word lane = cpu & 1;
    word here = (word)(uintptr_t)&anchor;
    word generation = ROUNDS+1;
    struct retirement *r = &capture.retirement;
    r->witness[lane] = here;
    if (!lane && scenario != ACTIVE) closed(cpu);
    if (lane && scenario != ACTIVE && scenario != MISSING_SENDER &&
        !(scenario == SPLIT && PAIR == 1)) {
        r->ack[1] = acknowledge(ROOT, 36864, cpu, generation, POOL, here);
        CHECK(r->ack[1] == generation);
    }
    /* Every final owner has left its task stack. The other controller
     * may read the preimage only after the owner's last off-stack check. */
    r->barrier[lane] = rendezvous(ROOT, cpu, 1);
    CHECK(r->barrier[lane] == 1);
    if (lane != (scenario == ACTIVE)) return;
    r->actor = cpu;
    r->prior_phase = PAGE[0];
    r->prior_ready = PAGE[8];
    for (unsigned i = 0; i < 4; ++i)
        r->prior_row[i] = PAGE[72+i];
    volatile struct stack *s = &stacks[0];
    for (unsigned i = 0; i < STACK_BYTES/8; ++i)
        r->before[i] = s->bytes[i];
    if (scenario != MISSING_RECEIVER) {
        r->ack[lane] = acknowledge(ROOT, 36864, cpu, generation, POOL, here);
        CHECK(r->ack[lane] == (scenario == ACTIVE ? 0 : generation));
    }
    r->request_gen = scenario == STALE ? generation-2 : generation;
    r->request_pool = scenario == WRONG_POOL ? POOL+4096 : POOL;
    r->request_sp = scenario == UNSAFE ? base(0)+256 : here;
    r->result = reclaim(ROOT, 36864, cpu, r->request_gen, r->request_pool, r->request_sp);
    word released = scenario == NORMAL || (scenario == SPLIT && !PAIR);
    CHECK(r->result == (released ? base(0) : 0));
    r->post_phase = PAGE[0];
    r->post_ready = PAGE[8];
    CHECK(r->prior_phase == r->post_phase && r->prior_ready == r->post_ready);
    for (unsigned i = 0; i < 4; ++i)
        CHECK(PAGE[72+i] == (released ? 0 : r->prior_row[i]));
    for (unsigned i = 0; i < STACK_BYTES/8; ++i) {
        r->after[i] = s->bytes[i];
        CHECK(r->after[i] == (released ? 0 : r->before[i]));
    }
    for (unsigned i = 0; i < GUARD; ++i) {
        CHECK(s->below[i] == capture.guards[0][i]);
        CHECK(s->above[i] == capture.guards[0][GUARD+i]);
    }
    if (released) {
        CHECK(reclaim(ROOT, 36864, cpu, generation, POOL, here) == 0);
        CHECK(ready_create(READY, 1) == 0 && ready_take(READY, cpu, 1) == 0);
        CHECK(ready_wake(READY, 1, 3) == 0 && acquire(AUTH(cpu, ROUNDS)) == 0);
        CHECK(PAGE[8] == r->prior_ready);
    }
    controller_fence(cpu, 0);
    CHECK(anchor == (UINT64_C(0x714eb83d00000000) ^ cpu));
    r->checked = 1;
}

__attribute__((noipa)) static word dispatch(word cpu) {
    word admitted = admit_cpu(ROOT, 36864, cpu);
    if (admitted != cpu+1) return admitted;
    word limit = ROUNDS;
    for (word n = cpu & 1; n < limit; n += 2) {
        word lease = acquire(AUTH(cpu, n));
        CHECK(lease == 8*n+1);
        if (!n) {
            capture.variant = scenario;
            initialize(0);
            capture.retirement.bound = bind_pool(ROOT, 36864, cpu, POOL, 49152, LOW(0));
            CHECK(capture.retirement.bound == base(0));
        }
        controller_fence(cpu, n < 2);
        struct observation *row = &capture.rows[n];
        row->owner = cpu;
        row->lease = lease;
        row->prior = PAGE[1];
        word ticket = ready_take(READY, cpu, 1);
        row->ticket = ticket;
        CHECK(ticket == PAGE[8] && position(ticket) == 0);
        row->selected = stack_choose(READY, TABLE, ticket, cpu);
        CHECK(row->selected == task_sp[0] && row->selected >= base(0)+128);
        CHECK(row->selected <= top(0)-FRAME_BYTES && (!n || row->selected == row->prior));
        CHECK(stack_inspect(READY, TABLE, ticket, cpu ^ 1) == 0);
        row->peak = PAGE[72+256+cpu];
        row->authorization = ticket;
        row->entered = enter(AUTH(cpu, n), ticket, row->selected);
        CHECK(row->entered == row->selected);
        CHECK(enter(AUTH(cpu, n), ticket, row->selected) == 0);
        active = n;
        arm(0, ticket);
        measured_switch(&control_sp, row->entered);
        live(row->control_live, 0, ticket);
        row->saved = task_sp[0];
        frame(row->task_frame, row->saved, base(0), top(0));
        CHECK(PAGE[8] == ticket && row->control == control_sp);
        CHECK(row->action == 128 || row->action == 3);
        row->watermark = touched(0);
        controller_fence(cpu, 0);
        fences(0, 0);
        capture.count = n+1;
        if (scenario == ACTIVE && row->action == 128) {
            row->ready_after = PAGE[8];
            row->recorded = PAGE[75];
            capture.status = 0x48454c44;
            break;
        }
        if (row->action == 3) {
            row->old_arg = row->selected;
            row->result = stack_save(TABLE, ticket, cpu, row->old_arg, row->saved);
            CHECK(row->result == n+3);
        }
        row->finished = ready_finish(READY, ticket, row->action);
        CHECK(row->finished == 1 && stack_inspect(READY, TABLE, ticket, cpu) == 0);
        row->ready_after = PAGE[8];
        row->recorded = PAGE[75];
        word terminal = row->action == 128;
        if (terminal) capture.status = 0x444f4e45;
        /* Only this turn's private result field is written after release.
         * No table access follows until the next acquire or terminal proof. */
        row->published = publish(AUTH(cpu, n), ticket, terminal ? 0 : row->saved);
        CHECK(row->published == (n+1)*8 + terminal*4);
    }
    conclude(cpu);
    return admitted;
}

#if PAIR == 0
word guest_0(void) { return dispatch(0); }
word guest_1(void) { return dispatch(1); }
#else
word guest_2(void) { return dispatch(2); }
word guest_3(void) { return dispatch(3); }
#endif
