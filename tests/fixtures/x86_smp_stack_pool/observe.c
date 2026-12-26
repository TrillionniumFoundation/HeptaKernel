// SPDX-License-Identifier: GPL-2.0-only
/* Fixed-CPU observation harness. The six pool operations and all task
 * scheduling, stack choices and actual switches come from HIA objects. */
#include <stdint.h>
typedef uint64_t word;
enum { ROUNDS = 24, SLOTS = 2, STEP = 4096, STACK_BYTES = 16384, FRAME_BYTES = 56,
       POOL_WORDS = 512+SLOTS*STEP };
enum { RACE, CANCELLATION, EXHAUSTED, RETAINED };

struct observation {
    word ticket, selected, control, saved, local, marker, visits;
    word old_arg, result, action, finished, ready_after, peak, depth;
    word control_frame[7], task_frame[7];
    word control_live[6], task_live[6];
};

struct event {
    word lease, previous, previous_end, reserved, entry, owner_ticket, owner_ack, cancelled;
    word peer_lease, peer_final, peer_ack, recycled, old_release, stale_release, missing_ack, repeated;
    word phase[4], witness, guard_checks, peer_checks, prior_ready;
    struct observation steps[2];
};

struct cpu_report {
    word variant, cpu, admitted, rounds, error, wins, switches, done;
    word low[16];
    struct event events[ROUNDS];
};

struct final_state {
    word pool[POOL_WORDS], retained[2048];
};
_Static_assert(sizeof(struct event) == 104*8, "event layout");

#ifdef FINAL_STATE
struct final_state final_state __attribute__((section(".capture")));
#else
#define JOIN(a,b) a##_##b
#define NAME(a,b) JOIN(a,b)
#define mine NAME(capture, CPU)
#define guest NAME(guest, CPU)
#define switch_input NAME(switch_input, CPU)
#define switch_output NAME(switch_output, CPU)
#define measured_switch NAME(measured_switch, CPU)
struct cpu_report mine __attribute__((section(".capture")));
extern struct cpu_report capture_0, capture_1, capture_2, capture_3;
extern struct final_state final_state;
static struct cpu_report *const observations[] = {&capture_0, &capture_1, &capture_2, &capture_3};
struct history { word lease, ticket; };
#if CPU == 0
_Alignas(4096) word pool[POOL_WORDS];
struct history history[SLOTS];
#else
extern word pool[POOL_WORDS];
extern struct history history[SLOTS];
#endif

extern word ready_take(word, word, word, word);
extern word ready_finish(word, word, word, word);
extern word stack_choose(word, word, word, word, word, word);
extern word stack_inspect(word, word, word, word, word, word);
extern word stack_save(word, word, word, word, word, word);
extern void hia_context_switch(word *outgoing_rsp, word incoming_rsp);
extern word reserve(word, word, word, word, word);
extern word activate(word, word, word, word, word);
extern word owner_done(word, word, word, word, word, word);
extern word peer_done(word, word, word, word, word, word);
extern word release_slot(word, word, word, word, word, word);
extern word cancel_slot(word, word, word, word, word);
extern _Noreturn void report(void);
extern word controllers_low[], arena[];
extern const word scenario;
extern word rendezvous(word root, word cpu, word phase);
extern word admit_cpu(word root, word size, word cpu);
#define ROOT ((word)(uintptr_t)arena)
#define LOW ((word)(uintptr_t)controllers_low + CPU*65536)
#define TOP (LOW+65536)
#define POOL (word)(uintptr_t)pool, sizeof(pool), CPU
#define READY(p) (word)(uintptr_t)((p)+8), 512
#define TABLE(p) (word)(uintptr_t)((p)+72), 2560
#define CHECK(test) do { if (!(test)) { mine.error = __LINE__; report(); } } while (0)

static word control_sp, task_sp;
static volatile word current, visit;

static word id_of(word lease) {
    word id = (lease >> 8) & 255;
    CHECK(id >= 1 && id <= SLOTS);
    return id;
}

static word *slot(word id) {
    return pool + 512 + (id-1)*STEP;
}

static word base(word id) {
    return (word)(uintptr_t)(slot(id)+1024);
}

static word top(word id) {
    return base(id)+STACK_BYTES;
}

static word fence(word id, word i) {
    return UINT64_C(0x65193d0000000000) ^ (id << 24) ^ i;
}

static void inspect_slot(word id, unsigned clear) {
    volatile word *p = slot(id);
    for (word i = 512; i < 1024; ++i) CHECK(p[i] == fence(id, i));
    for (word i = 3072; i < STEP; ++i) CHECK(p[i] == fence(id, i));
    for (word i = 1024; i < (clear ? 3072 : 1040); ++i)
        CHECK(p[i] == (clear ? 0 : fence(id, i)));
}

static void check_low(unsigned init) {
    volatile word *p = (volatile word *)(uintptr_t)LOW;
    for (unsigned i = 0; i < 16; ++i) {
        if (init) p[i] = fence(64+CPU, i);
        mine.low[i] = p[i];
        CHECK(p[i] == fence(64+CPU, i));
    }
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

/* Keep stack-local words live through the nested calls. */
__attribute__((noipa)) static void yield_level(word id, word ticket, unsigned depth) {
    volatile word witness[17];
    for (unsigned i = 0; i < 17; ++i)
        witness[i] = advance(ticket+i, id+depth);
    if (depth) {
        yield_level(id, ticket, depth-1);
    } else {
        arm(id, ticket);
        measured_switch(&task_sp, control_sp);
        live(mine.events[current].steps[visit].task_live, id, ticket);
    }
    for (unsigned i = 0; i < 17; ++i)
        CHECK(witness[i] == advance(ticket+i, id+depth));
}

static _Noreturn void task_body(void) {
    struct event *event = &mine.events[current];
    word id = id_of(event->lease);
    volatile word self[3] = {id, UINT64_C(0x123456789abcdef0) ^ event->lease, 0};
    word local = (word)(uintptr_t)self;
    CHECK(local >= base(id)+128 && local <= top(id)-sizeof(self));
    for (word n = 0; n < 2; ++n) {
        struct observation *row = &event->steps[n];
        word key = row->ticket;
        CHECK(visit == n && slot(id)[7+id] == key && id_of(key) == id);
        CHECK(self[0] == id && self[2] == n);
        row->control = control_sp;
        frame(row->control_frame, control_sp, LOW, TOP);
        row->local = local;
        row->marker = self[1] = advance(self[1], key);
        row->visits = ++self[2];
        row->action = n ? 128 : 3;
        row->depth = (id + current + n) % 4;
        yield_level(id, key, (unsigned)row->depth);
        CHECK(!n && self[1] == row->marker && self[2] == 1);
    }
    CHECK(0);
    __builtin_unreachable();
}


/* No controller writes another controller's report. Once a reservation
 * is won there are no competing table updates on that slot. */
__attribute__((noipa)) static void execute(struct event *e, word witness) {
    word id = id_of(e->lease);
    word *p = slot(id);
    e->previous = history[id-1].lease;
    e->previous_end = history[id-1].ticket;
    e->reserved = p[0];
    e->prior_ready = p[7+id];
    CHECK(e->reserved == (e->lease | 1) && p[1] == 0);
    inspect_slot(id, 1);
    ++e->guard_checks;
    for (word i = 1024; i < 1040; ++i)
        p[i] = fence(id, i);
    p[3070] = (word)(uintptr_t)task_body;
    if (scenario == CANCELLATION && id == 1 && !(current & 1)) {
        e->cancelled = cancel_slot(POOL, e->lease, witness);
        CHECK(e->cancelled == base(id));
        CHECK(activate(POOL, e->lease, witness) == 0);
        inspect_slot(id, 1);
        history[id-1] = (struct history){e->lease, 0};
        return;
    }
    task_sp = e->entry = activate(POOL, e->lease, witness);
    CHECK(task_sp == top(id)-64 && p[0] == (e->lease | 2));
    CHECK(cancel_slot(POOL, e->lease, witness) == 0);
    for (word n = 0; n < 2; ++n) {
        struct observation *row = &e->steps[n];
        word key = row->ticket = ready_take(READY(p), CPU, 1);
        CHECK(key == e->lease + (n << 24) && p[7+id] == key);
        CHECK(stack_inspect(READY(p), TABLE(p), key, CPU ^ 1) == 0);
        CHECK(stack_inspect(READY(p), TABLE(p), key-(1<<24), CPU) == 0);
        CHECK(owner_done(POOL, e->lease, key, witness) == 0);
        row->selected = stack_choose(READY(p), TABLE(p), key, CPU);
        CHECK(row->selected == task_sp && row->selected >= base(id)+128);
        CHECK(row->selected <= top(id)-56);
        visit = n;
        arm(0, key);
        measured_switch(&control_sp, row->selected);
        live(row->control_live, 0, key);
        row->saved = task_sp;
        frame(row->task_frame, task_sp, base(id), top(id));
        CHECK(control_sp == row->control && row->action == (n ? 128 : 3));
        CHECK(p[7+id] == key);
        inspect_slot(id, 0);
        ++e->guard_checks;
        mine.switches += 2;
        row->peak = p[328+CPU];
        if (!n) {
            row->old_arg = row->selected;
            row->result = stack_save(TABLE(p), key, CPU, row->old_arg, row->saved);
            CHECK(row->result == (key>>24)+1);
        }
        row->finished = ready_finish(READY(p), key, row->action);
        CHECK(row->finished == 1 && ready_finish(READY(p), key, 3) == 0);
        row->ready_after = p[7+id];
    }
    e->owner_ticket = e->steps[1].ticket;
    e->owner_ack = owner_done(POOL, e->lease, e->owner_ticket, witness);
    CHECK(e->owner_ack == e->owner_ticket && p[1] == e->owner_ticket);
}

static void collect_peer(struct event *e, word round, word witness) {
    const struct event *other = &observations[CPU ^ 1]->events[round];
    word lease = e->peer_lease = other->lease;
    word end = e->peer_final = other->owner_ticket;
    if (!lease || !end) return;
    word id = id_of(lease);
    word *p = slot(id);
    int retain = scenario == RETAINED && id == 1;
    if (retain) {
        CHECK(CPU == 1 && round == 0);
        for (word i = 0; i < 2048; ++i)
            final_state.retained[i] = ((volatile word *)p)[1024+i];
    }
    e->missing_ack = release_slot(POOL, lease, end, witness);
    CHECK(e->missing_ack == 0 && p[1] == end);
    ++e->peer_checks;
    if (retain) return;
    e->peer_ack = peer_done(POOL, lease, end, witness);
    CHECK(e->peer_ack == end && p[1] == end);
    if (other->previous_end) {
        e->old_release = release_slot(POOL, other->previous, other->previous_end, witness);
        CHECK(e->old_release == 0);
        ++e->peer_checks;
    }
    e->stale_release = release_slot(POOL, lease, end-(1<<24), witness);
    CHECK(e->stale_release == 0 && p[1] == end);
    e->recycled = release_slot(POOL, lease, end, witness);
    CHECK(e->recycled == base(id) && p[1] == 0 && p[0] == p[7+id]);
    inspect_slot(id, 1);
    e->repeated = release_slot(POOL, lease, end, witness);
    CHECK(e->repeated == 0);
    e->peer_checks += 2;
    history[id-1] = (struct history){lease, end};
}

static void barrier(struct event *e, word round, unsigned which) {
    word phase = 4*round+which+1;
    e->phase[which] = rendezvous(ROOT, CPU, phase);
    CHECK(e->phase[which] == phase);
}

word guest(void) {
    volatile word anchor = CPU+1;
    word witness = (word)(uintptr_t)&anchor;
    mine.admitted = admit_cpu(ROOT, 36864, CPU);
    CHECK(mine.admitted == CPU+1);
    mine.variant = scenario;
    mine.cpu = CPU;
    check_low(1);
    if (CPU == 0) {
        pool[0] = LOW;
        pool[1] = 4;
        for (word id = 1; id <= SLOTS; ++id) {
            word *p = slot(id);
            for (word i = 512; i < 1024; ++i) p[i] = fence(id, i);
            for (word i = 3072; i < STEP; ++i) p[i] = fence(id, i);
        }
        if (scenario == EXHAUSTED)
            slot(1)[0] = slot(1)[8] = (((UINT64_C(1)<<39)-2)<<24) | 256 | 128;
        if (scenario == RETAINED) {
            /* Bind the unacknowledged control to a reproducible CPU. */
            mine.events[0].lease = reserve(POOL, 1, witness);
            CHECK(id_of(mine.events[0].lease) == 1);
        }
    }
    for (word r = 0; r < ROUNDS; ++r) {
        current = r;
        struct event *e = &mine.events[r];
        e->witness = witness;
        barrier(e, r, 0);
        if (!e->lease) e->lease = reserve(POOL, 1, witness);
        barrier(e, r, 1);
        if (e->lease) {
            ++mine.wins;
            execute(e, witness);
        }
        barrier(e, r, 2);
        collect_peer(e, r, witness);
        barrier(e, r, 3);
        check_low(0);
        CHECK(anchor == CPU+1);
        mine.rounds = r+1;
    }
    if (CPU == 0)
        for (word i = 0; i < POOL_WORDS; ++i)
            final_state.pool[i] = ((volatile word *)pool)[i];
    mine.done = 1;
    return CPU+1;
}
#endif
