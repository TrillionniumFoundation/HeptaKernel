// SPDX-License-Identifier: GPL-2.0-only
/* Four translation units indexed by CPU. No task or controller data is
 * shared. The two HIA rendezvous per dispatch use the admission arena. */
#include <stdint.h>

enum { TASKS = 3, ROUNDS = 16, COUNT = TASKS*ROUNDS, STACK_BYTES = 16384,
       FRAME_BYTES = 56, GUARD = 512 };
enum { NORMAL, FOREIGN_SELECT, FOREIGN_SAVE, FOREIGN_RELEASE, SHORT };
#define JOIN(a,b) a##_##b
#define NAME(a,b) JOIN(a,b)
#define capture NAME(capture, CPU)
#define stacks NAME(stacks, CPU)
#define guest NAME(guest, CPU)
#define switch_input NAME(switch_input, CPU)
#define switch_output NAME(switch_output, CPU)
#define measured_switch NAME(measured_switch, CPU)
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
extern word rendezvous(word root, word cpu, word phase);
extern word admit_cpu(word root, word size, word cpu);
#define ROOT ((word)(uintptr_t)arena)
#define LOW ((word)(uintptr_t)controllers_low + CPU*65536)
#define TOP (LOW+65536)
extern const word scenario;

struct observation {
    word ticket, selected, control, saved, local, marker, visits;
    word old_arg, result, action, finished, ready_after, peak, depth;
    word control_frame[7], task_frame[7];
    word control_live[6], task_live[6];
    word entered, returned, watermark;
};
_Static_assert(sizeof(struct observation) == 43*8, "observation layout");

struct {
    word variant, status, count, error, tested, argument, rejected, checks;
    word ready[64], table[320];
    struct observation rows[COUNT];
    word guards[TASKS][1040], low[16];
} capture __attribute__((section(".capture")));

#define READY ((word)(uintptr_t)capture.ready), sizeof(capture.ready)
#define TABLE ((word)(uintptr_t)capture.table), sizeof(capture.table)
#define CHECK(test) do { if (!(test)) { capture.error = __LINE__; report(); } } while (0)

static const word ids[TASKS] = {1, 7, 63};
struct stack {
    word below[GUARD];
    _Alignas(4096) word bytes[STACK_BYTES/8];
    word above[GUARD];
};
struct stack stacks[TASKS];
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
        CHECK(self[0] == id && position(key) == pos && capture.ready[id-1] == key);
        CHECK(self[2] < ROUNDS && self[2]+2 == (key >> 24));
        row->control = control_sp;
        frame(row->control_frame, control_sp, LOW, TOP);
        row->depth = (id + self[2]) % 4;
        row->local = address;
        row->marker = self[1] = advance(self[1], key);
        row->visits = ++self[2];
        row->action = self[2] == ROUNDS ? 128 : 3;
        word phase = 2*active+1;
        row->entered = rendezvous(ROOT, CPU, phase);
        CHECK(row->entered == phase);
        yield_level(pos, key, (unsigned)row->depth);
        CHECK(self[1] == row->marker && self[2] == row->visits);
    }
}

static word fence(word id, unsigned i) {
    return UINT64_C(0x7eed19f00d000000) ^ ((word)CPU << 48) ^ (id << 12) ^ i;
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

static void controller_fence(unsigned init) {
    volatile word *low = (volatile word *)(uintptr_t)LOW;
    for (unsigned i = 0; i < 16; ++i) {
        if (init) low[i] = fence(0, i);
        capture.low[i] = low[i];
        CHECK(capture.low[i] == fence(0, i));
    }
}

/* The first changed word in a prefilled stack is a lower bound on use.
 * Calls to the rendezvous live below the usual suspension points. */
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

static word stop(word rc) {
    capture.rejected = rc;
    CHECK(rc == 0);
    capture.status = 0x46555345;
    return CPU+1;
}

word guest(void) {
    word admitted = admit_cpu(ROOT, scenario == SHORT ? 36863 : 36864, CPU);
    if (admitted != CPU+1) return admitted;
    controller_fence(1);
    capture.variant = scenario;
    for (word pos = 0; pos < TASKS; ++pos)
        initialize(pos);
    word cursor = 1;
    for (word n = 0; n < COUNT; ++n) {
        word ticket = ready_take(READY, CPU, cursor);
        word pos = position(ticket);
        word id = ids[pos];
        CHECK(ticket == capture.ready[id-1]);
        cursor = id+1;
        if (n == TASKS && scenario == FOREIGN_SELECT) {
            capture.tested = ticket;
            capture.argument = CPU ^ 1;
            return stop(stack_choose(READY, TABLE, ticket, capture.argument));
        }
        struct observation *row = &capture.rows[n];
        row->ticket = ticket;
        row->selected = stack_choose(READY, TABLE, ticket, CPU);
        CHECK(row->selected == task_sp[pos] && row->selected >= base(pos)+128);
        CHECK(row->selected <= top(pos)-FRAME_BYTES);
        CHECK(stack_inspect(READY, TABLE, ticket, CPU) == row->selected);
        active = n;
        arm(0, ticket);
        measured_switch(&control_sp, row->selected);
        live(row->control_live, 0, ticket);
        row->saved = task_sp[pos];
        frame(row->task_frame, row->saved, base(pos), top(pos));
        CHECK(capture.ready[id-1] == ticket && row->control == control_sp);
        CHECK(row->action == 128 || row->action == 3);
        row->returned = rendezvous(ROOT, CPU, 2*n+2);
        CHECK(row->returned == 2*n+2);
        row->watermark = touched(pos);
        row->peak = capture.table[256+CPU];
        controller_fence(0);
        capture.count = n+1;
        for (word j = 0; j < TASKS; ++j)
            fences(j, 0);
        if (row->action == 3) {
            row->old_arg = row->selected;
            word incoming = row->saved;
            if (n == TASKS && scenario == FOREIGN_SAVE) {
                capture.tested = ticket;
                capture.argument = CPU ^ 1;
                row->ready_after = capture.ready[id-1];
                return stop(stack_save(TABLE, ticket, capture.argument, row->old_arg, incoming));
            }
            row->result = stack_save(TABLE, ticket, CPU, row->old_arg, incoming);
            CHECK(row->result == (ticket>>24)+1);
        }
        if (n == TASKS && scenario == FOREIGN_RELEASE) {
            capture.tested = ticket;
            capture.argument = (ticket & ~UINT64_C(0xff0000)) | (((CPU ^ 1)+1) << 16);
            word rc = ready_finish(READY, capture.argument, 3);
            row->ready_after = capture.ready[id-1];
            return stop(rc);
        }
        row->finished = ready_finish(READY, ticket, row->action);
        CHECK(row->finished == 1 && ready_finish(READY, ticket, 3) == 0);
        CHECK(stack_inspect(READY, TABLE, ticket, CPU) == 0);
        row->ready_after = capture.ready[id-1];
    }
    CHECK(ready_take(READY, CPU, 1) == 0);
    for (word j = 0; j < TASKS; ++j)
        CHECK(ready_wake(READY, ids[j], 3) == 0);
    capture.status = 0x444f4e45;
    return admitted;
}
