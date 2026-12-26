// SPDX-License-Identifier: GPL-2.0-only
/* Single-threaded Linux host fixture. The HIA modules supply every switch
 * and scheduling operation. Static storage remains allocated through exit. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { TASKS = 64, STACK_BYTES = 16384, FRAME_BYTES = 56, GUARD = 512 };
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

static struct {
    word left;
    word ready[TASKS];
    word table[TASKS*5];
    word right;
} storage;

struct stack {
    word below[GUARD];
    _Alignas(4096) word bytes[STACK_BYTES/8];
    word above[GUARD];
};
static struct stack stacks[TASKS];
static struct {
    word sp, visits, marker, local, resumed;
} tasks[TASKS];
static word control_sp, current, active_ticket, return_pc, frame_checks, restore_checks;
static unsigned permutation[6];

#define READY ((word)(uintptr_t)storage.ready), sizeof(storage.ready)
#define TABLE ((word)(uintptr_t)storage.table), sizeof(storage.table)
#define CHECK(test) do { if (!(test)) exit_failure(__LINE__); } while (0)

static _Noreturn void exit_failure(int line) {
    fprintf(stderr, "cooperative switch observation failed at %d\n", line);
    exit(1);
}

static word base(word task) {
    return (word)(uintptr_t)stacks[task-1].bytes;
}

static word top(word task) {
    return base(task) + STACK_BYTES;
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

static void restored(word owner, word ticket) {
    for (unsigned i = 0; i < 6; ++i)
        CHECK(switch_output[i] == challenge(owner, ticket, i));
    ++restore_checks;
}

static void suspended(word sp, word owner, word ticket) {
    word frame[7];
    CHECK((sp & 15) == 8);
    if (owner)
        CHECK(sp >= base(owner)+128 && sp <= top(owner)-FRAME_BYTES);
    else
        CHECK(sp < base(1)-FRAME_BYTES || sp >= top(TASKS));
    memcpy(frame, (const void *)(uintptr_t)sp, sizeof(frame));
    for (unsigned i = 0; i < 6; ++i)
        CHECK(frame[i] == challenge(owner, ticket, permutation[i]));
    CHECK(frame[6] == return_pc);
    ++frame_checks;
}

static word advance(word value, word key) {
    return (value ^ key) * UINT64_C(0x100000001b3) + UINT64_C(0x9e3779b97f4a7c15);
}

/* Keep four distinguishable suspended depths. Every suspended call chain
 * keeps its own volatile data live across the context switch. */
__attribute__((noipa)) static void yield_level(word id, word ticket, unsigned depth) {
    volatile word witness[17];
    for (unsigned i = 0; i < 17; ++i)
        witness[i] = advance(ticket+i, id+depth);
    if (depth) {
        yield_level(id, ticket, depth-1);
    } else {
        arm(id, ticket);
        measured_switch(&tasks[id-1].sp, control_sp);
        restored(id, ticket);
    }
    for (unsigned i = 0; i < 17; ++i)
        CHECK(witness[i] == advance(ticket+i, id+depth));
}

static _Noreturn void task_body(void) {
    word id = current;
    CHECK(id >= 1 && id <= TASKS);
    word pos = id-1;
    volatile word self[3] = {id, UINT64_C(0x123456789abcdef0) ^ id, 0};
    word address = (word)(uintptr_t)self;
    CHECK(address >= base(id)+128 && address <= top(id)-sizeof(self));
    tasks[pos].local = address;
    for (;;) {
        word previous = tasks[pos].visits;
        word ticket = active_ticket;
        CHECK(id == current && self[0] == id && self[2] == previous);
        CHECK(ticket == (((previous+2) << 24) | (UINT64_C(1) << 16) | (id << 8)));
        CHECK(storage.ready[pos] == ticket);
        suspended(control_sp, 0, ticket);
        self[1] = advance(self[1], ticket);
        self[2] = previous+1;
        tasks[pos].visits = self[2];
        tasks[pos].marker = self[1];
        yield_level(id, ticket, (unsigned)((id+previous) % 4));
        CHECK(current == id && self[1] == tasks[pos].marker);
        CHECK(tasks[pos].local == (word)(uintptr_t)self);
        ++tasks[pos].resumed;
    }
}

static word fence(word id, unsigned i) {
    return UINT64_C(0x7eed19f00d000000) ^ (id << 12) ^ i;
}

static void check_fences(word id) {
    struct stack *s = &stacks[id-1];
    for (unsigned i = 0; i < GUARD; ++i) {
        CHECK(s->below[i] == fence(id, i));
        CHECK(s->above[i] == ~fence(id, i));
    }
    for (unsigned i = 0; i < 16; ++i)
        CHECK(s->bytes[i] == fence(id, GUARD+i));
    CHECK(storage.left == 0x12345678 && storage.right == 0x456789ab);
}

static void initialize(word id) {
    struct stack *s = &stacks[id-1];
    for (unsigned i = 0; i < GUARD; ++i) {
        s->below[i] = fence(id, i);
        s->above[i] = ~fence(id, i);
    }
    for (unsigned i = 0; i < 16; ++i)
        s->bytes[i] = fence(id, GUARD+i);
    /* Six zero callee-saves, initial instruction pointer and one spare word.
     * Consuming 56 bytes leaves SP eight below the aligned top at C entry. */
    word initial[8] = {0, 0, 0, 0, 0, 0, (word)(uintptr_t)&task_body, 0};
    word sp = top(id)-sizeof(initial);
    memcpy((void *)(uintptr_t)sp, initial, sizeof(initial));
    CHECK(ready_create(READY, id) == 1);
    CHECK(stack_init(TABLE, id, base(id), sp) == 2);
    CHECK(stack_init(TABLE, id, base(id), sp) == 0);
    tasks[id-1].sp = sp;
}

static void dispatch(word id, word turn, word rounds) {
    word index = id-1;
    word ticket = ready_take(READY, 0, id);
    CHECK(ticket == (((turn+2) << 24) | (UINT64_C(1) << 16) | (id << 8)));
    word selected = stack_inspect(READY, TABLE, ticket, 0);
    CHECK(selected == tasks[index].sp && selected == stack_choose(READY, TABLE, ticket, 0));
    CHECK(selected > base(id) && selected <= top(id)-FRAME_BYTES);
    CHECK(stack_inspect(READY, TABLE, ticket, 1) == 0);
    CHECK(stack_inspect(READY, TABLE, ticket-(UINT64_C(1)<<24), 0) == 0);
    current = id;
    active_ticket = ticket;
    arm(0, ticket);
    measured_switch(&control_sp, selected);
    restored(0, ticket);
    word saved = tasks[index].sp;
    suspended(saved, id, ticket);
    CHECK(current == id && active_ticket == ticket && storage.ready[index] == ticket);
    CHECK(tasks[index].visits == turn+1 && tasks[index].resumed == turn);
    check_fences(id);
    word action = turn+1 == rounds ? 128 : (id+turn) % 3;
    if (action == 128) {
        CHECK(ready_finish(READY, ticket, 128) == 1);
        CHECK(ready_wake(READY, id, 3) == 0);
    } else {
        CHECK(stack_save(TABLE, ticket, 0, selected, saved) == turn+3);
        CHECK(stack_save(TABLE, ticket, 0, saved, saved) == 0);
        CHECK(stack_inspect(READY, TABLE, ticket, 0) == 0);
        if (action) CHECK(ready_finish(READY, ticket, action) == 1);
        if (action == 1) CHECK(ready_wake(READY, id, action) == 1);
        CHECK(ready_finish(READY, ticket, 3) == 1);
        if (action == 2) CHECK(ready_wake(READY, id, action) == 1);
    }
    CHECK(stack_inspect(READY, TABLE, ticket, 0) == 0);
    CHECK(ready_finish(READY, ticket, 3) == 0);
    printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
           " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
           turn, id, ticket, top(id)-selected, top(id)-saved, top(id)-tasks[index].local,
           storage.table[256], tasks[index].marker, action, tasks[index].resumed);
}

int main(int argc, char **argv) {
    CHECK(argc == 4 && strlen(argv[2]) == 6);
    return_pc = (word)(uintptr_t)&measured_switch + strtoull(argv[1], NULL, 10);
    unsigned mask = 0;
    for (unsigned i = 0; i < 6; ++i) {
        permutation[i] = (unsigned)(argv[2][i]-'0');
        CHECK(permutation[i] < 6);
        mask |= 1u << permutation[i];
    }
    CHECK(mask == 63);
    word rounds = strtoull(argv[3], NULL, 10);
    CHECK(rounds >= 2 && rounds <= 1024);
    storage.left = 0x12345678;
    storage.right = 0x456789ab;
    for (word id = 1; id <= TASKS; ++id)
        initialize(id);
    for (word turn = 0; turn < rounds; ++turn)
        for (word cursor = 0; cursor < TASKS; ++cursor)
            dispatch(1+(cursor*17 + turn*11) % TASKS, turn, rounds);
    CHECK(ready_take(READY, 0, 1) == 0);
    CHECK(frame_checks == 2*TASKS*rounds && restore_checks == frame_checks-TASKS);
    for (word id = 1; id <= TASKS; ++id) {
        CHECK(tasks[id-1].visits == rounds && tasks[id-1].resumed == rounds-1);
        CHECK(storage.ready[id-1] == (((rounds+1)<<24) | (id<<8) | 128));
        if (id > 1) CHECK(storage.table[255+id] == 0);
        check_fences(id);
    }
    printf("done %" PRIu64 " %" PRIu64 "\n", frame_checks, restore_checks);
    return 0;
}
