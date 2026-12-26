#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exhaust the two-slot queue under SC with two producers and two consumers."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/x86_run_queue_v1.hepta"
N = 4
IDLE = (0, -1)
INITIAL = ((0, 0), (0, 0), (0, 0), (IDLE, IDLE), (IDLE, IDLE), 0)


class Violation(Exception):
    pass


def check(valid, reason):
    if not valid:
        raise Violation(reason)


def put(items, index, value):
    return items[:index] + (value,) + items[index+1:]


def step(state, side, worker, mutation):
    positions, turns, data, writers, readers, done = state
    pool = readers if side else writers
    stage, ticket = pool[worker]
    current = positions[side]
    # Classify a task by its enqueue reservation ticket. No data
    # comparison contributes to which thread wins a reservation.
    slot = ticket % 2
    turn = 2 * (ticket // 2) + side
    token = ticket + 1
    progress = (stage + 1, ticket)
    action = "advance"
    if stage == 0:
        if current == N:
            return None
        progress = (1, current)
        action = "sample_position"
    elif stage == 1:
        if turns[slot] != turn:
            action = "not_ready"
            progress = IDLE
        else:
            action = "sample_turn"
    elif stage == 2:
        if current != ticket and mutation != "ignore_cas":
            action = "lost_position"
            progress = IDLE
        else:
            action = "reserve"
            positions = put(positions, side, ticket+1)
    elif not side and stage == 3:
        check(not data[slot], "overwrote a live payload")
        if mutation == "publish_first":
            turns = put(turns, slot, turn+1)
            action = "premature_publication"
        else:
            data = put(data, slot, token)
            action = "install"
    elif side and stage == 3:
        check(data[slot] == token, "incorrect FIFO token")
        action = "load"
    elif side and stage == 4:
        check(data[slot] == token, "payload changed before clear")
        if mutation == "retire_first":
            turns = put(turns, slot, turn+1)
            action = "premature_retirement"
        else:
            data = put(data, slot, 0)
            action = "clear"
    else:
        if mutation == "publish_first" and not side:
            check(not data[slot], "late write conflict")
            data = put(data, slot, token)
        elif mutation == "retire_first" and side:
            check(data[slot] == token, "late clear conflict")
            data = put(data, slot, 0)
        else:
            check(turns[slot] == turn, "changed turn before release")
            turns = put(turns, slot, turn+1)
        if side:
            check(not done & (1 << ticket), "returned twice")
            done |= 1 << ticket
        action = "retire" if side else "publish"
        progress = IDLE
    # Workers on a side are interchangeable. A failed attempt returns
    # to IDLE and retains no private data that could distinguish them.
    newer = tuple(sorted(put(pool, worker, progress)))
    if side:
        readers = newer
    else:
        writers = newer
    return (positions, turns, data, writers, readers, done), action


def explore(mutation=None):
    work = deque([INITIAL])
    known = {INITIAL}
    previous = defaultdict(set)
    finishes = set()
    counts = Counter()
    terminal = delayed = reordered = 0
    while work:
        state = work.popleft()
        (tail, head), turns, data, writers, readers, done = state
        check(0 <= head <= tail <= N and tail-head <= 2, "outstanding capacity")
        busy = [ticket % 2 for stage, ticket in writers + readers if stage >= 3]
        check(len(busy) == len(set(busy)), "overlapping slot owners")
        check(done < (1 << head), "completion without reservation")
        if done == (1 << N)-1 and writers + readers == (IDLE,) * 4:
            check(turns == (4, 4) and data == (0, 0), "terminal slot state")
            terminal += 1
            finishes.add(state)
        if head+1 < tail and turns[head % 2] == (head//2)*2:
            delayed += turns[(head+1) % 2] == ((head+1)//2)*2+1
        reordered += bool(done & (done+1))
        for side, pool in enumerate((writers, readers)):
            for worker in range(1 + (pool[0] != pool[1])):
                transition = step(state, side, worker, mutation)
                if transition is None:
                    continue
                successor, action = transition
                counts[action] += 1
                previous[successor].add(state)
                if successor not in known:
                    known.add(successor)
                    work.append(successor)
    check(terminal == 1 and delayed and reordered and counts["lost_position"], "interleaving coverage")
    # Prove existence of a draining continuation for every visited state.
    # This makes no assertion that a scheduler will take such a continuation.
    work.extend(finishes)
    while work:
        state = work.popleft()
        for parent in previous[state]:
            if parent not in finishes:
                work.append(parent)
                finishes.add(parent)
    check(finishes == known, "no draining continuation")
    return dict(can_finish=len(finishes), states=len(known), edges=sum(counts.values()), delayed=delayed,
                reordered_completion=reordered, actions=counts, terminal=terminal)


def campaign():
    identity = sha256(SOURCE.read_bytes()).hexdigest()
    check(identity == "01badf04e64422ea1c5d55a1dbb7a597fb26b649c3150c6a118385c216f3a550", "review model against changed queue")
    result = explore()
    check((result["states"], result["edges"]) == (6787, 24436), "model coverage changed")
    rejected = {}
    for mutation in ("ignore_cas", "publish_first", "retire_first"):
        try:
            explore(mutation)
        except Violation as exc:
            rejected[mutation] = str(exc)
    check(len(rejected) == 3, "defective mutation passed")
    return dict(result=result, mutations=rejected, scope="SC, two slots, four reservations per side",
                source_sha256=identity, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    print(json.dumps(campaign(), sort_keys=True))
