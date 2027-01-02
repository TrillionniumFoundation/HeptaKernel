#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer oracle for explicitly named HPET handoff brackets.

This predicts ordinary bytes. It neither samples a timer nor establishes that
supplied samples surround a privilege transition.
"""
from __future__ import annotations
import struct
import hpet_clock_domain_v1_oracle as clock

MAX = (1 << 64) - 1
MAGIC = int.from_bytes(b"HIABND01", "little")
SIZES = {"init": (24, 128, 512), "pair": (64, 160, 512)}
EXPORTS = {"init": "native_task_hpet_handoff_bracket_init_v1",
           "pair": "native_task_hpet_handoff_bracket_pair_v1"}
pack, words, changed = clock.pack, clock.words, clock.changed

def valid_owner(raw):
    if len(raw) != 128:
        return False
    a = words(raw)
    common = (a[0] == MAGIC and a[1] == 1 and 1 <= a[2] <= 2147483647
              and a[3] > 0 and a[5] > 0 and a[6] < MAX and a[4] == a[6] + 1
              and a[10] >= a[9] and a[12] >= a[11]
              and a[13] == a[12] - a[11] and a[14] >= a[13] and a[15] == 0)
    initial = (a[6] == 0 and a[7] == a[8] == 1 and a[9] == a[10]
               and a[11] == a[12] and a[13] == a[14] == 0)
    subsequent = a[6] > 0 and 1 < a[7] < a[8]
    return common and (initial or subsequent)

def predict(entry, roots, declared=None, *, controlled="normal"):
    roots = tuple(roots)
    assert entry in SIZES and len(roots) == 3
    declared = tuple(map(len, roots)) if declared is None else tuple(declared)
    if declared != SIZES[entry]:
        return 256, roots
    assert tuple(map(len, roots)) == SIZES[entry]
    left, right, before = roots
    work = bytearray(before)
    def done(code):
        result = (left, right, bytes(work))
        if code:
            assert result[2][:128] == before[:128]
        return code, result
    def convert(domain, sample, at):
        status, converted = clock.predict("sample", (domain, sample, bytes(work[at:at + 128])))
        work[at:at + 128] = converted[2]
        if status == 0 and (controlled == "first-high-zero"
                            or controlled == "second-high-zero" and words(sample)[4] == 3):
            return 1 << 32
        return status
    assert controlled in ("normal", "first-high-zero", "second-high-zero")
    if entry == "init":
        if any(before[:128]):
            return done(258)
        version, tid, incarnation = words(left)
        if version != 1 or not 1 <= tid <= 2147483647 or incarnation == 0:
            return done(257)
        domain, sample = right[:64], right[64:]
        status = convert(domain, sample, 256)
        if status:
            return done(status)
        cid, ns, remainder, count = words(work[328:360])
        if count != 1 or words(sample)[4] != count:
            return done(264)
        cycles = words(sample)[0]
        staged = [MAGIC, 1, tid, incarnation, 1, cid, 0, 1, 1,
                  cycles, cycles, ns, ns, 0, 0, 0]
        work[128:256] = pack(staged)
        work[:128] = work[128:256]
        assert valid_owner(work[:128])
        return done(0)
    if not valid_owner(before[:128]):
        return done(259)
    owner = words(before[:128])
    control, start, finish = words(right[:32]), right[32:96], right[96:]
    if control != [1, owner[2], owner[3], owner[4]] or words(left)[2] != owner[5]:
        return done(260)
    work[128:256] = before[:128]
    for sample, at in ((start, 256), (finish, 384)):
        status = convert(left, sample, at)
        if status:
            return done(status)
    aid, ans, ar, acount = words(work[328:360])
    bid, bns, br, bcount = words(work[456:488])
    acycles, bcycles = words(start)[0], words(finish)[0]
    if not (aid == bid == owner[5] and owner[8] < acount < bcount
            and owner[10] <= acycles <= bcycles and owner[12] <= ans <= bns):
        return done(261)
    width = bns - ans
    if owner[4] == MAX or owner[6] == MAX or owner[14] + width > MAX:
        return done(262)
    trial = words(work[128:256])
    trial[4] += 1
    trial[6] += 1
    trial[7:15] = [acount, bcount, acycles, bcycles, ans, bns, width, owner[14] + width]
    work[128:256] = pack(trial)
    work[:128] = work[128:256]
    assert valid_owner(work[:128])
    return done(0)

def base(period=10000000, epoch=(1 << 63) + 17):
    sample = clock.sample(epoch + 4, epoch, period, count=1)
    domain = clock.domain(sample)
    blank = bytes(128) + bytes((37 * index + 29) & 255 for index in range(384))
    config = pack([1, 37, (1 << 63) + 5])
    status, result = predict("init", (config, domain + sample, blank))
    assert status == 0
    owner = result[2]
    start = clock.sample(epoch + 11, epoch, period, count=2)
    finish = clock.sample(epoch + 29, epoch, period, count=3)
    packet = pack([1, 37, (1 << 63) + 5, 1]) + start + finish
    return config, domain + sample, blank, domain, packet, owner

def cases():
    conf, seed, blank, domain, packet, owner = base()
    result = []
    def add(label, entry, roots, declared=None, expected=None):
        declared = SIZES[entry] if declared is None else tuple(declared)
        status, after = predict(entry, roots, declared)
        if expected is not None:
            assert status == expected, (label, status, expected)
        result.append(dict(label=label, entry=entry, roots=tuple(roots),
                           declared=declared, expected=status))
    add("initial-whole-zero-owner", "init", (conf, seed, blank), expected=0)
    add("normal-pair", "pair", (domain, packet, owner), expected=0)
    for entry, roots in (("init", (conf, seed, blank)), ("pair", (domain, packet, owner))):
        for slot, length in enumerate(SIZES[entry]):
            for wrong in (0, length - 1, length + 1, (1 << 32) + length, MAX):
                sizes = list(SIZES[entry])
                sizes[slot] = wrong
                add(f"{entry}-shape-{slot}-{wrong}", entry, roots, sizes, 256)
    for word, value in ((0, 0), (0, (1 << 32) + 1), (1, 0),
                        (1, (1 << 32) + 37), (2, 0)):
        add(f"init-config-{word}-{value}", "init", (changed(conf, word, value), seed, blank), expected=257)
    add("init-nonempty-whole-owner", "init", (conf, seed, changed(blank, 15, 1)), expected=258)
    add("init-domain-refusal", "init", (conf, changed(seed, 0, 0), blank), expected=4)
    add("init-nonfirst-sample", "init", (conf, changed(seed, 12, 2), blank), expected=264)
    for word in (0, 1, 2, 3):
        changed_packet = changed(packet, word, words(packet)[word] ^ (1 << 32))
        add(f"pair-fullwidth-control-{word}", "pair", (domain, changed_packet, owner), expected=260)
    for word, value in ((0, 0), (1, (1 << 32) + 1), (2, 0),
                        (3, 0), (4, 99), (5, 0), (15, 1)):
        add(f"pair-invalid-owner-{word}", "pair", (domain, packet, changed(owner, word, value)), expected=259)
    add("clock-incarnation-mismatch", "pair", (changed(domain, 2, words(domain)[2] ^ (1 << 32)), packet, owner), expected=260)
    add("domain-magic-refused-before-first-conversion", "pair", (changed(domain, 0, 0), packet, owner), expected=4)
    for sample_offset, prefix in ((4, "first"), (12, "second")):
        add(prefix + "-invalid-period", "pair", (domain, changed(packet, sample_offset + 1, 0), owner), expected=5)
        add(prefix + "-foreign-provider", "pair",
            (domain, changed(packet, sample_offset + 5, words(packet)[sample_offset + 5] ^ (1 << 32)), owner), expected=6)
    high = changed(changed(packet, 8, (1 << 32) + 2), 16, (1 << 32) + 3)
    add("fullwidth-sample-sequence", "pair", (domain, high, owner), expected=0)
    add("sample-count-low-word-alias", "pair",
        (domain, changed(packet, 8, (1 << 32) + 2), owner), expected=261)
    add("allowed-producer-sample-gaps", "pair",
        (domain, changed(changed(packet, 8, 4), 16, 10), owner), expected=0)
    add("replayed-start-sequence", "pair", (domain, changed(packet, 8, 1), owner), expected=261)
    add("repeated-end-sequence", "pair", (domain, changed(packet, 16, 2), owner), expected=261)
    values = words(packet)
    values[12] = values[4] - 1
    values[15] = values[12] - values[14]
    add("second-clock-backwards", "pair", (domain, pack(values), owner), expected=261)
    values = words(packet)
    values[12], values[15] = values[4], values[7]
    add("lawful-equal-cycle-pair", "pair", (domain, pack(values), owner), expected=0)
    for period, epoch in ((1, MAX - 100), (333333, 0), (100000000, (1 << 63) + 17)):
        c, s, w, d, p, o = base(period, epoch)
        add(f"boundary-init-{period}-{epoch}", "init", (c, s, w), expected=0)
        add(f"boundary-pair-{period}-{epoch}", "pair", (d, p, o), expected=0)
    c, s, w, d, p, o = base(100000000, 0)
    overflow = clock.sample(MAX // 100 + 1, 0, 100000000, count=3)
    add("second-original-converter-overflow", "pair", (d, p[:96] + overflow, o), expected=7)
    status, first = predict("pair", (domain, packet, owner))
    assert status == 0
    add("recorded-pair-replay-with-current-revision", "pair",
        (domain, changed(packet, 3, 2), first[2]), expected=261)
    backwards_start = changed(changed(changed(packet, 3, 2), 8, 4), 16, 5)
    add("start-before-previous-accepted-end", "pair",
        (domain, backwards_start, first[2]), expected=261)
    epoch = words(domain)[5]
    start = clock.sample(epoch + 30, epoch, 10000000, count=4)
    finish = clock.sample(epoch + 48, epoch, 10000000, count=5)
    prior = changed(changed(first[2], 6, MAX - 1), 4, MAX)
    next_packet = pack([1, 37, (1 << 63) + 5, MAX]) + start + finish
    add("whole-revision-exhaustion", "pair", (domain, next_packet, prior), expected=262)
    prior = changed(first[2], 14, MAX)
    next_packet = pack([1, 37, (1 << 63) + 5, 2]) + start + finish
    add("whole-total-exhaustion", "pair", (domain, next_packet, prior), expected=262)
    assert len({row["label"] for row in result}) == len(result)
    return result

def history():
    conf, seed, blank, domain, packet, owner = base()
    plans = [("init", "init", (conf, seed, blank)),
             ("pair-one", "pair", (domain, packet, owner))]
    status, result = predict("pair", (domain, packet, owner))
    assert status == 0
    current = result[2]
    epoch = words(domain)[5]
    for number in range(2, 7):
        count = 2 * number
        start = clock.sample(epoch + 30 * number, epoch, 10000000, count=count)
        finish = clock.sample(epoch + 30 * number + 17, epoch, 10000000, count=count + 1)
        next_packet = pack([1, 37, (1 << 63) + 5, number]) + start + finish
        bad = changed(next_packet, 17, 0)
        plans.append((f"second-refusal-{number}", "pair", (domain, bad, current)))
        status, unchanged = predict("pair", (domain, bad, current))
        assert status == 5 and unchanged[2][:128] == current[:128]
        current = unchanged[2]
        plans.append((f"same-generation-retry-{number}", "pair", (domain, next_packet, current)))
        status, updated = predict("pair", (domain, next_packet, current))
        assert status == 0
        current = updated[2]
    return plans

if __name__ == "__main__":
    import json
    rows, retained = cases(), history()
    print(json.dumps(dict(status="ORACLE_ONLY_PASS", cases=len(rows), history_calls=len(retained),
                          native_calls=0, guest_executions=0), sort_keys=True))
