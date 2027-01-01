#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-byte oracle for ordinary reap/accounting composition."""
from __future__ import annotations
import hashlib, random, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import task_accounting_owner_oracle as accounting
import task_wait4_rusage_step_v2_oracle as step
MASK=(1<<64)-1
SIZES=(64,576,2368)
word,words,changed=step.word,step.words,step.owner.changed
SEED=b"HeptaKernel-accounting-reap-v2-native-20270101"

def pattern(name,size):return hashlib.shake_256(SEED+name.encode()).digest(size)

def state(ledger=None,*,revision=3,own=None,children=None,child=None):
    if ledger is None:ledger=step.owner.ledger(2)
    if own is None:own=step.usage.Values(12,utime_ns=1_000_000_001,maxrss_pages=12345,minflt=11).bytes()
    if children is None:children=step.usage.Values(12,utime_ns=997,maxrss_pages=7,minflt=MASK).bytes()
    if child is None:child=step.usage.Values(12,utime_ns=2345678910,stime_ns=987654321,maxrss_pages=9,minflt=3).bytes()
    owner=words(accounting.MAGIC,1,word(ledger,24),word(ledger,32),revision,word(own,8),0,0)+own+children+own
    binding=words(1,word(ledger,48),word(ledger,56),word(ledger,96))
    return owner+ledger+binding+child

def prediction(before,lengths=SIZES,control=None):
    assert len(before)==len(lengths)==3
    raw,live,old_work=before
    assert all(len(data)>=size for data,size in zip(before,SIZES,strict=True))
    info=dict(disposition=None,step_called=False,publisher_called=False,private_ledger_consumed=False,
              external_commit=False,owner_revision_advanced=False)
    if tuple(lengths)!=SIZES:return (-22)&MASK,tuple(before),info
    work=bytearray(old_work)
    work[272:608]=live[328:456]+live[152:240]+live[456:576]
    status,inner,detail=step.prediction((raw[:64],bytes(work[272:608]),bytes(work[608:1832])))
    work[272:608],work[608:1832]=inner[1],inner[2]
    info.update(step_called=True,private_ledger_consumed=detail["live_event_consumed"],disposition=detail["disposition"])
    if control=="step-high":status=1<<32
    def refused(code):return code&MASK,(raw,live,bytes(work)),info
    if status:return refused(status)
    if word(work,632)==3:
        if (word(live,16),word(live,24))!=(word(work,296),word(work,304)):return refused(-11)
        work[1832:2160]=live[:328]
        work[2160:2368]=words(1)+live[16:40]+live[64:152]+work[400:488]
        status,updated=accounting.publish(bytes(work[2160:2368]),bytes(work[1832:2160]))
        work[1832:2160]=updated;info["publisher_called"]=True
        if control=="publish-high":status=1<<32
        if status:return refused(status)
        live=bytes(work[1832:2160])+bytes(work[272:400])+live[456:]
        info.update(external_commit=True,owner_revision_advanced=True)
    work[:272]=words(step.READY)+work[616:880]
    return 0,(raw,live,bytes(work)),info

def case(name,live=None,raw=None,work=None,*,lengths=SIZES,control=None,category="ordinary",roots=None):
    if live is None:live=state()
    if raw is None:raw=step.raw_wait.raw_request(live[328:456])
    if work is None:work=words(step.READY)+pattern(name+"/work",2360)
    return dict(name=name,before=(raw,live,work),lengths=tuple(lengths),control=control,category=category,
                roots=roots or [name+"/raw",name+"/live",name+"/work"])

def inherited_campaign():
    rows=[];normal=state()
    for root,size in enumerate(SIZES):
        for length in (0,1,size-1,size+1,(1<<32)+size,MASK):
            lengths=list(SIZES);lengths[root]=length
            rows.append(case(f"shape/{root}/{length}",lengths=lengths,category="exact-shape-refusal"))
    for value in range(4):
        ledger=step.owner.ledger(value)
        for options in (0,1):
            live=state(ledger);raw=step.raw_wait.raw_request(ledger,options=options)
            rows.append(case(f"state/{value}/{options}",live,raw,category="wait-dispositions"))
            if value!=2:
                bad=pattern(f"bad-owner/{value}/{options}",328)+live[328:]
                rows.append(case(f"skip-owner/{value}/{options}",bad,raw,category="non-child-skips-owner"))
                rows.append(case(f"max-revision/non-child/{value}/{options}",changed(live,32,MASK),raw,category="max-revision-non-child"))
    for offset,values in (
        (0,(0,1,1<<63)),(8,(0,2,(1<<32)+1)),(16,(0,18,(1<<32)+17)),(24,(0,2,1<<63)),
        (32,(0,MASK,MASK-1)),(40,(9,64,(1<<32)+12)),(48,(1,1<<63)),(56,(1,1<<32)),
        (64,(0,2)),(72,(13,64)),(240,(0,2)),(256,(0,MASK))):
        for value in values:rows.append(case(f"owner/{offset}/{value}",changed(normal,offset,value),category="accounting-owner-admission"))
    for offset in (456,464,472,480):
        for value in (0,1,1<<32,1<<63,MASK):
            rows.append(case(f"child-binding/{offset}/{value}",changed(normal,offset,value),category="event-binding"))
    for offset in (488,496,152,160):
        for value in (0,2,9,64,(1<<32)+12,MASK):
            rows.append(case(f"counter-record/{offset}/{value}",changed(normal,offset,value),category="counter-domain"))
    base_raw=step.raw_wait.raw_request(normal[328:456])
    for offset in range(0,64,8):
        for value in (0,1,1<<32,(1<<32)+1,1<<63,MASK):
            rows.append(case(f"raw/{offset}/{value}",normal,changed(base_raw,offset,value),category="raw-full-width-admission"))
    for index,field in enumerate(step.usage.VALUE_FIELDS):
        for parent,child in ((0,0),(MASK,1),(1,MASK),(1<<63,1<<63)):
            children=step.usage.Values(12,**{field:parent}).bytes()
            terminal=step.usage.Values(12,**{field:child}).bytes()
            rows.append(case(f"numeric/{index}/{parent}/{child}",state(children=children,child=terminal),category="additive-wrap-and-rss-maximum"))
    for page in (10,12,16,63):
        for timestamp in (0,999,1000,999999999,1000000000,MASK,1<<63):
            own=step.usage.Values(page,maxrss_pages=MASK).bytes()
            children=step.usage.Values(page,utime_ns=MASK,stime_ns=MASK).bytes()
            terminal=step.usage.Values(page,utime_ns=timestamp,stime_ns=timestamp,maxrss_pages=9).bytes()
            rows.append(case(f"time/{page}/{timestamp}",state(own=own,children=children,child=terminal),category="full-width-time-and-page-units"))
    rng=random.Random(0xACCE20270101)
    for index in range(32):
        children=step.usage.Values(12,**{key:rng.getrandbits(64) for key in step.usage.VALUE_FIELDS}).bytes()
        terminal=step.usage.Values(12,**{key:rng.getrandbits(64) for key in step.usage.VALUE_FIELDS}).bytes()
        rows.append(case(f"mixed/{index}",state(children=children,child=terminal),category="mixed-bits"))
    for control in (None,"step-high","publish-high"):
        prefix="retained/"+(control or "normal");live=state();work=words(step.READY)+pattern(prefix,2360)
        old_raw=step.raw_wait.raw_request(live[328:456])
        for index in range(4):
            raw=old_raw if index<3 else step.raw_wait.raw_request(live[328:456])
            selected=control if index==0 else None
            row=case(prefix+f"/{index}",live,raw,work,control=selected,category="retained-consume-once",
                roots=[prefix+f"/raw-{index}",prefix+"/live",prefix+"/work"])
            code,after,detail=prediction(row["before"],row["lengths"],row["control"])
            rows.append(row);live,work=after[1:]
            if control and index==0:assert code==1<<32 and not detail["external_commit"]
    for control in ("step-high","publish-high"):
        for value in (0,1,3):
            rows.append(case(f"control/{control}/non-child/{value}",state(step.owner.ledger(value)),
                control=control,category="provider-path-controls"))
    for revision in (MASK,MASK-1):
        prefix=f"retained/revision-{revision}";live=state(revision=revision);work=words(step.READY)+pattern(prefix,2360)
        for index in range(3):
            row=case(prefix+f"/{index}",live,work=work,category="retained-revision-limit",
                roots=[prefix+f"/raw-{index}",prefix+"/live",prefix+"/work"])
            _,after,_=prediction(row["before"]);rows.append(row);live,work=after[1:]
    assert len({r["name"] for r in rows})==len(rows)
    return rows


# Complete legal option subsets, ordinary SIGCHLD ledger states, and Linux
# low32 PID/options aliases. All other identity/revision words remain u64.
HIGH_WORDS = (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000)

def campaign():
    rows = inherited_campaign()
    assert len(rows) == 280
    for ledger_state in range(4):
        ledger = step.raw_wait.ledger(ledger_state)
        live = state(ledger)
        for options in step.raw_wait.OPTIONS:
            for selected_pid in (0xFFFFFFFF, 29, 31):
                for high in HIGH_WORDS:
                    raw = step.raw_wait.raw_request(ledger, pid=selected_pid | high, options=options | high)
                    label = f"options/{ledger_state}/{options:08x}/{selected_pid:08x}/{high:016x}"
                    rows.append(case(label, live, raw, category="complete-options-state-pid-highword-matrix"))
    excluded = tuple(value for value in step.raw_wait.OPTIONS if value & 0x80000000 and not value & 0x40000000)
    assert len(excluded) == 16
    for options in excluded:
        for high in HIGH_WORDS:
            ledger = step.raw_wait.ledger(2)
            variants = {
                "bad-owner": pattern(f"excluded/{options}/{high}", 328) + state(ledger)[328:],
                "max-owner-revision": state(ledger, revision=MASK),
                "max-ledger-and-owner": state(step.raw_wait.ledger(2, epoch=MASK), revision=MASK),
            }
            for label, live in variants.items():
                raw = step.raw_wait.raw_request(live[328:456], options=options | high)
                row = case(f"clone-excluded/{options:08x}/{high:016x}/{label}", live, raw,
                           category="clone-exclusion-skips-accounting")
                code, after, info = prediction(row["before"])
                assert code == 0 and info["disposition"] == 2 and not info["publisher_called"]
                assert after[1] == live and not info["owner_revision_advanced"]
                rows.append(row)
    for high in HIGH_WORDS:
        prefix = f"retained-clone-wall/{high:016x}"
        live = initial = state(step.raw_wait.ledger(2))
        work = words(step.READY) + pattern(prefix, 2360)
        clone_options = 0xA000000B | high
        wall_options = clone_options | 0x40000000
        old_wall = step.raw_wait.raw_request(live[328:456], options=wall_options)
        old_children = live[152:240]
        expected_children = step.usage.merge_raw(old_children, live[488:576])
        for index in range(4):
            if index == 0:
                raw = step.raw_wait.raw_request(live[328:456], options=clone_options)
            elif index in (1, 2):
                raw = old_wall
            else:
                raw = step.raw_wait.raw_request(live[328:456], options=wall_options)
            row = case(prefix + f"/{index}", live, raw, work,
                       category="retained-clone-wall-stale-fresh",
                       roots=[prefix + f"/raw-{index}", prefix + "/live", prefix + "/work"])
            code, after, info = prediction(row["before"])
            assert code == (MASK - 10 if index == 2 else 0)
            assert info["external_commit"] == (index == 1)
            assert info["publisher_called"] == (index == 1)
            assert info["owner_revision_advanced"] == (index == 1)
            if index == 1:
                assert word(after[1], 32) == word(initial, 32) + 1
                assert after[1][152:240] == expected_children
                assert word(after[1], 408) == 3
                assert word(after[1], 344) == word(initial, 344) + 1
                assert after[1][64:152] == initial[64:152] and after[1][240:328] == initial[240:328]
                assert word(after[2], 24) == 3 and word(after[2], 40) == word(initial, 376)
                assert after[2][128:272] == step.usage.snapshot_raw(initial[488:576])
            else:
                assert after[1] == live
                if index == 2:
                    assert after[2][:272] == work[:272]
                else:
                    assert word(after[2], 24) == 2 and word(after[2], 40) == MASK - 9
            rows.append(row)
            live, work = after[1:]
        assert live[152:240] == expected_children and word(live, 32) == word(initial, 32) + 1
    for high in HIGH_WORDS:
        for control in ("step-high", "publish-high"):
            for option in (0x80000000, 0xC0000000):
                live = state()
                raw = step.raw_wait.raw_request(live[328:456], options=option | high)
                row = case(f"options-provider/{control}/{option:08x}/{high:016x}", live, raw,
                           control=control, category="options-provider-full-width-refusal")
                code, after, info = prediction(row["before"], control=control)
                called = control == "step-high" or option == 0xC0000000
                assert code == (1 << 32 if called else 0)
                assert after[1] == live
                if called:
                    assert after[2][:272] == row["before"][2][:272]
                rows.append(row)
    # Rejected low32 flags and unsupported PID classes compose without a
    # synthetic zero-normalization and without publishing accounting.
    for bit in range(32):
        if bit in step.raw_wait.OPTION_BITS:
            continue
        for high in HIGH_WORDS[:2]:
            ledger = step.raw_wait.ledger(2)
            raw = step.raw_wait.raw_request(ledger, options=step.raw_wait.LEGAL | (1 << bit) | high)
            rows.append(case(f"illegal-option/{bit}/{high:016x}", state(ledger), raw,
                             category="illegal-low32-options"))
    for options in step.raw_wait.OPTIONS:
        for pid in (0, 0xFFFFFFFE, 0x80000000, 0x80000001):
            for high in HIGH_WORDS[:2]:
                live = state()
                raw = step.raw_wait.raw_request(live[328:456], pid=pid | high, options=options | high)
                rows.append(case(f"unsupported-pid/{options:08x}/{pid:08x}/{high:016x}", live, raw,
                                 category="unsupported-pid-domains"))
    for high in HIGH_WORDS:
        prefix = f"retained-clone-max-revision/{high:016x}"
        live = initial = state(revision=MASK)
        work = words(step.READY) + pattern(prefix, 2360)
        for index, options in enumerate((0x80000001, 0xC0000001)):
            raw = step.raw_wait.raw_request(live[328:456], options=options | high)
            row = case(prefix + f"/{index}", live, raw, work,
                       category="retained-clone-exclusion-then-revision-overflow",
                       roots=[prefix + f"/raw-{index}", prefix + "/live", prefix + "/work"])
            code, after, info = prediction(row["before"])
            assert code == (MASK - 74 if index else 0)
            assert after[1] == initial and word(after[1], 408) == 2
            assert not info["external_commit"] and not info["owner_revision_advanced"]
            if index:
                assert info["publisher_called"] and info["private_ledger_consumed"]
                assert after[2][:272] == work[:272]
            else:
                assert not info["publisher_called"] and word(after[2], 24) == 2
            rows.append(row)
            live, work = after[1:]
    assert len(rows) == 4148
    assert len({r["name"] for r in rows}) == len(rows)
    return rows
