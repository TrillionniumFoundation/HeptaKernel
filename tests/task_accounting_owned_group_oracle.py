#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-record oracle for a fixed ordinary two-member owner.

No HIA parser, interpreter, compiler or subject loader is used. Pinned existing
leaf/group arithmetic models are imported as definitions; their self-tests are
not invoked. Coordinator transitions and expected histories are independently
authored and never import a source author.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError("Owned-group oracle requires Python without -O or -OO")

HERE = Path(__file__).resolve().parent
DEPENDENCIES = {
    "task_accounting_leaf_oracle.py":
        "91ffcb4a4be29975f8e0ccbee37694567f9aee1ca740fbdd5cbb211dac9cc429",
    "task_group_accounting_oracle.py":
        "2ec58b74bcc6c245c1d407e46b9d2a80c757a15652fefa7c80468d282eb5a4bc",
}

def load_model(filename, name):
    path = HERE / filename
    if hashlib.sha256(path.read_bytes()).hexdigest() != DEPENDENCIES[filename]:
        raise RuntimeError("Frozen arithmetic model identity mismatch: " + filename)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot load pinned arithmetic definitions")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

LEAF = load_model("task_accounting_leaf_oracle.py", "_owned_group_leaf188")
GROUP = load_model("task_group_accounting_oracle.py", "_owned_group_group198")
MASK = (1 << 64) - 1
PID_MAX = (1 << 31) - 1
INVALID, STALE, CLOSED, EXHAUSTED = MASK - 21, MASK - 10, MASK - 113, MASK - 74
PUBLIC, STAGE, EVENT, CHECK = slice(0,128), slice(128,512), slice(512,648), slice(648,776)

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def pack(values):
    values = tuple(values)
    require(all(type(x) is int and 0 <= x <= MASK for x in values), "u64 word domain")
    return struct.pack("<" + "Q" * len(values), *values)

def unpack(raw):
    require(type(raw) is bytes and len(raw) % 8 == 0, "whole ordinary words")
    return struct.unpack("<" + "Q" * (len(raw) // 8), raw)

def changed(raw, index, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, index * 8, value)
    return bytes(result)

def poison(seed, size=776):
    return bytes((seed * 53 + index * 29 + 7) & 255 for index in range(size))

def config(*, tgid=42, group=9001, page=12, io=1, mode=0,
           leader_incarnation=7001, worker_tid=43, worker_incarnation=7002):
    return pack((1, tgid, group, page, io, mode, leader_incarnation,
                 worker_tid, worker_incarnation, 0, 0, 0))

def request(owner, slot, amounts=(0,) * 10, *, seal=False, generation=1):
    require(slot in (0,1) and len(amounts) == 10, "request factory domain")
    h = unpack(owner[:64])
    s = unpack(owner[64 + slot*160:224 + slot*160])
    return pack((1, int(seal), h[1], h[2], generation, slot, s[2], s[3], s[6], 0)
                + tuple(amounts))

def query(owner, *, generation=1):
    h = unpack(owner[:64])
    return pack((1,h[1],h[2],generation,unpack(owner[64:224])[6],
                 unpack(owner[224:384])[6],0,0))

def id_domain(value):
    return 1 <= value <= PID_MAX

def _format_input(raw, owner, work, size):
    require(type(raw) is type(owner) is type(work) is bytes, "byte-only model arguments")
    return len(raw) == size and len(owner) == 384 and len(work) == 776

def _owner_check(owner, work):
    """A full pair check may write only private work[648:776]."""
    header = unpack(owner[:64])
    first, second = unpack(owner[64:224]), unpack(owner[224:384])
    if header[6] != 2 or first[2] != header[1] or first[2] == second[2]:
        return INVALID, work, "fixed-cohort-structure"
    status, candidate, reason = GROUP.predict(owner[:64], owner[64:], work[CHECK])
    private = bytearray(work)
    private[CHECK] = candidate
    private = bytes(private)
    if status != 0:
        return status, private, "provider-group-" + reason
    if any(row[1] == 1 and row[6] == MASK for row in (first,second)):
        return INVALID, private, "live-final-sequence-unreserved"
    return 0, private, "canonical"

def initialize(incoming, before_owner, before_work):
    if not _format_input(incoming,before_owner,before_work,96):
        return INVALID,before_owner,before_work,"shape"
    v,gid,ginc,page,io,mode,leader_inc,worker_tid,worker_inc,r0,r1,r2 = unpack(incoming)
    if not (v == 1 and id_domain(gid) and ginc != 0 and 10 <= page <= 63
            and io in (0,1) and mode in (0,1) and leader_inc != 0
            and id_domain(worker_tid) and worker_tid != gid and worker_inc != 0
            and (r0,r1,r2) == (0,0,0)):
        return INVALID,before_owner,before_work,"config"
    if any(before_owner):
        return CLOSED,before_owner,before_work,"owner-not-zero"
    private = bytearray(before_work)
    private[STAGE] = bytes(384)
    private[128:192] = pack((1,gid,ginc,page,io,mode,2,0))
    for slot,tid,incarnation in ((0,gid,leader_inc),(1,worker_tid,worker_inc)):
        cfg = pack((1,tid,incarnation,gid,ginc,page,io,mode))
        private[512:576] = cfg
        start = 192 + slot*160
        status,leaf_after = LEAF.initialize(cfg,bytes(private[start:start+160]))
        private[start:start+160] = leaf_after
        if status != 0:
            return status,before_owner,bytes(private),"provider-init"
    status,candidate,_ = GROUP.predict(bytes(private[128:192]),bytes(private[192:512]),
                                      bytes(private[CHECK]))
    private[CHECK] = candidate
    if status != 0:
        return status,before_owner,bytes(private),"provider-group"
    return 0,bytes(private[STAGE]),bytes(private),"initialized"

def apply(incoming, before_owner, before_work):
    if not _format_input(incoming,before_owner,before_work,160):
        return INVALID,before_owner,before_work,"shape"
    values = unpack(incoming)
    v,operation,gid,ginc,generation,slot,tid,incarnation,expected_seq,reserved = values[:10]
    if not (v == 1 and operation in (0,1) and id_domain(gid) and ginc != 0
            and slot in (0,1) and id_domain(tid) and incarnation != 0 and reserved == 0):
        return INVALID,before_owner,before_work,"request-domain"
    status,work,reason = _owner_check(before_owner,before_work)
    if status != 0:
        return status,before_owner,work,reason
    header = unpack(before_owner[:64])
    offset = 64 + slot*160
    selected = unpack(before_owner[offset:offset+160])
    wanted = (header[1],header[2],1,selected[2],selected[3],selected[6])
    if (gid,ginc,generation,tid,incarnation,expected_seq) != wanted:
        return STALE,before_owner,work,"expected-handle"
    if selected[1] != 1:
        return CLOSED,before_owner,work,"sealed"
    if operation == 0 and selected[6] == MASK-1:
        return EXHAUSTED,before_owner,work,"final-sequence-reserved"
    event = pack((1,operation,*selected[2:6],selected[6]+1,*values[10:]))
    private = bytearray(work)
    private[STAGE] = before_owner
    private[EVENT] = event
    stage_offset = 128 + offset
    status,leaf_after = LEAF.apply(event,bytes(private[stage_offset:stage_offset+160]))
    private[stage_offset:stage_offset+160] = leaf_after
    if status != 0:
        return status,before_owner,bytes(private),"provider-apply"
    owner_after = bytearray(before_owner)
    owner_after[offset:offset+160] = leaf_after
    return 0,bytes(owner_after),bytes(private),"sealed" if operation else "added"

def collect(incoming, before_owner, before_work):
    if not _format_input(incoming,before_owner,before_work,64):
        return INVALID,before_owner,before_work,"shape"
    v,gid,ginc,generation,first_seq,second_seq,r0,r1 = unpack(incoming)
    if not (v == 1 and id_domain(gid) and ginc != 0 and r0 == 0 and r1 == 0):
        return INVALID,before_owner,before_work,"query-domain"
    status,work,reason = _owner_check(before_owner,before_work)
    if status != 0:
        return status,before_owner,work,reason
    header = unpack(before_owner[:64])
    wanted = (header[1],header[2],1,unpack(before_owner[64:224])[6],unpack(before_owner[224:384])[6])
    if (gid,ginc,generation,first_seq,second_seq) != wanted:
        return STALE,before_owner,work,"expected-cohort"
    public = bytearray(work)
    public[PUBLIC] = public[CHECK]
    return 0,before_owner,bytes(public),"collected"

def _initial_expected(cfg):
    """Direct config-to-record test expectation; no provider call."""
    _,gid,group,page,io,mode,leader_inc,worker,worker_inc,*_ = unpack(cfg)
    descriptor = pack((1,gid,group,page,io,mode,2,0))
    leaves = b"".join(pack((1,1,tid,inc,gid,group,0,page,io,mode)+(0,)*10)
                      for tid,inc in ((gid,leader_inc),(worker,worker_inc)))
    return descriptor+leaves

def _aggregate_expected(owner):
    """Independent bigint whole-collection expression; no provider call."""
    h = unpack(owner[:64])
    rows = (unpack(owner[64:224]),unpack(owner[224:384]))
    u,s,runtime,minor,major,nv,niv = [
        sum(row[i] for row in rows) % (1 << 64) for i in (10,11,12,14,15,18,19)]
    rss = max(row[13] for row in rows)
    rb = sum(row[16] // 512 for row in rows) % (1 << 64)
    wb = sum(row[17] // 512 for row in rows) % (1 << 64)
    return pack((1,h[5],u,s,runtime,1,h[3],u,s,rss,minor,major,rb,wb,nv,niv))

def _apply_expected(owner, incoming):
    """Bigint expectation independent of the coordinator and leaf model calls."""
    words = unpack(incoming)
    offset = 64 + 160*words[5]
    old = unpack(owner[offset:offset+160])
    counters = tuple(max(old[13],words[13]) if i == 3
                     else (old[10+i]+words[10+i]) % (1 << 64) for i in range(10))
    if old[8] == 0:
        counters = counters[:6]+(0,0)+counters[8:]
    fields = list(old[:10])+list(counters)
    fields[1],fields[6] = words[1]+1,old[6]+1
    return owner[:offset]+pack(fields)+owner[offset+160:]

def _success_work_expected(operation, incoming, owner, work, owner_after):
    result = bytearray(work)
    if operation == "initialize":
        cfg = unpack(incoming)
        result[STAGE] = owner_after
        result[512:576] = pack((1,cfg[7],cfg[8],cfg[1],cfg[2],cfg[3],cfg[4],cfg[5]))
        result[CHECK] = _aggregate_expected(owner_after)
    elif operation == "apply":
        req = unpack(incoming)
        leaf = unpack(owner[64+160*req[5]:224+160*req[5]])
        result[STAGE] = owner_after
        result[EVENT] = pack((1,req[1],*leaf[2:6],leaf[6]+1,*req[10:]))
        result[CHECK] = _aggregate_expected(owner)
    elif operation == "collect":
        result[CHECK] = _aggregate_expected(owner)
        result[PUBLIC] = result[CHECK]
    else:
        raise AssertionError("unknown expectation operation")
    return bytes(result)

def _seed(owner, slot, *, sequence=1, phase=1, counters=(0,)*10):
    """Synthetic predecessor record for source-only boundary models."""
    offset = 64+slot*160
    row = list(unpack(owner[offset:offset+160]))
    row[1],row[6],row[10:] = phase,sequence,list(counters)
    return owner[:offset]+pack(row)+owner[offset+160:]

def run_checks():
    rows = []
    class_counts = {}
    def record(name,operation,incoming,owner,work,expected_status,category,
               *,expected_owner=None,private_check=False,model_shape=False,seeded=False):
        before = (incoming,owner,work)
        status,after_owner,after_work,reason = operation(*before)
        require(before == (incoming,owner,work),name+": immutable inputs")
        require(status == expected_status,name+": status")
        if expected_status == 0:
            if expected_owner is None:
                expected_owner = (_initial_expected(incoming) if operation is initialize
                                  else _apply_expected(owner,incoming) if operation is apply else owner)
            expected_work = _success_work_expected(operation.__name__,incoming,owner,work,expected_owner)
        else:
            expected_owner = owner
            candidate = bytearray(work)
            if private_check:
                candidate[CHECK] = _aggregate_expected(owner)
            expected_work = bytes(candidate)
        require(after_owner == expected_owner,name+": complete owner bytes")
        require(after_work == expected_work,name+": complete work bytes")
        if status != 0 or operation is not collect:
            require(after_work[:128] == work[:128],name+": public prefix preservation")
        if operation is collect:
            require(after_owner == owner,name+": collect owner immutability")
        if status == 0 and operation is apply:
            slot = unpack(incoming)[5]
            base = 64+slot*160
            other = 64+(1-slot)*160
            require(after_owner[:64] == owner[:64],name+": header stable")
            require(after_owner[other:other+160] == owner[other:other+160],name+": other leaf stable")
            old,new = unpack(owner[base:base+160]),unpack(after_owner[base:base+160])
            require(new[0] == old[0] and new[2:6] == old[2:6] and new[7:10] == old[7:10],
                    name+": selected identity/config stable")
            require(new[6] == old[6]+1,name+": exactly next sequence")
        class_counts[category] = class_counts.get(category,0)+1
        rows.append(dict(name=name,operation=operation.__name__,category=category,status=status,reason=reason,
            model_shape_only=model_shape,model_seed_only=seeded,input_hex=incoming.hex(),
            owner_before_hex=owner.hex(),work_before_hex=work.hex(),owner_after_hex=after_owner.hex(),
            work_after_hex=after_work.hex()))
        return after_owner,after_work

    base_config = config()
    blank = bytes(384)
    base = _initial_expected(base_config)
    work = poison(1)
    record("constructor-default",initialize,base_config,blank,work,0,"construct")
    for gid,worker in ((1,PID_MAX),(PID_MAX,1),(42,43)):
        for mode in (0,1):
            for io in (0,1):
                cfg = config(tgid=gid,worker_tid=worker,group=MASK,leader_incarnation=MASK,
                             worker_incarnation=MASK,page=10 if io == 0 else 63,io=io,mode=mode)
                record(f"constructor-boundary-{gid}-{mode}-{io}",initialize,cfg,blank,work,0,"construct")
    invalid_config = {
        0:(0,2,(1 << 32)+1,MASK),1:(0,1 << 31,(1 << 32)+42,MASK),
        2:(0,),3:(9,64,(1 << 32)+12,MASK),4:(2,(1 << 32)+1,MASK),
        5:(2,(1 << 32)+1,MASK),6:(0,),7:(0,42,1 << 31,(1 << 32)+43,MASK),
        8:(0,),9:(1,1 << 32),10:(1,MASK),11:(1,MASK),
    }
    for word,values in invalid_config.items():
        for value in values:
            record(f"constructor-domain-{word}-{value}",initialize,changed(base_config,word,value),
                   blank,work,INVALID,"config-refusal")
    for byte in range(384):
        dirty = bytearray(blank)
        dirty[byte] = 0x80
        record(f"constructor-not-zero-byte-{byte}",initialize,base_config,bytes(dirty),work,
               CLOSED,"constructor-custody")
    record("constructor-domain-before-closed",initialize,changed(base_config,0,0),base,work,
           INVALID,"precedence")
    record("constructor-no-reinit",initialize,base_config,base,work,CLOSED,"constructor-custody")
    for operation,incoming,size in ((initialize,base_config,96),(apply,request(base,0),160),
                                    (collect,query(base),64)):
        for wrong in (0,size-1,size+1):
            record(f"{operation.__name__}-input-shape-{wrong}",operation,bytes(wrong),
                   base if operation is not initialize else blank,work,INVALID,"model-shape",model_shape=True)
        for wrong in (0,383,385):
            record(f"{operation.__name__}-owner-shape-{wrong}",operation,incoming,bytes(wrong),work,
                   INVALID,"model-shape",model_shape=True)
        for wrong in (0,775,777):
            record(f"{operation.__name__}-work-shape-{wrong}",operation,incoming,
                   base if operation is not initialize else blank,poison(9,wrong),INVALID,"model-shape",
                   model_shape=True)
    amounts = (3,7,11,17,19,23,256,511,29,31)
    for slot in (0,1):
        record(f"ordinary-add-{slot}",apply,request(base,slot,amounts),base,work,0,"ordinary")
        record(f"ordinary-zero-seal-{slot}",apply,request(base,slot,seal=True),base,work,0,"seal")
    good_request = request(base,0,amounts)
    invalid_request = {
        0:(0,2,(1 << 32)+1,MASK),1:(2,(1 << 32)+1,MASK),
        2:(0,1 << 31,(1 << 32)+42),3:(0,),5:(2,(1 << 32)+1,MASK),
        6:(0,1 << 31,(1 << 32)+42),7:(0,),9:(1,1 << 32,MASK),
    }
    for word,values in invalid_request.items():
        for value in values:
            record(f"request-domain-{word}-{value}",apply,changed(good_request,word,value),
                   base,work,INVALID,"request-domain")
    for word,values in {2:(41,PID_MAX),3:(9002,(1 << 32)+9001,MASK),
                       4:(0,2,(1 << 32)+1,MASK),6:(43,PID_MAX),
                       7:(7002,(1 << 32)+7001,MASK),8:(1,1 << 32,MASK)}.items():
        for value in values:
            record(f"request-stale-{word}-{value}",apply,changed(good_request,word,value),
                   base,work,STALE,"stale-handle",private_check=True)

    bad_owners = []
    for word,alternatives in {
        0:(0,(1 << 32)+1),1:(0,41,PID_MAX+1),2:(0,9002),
        3:(9,13,64),4:(0,2),5:(1,2),6:(0,1,3,(1 << 32)+2),7:(1,MASK),
    }.items():
        for value in alternatives:
            bad_owners.append((f"descriptor-{word}-{value}",changed(base,word,value)))
    for slot in (0,1):
        shift = 8+slot*20
        for word,alternatives in {
            0:(0,(1 << 32)+1),1:(0,3,(1 << 32)+1),
            2:(0,42 if slot else 43,PID_MAX+1),3:(0,),4:(0,43),5:(0,9002),
            7:(9,13,64),8:(0,2),9:(1,2),
        }.items():
            for value in alternatives:
                bad_owners.append((f"leaf{slot}-{word}-{value}",changed(base,shift+word,value)))
        bad_owners.append((f"leaf{slot}-sealed-zero-sequence",changed(base,shift+1,2)))
        for word in range(10,20):
            bad_owners.append((f"leaf{slot}-unsequenced-numeric-{word}",changed(base,shift+word,1)))
    for label,owner in bad_owners:
        for operation,incoming in ((apply,good_request),(collect,query(base))):
            record(f"{operation.__name__}-bad-owner-{label}",operation,incoming,owner,work,
                   INVALID,"owner-canonical")
    disabled = _initial_expected(config(io=0))
    for slot in (0,1):
        for field in (6,7):
            vals = [0]*10
            vals[field] = 1
            malformed = _seed(disabled,slot,counters=vals)
            record(f"disabled-dirty-io-{slot}-{field}",collect,query(malformed),malformed,work,
                   INVALID,"owner-canonical",seeded=True)
    for slot in (0,1):
        exhausted = _seed(base,slot,sequence=MASK-1)
        record(f"reserved-final-add-{slot}",apply,request(exhausted,slot),exhausted,work,
               EXHAUSTED,"sequence-reserve",private_check=True,seeded=True)
        sealed,sealed_work = record(f"reserved-final-seal-{slot}",apply,
            request(exhausted,slot,amounts,seal=True),exhausted,work,0,"sequence-reserve",seeded=True)
        record(f"final-sealed-matching-{slot}",apply,request(sealed,slot),sealed,sealed_work,
               CLOSED,"sequence-reserve",private_check=True,seeded=True)
        record(f"final-sealed-old-sequence-{slot}",apply,request(exhausted,slot),sealed,sealed_work,
               STALE,"precedence",private_check=True,seeded=True)
        record(f"domain-before-sealed-{slot}",apply,changed(request(sealed,slot),2,0),sealed,sealed_work,
               INVALID,"precedence",seeded=True)
        record(f"collect-final-sealed-{slot}",collect,query(sealed),sealed,sealed_work,
               0,"sealed-retained",seeded=True)
        invalid_live = _seed(base,slot,sequence=MASK)
        for operation,incoming in ((apply,request(invalid_live,slot,seal=True)),
                                   (collect,query(invalid_live))):
            record(f"invalid-live-max-{operation.__name__}-{slot}",operation,incoming,
                   invalid_live,work,INVALID,"sequence-reserve",private_check=True,seeded=True)
        penultimate = _seed(base,slot,sequence=MASK-2)
        advanced,advanced_work = record(f"last-permitted-add-{slot}",apply,
            request(penultimate,slot,amounts),penultimate,work,0,"sequence-reserve",seeded=True)
        record(f"then-reserved-add-{slot}",apply,request(advanced,slot),advanced,advanced_work,
               EXHAUSTED,"sequence-reserve",private_check=True,seeded=True)
    for field in range(10):
        before_values = [0]*10
        delta = [0]*10
        before_values[field] = MASK
        delta[field] = 1
        owner = _seed(base,0,counters=before_values)
        updated,used = record(f"wrap-or-rss-max-{field}",apply,request(owner,0,delta),
                              owner,work,0,"numeric",seeded=True)
        record(f"collect-wrap-or-rss-max-{field}",collect,query(updated),updated,used,
               0,"numeric",seeded=True)
    good_query = query(base)
    for word,values in {0:(0,(1 << 32)+1),1:(0,PID_MAX+1,(1 << 32)+42),
                       2:(0,),6:(1,MASK),7:(1,MASK)}.items():
        for value in values:
            record(f"query-domain-{word}-{value}",collect,changed(good_query,word,value),
                   base,work,INVALID,"query-domain")
    for word,values in {1:(41,PID_MAX),2:(9002,MASK),3:(0,2,(1 << 32)+1,MASK),
                       4:(1,1 << 32,MASK),5:(1,1 << 32,MASK)}.items():
        for value in values:
            record(f"query-stale-{word}-{value}",collect,changed(good_query,word,value),
                   base,work,STALE,"stale-cohort",private_check=True)

    histories = []
    rng = random.Random(229)
    for stream in range(8):
        cfg = config(io=stream%2,mode=(stream//2)%2,page=10 if stream<4 else 63,
                     group=MASK-stream,leader_incarnation=(1 << 32)+11,
                     worker_incarnation=(1 << 63)+13)
        owner,reused_work = record(f"history{stream}-init",initialize,cfg,blank,poison(stream+20),
                                   0,"history")
        accepted = [[],[]]
        start_index = len(rows)-1
        for turn,slot in enumerate((0,1,0,1,0,1)):
            numbers = tuple(rng.getrandbits(64) for _ in range(10))
            incoming = request(owner,slot,numbers,seal=turn>=4)
            old_query = query(owner)
            owner,reused_work = record(f"history{stream}-event{turn}",apply,incoming,owner,reused_work,
                                       0,"history")
            accepted[slot].append(numbers)
            for member in (0,1):
                seen = accepted[member]
                row = unpack(owner[64+member*160:224+member*160])
                folded = [max((item[i] for item in seen),default=0) if i==3
                          else sum(item[i] for item in seen)%(1 << 64) for i in range(10)]
                if stream%2 == 0:
                    folded[6:8] = [0,0]
                require(tuple(folded) == row[10:],"whole-history bigint fold")
                require(row[6] == len(seen),"history event sequence")
            owner,reused_work = record(f"history{stream}-replay{turn}",apply,incoming,owner,reused_work,
                                       STALE,"history",private_check=True)
            owner,reused_work = record(f"history{stream}-old-query{turn}",collect,old_query,owner,reused_work,
                                       STALE,"history",private_check=True)
            owner,reused_work = record(f"history{stream}-collect{turn}",collect,query(owner),owner,reused_work,
                                       0,"history")
        for slot in (0,1):
            owner,reused_work = record(f"history{stream}-closed{slot}",apply,request(owner,slot),owner,
                                       reused_work,CLOSED,"history",private_check=True)
        histories.append(dict(stream=stream,first_record=start_index,records=len(rows)-start_index,
            accepted_per_member=[len(x) for x in accepted],final_owner_hex=owner.hex(),
            final_work_hex=reused_work.hex(),successive_full_byte_state_reused=True,
            physical_native_address_reuse_observed=False))

    io_evidence = []
    for label,slots in (("same-task",(0,0)),("two-tasks",(0,1))):
        owner,used = record("io-"+label+"-init",initialize,base_config,blank,poison(70),0,"io-conversion")
        for step,slot in enumerate(slots):
            owner,used = record(f"io-{label}-event{step}",apply,
                request(owner,slot,(3,7,11,0,0,0,256,256,0,0)),owner,used,0,"io-conversion")
        owner,used = record("io-"+label+"-collect",collect,query(owner),owner,used,0,"io-conversion")
        result = unpack(used[:128])
        expected_blocks = 1 if label=="same-task" else 0
        require(result[12:14] == (expected_blocks,expected_blocks),"per-task byte-floor timing")
        require(result[2:5] == (6,14,22),"sub-microsecond ns preserved")
        io_evidence.append(dict(history=label,slots=list(slots),blocks=list(result[12:14]),
                                user_system_runtime=list(result[2:5])))
    require(len({row["name"] for row in rows}) == len(rows),"unique case labels")
    for filename,wanted in DEPENDENCIES.items():
        require(hashlib.sha256((HERE/filename).read_bytes()).hexdigest() == wanted,
                "arithmetic model bytes unchanged")
    return dict(schema="heptakernel.task-accounting-owned-group-pure-oracle.v1",
        status="PURE_DATA_MODEL_PASS",scope="ordinary byte-record Python models only",
        cases=len(rows),success=sum(row["status"]==0 for row in rows),
        refusals=sum(row["status"]!=0 for row in rows),categories=class_counts,
        model_shape_cases=sum(row["model_shape_only"] for row in rows),
        model_seed_cases=sum(row["model_seed_only"] for row in rows),
        model_dependency_sha256=DEPENDENCIES,records=rows,histories=histories,
        io_and_ns_evidence=io_evidence,old_model_selftests_called=0,source_author_imported=False,
        HIA_interpreted=False,HIA_compiled=False,native_entries=0,Linux_reference_syscall_entries=0,
        accepted_scope="fixed ordinary-record custody; no trusted issuer/clock/kernel death/reap",
        full_linux_acceptance="HOLD")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    args = parser.parse_args()
    report = run_checks()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open("x",encoding="utf-8") as stream:
        json.dump(report,stream,indent=2,sort_keys=True)
        stream.write("\n")
    print(json.dumps({key:report[key] for key in (
        "status","cases","success","refusals","categories","model_shape_cases","model_seed_cases",
        "old_model_selftests_called","HIA_interpreted","HIA_compiled","native_entries",
        "full_linux_acceptance")},sort_keys=True))

if __name__ == "__main__":
    main()



