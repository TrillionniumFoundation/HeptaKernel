#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary heap plan/finish arithmetic and logical state transactions.

All addresses are scalar data. No brk syscall, physical backend, privileged entry,
page protection, deliberate fault, or altered machine image is executed.
"""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,secrets,shutil,struct,subprocess,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Heap-plan qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_plan_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
PAGE=4096
TASK_LIMIT=(1<<47)-PAGE
STATE_MAGIC=int.from_bytes(b'HIABRK01','little')
PLAN_MAGIC=int.from_bytes(b'HIABRP01','little')
SIZES=(64,128)
GUARD=64
OUTCOMES=(0,1,0x80000000,0xffffffff,1<<32,(1<<32)+1,1<<63,MASK)
BASE=0x40008000


def word(raw,at):
    return struct.unpack_from('<Q',raw,at)[0]


def put(raw,at,value):
    struct.pack_into('<Q',raw,at,value&MASK)


def words(raw):
    return struct.unpack_from('<8Q',raw)


def state_valid(raw):
    magic,version,epoch,minimum,current,limit,low,high=words(raw)
    return (magic==STATE_MAGIC and version==1 and 1<=epoch<=MASK
        and PAGE<=low<high<=TASK_LIMIT and low%PAGE==high%PAGE==0
        and high-low<=64*PAGE and low<=minimum<=current<=limit<=high)


def page_end(address):
    # Python integers cannot wrap; the model checks bounds before calling this.
    return ((address+PAGE-1)//PAGE)*PAGE


def planned_words(state,requested):
    assert state_valid(state) and 0<=requested<=MASK
    _,_,epoch,minimum,current,limit,low,high=words(state)
    if requested==0:
        decision,target=0,current
    elif requested<minimum or requested>limit or (epoch==MASK and requested!=current):
        decision,target=4,current
    else:
        target=requested
        if page_end(target)==page_end(current):
            decision=1
        else:
            decision=2 if target>current else 3
    old_end,new_end=page_end(current),page_end(target)
    amount=abs(new_end-old_end)
    start=min(old_end,new_end) if amount else 0
    assert amount%PAGE==0 and amount<=64*PAGE
    assert low<=old_end<=high and low<=new_end<=high
    return (PLAN_MAGIC,1,requested,decision,target,old_end,new_end,start,
        amount,amount//PAGE,epoch,minimum,current,limit,low,high)


def encode_plan(state,requested):
    return struct.pack('<16Q',*planned_words(state,requested))


def prediction(role,before,lengths,scalar):
    """Independent integer/byte oracle; no native observation is an input."""
    assert role in ('plan','finish') and 0<=scalar<=MASK
    assert len(before)==len(lengths)==2
    assert all(len(raw)>=size and 0<=length<=len(raw)
        for raw,size,length in zip(before,SIZES,lengths,strict=True))
    after=list(map(bytes,before))
    if tuple(lengths)!=SIZES:
        return MASK-21,after
    if not state_valid(before[0]):
        return MASK-4,after
    if role=='plan':
        after[1]=encode_plan(before[0],scalar)+before[1][128:]
        return 0,after
    wanted=encode_plan(before[0],word(before[1],16))
    if before[1][:128]!=wanted:
        return MASK-4,after
    target=word(wanted,32)
    old=word(before[0],32)
    if scalar!=0:
        return old,after
    if target!=old:
        state=bytearray(before[0])
        epoch=word(state,16)
        assert epoch<MASK
        put(state,32,target)
        put(state,16,epoch+1)
        after[0]=bytes(state)
    return target,after


class Root:
    def __init__(self,raw):
        self.owner=C.create_string_buffer(self.guarded(raw),len(raw)+2*GUARD)
        self.pointer=C.addressof(self.owner)+GUARD
    @staticmethod
    def guarded(raw):
        return b'\x69'*GUARD+bytes(raw)+b'\xb7'*GUARD
    def read(self):
        raw=self.owner.raw
        assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
        return raw[GUARD:-GUARD]


def make_state(*,base=BASE,pages=64,epoch=7,minimum=None,current=None,limit=None):
    high=base+pages*PAGE
    minimum=base+PAGE+33 if minimum is None else minimum
    current=base+2*PAGE+97 if current is None else current
    limit=high-19 if limit is None else limit
    return struct.pack('<8Q',STATE_MAGIC,1,epoch,minimum,current,limit,base,high)


def dirty_plan(seed,name,state,request):
    if state_valid(state):
        return bytes(octet^255 for octet in encode_plan(state,request))
    return hashlib.shake_256(seed+name.encode()+b'dirty-plan').digest(128)


def case(seed,name,role,state,scalar,*,plan=None,lengths=SIZES,category='boundary',group=None):
    if plan is None:
        plan=dirty_plan(seed,name,state,scalar) if role=='plan' else bytes([0xa5])*128
    before=[]
    for index,(raw,size,length) in enumerate(zip((state,plan),SIZES,lengths,strict=True)):
        total=max(size,length)
        assert len(raw)>=size
        before.append(bytes(raw)+hashlib.shake_256(seed+name.encode()+bytes([index])).digest(max(0,total-len(raw))))
    return dict(name=name,role=role,before=before,scalar=scalar,lengths=tuple(lengths),
        category=category,allocation_group=group)


def shape_rows():
    rows=[]
    for index,size in enumerate(SIZES):
        for bad in (0,1,size-1,size+1,size+8):
            lengths=list(SIZES);lengths[index]=bad;rows.append(tuple(lengths))
    rows.extend(((0,0),(63,127),(65,129)))
    assert len(rows)==len(set(rows))==13
    return rows


def planned_cases(seed):
    rows=[]
    arenas=(('low',PAGE,4),('elf-like',BASE,8),('original-anon-window',0x40200000,64),
        ('above-u32',1<<32,64),('last-four-level',TASK_LIMIT-64*PAGE,64))
    for label,base,pages in arenas:
        for epoch in (1,2,MASK-1,MASK):
            for variant in range(2):
                minimum=base+37
                current=minimum if variant==0 else base+PAGE+65
                limit=base+pages*PAGE-(19 if variant==0 else 0)
                state=make_state(base=base,pages=pages,epoch=epoch,minimum=minimum,current=current,limit=limit)
                assert state_valid(state)
                requests=sorted({0,minimum-1,minimum,minimum+1,current-1,current,current+1,
                    page_end(current)-1,page_end(current),page_end(current)+1,
                    limit-1,limit,limit+1,base+pages*PAGE,base+pages*PAGE+1,1<<63,MASK})
                for index,requested in enumerate(requests):
                    name=f'{label}-e{epoch}-v{variant}-r{index}'
                    rows.append(case(seed,name+'-plan','plan',state,requested))
                    plan=encode_plan(state,requested)
                    for status in OUTCOMES:
                        rows.append(case(seed,name+f'-finish-{status}','finish',state,status,
                            plan=plan,category='backend-outcome'))
    original=make_state()
    target=BASE+3*PAGE+123
    ready=encode_plan(original,target)
    for bit in range(64):
        rows.append(case(seed,f'request-bit-{bit}','plan',original,1<<bit,category='single-bit'))
        rows.append(case(seed,f'outcome-bit-{bit}','finish',original,1<<bit,
            plan=ready,category='single-bit'))
    for index in range(64):
        raw=hashlib.shake_256(seed+b'random-scalar'+str(index).encode()).digest(16)
        rows.append(case(seed,f'random-request-{index}','plan',original,word(raw,0),category='random'))
        rows.append(case(seed,f'random-outcome-{index}','finish',original,word(raw,8),
            plan=ready,category='random'))
    for field in range(16):
        for bit in (0,32,63):
            altered=bytearray(ready);put(altered,field*8,word(altered,field*8)^(1<<bit))
            item=case(seed,f'plan-field-{field}-bit-{bit}','finish',original,0,
                plan=bytes(altered),category='plan-integrity')
            assert prediction(item['role'],item['before'],item['lengths'],item['scalar'])[0]==MASK-4
            rows.append(item)
    invalids=[]
    for field,value in ((0,0),(0,MASK),(1,0),(1,2),(2,0),(3,BASE-1),
            (3,BASE+64*PAGE+1),(4,BASE),(4,BASE+64*PAGE),(5,BASE),
            (5,BASE+64*PAGE+1),(6,0),(6,BASE+1),(6,BASE+64*PAGE),
            (7,BASE),(7,BASE+64*PAGE+1),(7,BASE+65*PAGE),(7,TASK_LIMIT+PAGE)):
        state=bytearray(original);put(state,field*8,value)
        assert not state_valid(state)
        invalids.append((f'field-{field}-{value}',bytes(state)))
    invalids.extend((('all-zero',bytes(64)),('all-ones',bytes([255])*64)))
    for name,state in invalids:
        rows.append(case(seed,'invalid-'+name+'-plan','plan',state,target,category='invalid-state'))
        rows.append(case(seed,'invalid-'+name+'-finish','finish',state,0,plan=ready,category='invalid-state'))
    for field,value in ((2,8),(3,BASE+PAGE+34),(4,BASE+2*PAGE+98),
            (5,BASE+64*PAGE-20),(6,BASE+PAGE)):
        state=bytearray(original);put(state,field*8,value)
        assert state_valid(state)
        item=case(seed,f'stale-state-{field}','finish',bytes(state),0,plan=ready,category='stale-plan')
        assert prediction(item['role'],item['before'],item['lengths'],0)[0]==MASK-4
        rows.append(item)
    for role in ('plan','finish'):
        for lengths in shape_rows():
            rows.append(case(seed,f'{role}-shape-{lengths[0]}-{lengths[1]}',role,original,
                target if role=='plan' else 0,plan=None if role=='plan' else ready,
                lengths=lengths,category='shape'))
    # Full, contiguous 64-page geometry and exact endpoint; no actual mapping.
    base=1<<32
    state=make_state(base=base,minimum=base,current=base,limit=base+64*PAGE)
    requested=base+64*PAGE
    rows.append(case(seed,'whole-arena-grow','plan',state,requested,category='full-arena'))
    grown=prediction('finish',[state,encode_plan(state,requested)],SIZES,0)[1][0]
    rows.append(case(seed,'whole-arena-shrink','plan',grown,base,category='full-arena'))
    for group,epoch in (('lifecycle',7),('epoch-exhaustion',MASK-1)):
        state=make_state(epoch=epoch)
        plan=dirty_plan(seed,group,state,target)
        operations=(('plan',target),('finish',1<<32),('finish',0),('finish',0),
            ('plan',BASE+PAGE+33),('finish',MASK),('finish',0),
            ('plan',0),('finish',0),('plan',word(state,32)),('finish',0))
        for index,(role,scalar) in enumerate(operations):
            item=case(seed,f'{group}-{index}',role,state,scalar,plan=plan,category='same-allocation',group=group)
            rows.append(item)
            _,(state,plan)=prediction(role,item['before'],item['lengths'],scalar)
    assert len(rows)==len({row['name'] for row in rows})
    return rows

CONTROL_SPECS = [
  {
    "name": "plan-accept-long-state",
    "old": "  plan_state_bytes:usize = const() {\"value\":64}\n",
    "new": "  plan_state_bytes:usize = const() {\"value\":65}\n",
    "role": "plan",
    "lengths": [
      65,
      128
    ]
  },
  {
    "name": "plan-accept-long-output",
    "old": "  plan_output_bytes:usize = const() {\"value\":128}\n",
    "new": "  plan_output_bytes:usize = const() {\"value\":129}\n",
    "role": "plan",
    "lengths": [
      64,
      129
    ]
  },
  {
    "name": "finish-accept-long-state",
    "old": "  finish_state_bytes:usize = const() {\"value\":64}\n",
    "new": "  finish_state_bytes:usize = const() {\"value\":65}\n",
    "role": "finish",
    "lengths": [
      65,
      128
    ]
  },
  {
    "name": "finish-accept-long-plan",
    "old": "  finish_plan_bytes:usize = const() {\"value\":128}\n",
    "new": "  finish_plan_bytes:usize = const() {\"value\":129}\n",
    "role": "finish",
    "lengths": [
      64,
      129
    ]
  },
  {
    "name": "plan-reject-exact-state",
    "old": "  plan_state_bytes:usize = const() {\"value\":64}\n",
    "new": "  plan_state_bytes:usize = const() {\"value\":63}\n",
    "role": "plan"
  },
  {
    "name": "finish-reject-exact-plan",
    "old": "  finish_plan_bytes:usize = const() {\"value\":128}\n",
    "new": "  finish_plan_bytes:usize = const() {\"value\":127}\n",
    "role": "finish"
  },
  {
    "name": "shape-error-value",
    "old": "  plan_shape_error:u64 = const() {\"value\":18446744073709551594}\n",
    "new": "  plan_shape_error:u64 = const() {\"value\":18446744073709551611}\n",
    "role": "plan",
    "lengths": [
      0,
      128
    ]
  },
  {
    "name": "integrity-error-value",
    "old": "  plan_integrity_error:u64 = const() {\"value\":18446744073709551611}\n",
    "new": "  plan_integrity_error:u64 = const() {\"value\":18446744073709551594}\n",
    "role": "plan",
    "state_words": {
      "2": "0"
    }
  },
  {
    "name": "state-magic",
    "old": "  expected_state_magic:u64 = const() {\"value\":3544415723411556680}\n",
    "new": "  expected_state_magic:u64 = const() {\"value\":3544415723411556681}\n",
    "role": "plan"
  },
  {
    "name": "state-version",
    "old": "  expected_state_version:u64 = const() {\"value\":1}\n",
    "new": "  expected_state_version:u64 = const() {\"value\":2}\n",
    "role": "plan"
  },
  {
    "name": "zero-epoch-admitted",
    "old": "  valid_epoch:bool = compare.ne(state_epoch,state_zero)\n",
    "new": "  valid_epoch:bool = compare.ge(state_epoch,state_zero)\n",
    "role": "plan",
    "state_words": {
      "2": "0"
    }
  },
  {
    "name": "unaligned-arena-admitted",
    "old": "  state_page_mask:u64 = const() {\"value\":4095}\n",
    "new": "  state_page_mask:u64 = const() {\"value\":4094}\n",
    "role": "plan",
    "state_words": {
      "6": "0x40008001"
    }
  },
  {
    "name": "task-ceiling-raised",
    "old": "  state_task_limit:u64 = const() {\"value\":140737488351232}\n",
    "new": "  state_task_limit:u64 = const() {\"value\":140737488355328}\n",
    "role": "plan",
    "state_words": {
      "3": "0x7fffffffc021",
      "4": "0x7fffffffd007",
      "5": "0x7fffffffffff",
      "6": "0x7fffffffc000",
      "7": "0x800000000000"
    },
    "request": "0x7fffffffd008"
  },
  {
    "name": "arena-capacity-lowered",
    "old": "  state_arena_capacity:u64 = const() {\"value\":262144}\n",
    "new": "  state_arena_capacity:u64 = const() {\"value\":258048}\n",
    "role": "plan"
  },
  {
    "name": "current-limit-exclusive",
    "old": "  valid_current_limit:bool = compare.le(state_current,state_limit)\n",
    "new": "  valid_current_limit:bool = compare.lt(state_current,state_limit)\n",
    "role": "plan",
    "state_words": {
      "4": "0x40047fed"
    },
    "request": "0x40047fed"
  },
  {
    "name": "minimum-arena-exclusive",
    "old": "  valid_minimum_in_arena:bool = compare.ge(state_minimum,state_arena_start)\n",
    "new": "  valid_minimum_in_arena:bool = compare.gt(state_minimum,state_arena_start)\n",
    "role": "plan",
    "state_words": {
      "3": "0x40008000"
    }
  },
  {
    "name": "requested-minimum-exclusive",
    "old": "  decision_lower_ok:bool = compare.ge(bounds_requested,decision_minimum)\n",
    "new": "  decision_lower_ok:bool = compare.gt(bounds_requested,decision_minimum)\n",
    "role": "plan",
    "request": "0x40009021"
  },
  {
    "name": "requested-limit-exclusive",
    "old": "  decision_upper_ok:bool = compare.le(bounds_requested,decision_limit)\n",
    "new": "  decision_upper_ok:bool = compare.lt(bounds_requested,decision_limit)\n",
    "role": "plan",
    "request": "0x40047fed"
  },
  {
    "name": "epoch-one-too-early",
    "old": "  decision_epoch_max:u64 = const() {\"value\":18446744073709551615}\n",
    "new": "  decision_epoch_max:u64 = const() {\"value\":18446744073709551614}\n",
    "role": "plan",
    "state_words": {
      "2": "0xfffffffffffffffe"
    }
  },
  {
    "name": "epoch-exhaustion-bypassed",
    "old": "  decision_changes:bool = compare.ne(epoch_requested,decision_current)\n",
    "new": "  decision_changes:bool = compare.eq(epoch_requested,decision_current)\n",
    "role": "plan",
    "state_words": {
      "2": "0xffffffffffffffff"
    }
  },
  {
    "name": "page-round-add-short",
    "old": "  page_round_add:u64 = const() {\"value\":4095}\n",
    "new": "  page_round_add:u64 = const() {\"value\":4094}\n",
    "role": "plan",
    "state_words": {
      "4": "0x4000a000"
    },
    "request": "0x4000b001"
  },
  {
    "name": "page-round-mask-wide",
    "old": "  page_round_mask:u64 = const() {\"value\":18446744073709547520}\n",
    "new": "  page_round_mask:u64 = const() {\"value\":18446744073709543424}\n",
    "role": "plan",
    "state_words": {
      "4": "0x4000a000"
    },
    "request": "0x4000b000"
  },
  {
    "name": "span-order-reversed",
    "old": "  span_grow:bool = compare.gt(order_new_end,order_old_end)\n",
    "new": "  span_grow:bool = compare.lt(order_new_end,order_old_end)\n",
    "role": "plan"
  },
  {
    "name": "plan-magic",
    "old": "  expected_plan_magic:u64 = const() {\"value\":3544421220969695560}\n",
    "new": "  expected_plan_magic:u64 = const() {\"value\":3544421220969695561}\n",
    "role": "plan"
  },
  {
    "name": "plan-state-snapshot-shifted",
    "old": "  word_state_bias:u64 = const() {\"value\":8}\n",
    "new": "  word_state_bias:u64 = const() {\"value\":9}\n",
    "role": "plan"
  },
  {
    "name": "plan-last-word-not-written",
    "old": "  emit_words:u64 = const() {\"value\":16}\n",
    "new": "  emit_words:u64 = const() {\"value\":15}\n",
    "role": "plan"
  },
  {
    "name": "plan-last-word-not-validated",
    "old": "  match_words:u64 = const() {\"value\":16}\n",
    "new": "  match_words:u64 = const() {\"value\":15}\n",
    "role": "finish",
    "plan_xor": [
      120,
      "0x1"
    ]
  },
  {
    "name": "finish-reads-old-break",
    "old": "  finish_target_at:usize = const() {\"value\":32}\n",
    "new": "  finish_target_at:usize = const() {\"value\":96}\n",
    "role": "finish"
  },
  {
    "name": "finish-validity-or",
    "old": "  finish_admitted:bool = bool.and(finish_valid_state,finish_exact_plan)\n",
    "new": "  finish_admitted:bool = bool.or(finish_valid_state,finish_exact_plan)\n",
    "role": "finish",
    "plan_xor": [
      0,
      "0x1"
    ]
  },
  {
    "name": "outcome-truncated-to-u32",
    "old": "  commit_succeeded:bool = compare.eq(outcome,commit_success_outcome)\n",
    "new": "  control_outcome_low:u32 = int.cast(outcome) {\"mode\":\"wrap\"}\n  control_outcome_wide:u64 = int.cast(control_outcome_low) {\"mode\":\"wrap\"}\n  commit_succeeded:bool = compare.eq(control_outcome_wide,commit_success_outcome)\n",
    "role": "finish",
    "outcome": "0x100000000"
  },
  {
    "name": "wrong-break-offset",
    "old": "  commit_break_at:usize = const() {\"value\":32}\n",
    "new": "  commit_break_at:usize = const() {\"value\":24}\n",
    "role": "finish"
  },
  {
    "name": "wrong-epoch-offset",
    "old": "  commit_epoch_at:usize = const() {\"value\":16}\n",
    "new": "  commit_epoch_at:usize = const() {\"value\":8}\n",
    "role": "finish"
  },
  {
    "name": "epoch-increments-two",
    "old": "  commit_epoch_increment:u64 = const() {\"value\":1}\n",
    "new": "  commit_epoch_increment:u64 = const() {\"value\":2}\n",
    "role": "finish"
  },
  {
    "name": "failure-returns-zero",
    "old": "block keep(keep_current:u64)\n  ret(keep_current)\n",
    "new": "block keep(keep_current:u64)\n  control_failure_zero:u64 = const() {\"value\":0}\n  ret(control_failure_zero)\n",
    "role": "finish",
    "outcome": "0x8000000000000000"
  },
  {
    "name": "finish-requested-word-wrong",
    "old": "  finish_requested_at:usize = const() {\"value\":16}\n",
    "new": "  finish_requested_at:usize = const() {\"value\":24}\n",
    "role": "finish"
  },
  {
    "name": "byte-limit-checked-after-alignment",
    "old": "  decision_upper_ok:bool = compare.le(bounds_requested,decision_limit)\n",
    "new": "  control_request_page:u64 = call(bounds_requested) {\"function\":\"brk_page_end\"}\n  control_limit_page:u64 = call(decision_limit) {\"function\":\"brk_page_end\"}\n  decision_upper_ok:bool = compare.le(control_request_page,control_limit_page)\n",
    "role": "plan",
    "request": "0x40047fee"
  },
  {
    "name": "query-misclassified",
    "old": "  decision_query_code:u64 = const() {\"value\":0}\n",
    "new": "  decision_query_code:u64 = const() {\"value\":1}\n",
    "role": "plan",
    "request": "0"
  },
  {
    "name": "nonzero-outcome-as-success",
    "old": "  commit_success_outcome:u64 = const() {\"value\":0}\n",
    "new": "  commit_success_outcome:u64 = const() {\"value\":4294967296}\n",
    "role": "finish",
    "outcome": "0x100000000"
  }
]


def control_case(seed,spec):
    state=bytearray(make_state())
    for index,value in spec.get('state_words',{}).items():
        put(state,int(index)*8,int(value,0))
    request=int(spec.get('request',hex(BASE+3*PAGE+123)),0)
    role=spec['role']
    if role=='finish':
        assert state_valid(state)
        plan=bytearray(encode_plan(state,request))
    else:
        plan=bytearray(dirty_plan(seed,'witness-'+spec['name'],state,request))
    if 'plan_xor' in spec:
        at,value=spec['plan_xor']
        put(plan,at,word(plan,at)^int(value,0))
    scalar=request if role=='plan' else int(spec.get('outcome','0'),0)
    return case(seed,'witness-'+spec['name'],role,bytes(state),scalar,
        plan=bytes(plan),lengths=tuple(spec.get('lengths',SIZES)),category='control-witness')


def metadata(item,key,kind):
    return dict(id=key,kind=kind,role=item['role'],category=item['category'],
        scalar=item['scalar'],lengths=list(item['lengths']),
        allocation_bytes=list(map(len,item['before'])),
        before_payload_hex=[raw.hex() for raw in item['before']],
        allocation_group=item['allocation_group'])


def inventory(seed):
    rows=[metadata(item,item['name'],'original-campaign') for item in planned_cases(seed)]
    for spec in CONTROL_SPECS:
        item=control_case(seed,spec)
        rows.append(metadata(item,'witness/'+spec['name'],'original-control-witness'))
        rows.append(metadata(item,'control/'+spec['name'],'compiled-control'))
    assert len(rows)==len({row['id'] for row in rows})
    return rows


def load_functions(path):
    path=Path(path);library=C.CDLL(str(path))
    functions={role:getattr(library,name) for role,name in zip(('plan','finish'),native.EXPORTS,strict=True)}
    parsed=elf(path.read_bytes());section=parsed['sections']['.text']
    bases=set()
    for role,name in zip(('plan','finish'),native.EXPORTS,strict=True):
        function=functions[role]
        function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64]
        function.restype=C.c_uint64
        bases.add(C.cast(function,C.c_void_p).value-parsed['symbols'][name]['value'])
    assert len(bases)==1
    base=bases.pop();digest=sha(path.read_bytes())
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,functions,reread


def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-brk-plan.md',
        ROOT/'.github/workflows/native-hia-brk-plan.yml',ROOT/'tests/record_brk_plan_ci.py',*native.source_paths()}
    pending,seen=[Path(__file__).resolve(),ROOT/'tests/record_brk_plan_ci.py'],set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)


def verify_saved(output):
    output=Path(output)
    seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    expected_inventory=inventory(seed)
    saved_inventory=json.loads((output/'case-inventory.json').read_bytes())
    assert saved_inventory==expected_inventory
    journal=[json.loads(line) for line in (output/'attempts.jsonl').read_text().splitlines()]
    with gzip.open(output/'calls.jsonl.gz','rt',encoding='utf-8') as stream:
        entries=[json.loads(line) for line in stream]
    assert len(entries)==len(expected_inventory)
    assert len(journal)==2*len(entries)
    groups={};counts=Counter();roles=Counter();categories=Counter();decisions=Counter()
    payload_bytes=guard_bytes=changed_states=0
    for index,(entry,meta) in enumerate(zip(entries,expected_inventory,strict=True)):
        assert entry['metadata']==meta and entry['normal_return'] is True
        assert journal[2*index]==dict(stage='before_call',index=index,id=meta['id'],kind=meta['kind'],role=meta['role'])
        assert journal[2*index+1]==dict(stage='returned',index=index,id=meta['id'],
            kind=meta['kind'],role=meta['role'],result=entry['result'])
        before_guarded=list(map(bytes.fromhex,entry['before_guarded_hex']))
        after_guarded=list(map(bytes.fromhex,entry['after_guarded_hex']))
        before=list(map(bytes.fromhex,meta['before_payload_hex']))
        assert before_guarded==list(map(Root.guarded,before))
        assert [len(raw) for raw in before]==meta['allocation_bytes']
        assert len(after_guarded)==2
        bodies=[]
        for raw,size in zip(after_guarded,meta['allocation_bytes'],strict=True):
            assert len(raw)==size+2*GUARD
            assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            bodies.append(raw[GUARD:-GUARD])
        group=meta['allocation_group']
        if group is not None:
            if group in groups:assert groups[group]==before_guarded
            groups[group]=after_guarded
        result,wanted=prediction(meta['role'],before,meta['lengths'],meta['scalar'])
        equal=entry['result']==result and bodies==wanted
        assert entry['equal_to_model']==equal
        if meta['kind']=='compiled-control':
            assert not equal
        else:
            assert equal
            if meta['role']=='plan':
                assert bodies[0]==before[0]
                if result==0:
                    decisions[('query','same_page','grow','shrink','refused')[word(bodies[1],24)]]+=1
            else:
                assert bodies[1]==before[1]
            if result in (MASK-21,MASK-4) or (meta['role']=='finish' and meta['scalar']!=0):
                assert bodies==before
            if bodies[0]!=before[0]:
                changed_states+=1
                assert meta['role']=='finish' and meta['scalar']==0
                assert word(bodies[0],16)==word(before[0],16)+1<=MASK
                for at,size in ((0,16),(24,8),(40,24)):
                    assert bodies[0][at:at+size]==before[0][at:at+size]
        payload_bytes+=sum(map(len,bodies));guard_bytes+=4*GUARD
        counts[meta['kind']]+=1;roles[meta['role']]+=1
        if meta['kind']=='original-campaign':categories[meta['category']]+=1
    assert counts['compiled-control']==counts['original-control-witness']==len(CONTROL_SPECS)
    return dict(original_campaign_calls=counts['original-campaign'],
        original_control_witness_calls=counts['original-control-witness'],
        compiled_control_calls=counts['compiled-control'],normal_return_calls=len(entries),
        entry_calls=dict(sorted(roles.items())),campaign_categories=dict(sorted(categories.items())),
        planned_decisions=dict(sorted(decisions.items())),
        same_allocation_groups=len(groups),
        same_allocation_calls=sum(row['allocation_group'] is not None for row in expected_inventory),
        successful_logical_state_changes=changed_states,
        complete_owned_payload_bytes_replayed=payload_bytes,complete_guard_bytes_replayed=guard_bytes,
        exact_seeded_inventory_replayed=True,complete_attempt_and_return_journal_replayed=True,
        complete_plan_and_state_preservation_replayed=True,native_calls_added=0,
        physical_backend_calls_added=0,linux_brk_calls_added=0,guest_executions_added=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-brk-plan-host.v1',status='FAIL',output=str(output),
        runtime_qualified=False,physical_ownership_qualified=False,physical_commit_qualified=False,
        syscall_12_qualified=False,full_runtime_stack_qualified=False,
        intermediate_publication_order_observed=False,field_updates_are_atomic=False,
        backend_outcome_is_a_commit_receipt=False,linux_brk_calls=0,physical_backend_calls=0,
        privileged_host_executions=0,guest_executions=0,deliberate_memory_faults=0,
        invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
        full_linux_acceptance='HOLD',attempted_original_calls=0,actual_original_calls=0,
        attempted_compiled_control_calls=0,actual_compiled_control_calls=0,
        cases=[],compiled_controls=[])
    trace=None
    def save():native.write_json(output/'report.json',report)
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        assert built['binding']['source']['sha256']==native.SOURCE_SHA256
        assert (built['native_object_count'],built['external_provider_count'])==(1,0)
        gate=built['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,2,0,24,0)
        native.inspect_caller(built['caller'])
        report['native_report']=identity(args.native_report)
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={}
        for name in ('ld','nm'):
            path=shutil.which(name);assert path is not None,name
            tools[name]=identity(Path(path).resolve())
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        commands=[];report['commands']=commands
        def command(argv,*,pass_fds=()):
            argv=list(map(str,argv));run=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=pass_fds)
            index=len(commands);stdout,stderr=output/f'command-{index}.stdout',output/f'command-{index}.stderr'
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv,returncode=run.returncode,stdout=identity(stdout),stderr=identity(stderr)))
            assert run.returncode==0 and not run.stderr,commands[-1]
            return run.stdout
        def link_control(caller,destination):
            native.inspect_caller(caller)
            paths,hashes=[Path(caller['path'])],[caller['object_sha256']]
            with sealed_objects(paths,hashes) as sealed:
                command([tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack',
                    '-o',destination,*sealed['paths']],pass_fds=sealed['descriptors'])
                verify_originals(paths,sealed['payloads'])
            assert not command([tools['nm']['path'],'-u',destination])
            parsed=elf(Path(destination).read_bytes())
            assert parsed['sections']['.hia.abi']['data']==elf(paths[0].read_bytes())['sections']['.hia.abi']['data']
            return dict(library=identity(destination),text_binding=native.text_binding(caller,destination))
        original_library,original_functions,original_check=load_functions(built['shared_library']['path'])
        retained_libraries=[(original_library,original_check)]
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        report['seed']=identity(output/'seed.bin')
        cases=planned_cases(seed)
        scheduled=inventory(seed)
        native.write_json(output/'case-inventory.json',scheduled)
        report['case_inventory']=identity(output/'case-inventory.json')
        inventory_by_id={row['id']:row for row in scheduled}
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',compresslevel=6,mtime=0)
        groups={};sequence=[]
        def journal(row):
            with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n')
        def execute(item,key,*,chosen=None):
            meta=inventory_by_id[key];before=item['before'];lengths=item['lengths']
            assert meta==metadata(item,key,meta['kind'])
            assert all(0<=length<=len(raw) for raw,length in zip(before,lengths,strict=True))
            group=item['allocation_group']
            if group is not None and group in groups:
                roots=groups[group]
                assert [root.read() for root in roots]==before
            else:
                roots=[Root(raw) for raw in before]
                if group is not None:groups[group]=roots
            ranges=sorted([C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)] for root in roots)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            expected_result,expected=prediction(item['role'],before,lengths,item['scalar'])
            variant=meta['kind']=='compiled-control';index=len(sequence)
            assert scheduled[index]==meta
            report['attempted_compiled_control_calls' if variant else 'attempted_original_calls']+=1
            before_guarded=[root.owner.raw for root in roots]
            assert before_guarded==list(map(Root.guarded,before))
            journal(dict(stage='before_call',index=index,id=key,kind=meta['kind'],role=item['role']))
            functions=original_functions if chosen is None else chosen
            actual=int(functions[item['role']](roots[0].pointer,lengths[0],roots[1].pointer,lengths[1],item['scalar']))
            report['actual_compiled_control_calls' if variant else 'actual_original_calls']+=1
            journal(dict(stage='returned',index=index,id=key,kind=meta['kind'],role=item['role'],result=actual))
            bodies=[root.read() for root in roots]
            after_guarded=[root.owner.raw for root in roots]
            equal=actual==expected_result and bodies==expected
            entry=dict(metadata=meta,before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded],result=actual,
                normal_return=True,equal_to_model=equal)
            trace.write((json.dumps(entry,sort_keys=True)+'\n').encode());trace.flush()
            sequence.append(key)
            if variant:assert not equal,key
            else:
                assert equal,(key,actual,expected_result)
                report['cases'].append(dict(id=key,kind=meta['kind'],role=item['role'],
                    category=item['category'],normal_return=True,result=actual,
                    exact_shape=tuple(lengths)==SIZES,allocation_group=group,
                    logical_state_changed=bodies[0]!=before[0],
                    complete_owned_payload_bytes_compared=sum(map(len,bodies)),guard_bytes_compared=4*GUARD))
            return dict(result=actual,expected_result=expected_result,normal_return=True,
                difference_observed=not equal,guards_unchanged=True,
                actual_root_sha256=list(map(sha,bodies)),expected_root_sha256=list(map(sha,expected)))
        for item in cases:execute(item,item['name'])
        source=native.SOURCE.read_bytes()
        assert len(CONTROL_SPECS)==38 and len({spec['name'] for spec in CONTROL_SPECS})==38
        for index,spec in enumerate(CONTROL_SPECS):
            old,new=spec['old'].encode(),spec['new'].encode()
            assert source.count(old)==1 and old!=new,spec['name']
            witness=control_case(seed,spec)
            baseline=execute(witness,'witness/'+spec['name'])
            assert baseline['difference_observed'] is False
            directory=output/f'control-{index}';directory.mkdir()
            print(json.dumps(dict(stage='compile_control',index=index,name=spec['name'])),flush=True)
            compiled=native.compile_source(directory,built['compilers']['disjoint']['path'],
                source.replace(old,new,1),name='control')
            native.inspect_caller(compiled)
            assert compiled['abi']==built['caller']['abi']
            linked=link_control(compiled,directory/'control.so')
            library,functions,reread=load_functions(linked['library']['path'])
            retained_libraries.append((library,reread))
            observed=execute(witness,'control/'+spec['name'],chosen=functions)
            report['compiled_controls'].append(dict(name=spec['name'],native=compiled,linked=linked,
                original_witness=baseline,observation=observed,source_change=dict(before=spec['old'],after=spec['new'])))
            save()
        trace.close();trace=None
        assert sequence==[row['id'] for row in scheduled]
        replay=verify_saved(output)
        originals=len(cases)+len(CONTROL_SPECS)
        assert report['attempted_original_calls']==report['actual_original_calls']==len(report['cases'])==originals
        assert report['attempted_compiled_control_calls']==report['actual_compiled_control_calls']==len(report['compiled_controls'])==38
        assert replay['normal_return_calls']==originals+38
        assert replay['same_allocation_groups']==2 and replay['same_allocation_calls']==22

        native.verify(built)
        assert identity(args.native_report)==report['native_report']
        for library,check_loaded in retained_libraries:check_loaded()
        for row in report['compiled_controls']:
            compiled=row['native'];path=Path(compiled['path']);change=row['source_change']
            assert identity(row['linked']['library']['path'])==row['linked']['library']
            assert sha(path.read_bytes())==compiled['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes())==compiled['source_sha256']
            assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
            assert native.abi_records(path)==compiled['abi']==built['caller']['abi']
            native.inspect_caller(compiled)
            assert source.count(change['before'].encode())==1
            assert path.with_suffix('.hepta').read_bytes()==source.replace(change['before'].encode(),change['after'].encode(),1)
            assert native.text_binding(compiled,row['linked']['library']['path'])==row['linked']['text_binding']
            for generation in range(2):
                assert path.with_name(f'control.compile-{generation}.stdout').read_bytes()==path.read_bytes()
                assert path.with_name(f'control.compile-{generation}.stderr').read_bytes()==b''
        assert native.SOURCE.read_bytes()==source
        assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
        for name,row in inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        for row in commands:
            assert identity(row['stdout']['path'])==row['stdout']
            assert identity(row['stderr']['path'])==row['stderr']
        assert identity(output/'seed.bin')==report['seed']
        assert identity(output/'case-inventory.json')==report['case_inventory']
        artifacts={str(path.relative_to(output)):identity(path)
                   for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
        native.write_json(output/'artifacts.json',artifacts)
        assert all(identity(output/name)==row for name,row in artifacts.items())
        original_roles=Counter(row['role'] for row in report['cases'])
        original_shapes=Counter(row['exact_shape'] for row in report['cases'])
        assert original_roles['plan'] and original_roles['finish']
        assert replay['planned_decisions'].keys()=={'query','same_page','grow','shrink','refused'}
        report.update(status='PASS',original_campaign_calls=len(cases),
            original_control_witness_calls=len(CONTROL_SPECS),unmodified_component_calls=originals,
            original_entry_calls=dict(sorted(original_roles.items())),
            unmodified_exact_shape_returns=original_shapes[True],
            unmodified_shape_refusals=original_shapes[False],
            compiled_source_variants=len(CONTROL_SPECS),compiled_normal_return_calls=len(CONTROL_SPECS),
            total_native_component_calls=originals+len(CONTROL_SPECS),
            original_campaign_categories=dict(sorted(Counter(row['category'] for row in cases).items())),
            planned_decisions=replay['planned_decisions'],
            repeated_same_allocation_calls=22,logical_root_bytes_per_admitted_call=192,
            guard_bytes_per_call=256,complete_state_preserved_by_plan=64,
            complete_plan_preserved_by_finish=128,state_bytes_preserved_on_changed_success=48,
            complete_16_word_plan_freshness_verified=True,all_64_request_bits_preserved=True,
            full_u64_backend_failures_preserve_logical_state=True,
            byte_limit_checked_before_page_alignment=True,epoch_exhaustion_refuses_changes=True,
            same_page_break_updates_observed=True,query_and_refusal_preserve_state=True,
            full_declared_buffer_extents_allocated=True,host_observes_only_terminal_state=True,
            arithmetic_addresses_not_dereferenced=True,shape_gate_exact_source_bound=True,
            host_payload_read_order_observed=False,independent_trace_readback=replay,
            trace=identity(output/'calls.jsonl.gz'),attempts=identity(output/'attempts.jsonl'),
            artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiler_or_native_gate_replacement=False,standalone_stack_receipt=built['stack'],
            standalone_stack_is_not_runtime_stack_proof=True,
            physical_backend_receipt_and_syscall_integration_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','unmodified_component_calls',
        'original_entry_calls','unmodified_exact_shape_returns','unmodified_shape_refusals',
        'compiled_normal_return_calls','total_native_component_calls',
        'physical_backend_calls','linux_brk_calls','guest_executions')},sort_keys=True))


if __name__=='__main__':main()
