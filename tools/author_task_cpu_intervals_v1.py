#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary-buffer, supplied-clock CPU interval numerical accounting."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("src/task_cpu_intervals_v1.hepta")
ABI = Path("compatibility/task-cpu-intervals-v1-abi.json")
MAGIC = int.from_bytes(b"HIACPU01", "little")
MAX = (1 << 64) - 1
EXPORTS = ("native_task_cpu_intervals_init_v1",
           "native_task_cpu_intervals_update_v1",
           "native_task_cpu_intervals_snapshot_v1")
FUNCTIONS = EXPORTS + ("cpu_config_valid", "cpu_owner_valid", "cpu_request_status",
                       "cpu_update_status", "cpu_transition", "cpu_bucket",
                       "cpu_zero", "cpu_read", "cpu_write")
FIELDS = ["magic", "version", "tid", "incarnation", "revision", "phase", "last_ns",
          "user_ns", "system_ns", "irq_ns", "off_cpu_ns", "epoch_ns",
          "clock_incarnation", "reserved0", "reserved1", "reserved2"]
STATUS = {"OK":0, "BAD_SHAPE":1, "BAD_CONFIG":2, "STATE_NOT_EMPTY":3, "BAD_STATE":4,
          "BAD_REQUEST":5, "OWNER_MISMATCH":6, "CLOCK_MISMATCH":7, "STALE_REVISION":8,
          "EXITED":9, "CLOCK_BACKWARDS":10, "REVISION_OVERFLOW":11,
          "BAD_TRANSITION":12, "COUNTER_OVERFLOW":13}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

class Code:
    def __init__(self, name, params, result, effects):
        self.lines = [f"fn {name}({params}) -> ({result}) effects({effects}) entry(start)",
                      f"block start({params})"]
        self.counter = 0
    def line(self, text):
        self.lines.append(text if text.startswith("block ") else "  " + text)
    def value(self, kind, expression):
        name = "v" + str(self.counter)
        self.counter += 1
        self.line(f"{name}:{kind} = {expression}")
        return name
    def const(self, value, kind="u64"):
        return self.value(kind, "const() " + json.dumps({"value":value}, separators=(",",":")))
    def read(self, root, word):
        at = self.const(word * 8, "usize")
        return self.value("u64", f'call({root},{at}) {{"function":"cpu_read"}}')
    def store(self, root, word, value):
        at = self.const(word * 8, "usize")
        self.value("u32", f'call({root},{at},{value}) {{"function":"cpu_write"}}')
    def eq(self, a, b):
        return self.value("bool", f"compare.eq({a},{b})")
    def lt(self, a, b):
        return self.value("bool", f"compare.lt({a},{b})")
    def both(self, a, b):
        return self.value("bool", f"bool.and({a},{b})")
    def either(self, a, b):
        return self.value("bool", f"bool.or({a},{b})")
    def every(self, values):
        result = values[0]
        for value in values[1:]:
            result = self.both(result, value)
        return result
    def nonzero(self, value):
        return self.lt(self.const(0), value)
    def block(self, name, params=""):
        self.line(f"block {name}({params})")
    def retcode(self, label, code):
        self.block(label)
        self.line(f"ret({self.const(code)})")
    def finish(self):
        return "\n".join(self.lines + ["end"]) + "\n"

def shape(c, roots, yes):
    checks = []
    for root, size in roots:
        actual = c.value("usize", f"buffer.len({root})")
        checks.append(c.eq(actual, c.const(size, "usize")))
    c.line(f"branch {c.every(checks)} {yes} bad_shape()")

def init():
    c = Code(EXPORTS[0], "config:readbuf,state:mutbuf", "u64", "read,write,trap")
    shape(c, (("config",64),("state",128)), "empty(config,state)")
    c.block("empty", "empty_config:readbuf,empty_state:mutbuf")
    lo, size = c.const(0,"usize"), c.const(128,"usize")
    view = c.value("readbuf", f"borrow.read_range(empty_state,{lo},{size})")
    clear = c.value("bool", f'call({view}) {{"function":"cpu_zero"}}')
    c.line(f"_ = loan.end({view})")
    c.line(f"branch {clear} valid(empty_config,empty_state) dirty()")
    c.block("valid", "valid_config:readbuf,valid_state:mutbuf")
    valid = c.value("bool", 'call(valid_config) {"function":"cpu_config_valid"}')
    c.line(f"branch {valid} commit(valid_config,valid_state) bad_config()")
    c.block("commit", "commit_config:readbuf,commit_state:mutbuf")
    tid, incarnation, clock, now = [c.read("commit_config", i) for i in (1,3,4,5)]
    zero, one = c.const(0), c.const(1)
    values = {1:one,2:tid,3:incarnation,4:one,5:zero,6:now,7:zero,8:zero,9:zero,
              10:zero,11:now,12:clock,13:zero,14:zero,15:zero}
    for word, value in values.items():
        c.store("commit_state", word, value)
    c.store("commit_state", 0, c.const(MAGIC))
    c.line(f"ret({zero})")
    c.retcode("bad_shape",1); c.retcode("dirty",3); c.retcode("bad_config",2)
    return c.finish()

def update():
    c = Code(EXPORTS[1], "request:readbuf,state:mutbuf", "u64", "read,write,trap")
    shape(c, (("request",64),("state",128)), "preflight(request,state)")
    c.block("preflight", "pre_request:readbuf,pre_state:mutbuf")
    lo, size = c.const(0,"usize"), c.const(128,"usize")
    view = c.value("readbuf", f"borrow.read_range(pre_state,{lo},{size})")
    status = c.value("u64", f'call(pre_request,{view}) {{"function":"cpu_update_status"}}')
    c.line(f"_ = loan.end({view})")
    okay = c.eq(status, c.const(0))
    c.line(f"branch {okay} commit(pre_request,pre_state) refuse({status})")
    c.block("commit", "commit_request:readbuf,commit_state:mutbuf")
    lo2, size2 = c.const(0,"usize"), c.const(128,"usize")
    view2 = c.value("readbuf", f"borrow.read_range(commit_state,{lo2},{size2})")
    phase, last, revision = [c.read(view2, i) for i in (5,6,4)]
    bucket = c.value("usize", f'call({phase}) {{"function":"cpu_bucket"}}')
    old = c.value("u64", f'call({view2},{bucket}) {{"function":"cpu_read"}}')
    now, target = [c.read("commit_request", i) for i in (5,6)]
    delta = c.value("u64", f"int.sub.wrap({now},{last})")
    total = c.value("u64", f"int.add.wrap({old},{delta})")
    next_revision = c.value("u64", f"int.add.wrap({revision},{c.const(1)})")
    c.line(f"_ = loan.end({view2})")
    c.value("u32", f'call(commit_state,{bucket},{total}) {{"function":"cpu_write"}}')
    for word, value in ((6,now),(5,target),(4,next_revision)):
        c.store("commit_state", word, value)
    c.line(f"ret({c.const(0)})")
    c.block("refuse","refusal:u64"); c.line("ret(refusal)")
    c.retcode("bad_shape",1)
    return c.finish()

def snapshot():
    c = Code(EXPORTS[2], "request:readbuf,state:readbuf,output:mutbuf", "u64", "read,write,trap")
    shape(c, (("request",40),("state",128),("output",64)), "preflight(request,state,output)")
    c.block("preflight", "pre_request:readbuf,pre_state:readbuf,pre_output:mutbuf")
    status = c.value("u64", 'call(pre_request,pre_state) {"function":"cpu_request_status"}')
    okay = c.eq(status, c.const(0))
    c.line(f"branch {okay} publish(pre_state,pre_output) refuse({status})")
    c.block("publish", "publish_state:readbuf,publish_output:mutbuf")
    for destination, source in enumerate((7,8,9,10,11,6,5,4)):
        c.store("publish_output", destination, c.read("publish_state", source))
    c.line(f"ret({c.const(0)})")
    c.block("refuse","refusal:u64"); c.line("ret(refusal)")
    c.retcode("bad_shape",1)
    return c.finish()

def config_valid():
    c = Code("cpu_config_valid", "config:readbuf", "bool", "read,trap")
    words = [c.read("config", i) for i in range(8)]
    zero, one, limit = c.const(0), c.const(1), c.const(0x80000000)
    checks = [c.eq(words[0],one), c.eq(words[1],words[2]), c.lt(zero,words[1]),
              c.lt(words[1],limit), c.lt(zero,words[3]), c.lt(zero,words[4]),
              c.eq(words[6],zero),c.eq(words[7],zero)]
    c.line(f"ret({c.every(checks)})")
    return c.finish()

def owner_valid():
    c = Code("cpu_owner_valid", "state:readbuf", "bool", "read,trap")
    w = [c.read("state", i) for i in range(16)]
    zero, one = c.const(0), c.const(1)
    checks = [c.eq(w[0],c.const(MAGIC)),c.eq(w[1],one),c.lt(zero,w[2]),
              c.lt(w[2],c.const(0x80000000)),c.lt(zero,w[3]),c.lt(zero,w[4]),
              c.lt(w[5],c.const(6)),c.lt(zero,w[12])]
    checks += [c.eq(w[i],zero) for i in (13,14,15)]
    # Strictly unsigned, no-wrap conservation: sum buckets == last - epoch.
    backwards = c.lt(w[6],w[11])
    not_backwards = c.eq(backwards,c.const(False,"bool"))
    checks.append(not_backwards)
    total = w[7]
    for word in (8,9,10):
        added = c.value("u64",f"int.add.wrap({total},{w[word]})")
        wraps = c.lt(added,total)
        checks.append(c.eq(wraps,c.const(False,"bool")))
        total = added
    elapsed = c.value("u64",f"int.sub.wrap({w[6]},{w[11]})")
    checks.append(c.eq(total,elapsed))
    c.line(f"ret({c.every(checks)})")
    return c.finish()

def request_status():
    c = Code("cpu_request_status","request:readbuf,state:readbuf","u64","read,trap")
    valid = c.value("bool",'call(state) {"function":"cpu_owner_valid"}')
    c.line(f"branch {valid} version(request,state) bad_state()")
    c.block("version","version_request:readbuf,version_state:readbuf")
    version = c.read("version_request",0)
    is_v1 = c.eq(version,c.const(1))
    c.line(f"branch {is_v1} reserved(version_request,version_state) bad_request()")
    c.block("reserved","reserved_request:readbuf,reserved_state:readbuf")
    size = c.value("usize","buffer.len(reserved_request)")
    update_request = c.eq(size,c.const(64,"usize"))
    c.line(f"branch {update_request} reserved_word(reserved_request,reserved_state) identity(reserved_request,reserved_state)")
    c.block("reserved_word","word_request:readbuf,word_state:readbuf")
    clean = c.eq(c.read("word_request",7),c.const(0))
    c.line(f"branch {clean} identity(word_request,word_state) bad_request()")
    c.block("identity","identity_request:readbuf,identity_state:readbuf")
    tid = c.eq(c.read("identity_request",1),c.read("identity_state",2))
    incarnation = c.eq(c.read("identity_request",2),c.read("identity_state",3))
    same = c.both(tid,incarnation)
    c.line(f"branch {same} clock(identity_request,identity_state) wrong_owner()")
    c.block("clock","clock_request:readbuf,clock_state:readbuf")
    same_clock = c.eq(c.read("clock_request",4),c.read("clock_state",12))
    c.line(f"branch {same_clock} revision(clock_request,clock_state) wrong_clock()")
    c.block("revision","revision_request:readbuf,revision_state:readbuf")
    same_revision = c.eq(c.read("revision_request",3),c.read("revision_state",4))
    c.line(f"branch {same_revision} okay() stale()")
    for label, code in (("okay",0),("bad_state",4),("bad_request",5),("wrong_owner",6),("wrong_clock",7),("stale",8)):
        c.retcode(label,code)
    return c.finish()

def update_status():
    c = Code("cpu_update_status","request:readbuf,state:readbuf","u64","read,trap")
    status = c.value("u64",'call(request,state) {"function":"cpu_request_status"}')
    okay = c.eq(status,c.const(0))
    c.line(f"branch {okay} active(request,state) refuse({status})")
    c.block("active","active_request:readbuf,active_state:readbuf")
    exited = c.eq(c.read("active_state",5),c.const(5))
    c.line(f"branch {exited} exited() monotonic(active_request,active_state)")
    c.block("monotonic","mono_request:readbuf,mono_state:readbuf")
    backwards = c.lt(c.read("mono_request",5),c.read("mono_state",6))
    c.line(f"branch {backwards} backwards() revision(mono_request,mono_state)")
    c.block("revision","revision_request:readbuf,revision_state:readbuf")
    maximum = c.eq(c.read("revision_state",4),c.const(MAX))
    c.line(f"branch {maximum} exhausted() edge(revision_request,revision_state)")
    c.block("edge","edge_request:readbuf,edge_state:readbuf")
    phase, target = c.read("edge_state",5),c.read("edge_request",6)
    allowed = c.value("bool",f'call({phase},{target}) {{"function":"cpu_transition"}}')
    c.line(f"branch {allowed} counter(edge_request,edge_state) bad_edge()")
    c.block("counter","counter_request:readbuf,counter_state:readbuf")
    now,last,phase = c.read("counter_request",5),c.read("counter_state",6),c.read("counter_state",5)
    delta = c.value("u64",f"int.sub.wrap({now},{last})")
    bucket = c.value("usize",f'call({phase}) {{"function":"cpu_bucket"}}')
    old = c.value("u64",f'call(counter_state,{bucket}) {{"function":"cpu_read"}}')
    total = c.value("u64",f"int.add.wrap({old},{delta})")
    overflow = c.lt(total,old)
    c.line(f"branch {overflow} overflow() okay()")
    c.block("refuse","refusal:u64");c.line("ret(refusal)")
    for label,code in (("okay",0),("exited",9),("backwards",10),("exhausted",11),("bad_edge",12),("overflow",13)):
        c.retcode(label,code)
    return c.finish()

def transition():
    c = Code("cpu_transition","previous:u64,target:u64","bool","")
    same = c.eq("previous","target")
    checks = []
    for before,after in ((0,1),(1,0),(0,2),(2,0),(1,3),(3,1),(0,4),(4,0),(0,5)):
        checks.append(c.both(c.eq("previous",c.const(before)),c.eq("target",c.const(after))))
    allowed = same
    for check in checks:
        allowed = c.either(allowed,check)
    c.line(f"ret({allowed})")
    return c.finish()

def bucket():
    c = Code("cpu_bucket","phase:u64","usize","")
    kernel = c.eq("phase",c.const(0))
    c.line(f"branch {kernel} system() user_test(phase)")
    c.block("user_test","user_phase:u64")
    user = c.eq("user_phase",c.const(1))
    c.line(f"branch {user} user() irq_test(user_phase)")
    c.block("irq_test","irq_phase:u64")
    irq = c.lt("irq_phase",c.const(4))
    c.line(f"branch {irq} irq() offcpu()")
    for label,offset in (("system",64),("user",56),("irq",72),("offcpu",80)):
        c.block(label)
        c.line(f"ret({c.const(offset,'usize')})")
    return c.finish()

HELPERS = '''fn cpu_zero(bytes:readbuf) -> (bool) effects(read,trap) entry(start)
block start(bytes:readbuf)
  begin:usize = const() {"value":0}
  jump loop(bytes,begin)
block loop(loop_bytes:readbuf,index:usize)
  limit:usize = const() {"value":128}
  more:bool = compare.lt(index,limit)
  branch more byte(loop_bytes,index) yes()
block byte(byte_bytes:readbuf,at:usize)
  value:u8 = buffer.load(byte_bytes,at)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(at,one)
  branch empty loop(byte_bytes,next) no()
block yes()
  all_empty:bool = const() {"value":true}
  ret(all_empty)
block no()
  dirty:bool = const() {"value":false}
  ret(dirty)
end
fn cpu_read(bytes:readbuf,base:usize) -> (u64) effects(read,trap) entry(start)
block start(bytes:readbuf,base:usize)
  initial:u64 = const() {"value":0}
  jump loop(bytes,base,initial,initial)
block loop(loop_bytes:readbuf,loop_base:usize,index:u64,accumulator:u64)
  limit:u64 = const() {"value":8}
  more:bool = compare.lt(index,limit)
  branch more byte(loop_bytes,loop_base,index,accumulator) done(accumulator)
block byte(byte_bytes:readbuf,byte_base:usize,byte_index:u64,byte_accumulator:u64)
  offset:usize = int.cast(byte_index) {"mode":"wrap"}
  address:usize = int.add.wrap(byte_base,offset)
  octet:u8 = buffer.load(byte_bytes,address)
  wide:u64 = int.cast(octet) {"mode":"wrap"}
  eight:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(byte_index,eight)
  part:u64 = int.shl.checked(wide,shift)
  combined:u64 = bit.or(byte_accumulator,part)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(byte_index,one)
  jump loop(byte_bytes,byte_base,next,combined)
block done(result:u64)
  ret(result)
end
fn cpu_write(bytes:mutbuf,base:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(bytes:mutbuf,base:usize,value:u64)
  initial:u64 = const() {"value":0}
  jump loop(bytes,base,value,initial)
block loop(loop_bytes:mutbuf,loop_base:usize,loop_value:u64,index:u64)
  limit:u64 = const() {"value":8}
  more:bool = compare.lt(index,limit)
  branch more byte(loop_bytes,loop_base,loop_value,index) done()
block byte(byte_bytes:mutbuf,byte_base:usize,byte_value:u64,byte_index:u64)
  offset:usize = int.cast(byte_index) {"mode":"wrap"}
  address:usize = int.add.wrap(byte_base,offset)
  eight:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(byte_index,eight)
  part:u64 = int.shr.checked(byte_value,shift)
  octet:u8 = int.cast(part) {"mode":"wrap"}
  _ = buffer.store(byte_bytes,address,octet)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(byte_index,one)
  jump loop(byte_bytes,byte_base,byte_value,next)
block done()
  success:u32 = const() {"value":0}
  ret(success)
end
'''

def generated(root=ROOT):
    source = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n"
    source += init()+update()+snapshot()+config_valid()+owner_valid()+request_status()+update_status()+transition()+bucket()+HELPERS
    raw = source.encode()
    contract = dict(schema="heptakernel.task-cpu-intervals-abi.v1",source=str(SOURCE),
        source_sha256=sha(raw),profile="hepta.hia.program.disjoint.v1", imports=[],
        complete_objects=1,ordinary_abi_records=3,external_relocations=0,
        exports=[dict(name=name,parameters=params,root_bytes=sizes,result="u64",
                      effects=["read","write","trap"],register_words=2*len(params))
                 for name,params,sizes in zip(EXPORTS,
                    (["readbuf","mutbuf"],["readbuf","mutbuf"],["readbuf","readbuf","mutbuf"]),
                    ([64,128],[64,128],[40,128,64]),strict=True)],
        state=dict(bytes=128,encoding="16 little-endian u64",fields=FIELDS,magic_ascii="HIACPU01",
                   magic_u64=MAGIC,version=1,tid_min=1,tid_max=2147483647,
                   invariant="checked-no-wrap(user+system+irq+off_cpu) == last_ns-epoch_ns; last_ns >= epoch_ns",
                   zero_reserved_words=[13,14,15]),
        config=dict(bytes=64,fields=["version","tid","tgid","incarnation","clock_incarnation","now_ns","reserved0","reserved1"],
                    single_thread_identity_equal=True,incarnations_nonzero=True,initial_phase=0,initial_revision=1,
                    complete_state_zero_before_init=True,magic_written_last=True),
        request=dict(bytes=64,fields=["version","tid","incarnation","expected_revision","clock_incarnation","now_ns","target_phase","reserved"],
                     operation_is_target_phase=True,full_u64_comparisons=True),
        snapshot=dict(request_bytes=40,request_fields=["version","tid","incarnation","expected_revision","clock_incarnation"],
                      output_bytes=64,fields=["user_ns","system_ns","irq_ns","off_cpu_ns","epoch_ns","last_ns","phase","revision"],
                      exited_allowed=True,no_extrapolation=True),
        phases={"KERNEL":0,"USER":1,"IRQ_FROM_KERNEL":2,"IRQ_FROM_USER":3,"OFF_CPU":4,"EXITED":5},
        edges=[[0,1],[1,0],[0,2],[2,0],[1,3],[3,1],[0,4],[4,0],[0,5]],
        same_nonexited_phase_sampling=True,zero_delta_still_increments_revision=True,
        charge_previous_phase={"0":"system_ns","1":"user_ns","2":"irq_ns","3":"irq_ns","4":"off_cpu_ns"},
        status_codes=STATUS,
        priority=dict(init=["all_shapes","complete_zero_state","config","commit"],
            update=["all_shapes","complete_state","request_version_and_reserved","owner_tuple","clock_incarnation",
                    "expected_revision","not_exited","clock_nondecreasing","revision_capacity","edge","bucket_capacity","commit"],
            snapshot=["all_shapes","complete_state","request_version","owner_tuple","clock_incarnation","expected_revision","publish"]),
        effects=dict(all_shapes_before_payload_access=True,all_errors_preserve_all_mutable_roots=True,
                     read_roots_always_unchanged=True,derived_loans_end_before_mutation=True,
                     ordinary_disjoint_caller_memory=True),
        limitations=["Numerical supplied-clock state machine only; no hardware clock acquisition.",
            "Caller-supplied identities are equality handles, not authentication.",
            "Caller supplies truthful mode and scheduling transitions; no nested IRQ, IRQ scheduling, SMP, or concurrency semantics.",
            "Bytewise stores are not atomic publication; callers serialize access and provide valid disjoint backing memory.",
            "No syscall or production-runtime integration, and no true process CPU measurement is claimed.",
            "Counter overflow guard is defensive: conservation plus lawful now makes it unreachable for a valid owner."],
        qualification=dict(source_candidate=True,native_executed=False,guest_executed=False,
                           hardware_clock_connected=False,actual_current_authority_authenticated=False,
                           real_process_cpu_time=False,default_runtime_integrated=False,
                           full_linux_acceptance="HOLD"))
    return raw,(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()

def check(root=ROOT):
    raw,abi=generated(root)
    assert (Path(root)/SOURCE).read_bytes()==raw
    assert (Path(root)/ABI).read_bytes()==abi
    return dict(source=str(SOURCE),source_sha256=sha(raw),abi_sha256=sha(abi))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if not args.check:
        source,abi=generated()
        (ROOT/SOURCE).write_bytes(source);(ROOT/ABI).write_bytes(abi)
    print(json.dumps(dict(status="SOURCE_CHECK_PASS",**check(),native_calls=0),sort_keys=True))

if __name__=="__main__":
    main()
