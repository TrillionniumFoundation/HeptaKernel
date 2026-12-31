#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret the actual private exec caller, reserve, PMM and binder over bytes.

The joint binder calls the actual shadow-table HIA provider.
The privileged pathname prepare entry is an explicit boundary model. It writes
a synthetic internally bound packet from the same current raw/context roots.
This does not execute a real pathname capture, ELF admission, native subject,
physical-memory operation or guest.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
def no_external_execution(event, args):
    if event in ("subprocess.Popen", "os.system", "os.posix_spawn", "ctypes.dlopen", "ctypes.dlsym") or event.startswith("socket."):
        raise RuntimeError("Pure source/data test forbids external execution: " + event)
sys.addaudithook(no_external_execution)

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

model = module("path_reserve_byte_model", ROOT/"tests/test_disk_init_exec_joint_frames_source_v1.py")
caller = module("path_reserve_author", ROOT/"tools/author_disk_init_exec_joint_path_reserve_v1.py")
binder = module("path_reserve_binder_author", ROOT/"tools/author_disk_init_exec_joint_bind_v1.py")
U64, NEG, put, word = model.U64, model.NEG, model.put, model.word
sha = lambda raw: hashlib.sha256(raw).hexdigest()
SOURCE = caller.SOURCE.read_bytes()
OWNER = (ROOT/caller.OWNER).read_bytes()
BINDER = (ROOT/caller.BINDER).read_bytes()
SHADOW = (ROOT/caller.SHADOW).read_bytes()
RESULTS = []


def packet_fixture(before_context, raw):
    """Explicit synthetic fixture derived from the separately tested binder fixture."""
    assert len(before_context) == 122880 and len(raw) == 160
    p = bytearray(binder.PACKET_BYTES)
    before = bytearray(before_context)
    entry, rsp, old, inode, epoch = 0x40000080, 0x40002ee0, word(before, 79112), 3, 4
    assert old < U64
    p[144320:267200] = before
    p[267200:390080] = before
    p[304:9328] = before[70112:79136]
    put(p, 256, 59)
    p[13568:26752] = p[256:13440]
    plan = {0:binder.PLAN_MAGIC,8:1,16:13184,24:65440,32:inode,40:epoch,
            48:old,56:entry,64:0x40000040,72:rsp,80:1,88:0,96:2,
            104:0,112:0,120:3}
    for at, value in plan.items(): put(p, 13440+at, value)
    p[36016:45040] = before[70112:79136]
    p[337312:346336] = p[36016:45040]
    for at, value in [(346312,old+1),(346320,inode),(346328,epoch)]: put(p,at,value)
    for i, source in enumerate(binder.PAGE_SOURCES):
        p[source:source+4096] = bytes(((i+1)*29+j*13)%256 for j in range(4096))
    p[78880:144320] = p[13440:78880]
    p[390080:390240] = raw
    for at, value in [(390464,1),(390472,59)]: put(p,at,value)
    for i in range(20):
        value = entry if i in (12,15) else rsp if i==18 else (514 if i in (4,17) else 67 if i==16 else 59 if i==19 else 0)
        put(p,390240+8*i,value)
    put(p,390568,rsp);put(p,390680,entry);put(p,390688,514)
    outer = {0:binder.PACKET_MAGIC,8:1,16:390704,24:122880,32:160,40:65440,
             48:old,56:old+1,64:inode,72:epoch,80:entry,88:rsp,
             96:0,104:0,112:0,120:0,128:0,136:0,144:0,152:7}
    for at, value in outer.items():put(p,at,value)
    return bytes(p)


def roots(occupied=6, receipt_byte=None, deltas=(0,0,0), rows=None, occupied_sets=None):
    pool, official, after, choices = model.fixture(rows=rows, occupied=[range(occupied)] if occupied_sets is None else occupied_sets, tail=0x5a)
    context = bytearray(caller.CONTEXT_BYTES)
    context[:8] = b"HKVMC001"
    context[caller.OFFICIAL_AT:caller.OFFICIAL_AT+4096] = official
    context[caller.POOL_AT:caller.POOL_AT+12288] = pool
    context[53312:65600] = bytes([0x37])*12288
    for at, value in [(79112,9),(79120,1),(79128,2)]:put(context,at,value)
    raw = bytearray(caller.RAW_BYTES)
    for at, value in [(112,59),(120,0x40000123),(128,67),(144,0x40002ff0),(152,59)]:put(raw,at,value)
    workspace = bytearray([0xa5])*caller.WORK_BYTES
    workspace[:256] = bytes(256)
    for at, value in [(caller.BIND_READY,binder.MAGIC),(caller.PACKET_AT,binder.PACKET_MAGIC),
                      (123040,int.from_bytes(b"HKXAC001","little")),(131912,int.from_bytes(b"HKXPC001","little")),
                      (caller.CONTROL_AT,caller.CONTROL_MAGIC)]:put(workspace,at,value)
    if receipt_byte is not None:workspace[receipt_byte] = 1
    values = []
    for data, delta, name, writable in zip((raw,context,workspace),deltas,("raw","context","workspace"),(False,True,True),strict=True):
        data = data[:len(data)+delta] if delta<0 else data+bytes(delta)
        values.append(model.root(data,name,writable))
    return values, dict(pool=pool,official=official,after=after,choices=choices)


class VM(model.SourceInterpreter):
    def __init__(self, buffers, prepare_status=0, packet_fault=None, stale_abort=False, fault=None, source=SOURCE, shadow_fault=None, shadow_status=None):
        super().__init__(source=source+OWNER+BINDER+SHADOW, fault=fault)
        self.raw,self.context,self.work = buffers
        self.prepare_status,self.packet_fault,self.stale_abort = prepare_status,packet_fault,stale_abort
        self.events,self.prepares,self.reserves,self.binds,self.aborts,self.handoffs = [],0,0,0,0,0
        self.prepare_return,self.reserve_return,self.reserved_lease = None,None,None
        self.source_sha256 = sha(source)
        self.shadow_fault,self.shadow_status = shadow_fault,shadow_status
        self.shadow_calls = []

    def prepare(self, raw, context, work):
        self.prepares += 1
        assert raw.storage is self.raw.storage and not raw.writable
        assert context.storage is self.context.storage and not context.writable
        assert context.start == 0 and context.size == caller.CONTEXT_BYTES
        assert work.storage is self.work.storage and work.start == 0 and work.size == caller.WORK_BYTES
        assert len(context.storage.loans) == 1 and not work.storage.loans
        raw_bytes = raw.read(0,raw.size)
        before = context.read(0,context.size)
        packet = packet_fixture(before,raw_bytes)
        work.write(0,bytes(caller.PACKET_AT))
        work.write(0,raw_bytes)
        work.write(160,before)
        work.write(123040,b"HKXAC001")
        work.write(131912,b"HKXPC001")
        work.write(caller.PACKET_AT,packet)
        self.prepare_return = self.prepare_status
        self.events.append(dict(kind="prepare_boundary_model",status=self.prepare_return,
            raw_sha256=sha(raw_bytes),context_sha256=sha(before),packet_sha256=sha(packet),
            clock=model.WRITE_CLOCK,actual_privileged_prepare_executed=False))
        return self.prepare_return

    def owner_views(self, name, args):
        pool,official,lease = args
        assert pool.storage is official.storage is self.context.storage
        assert (pool.start,pool.size,pool.writable)==(40960,12288,False)
        assert (official.start,official.size)==(4096,4096)
        assert official.writable == (name != model.author.EXPORTS[2])
        assert lease.storage is self.work.storage and (lease.start,lease.size,lease.writable)==(0,20480,True)
        assert len(self.context.storage.loans)==2 and len(self.work.storage.loans)==1

    def run(self, name, args):
        if name == "ejr_"+caller.PREPARE_EXPORT:
            return self.prepare(*args)
        if name == binder.SHADOW_EXPORT:
            current,lease,tables = args
            assert current == self.reserve_return == 0
            assert lease.storage is tables.storage is self.work.storage
            assert (lease.start,lease.size,lease.writable) == (0,20480,False)
            assert (tables.start,tables.size,tables.writable) == (49152,8192,True)
            assert not self.context.storage.loans and len(self.work.storage.loans) == 4
            before_lease,before_tables = lease.read(0,20480),tables.read(0,8192)
            actual = super().run(name,args)
            assert actual == 0
            if self.shadow_fault is not None:
                at = self.shadow_fault
                tables.write(at,bytes([tables.read(at,1)[0]^1]))
            returned = actual if self.shadow_status is None else self.shadow_status
            self.shadow_calls.append(dict(current_status=current,actual_status=actual,returned_status=returned,
                lease_start=lease.start,table_start=tables.start,original_source_interpreted=True,
                source_sha256=sha(SHADOW),lease_before=before_lease.hex(),lease_after=lease.read(0,20480).hex(),
                tables_before=before_tables.hex(),tables_after=tables.read(0,8192).hex(),
                injected_offset=self.shadow_fault,injected_status=self.shadow_status))
            assert self.shadow_calls[-1]["lease_before"] == self.shadow_calls[-1]["lease_after"]
            return returned
        tracked = name in (caller.RESERVE_EXPORT,caller.OWNER_ABORT,caller.BIND_EXPORT,model.author.EXPORTS[2])
        if name in (caller.RESERVE_EXPORT,caller.OWNER_ABORT,model.author.EXPORTS[2]):
            self.owner_views(name,args)
        if name == caller.BIND_EXPORT:
            ps,rs,packet,bundle = args
            assert (ps,rs)==(self.prepare_return,self.reserve_return)==(0,0)
            assert packet.storage is bundle.storage is self.work.storage
            assert (packet.start,packet.size,packet.writable)==(132096,390704,False)
            assert (bundle.start,bundle.size,bundle.writable)==(0,65536,True)
            assert not self.context.storage.loans and len(self.work.storage.loans)==2
        start = len(self.provider_calls)
        if tracked:self.events.append(dict(kind="enter",name=name,clock=model.WRITE_CLOCK))
        status = super().run(name,args)
        if name == caller.RESERVE_EXPORT:
            self.reserves += 1;self.reserve_return=status
            if status == 0:
                self.reserved_lease = args[2].read(0,20480)
                if self.packet_fault is not None:
                    at = caller.PACKET_AT+self.packet_fault
                    self.work.write(at,bytes([self.work.read(at,1)[0]^1]))
                    self.events.append(dict(kind="data_control_packet_change",offset=at,clock=model.WRITE_CLOCK))
        elif name == caller.BIND_EXPORT:
            self.binds += 1
            if status and self.stale_abort:
                at=caller.OFFICIAL_AT+4095
                self.context.write(at,bytes([self.context.read(at,1)[0]^1]))
                self.events.append(dict(kind="data_control_official_tail_change",offset=at,clock=model.WRITE_CLOCK))
        elif name == caller.OWNER_ABORT:self.aborts += 1
        elif name == model.author.EXPORTS[2]:self.handoffs += 1
        if tracked:self.events.append(dict(kind="return",name=name,status=status,clock=model.WRITE_CLOCK,
                                           provider_boundary_calls=len(self.provider_calls)-start))
        return status


def normalize(status):
    return status if status == 0 or status >= 1 << 63 else NEG(5)


def assert_no_external_root_changes(buffers, before):
    raw,context,work = buffers
    assert bytes(raw.storage.data) == before[0] and not raw.storage.writes, "raw must remain read-only"
    actual = bytes(context.storage.data)
    assert actual[:4096] == before[1][:4096] and actual[8192:] == before[1][8192:], "non-PMM context changed"
    assert all(4096 <= row[0] and row[0]+row[1] <= 8192 for row in context.storage.writes), "write outside official PMM"
    assert not any(root.storage.loans for root in buffers), "unended loan"


def assert_report(work, mask, status, statuses):
    raw = bytes(work.storage.data)
    at = caller.CONTROL_AT
    assert word(raw,at) == caller.CONTROL_MAGIC and word(raw,at+8) == 1
    assert word(raw,at+16) == mask and word(raw,at+56) == status
    assert tuple(word(raw,at+x) for x in (24,32,40,48)) == statuses
    writes = work.storage.writes
    assert writes and [r[0] for r in writes[-8:]] == list(range(at,at+8)), "current report READY is not last"


def assert_success(vm, buffers, before, origin):
    raw,context,work = buffers
    w = bytes(work.storage.data)
    assert vm.prepares == vm.reserves == vm.binds == 1 and vm.aborts == 0
    assert len(vm.provider_calls) == 10 and len(vm.shadow_calls) == 1
    assert bytes(context.storage.data[4096:8192]) == origin["after"]
    assert word(w,0) == model.author.MAGIC and word(w,96) == 1
    assert word(w,caller.BIND_READY) == binder.MAGIC and word(w,caller.PACKET_AT) == binder.PACKET_MAGIC
    assert w[12288:16384] == before[1][4096:8192] and w[16384:20480] == origin["after"]
    assert w[caller.PACKET_AT+144320:caller.PACKET_AT+267200] == before[1]
    assert w[binder.BEFORE:binder.BEFORE+4096] == before[1][4096:8192]
    assert w[binder.AFTER:binder.AFTER+4096] == origin["after"]
    for i, source in enumerate(binder.PAGE_SOURCES):
        assert w[binder.PAGES+4096*i:binder.PAGES+4096*(i+1)] == w[caller.PACKET_AT+source:caller.PACKET_AT+source+4096]
        assert word(w,binder.RECORDS+32*i+8) == word(w,128+8*i)
    assert word(w,16) == 8 and word(w,72) == 4
    assert [word(w,128+8*i) for i in range(8)] == [entry[2] for entry in origin["choices"]]
    tables = bytearray(8192)
    put(tables,0,word(w,184)|7)
    put(tables,4096,word(w,136)|5)
    put(tables,4112,word(w,128)|0x8000000000000007)
    for i in range(4):put(tables,4128+8*i,word(w,144+8*i)|0x8000000000000007)
    assert w[49152:57344] == tables, "complete shadow table byte mismatch"
    assert w[20992:24576] == bytes(3584)
    for i in (6,7):
        at=binder.RECORDS+32*i
        assert tuple(word(w,at+8*j) for j in range(4)) == (i,word(w,128+8*i),U64-(i-6),binder.PAGES+4096*i)
    assert len(vm.shadow_calls) == 1 and vm.shadow_calls[0]["returned_status"] == 0
    assert vm.shadow_calls[0]["lease_before"] == vm.shadow_calls[0]["lease_after"]
    assert all(word(w,at) == 0 for at in caller.CAPTURE_READY)
    assert_report(work,7,0,(0,0,0,U64))
    enter = next(e for e in vm.events if e["kind"]=="enter" and e["name"]==caller.RESERVE_EXPORT)
    capture_clears = [r for r in work.storage.writes if r[0] in caller.CAPTURE_READY and r[2]=="00"]
    assert len(capture_clears) == 2 and all(r[3] < enter["clock"] for r in capture_clears), "capture READY not retired before lease allocation"


def verify(vm, buffers, before, origin, status, expected, check, kwargs):
    assert status == expected, "current return mismatch"
    assert_no_external_root_changes(buffers,before)
    raw,context,work = buffers
    after = tuple(bytes(root.storage.data) for root in buffers)
    if check == "shape":
        assert after == before and all(root.storage.reads==0 and not root.storage.writes for root in buffers)
        assert not vm.events and not vm.provider_calls
    elif check == "busy":
        assert after == before and not any(root.storage.writes for root in buffers), "occupied authority overwritten"
        assert raw.storage.reads == context.storage.reads == 0 and work.storage.reads <= 256
        assert not vm.events and not vm.provider_calls
    elif check == "success":
        assert_success(vm,buffers,before,origin)
    elif check == "prepare_failure":
        assert vm.prepares == 1 and vm.reserves == vm.binds == vm.aborts == 0
        assert not vm.provider_calls and after[1] == before[1] and after[2][:256] == bytes(256)
        assert_report(work,1,status,(kwargs["prepare_status"],U64,U64,U64))
    elif check == "reserve_failure":
        assert vm.prepares == vm.reserves == 1 and vm.binds == vm.aborts == 0
        assert len(vm.provider_calls) == 1 and after[1] == before[1] and after[2][:256] == bytes(256)
        assert_report(work,3,status,(0,NEG(12),U64,U64))
    elif check == "reserve_provider_failure":
        assert vm.prepares == vm.reserves == 1 and vm.binds == vm.aborts == 0
        assert len(vm.provider_calls) == kwargs["fault"][0]
        assert after[1] == before[1] and after[2][:256] == bytes(256)
        assert_report(work,3,status,(0,NEG(12),U64,U64))
    elif check == "rollback":
        assert vm.prepares == vm.reserves == vm.binds == vm.aborts == 1, "missing original abort"
        assert len(vm.provider_calls) == 20 and after[1] == before[1], "rollback leaked official allocation"
        assert after[2][:256] == bytes(256)
        assert_report(work,15,status,(0,0,kwargs.get("shadow_status",NEG(5)),0))
    elif check in ("stale_rollback","replay_rollback"):
        assert vm.prepares == vm.reserves == vm.binds == vm.aborts == 1
        assert vm.reserved_lease is not None
        assert after[2][:256] == vm.reserved_lease[:256]
        assert after[2][12288:20480] == vm.reserved_lease[12288:20480], "rollback refusal erased authority"
        expected_official = bytearray(origin["after"])
        if check == "stale_rollback":
            expected_official[-1] ^= 1
            assert len(vm.provider_calls) == 10
        else:assert len(vm.provider_calls) == 11
        assert after[1][4096:8192] == expected_official
        assert_report(work,15,status,(0,0,NEG(5),status))
    elif check == "abort":
        assert vm.prepares == vm.reserves == vm.binds == 0 and vm.aborts == 1
        assert len(vm.provider_calls) == 10
        assert after[1][4096:8192] == before[2][12288:16384] and after[2][:256] == bytes(256)
        assert_report(work,8,0,(U64,U64,U64,0))
    elif check == "handoff":
        assert vm.handoffs == 1 and vm.prepares == vm.reserves == vm.binds == vm.aborts == 0
        assert len(vm.provider_calls) == 10 and after[1] == before[1]
        wanted=bytearray(before[2]);put(wanted,96,2)
        assert after[2][:256] == wanted[:256]
        assert after[2][12288:] == before[2][12288:]
    elif check in ("terminal_abort","abort_refusal"):
        assert vm.aborts == 1 and not vm.provider_calls
        assert after == before and not any(root.storage.writes for root in buffers)
    else:raise AssertionError("Unknown verification kind " + check)
    if check in ("prepare_failure","reserve_failure","reserve_provider_failure","rollback","stale_rollback","replay_rollback","abort"):
        assert all(word(after[2],at)==0 for at in caller.CAPTURE_READY+(caller.BIND_READY,caller.PACKET_AT)), "failed transaction READY survived"


def execute(vm, kind, buffers):
    raw,context,work = buffers
    if kind=="reserve":return vm.run(caller.EXPORT,buffers)
    if kind=="abort":return vm.run(caller.ABORT_EXPORT,[context,work])
    if kind=="handoff":
        pool=context.borrow(40960,12288,False)
        official=context.borrow(4096,4096,False)
        lease=work.borrow(0,20480,True)
        result=vm.run(model.author.EXPORTS[2],[pool,official,lease])
        lease.end();official.end();pool.end()
        return result
    raise AssertionError("Unknown operation " + kind)


def run_case(out,label,expected=0,check="success",kind="reserve",buffers=None,origin=None,
             root_kwargs=None,source=SOURCE,expected_control=False,**kwargs):
    if buffers is None:buffers,origin=roots(**(root_kwargs or {}))
    assert origin is not None
    for root in buffers:
        assert not root.storage.loans
        root.storage.reads=0;root.storage.writes.clear()
    model.WRITE_CLOCK=0
    before=tuple(bytes(root.storage.data) for root in buffers)
    dest=out/label;dest.mkdir()
    for root,raw in zip(buffers,before,strict=True):(dest/(root.storage.name+".before")).write_bytes(raw)
    vm=VM(buffers,source=source,**kwargs)
    status=None;failure=None;detected=False
    try:
        status=execute(vm,kind,buffers)
        verify(vm,buffers,before,origin,status,expected,check,kwargs)
        if expected_control:raise RuntimeError("Source-weakening control was not detected")
    except AssertionError as error:
        failure=str(error)
        if expected_control:
            detected=True
        else:raise
    except BaseException as error:
        failure=type(error).__name__+": "+str(error)
        raise
    finally:
        after=tuple(bytes(root.storage.data) for root in buffers)
        for root,raw in zip(buffers,after,strict=True):(dest/(root.storage.name+".after")).write_bytes(raw)
        record=dict(label=label,operation=kind,status=status,expected=expected,check=check,
            source_sha256=sha(source),source_control=expected_control,control_detected=detected,
            verification_error=failure,instructions=vm.instructions,events=vm.events,
            pmm_provider_calls=vm.provider_calls,
            original_pmm_interpretations=sum(c["original_pmm_interpreted"] for c in vm.provider_calls),
            shadow_provider_calls=vm.shadow_calls,
            calls=dict(prepare_boundary_model=vm.prepares,reserve=vm.reserves,bind=vm.binds,
                       abort=vm.aborts,handoff=vm.handoffs),
            roots=[dict(name=root.storage.name,bytes=root.size,reads=root.storage.reads,
                        ordered_writes=root.storage.writes,remaining_loans=len(root.storage.loans)) for root in buffers],
            prepared_packet_origin="synthetic current-root boundary model; privileged prepare and ELF admission are not executed",
            actual_source_scope="joint caller, joint reserve/abort/handoff, original PMM, joint binder and shadow provider interpreted over Python-owned bytes",
            native_subject_executions=0,guest_executions=0)
        (dest/"trace.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        if source!=SOURCE:(dest/"source-control.hepta").write_bytes(source)
        if failure:(dest/"verification-error.txt").write_text(failure+"\n")
    row={k:record[k] for k in ("label","status","expected","instructions","source_control","control_detected")}
    row["original_pmm_interpreted_calls"]=sum(c["original_pmm_interpreted"] for c in vm.provider_calls)
    row["provider_boundary_calls"]=len(vm.provider_calls)
    row["original_shadow_interpreted_calls"]=len(vm.shadow_calls)
    RESULTS.append(row)
    print(json.dumps(row,sort_keys=True),flush=True)
    return buffers,origin


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--smoke",action="store_true")
    args=parser.parse_args()
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw,abi=caller.compose()
    assert raw==SOURCE and abi==caller.ABI.read_bytes()
    paths={Path(__file__).resolve(),Path(model.__file__),Path(model.author.__file__),
           Path(caller.__file__),Path(binder.__file__),caller.SOURCE,caller.ABI,
           ROOT/"src/pmm_multi_arena.hepta",ROOT/"src/disk_init_user_memory_claim.hepta"}
    paths.update(ROOT/path for path in caller.PINS)
    frozen={str(p.relative_to(ROOT)):p.read_bytes() for p in paths}
    for rel,data in sorted(frozen.items()):
        dest=out/"inputs"/rel;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
    buffers,origin=run_case(out,"positive-current-context")
    if not args.smoke:
        run_case(out,"occupied-after-success",expected=NEG(16),check="busy",buffers=buffers,origin=origin)
        run_case(out,"explicit-abort-success",kind="abort",check="abort",buffers=buffers,origin=origin)
        run_case(out,"reuse-after-abort",buffers=buffers,origin=origin)
        run_case(out,"original-handoff",kind="handoff",check="handoff",buffers=buffers,origin=origin)
        run_case(out,"terminal-owned-new-call",expected=NEG(16),check="busy",buffers=buffers,origin=origin)
        run_case(out,"terminal-owned-abort",kind="abort",expected=NEG(16),check="terminal_abort",buffers=buffers,origin=origin)
        for index,name in enumerate(("raw","context","workspace")):
            for delta in (-1,1):
                ds=[0,0,0];ds[index]=delta
                run_case(out,f"invalid-{name}-{delta}",expected=NEG(22),check="shape",root_kwargs=dict(deltas=tuple(ds)))
        for index,name in ((1,"context"),(2,"workspace")):
            for delta in (-1,1):
                ds=[0,0,0];ds[index]=delta
                run_case(out,f"abort-invalid-{name}-{delta}",kind="abort",expected=NEG(22),check="shape",root_kwargs=dict(deltas=tuple(ds)))
        for at in (0,127,255):
            run_case(out,"occupied-byte-"+str(at),expected=NEG(16),check="busy",root_kwargs=dict(receipt_byte=at))
        for label,code in [("invalid",NEG(22)),("io",NEG(5)),("high32",1<<32),
                           ("high32-low5",0x100000005),("minus1",U64),("positive1",1)]:
            run_case(out,"prepare-status-"+label,expected=normalize(code),check="prepare_failure",prepare_status=code)
        run_case(out,"reserve-insufficient-current-free",expected=NEG(12),check="reserve_failure",root_kwargs=dict(occupied=17))
        for failure_call in range(2,10):
            run_case(out,"reserve-partial-refusal-"+str(failure_call),expected=NEG(12),
                     check="reserve_provider_failure",fault=(failure_call,"refuse"))
        run_case(out,"shadow-output-refusal",expected=NEG(5),check="rollback",shadow_fault=8191)
        run_case(out,"shadow-high32-status-refusal",expected=NEG(5),check="rollback",shadow_status=1<<32)
        run_case(out,"positive-eight-arenas",root_kwargs=dict(
            rows=[(0xc01000+0x2000*i,2) for i in range(8)],occupied_sets=[[0] for _ in range(8)]))
        for label,offset in [("ready",0),("provider-status",104),("page-recompute",49536)]:
            run_case(out,"binding-refusal-"+label,expected=NEG(5),check="rollback",packet_fault=offset)
        held,held_origin=run_case(out,"rollback-stale-official",expected=NEG(16),check="stale_rollback",packet_fault=0,stale_abort=True)
        run_case(out,"stale-rollback-authority-retained",expected=NEG(16),check="busy",buffers=held,origin=held_origin)
        run_case(out,"explicit-stale-abort-refusal",kind="abort",expected=NEG(16),check="abort_refusal",buffers=held,origin=held_origin)
        held,held_origin=run_case(out,"rollback-provider-refusal",expected=NEG(5),check="replay_rollback",packet_fault=0,fault=(11,"refuse"))
        run_case(out,"provider-refusal-authority-retained",expected=NEG(16),check="busy",buffers=held,origin=held_origin)
        run_case(out,"retry-explicit-abort-after-provider-refusal",kind="abort",check="abort",buffers=held,origin=held_origin)
        occupied,occupied_origin=run_case(out,"guard-control-setup")
        body=caller.function(SOURCE,caller.EXPORT)
        pattern=rb"  branch \w+ prepare\(r,c,w\) busy\(\)\n"
        found=re.findall(pattern,body);assert len(found)==1
        weakened=SOURCE.replace(found[0],b"  jump prepare(r,c,w)\n",1)
        run_case(out,"control-overwrite-occupied-lease",expected=NEG(16),check="busy",
                 buffers=occupied,origin=occupied_origin,source=weakened,expected_control=True)
        found=re.findall(rb"rollback\(bc,bw,\w+\)",body);assert len(found)==1
        replacement=found[0].replace(b"rollback(bc,bw,",b"refuse(bw,")
        weakened=SOURCE.replace(found[0],replacement,1)
        run_case(out,"control-skip-original-abort",expected=NEG(5),check="rollback",
                 packet_fault=0,source=weakened,expected_control=True)
    assert all((ROOT/path).read_bytes()==raw for path,raw in frozen.items()),"test source input changed"
    summary=dict(schema="heptakernel.disk-init-exec-joint-path-reserve-source-data.v1",status="PASS",
        source_sha256=sha(SOURCE),source_bytes=len(SOURCE),smoke=args.smoke,
        cases=len(RESULTS),fixed_source_cases=sum(not row["source_control"] for row in RESULTS),
        source_weakening_controls=sum(row["source_control"] for row in RESULTS),
        original_pmm_interpreted_calls=sum(row["original_pmm_interpreted_calls"] for row in RESULTS),
        provider_boundary_calls=sum(row["provider_boundary_calls"] for row in RESULTS),
        original_shadow_interpreted_calls=sum(row["original_shadow_interpreted_calls"] for row in RESULTS),
        current_root_identity_and_nested_loans_checked=True,unique_lease_reuse_guard_checked=True,
        real_hia_source_interpreted=["joint private caller","joint reserve/abort/handoff","original PMM","joint binder","shadow tables"],
        privileged_prepare_execution=False,prepare_boundary_model=True,synthetic_packet_fixture=True,
        complete_before_after_roots_and_ordered_writes=True,input_files_unchanged=True,
        native_subject_executions=0,guest_executions=0,physical_frame_accesses=0,hardware_publications=0,
        complete_native_graph_stack="SEPARATE_EVIDENCE",default_runtime_adopted=False,
        cases_summary=RESULTS,inputs=[dict(path=p,bytes=len(b),sha256=sha(b)) for p,b in sorted(frozen.items())])
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in summary.items() if k not in ("cases_summary","inputs")},sort_keys=True),flush=True)


if __name__=="__main__":main()
