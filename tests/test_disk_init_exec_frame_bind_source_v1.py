#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure byte/source tests for the six-page binding owner.

The ready packet is an explicit synthetic unit fixture, not an ELF admission
or a composed prepare execution. Each authoritative lease is created in place
by interpreting the actual reserve HIA and original PMM over one bundle root.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value
    spec.loader.exec_module(value)
    return value
model=module('frame_reserve_source_model',ROOT/'tests/test_disk_init_exec_frame_reserve_source_v1.py')
author=module('frame_bind_author',ROOT/'tools/author_disk_init_exec_frame_bind_v1.py')
lease_author=model.author
sha=lambda raw:hashlib.sha256(raw).hexdigest()
put,word,words=model.put,model.word,model.words
TRACE=[]


def packet_fixture():
    p=bytearray(author.PACKET_BYTES)
    entry,rsp,old,inode,epoch=0x40000080,0x40002ee0,9,3,4
    before=bytearray(122880)
    for i in range(6):put(before,8*i,0xc01000+4096*i)
    put(before,79112,old);put(before,79120,1);put(before,79128,2)
    p[144320:267200]=before
    p[267200:390080]=before
    p[304:9328]=before[70112:79136]
    put(p,256,59)
    p[13568:26752]=p[256:13440]
    plan={0:author.PLAN_MAGIC,8:1,16:13184,24:65440,32:inode,40:epoch,
          48:old,56:entry,64:0x40000040,72:rsp,80:1,88:0,96:2,
          104:0,112:0,120:3}
    for at,value in plan.items():put(p,13440+at,value)
    p[36016:45040]=before[70112:79136]
    p[337312:346336]=p[36016:45040]
    for at,value in [(346312,old+1),(346320,inode),(346328,epoch)]:put(p,at,value)
    for i,source in enumerate(author.PAGE_SOURCES):
        p[source:source+4096]=bytes(((i+1)*29+j*13)%256 for j in range(4096))
    p[78880:144320]=p[13440:78880]
    for at,value in [(390192,59),(390200,0x40000123),(390208,67),
                     (390224,0x40002ff0),(390232,59),(390464,1),(390472,59)]:
        put(p,at,value)
    for i in range(20):
        value=entry if i in (12,15) else rsp if i==18 else (514 if i in (4,17) else 67 if i==16 else 59 if i==19 else 0)
        put(p,390240+8*i,value)
    put(p,390568,rsp);put(p,390680,entry);put(p,390688,514)
    outer={0:author.PACKET_MAGIC,8:1,16:390704,24:122880,32:160,40:65440,
           48:old,56:old+1,64:inode,72:epoch,80:entry,88:rsp,
           96:0,104:0,112:0,120:0,128:0,136:0,144:0,152:7}
    for at,value in outer.items():put(p,at,value)
    return bytes(p)


def reserve_in_place(size):
    pool,meta,expected,choices=model.fixture(occupied=[range(6)],tail=0x5a)
    p=model.root(pool,'pool',False)
    m=model.root(meta,'official',True)
    b=model.root(bytes(size),'bundle',True)
    b.storage.data[author.OUT:]=bytes([0x9d])*(size-author.OUT)
    put(b.storage.data,author.OUT,author.MAGIC)
    before=bytes(b.storage.data)
    child=b.borrow(0,lease_author.WORK_BYTES,True)
    vm=model.SourceInterpreter()
    status=vm.run(lease_author.EXPORTS[0],[p,m,child])
    child.end()
    assert status==0 and bytes(m.storage.data)==expected
    assert bytes(b.storage.data[author.OUT:])==before[author.OUT:]
    return p,m,b,dict(status=status,provider_calls=vm.provider_calls,
                    pool=pool,official_before=meta,bundle_before=before,choices=choices)


def original_owner(export,p,m,b):
    child=b.borrow(0,lease_author.WORK_BYTES,True)
    actual=m.borrow(0,4096,False) if export==lease_author.EXPORTS[2] else m
    vm=model.SourceInterpreter()
    status=vm.run(export,[p,actual,child])
    if actual is not m:actual.end()
    child.end()
    return status,vm.provider_calls


def save_case(directory,label,record,blobs):
    dest=directory/label;dest.mkdir(exist_ok=True)
    for name,raw in blobs.items():(dest/name).write_bytes(raw)
    (dest/'trace.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')


def run_case(directory,label,expected=0,ps=0,rs=None,packet_delta=0,bundle_delta=0,
             packet_mutation=None,lease_mutation=None,terminal_owned=False,
             follow_abort=False,follow_handoff=False,source=None,control=None):
    p,m,b,origin=reserve_in_place(author.WORK_BYTES+bundle_delta)
    initial_lease=bytes(b.storage.data[:author.LEASE_BYTES])
    extra_calls=[]
    if terminal_owned:
        status,calls=original_owner(lease_author.EXPORTS[2],p,m,b)
        assert status==0
        extra_calls.extend(calls)
    if lease_mutation:lease_mutation(b.storage.data)
    packet=bytearray(packet_fixture())
    if packet_mutation:packet_mutation(packet)
    packet=packet[:len(packet)+packet_delta] if packet_delta<0 else packet+bytes(packet_delta)
    q=model.root(packet,'packet',False)
    selected_rs=origin['status'] if rs is None else rs
    before_q,before_b,before_m=bytes(q.storage.data),bytes(b.storage.data),bytes(m.storage.data)
    for root in (p,m,b,q):root.storage.reads=0;root.storage.writes.clear()
    model.WRITE_CLOCK=0
    vm=model.SourceInterpreter(source=source or author.SOURCE.read_bytes())
    early=directory/label;early.mkdir()
    for name,raw_input in [('packet.before',before_q),('bundle.before',before_b),
                           ('official.before-binding',before_m),('pool',origin['pool']),
                           ('official.before-reserve',origin['official_before']),
                           ('bundle.before-reserve',origin['bundle_before'])]:
        (early/name).write_bytes(raw_input)
    if source is not None:(early/'subject-control.hepta').write_bytes(source)
    status=None
    try:
        status=vm.run(author.EXPORT,[ps,selected_rs,q,b])
    finally:
        after_q,after_b,after_m=bytes(q.storage.data),bytes(b.storage.data),bytes(m.storage.data)
        for name,raw_output in [('packet.after',after_q),('bundle.after',after_b),
                                ('official.after-binding',after_m)]:
            (early/name).write_bytes(raw_output)
        (early/'observed.json').write_text(json.dumps(dict(
            status=status,prepare_status=ps,reserve_status=selected_rs,
            subject_sha256=sha(source or author.SOURCE.read_bytes()),
            original_reserve_calls=origin['provider_calls'],binding_provider_calls=vm.provider_calls,
            binding_ordered_writes=b.storage.writes,instructions=vm.instructions
        ),indent=2,sort_keys=True)+'\n')
    binding_writes=list(b.storage.writes)
    assert status==expected,(label,status,expected)
    assert after_q==before_q and not q.storage.writes
    assert after_m==before_m and not m.storage.writes
    assert after_b[:author.LEASE_BYTES]==before_b[:author.LEASE_BYTES]
    assert all(row[0]>=author.OUT for row in b.storage.writes)
    assert not b.storage.loans and not q.storage.loans
    exact=not packet_delta and not bundle_delta
    if not exact:
        assert after_b==before_b and not b.storage.writes
        assert b.storage.reads==q.storage.reads==0
        assert word(after_b,author.OUT)==author.MAGIC
    elif status:
        assert after_b[author.OUT:]==bytes(author.WORK_BYTES-author.OUT)
    else:
        assert word(after_b,author.OUT)==author.MAGIC
        for i,source_offset in enumerate(author.PAGE_SOURCES):
            at=author.RECORDS+32*i
            assert after_b[at:at+32]==words(i,word(before_b,128+8*i),source_offset,author.PAGES+4096*i)
            page=after_b[author.PAGES+4096*i:author.PAGES+4096*(i+1)]
            expected_page=before_q[source_offset:source_offset+4096]
            if control=='wrong-stack-page' and i==0:
                assert page!=expected_page
            else:assert page==expected_page
        assert after_b[author.BEFORE:author.BEFORE+4096]==before_b[12288:16384]
        assert after_b[author.AFTER:author.AFTER+4096]==before_b[16384:20480]
        ready=[x for x in b.storage.writes if author.OUT<=x[0]<author.OUT+8]
        payload=[x for x in b.storage.writes if x[0]>=author.PAGES]
        assert ready and payload
        if control=='early-ready':
            assert ready[-1][3]<payload[0][3]
        else:
            assert ready[-1][3]>payload[-1][3]
    post={}
    if follow_abort:
        status_after,calls=original_owner(lease_author.EXPORTS[1],p,m,b)
        extra_calls.extend(calls)
        assert status_after==0 and bytes(m.storage.data)==origin['official_before']
        assert bytes(b.storage.data[author.OUT:])==after_b[author.OUT:]
        post['abort_status']=status_after
    if follow_handoff:
        status_after,calls=original_owner(lease_author.EXPORTS[2],p,m,b)
        extra_calls.extend(calls)
        assert status_after==0 and word(b.storage.data,96)==2
        assert bytes(b.storage.data[author.OUT:])==after_b[author.OUT:]
        handoff_bytes=bytes(b.storage.data)
        refused,calls=original_owner(lease_author.EXPORTS[1],p,m,b)
        extra_calls.extend(calls)
        assert refused==model.NEG(16) and bytes(b.storage.data)==handoff_bytes
        post.update(handoff_status=status_after,post_handoff_abort_status=refused)
    record=dict(label=label,status=status,prepare_status=ps,reserve_status=selected_rs,
                packet_delta=packet_delta,bundle_delta=bundle_delta,terminal_owned=terminal_owned,
                control=control,subject_sha256=sha(source or author.SOURCE.read_bytes()),
                instructions=vm.instructions,binding_provider_calls=vm.provider_calls,
                original_reserve_calls=origin['provider_calls'],additional_owner_calls=extra_calls,
                binding_ordered_writes=binding_writes,
                post=post,packet_fixture_origin='synthetic ready private packet; no ELF or composed prepare qualification',
                lease_origin='actual reserve HIA and original PMM interpreted directly into the same bundle[0:20480]')
    blobs={'packet.before':before_q,'packet.after':after_q,'bundle.before':before_b,'bundle.after':after_b,
           'official.before-binding':before_m,'official.after-binding':after_m,
           'pool':origin['pool'],'official.before-reserve':origin['official_before'],
           'bundle.before-reserve':origin['bundle_before'],'bundle.after-settlement':bytes(b.storage.data)}
    if source is not None:blobs['subject-control.hepta']=source
    save_case(directory,label,record,blobs)
    TRACE.append({k:record[k] for k in ('label','status','subject_sha256','instructions','control')})
    print(json.dumps(TRACE[-1]),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--smoke',action='store_true')
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw,inverse=author.generate()
    assert raw==author.SOURCE.read_bytes()
    assert json.loads(author.ABI.read_bytes())==author.contract(raw,inverse)
    assert len(inverse)==11
    graph=model.reachable_blocks(raw)
    assert len(graph)==15
    run_case(out,'positive-handoff',follow_handoff=True)
    if not args.smoke:
        for label,ps,rs in [('prepare-low',model.NEG(5),None),('prepare-high',1<<32,None),
                            ('reserve-low',0,model.NEG(12)),('reserve-high',0,1<<32),
                            ('both-errors',0x100000005,0x20000000c)]:
            want=ps if ps else rs
            run_case(out,label,expected=want,ps=ps,rs=rs,follow_abort=True)
        for delta in (-1,1):
            run_case(out,'packet-extent-'+str(delta),packet_delta=delta,expected=model.NEG(22))
            run_case(out,'bundle-extent-'+str(delta),bundle_delta=delta,expected=model.NEG(22))
        run_case(out,'terminal-owned',terminal_owned=True,expected=model.NEG(16))
        for label,change in [
          ('lease-magic',lambda w:put(w,0,0)),
          ('lease-duplicate-frame',lambda w:put(w,136,word(w,128))),
          ('lease-unaligned-frame',lambda w:put(w,128,word(w,128)+1)),
          ('lease-outside-pool',lambda w:put(w,128,0x4000000)),
          ('lease-free-count',lambda w:put(w,56,word(w,56)+1))]:
            run_case(out,label,lease_mutation=change,expected=model.NEG(22))
        for label,change in [
          ('packet-ready',lambda p:put(p,0,0)),
          ('packet-stage',lambda p:put(p,152,6)),
          ('packet-high-provider-status',lambda p:put(p,104,1<<32)),
          ('packet-plan-diff',lambda p:p.__setitem__(49536,p[49536]^1)),
          ('packet-old-context-diff',lambda p:p.__setitem__(267200,p[267200]^1))]:
            run_case(out,label,packet_mutation=change,expected=model.NEG(5),follow_abort=True)
        original=author.function(raw,'xb_publish')
        wrong=original.replace(b'{"value":74784}',b'{"value":49536}',1)
        assert wrong!=original
        run_case(out,'control-wrong-stack-page',source=raw.replace(original,wrong,1),control='wrong-stack-page')
        lines=original.splitlines(keepends=True)
        index=next(i for i,line in enumerate(lines) if ('{"value":'+str(author.MAGIC)+'}').encode() in line)
        ready=lines[index:index+3];assert b'"function":"kb_write"' in ready[-1]
        del lines[index:index+3];lines[2:2]=ready
        early=b''.join(lines)
        run_case(out,'control-early-ready',source=raw.replace(original,early,1),control='early-ready')
    report=dict(schema='heptakernel.disk-init-exec-frame-bind-source.v1',status='PASS',
                source_sha256=sha(raw),cases=len(TRACE),functions=len(graph),retained_helpers=len(inverse),
                original_reserve_sha256=sha(lease_author.SOURCE.read_bytes()),
                input_scope='synthetic ready packet and in-place original-source PMM lease; no composed prepare caller',
                subject_executions=0,guest_executions=0,hardware_publications=0,
                runtime_qualified=False,default_runtime_adopted=False,tests=TRACE)
    (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='tests'},sort_keys=True))


if __name__=='__main__':main()
