#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure capture-binding checks and private request model; no native execution."""
from __future__ import annotations
import hashlib,struct
import test_disk_init_exec_commit_prepare_v1 as preparation
import disk_init_production_exec_capture_v1_cases as capture
MASK=(1<<64)-1
BINDING=131848;PACKET=390704
RAW=0;CTX=160;CAP=123040;SELECT=131808;GENERATION=131840;WINDOW=CAP+320
BASE=0x600000;PAGE=4096
CAPMAGIC=3544385972157827912;PREPMAGIC=3544421156914547528
get=capture.get;put=capture.put;words=capture.words
SEED=hashlib.sha256(b'heptakernel-capture-to-compact-prepare-v1').digest()
def changed(raw,at,value):
    result=bytearray(raw);put(result,at,value);return bytes(result)
def normalize(status):return status if status>>63 else (-5)&MASK
def canonical_binding(binding):
    if len(binding)!=BINDING:return False
    raw=binding[:160];work=binding[CAP:CAP+8768]
    fixed={0:CAPMAGIC,8:1,16:160,24:8768,88:59,96:320,120:3}
    if any(get(work,at)!=value for at,value in fixed.items()):return False
    if get(raw,112)&0xffffffff!=59:return False
    if work[128:288]!=raw or work[288:320]!=bytes(32):return False
    if get(binding,SELECT+24)!=0 or get(work,112)!=get(binding,GENERATION):return False
    argc,envc=get(work,48),get(work,56);av,ev=get(raw,80),get(raw,88)
    if argc>512 or envc>512 or (av==0 and argc) or (ev==0 and envc):return False
    at=8*(argc+bool(av));et=8*(envc+bool(ev));table=at+et
    strings=get(work,64);tail=get(work,80)
    if table>PAGE or strings>PAGE or tail!=PAGE-strings or table>tail:return False
    if get(work,32)!=(BASE if av else 0) or get(work,40)!=(BASE+at if ev else 0):return False
    if get(work,72)!=table or get(work,104)!=1+2*(argc+envc)+bool(av)+bool(ev):return False
    window=work[320:4416];cursor=PAGE
    for start,count in ((0,argc),(at,envc)):
        for index in range(count):
            pointer=get(window,start+8*index)
            if not BASE+table<=pointer<BASE+cursor:return False
            begin=pointer-BASE
            if window[begin:cursor].find(b'\0')!=cursor-begin-1:return False
            cursor=begin
    if cursor!=tail or window[table:tail]!=bytes(tail-table):return False
    if av and get(window,argc*8)!=0:return False
    if ev and get(window,table-8)!=0:return False
    return True
def request(binding):
    return (words(1,59)+binding[SELECT:SELECT+32]+binding[CTX+70112:CTX+79136]+
      binding[CAP+32:CAP+48]+binding[WINDOW:WINDOW+4096])
def predict(status,binding,packet,lengths=(BINDING,PACKET),provider=None):
    assert len(binding)==BINDING and len(packet)==PACKET
    if tuple(lengths)!=(BINDING,PACKET):return (-22)&MASK,packet
    if status:return normalize(status),packet
    cleared=changed(packet,0,0)
    if not canonical_binding(binding):return (-5)&MASK,cleared
    incoming=bytearray(cleared);incoming[256:13440]=request(binding)
    selected=provider if provider in preparation.PROVIDERS else None
    code,after=preparation.prediction((binding[:160],binding[CTX:CTX+122880],bytes(incoming)),
      (160,122880,PACKET),selected)
    output=after[2]
    if provider=='header-rsp-from-phdr':
        assert code==0
        output=changed(output,88,get(output,13504));return (-5)&MASK,changed(output,0,0)
    if provider=='publish-after-plan-refusal':
        assert code!=0
        p=bytearray(output)
        for at,value in {8:1,16:PACKET,24:122880,32:160,40:65440,136:0,144:0,152:7}.items():put(p,at,value)
        for dst,src in ((48,13488),(64,13472),(72,13480),(80,13496),(88,13512)):put(p,dst,get(p,src))
        put(p,56,get(p,13488)+1);put(p,0,PREPMAGIC)
        return (-5)&MASK,changed(p,0,0)
    if code:return normalize(code),changed(output,0,0)
    assert get(output,0)==PREPMAGIC
    return 0,output
def make_binding(raw,context,actual_work,selection,owners):
    assert tuple(map(len,(raw,context,actual_work,selection,owners)))==(160,122880,8768,32,65600)
    return raw+context+actual_work+selection+owners[272:280]
def fixture(capture_name,name,*,candidate=1,epoch=1,mask=0x55,raw_changes=()):
    source=next(row for row in capture.cases() if row['name']==capture_name)
    source=dict(source,pages=dict(source['pages']),name=name)
    raw=bytearray(source['raw'])
    for at,value in raw_changes:put(raw,at,value)
    source['raw']=bytes(raw)
    _,context,packet=preparation.fixture(SEED,name,candidate=candidate,epoch=epoch,mask=mask)
    selection=packet[272:304]
    assert len(source['raw'])==160 and len(source['owners'])==65600 and len(source['before'])==8768
    return dict(name=name,capture=source,context=context,packet=packet,selection=selection)
def positive_fixtures():
    names=['null-vectors','nonnull-empty-vectors','ordinary-two-arguments-one-environment',
      'syscall-high-word-1','syscall-high-word-2147483648','syscall-high-word-4294967295',
      'readonly-code-string','stack-end-string','repeated-and-overlapping-strings','same-argv-envp-vector',
      'dense-string-cross-page','readonly-string-cross-page','vector-cross-page-1','vector-cross-page-7',
      'repeated-empty-argument-count-31','string-capacity-255']
    result=[fixture(name,'capture-'+name,candidate=1+(i%2),epoch=(1,0xffffffff,0x100000000)[i%3],
      mask=(0,0x55,0xff)[i%3]) for i,name in enumerate(names)]
    result.append(fixture('ordinary-two-arguments-one-environment','prepare-refuses-raw-cs',
      raw_changes=((128,35),)))
    result.append(fixture('ordinary-two-arguments-one-environment','prepare-refuses-raw-rsp',
      raw_changes=((144,0x40003001),)))
    for name in ('transport-control-1-3','full-width-argv-0x140004040','hole-string-cross-page'):
        result.append(fixture(name,'capture-refuses-'+name))
    return result
def mutation_schedule(binding):
    assert canonical_binding(binding)
    rows=[]
    def add(name,patches=(),*,status=None,lengths=(BINDING,PACKET),category='binding-refusal'):
        rows.append(dict(name=name,patches=[dict(offset=o,data=bytes(v).hex()) for o,v in patches],
          status_override=status,lengths=list(lengths),category=category))
    def word(name,at,value,category='binding-refusal'):add(name,[(at,words(value))],category=category)
    for at in range(0,160,8):word('raw-snapshot-word-'+str(at),at,get(binding,at)^1)
    for at in range(0,128,8):word('capture-header-word-'+str(at),CAP+at,get(binding,CAP+at)^1)
    for at in (0,72,152):word('saved-raw-word-'+str(at),CAP+128+at,get(binding,CAP+128+at)^1)
    for at in (0,8,16,24):word('capture-padding-'+str(at),CAP+288+at,1)
    word('capture-generation-high32',CAP+112,get(binding,CAP+112)^(1<<32))
    word('expected-generation-low',GENERATION,get(binding,GENERATION)^1)
    word('expected-generation-high32',GENERATION,get(binding,GENERATION)^(1<<32))
    word('capture-number-high32',CAP+88,(1<<32)|59)
    word('capture-argc-high32',CAP+48,get(binding,CAP+48)|(1<<32))
    word('capture-count-maximum',CAP+48,MASK)
    word('selection-reserved',SELECT+24,1)
    argc,table=get(binding,CAP+48),get(binding,CAP+72)
    ptr=get(binding,WINDOW)
    for label,value in [('low',BASE-1),('table',BASE),('past-window',BASE+4096),('high32',ptr+(1<<32))]:
        word('window-pointer-'+label,WINDOW,value)
    word('argv-terminator',WINDOW+8*argc,1)
    word('envp-terminator',WINDOW+table-8,1)
    add('window-zero-gap-byte',[(WINDOW+table,b'\x91')])
    add('window-first-string-early-nul',[(WINDOW+ptr-BASE,b'\0')])
    add('window-first-string-missing-nul',[(WINDOW+4095,b'\x61')])
    word('provider-process-sidecar',CTX+79280,1,'ordinary-provider-refusal')
    word('provider-nonblock-flag',CTX+119040,1,'ordinary-provider-refusal')
    word('provider-nonblock-active',CTX+119104,1,'ordinary-provider-refusal')
    word('provider-canonical-pin-magic',CTX+70112+8992,0,'ordinary-provider-refusal')
    word('provider-canonical-reserved',CTX+70112+24,1,'ordinary-provider-refusal')
    word('provider-stale-exec-epoch',SELECT,get(binding,SELECT)+1,'ordinary-provider-refusal')
    word('provider-candidate-zero',SELECT+8,0,'ordinary-provider-refusal')
    word('provider-stale-inode-epoch',SELECT+16,get(binding,SELECT+16)+1,'ordinary-provider-refusal')
    canonical=binding[CTX+70112:CTX+79136]
    writer=preparation.joint.fm.with_access(canonical,1,3)
    add('provider-cloexec-writer',[(CTX+70112,writer)],category='ordinary-provider-refusal')
    for root,size in enumerate((BINDING,PACKET)):
        for length in (0,size-1,size+1,(1<<32)|size,MASK):
            lengths=[BINDING,PACKET];lengths[root]=length
            add('shape-'+str(root)+'-'+str(length),lengths=lengths,category='shape-refusal')
    for value in (1,1<<32,(1<<63)-1,(-16)&MASK,(-5)&MASK):
        add('supplied-status-'+str(value),status=value,category='supplied-scalar-control')
    add('shape-before-nonzero-status',status=(-16)&MASK,lengths=(BINDING-1,PACKET),category='error-precedence')
    assert len({r['name'] for r in rows})==len(rows)
    return rows
def apply_mutation(binding,row):
    result=bytearray(binding)
    for patch in row['patches']:
        value=bytes.fromhex(patch['data']);at=patch['offset']
        assert 0<=at<=len(result)-len(value);result[at:at+len(value)]=value
    return bytes(result)
