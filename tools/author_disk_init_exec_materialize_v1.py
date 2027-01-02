#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the first-exec eight-frame materializer before mapping publication."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec materialization author requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_materialize_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-materialize-v1-abi.json'
PROFILE='hepta.hia.program.kernel-tlb.v1'
EXPORT='native_disk_init_exec_materialize_v1'
CONTEXT=122880; WORK=522800; OUTPUT=81984; RECORD=71744; PACKET=132096
PAGE_OFFSETS=(74784,49536,53632,57728,61824,65920)
MASK=(1<<64)-1; NX=1<<63
HELPERS=('av_mode','av_numeric','av_disjoint','av_load64','av_parent','ut_identity')
PINS={
 'tools/author_disk_init_usercopy_transfer.py':'09c83717a29e874b5194ba9180a2a09e6742897e',
 'src/disk_init_usercopy_transfer.hepta':'e6d6494cc0403d69db23f721f3f41f830db62d72',
 'compatibility/disk-init-exec-joint-bind-v1-abi.json':'f69c59a7520e9f386b204345aa92ba7544e1051b',
 'compatibility/disk-init-exec-joint-frames-v1-abi.json':'0faca11f5394e31544eab6ace68fabd99bee8d3d',
 'compatibility/disk-init-exec-terminal-tables-v1-abi.json':'b30e87efb9b9bba8529669bc31b194b68797203f',
 'src/disk_init_exec_joint_frames_v1.hepta':'077b684a433b73416460c4f4eb79ecac7ca15d56',
 'src/disk_init_exec_terminal_tables_v1.hepta':'0dec225871d9a94533e0cf56c4d9d3174e2dd9c4',
 'src/disk_init_exec_joint_bind_v1.hepta':'5f986b738f406d197153f5e5e29e4598d24b5d75',
 'src/disk_init_current_mm_pending_v1.hepta':'ed1d1223f3d770d13807b252e5c2b56a90368354',
}
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
magic=lambda s:int.from_bytes(s.encode(),'little')

def functions(raw):
    rows=re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',raw,re.M|re.S)
    result={name.decode():body for body,name in rows}
    assert len(result)==len(rows)
    return result

def original():
    for path,wanted in PINS.items():assert blob((ROOT/path).read_bytes())==wanted,path
    binding=json.loads((ROOT/'compatibility/disk-init-exec-joint-bind-v1-abi.json').read_bytes())
    lease=json.loads((ROOT/'compatibility/disk-init-exec-joint-frames-v1-abi.json').read_bytes())
    tables=json.loads((ROOT/'compatibility/disk-init-exec-terminal-tables-v1-abi.json').read_bytes())
    assert binding['packet_page_offsets']==list(PAGE_OFFSETS)
    assert binding['page_order']==['stack','code','data0','data1','data2','data3','shadow_user_pd','shadow_user_pt']
    assert binding['regions']['pages']==[24576,32768]
    assert lease['receipt']['stage_offset']==96 and lease['receipt']['stages']['TERMINAL_OWNED']==2
    assert lease['regions']['after']==[16384,4096]
    assert tables['output']['region']==[OUTPUT,98368]
    assert tables['output']['pd']==[86080,90176] and tables['output']['pt']==[90176,94272]
    assert tables['exact_root_bytes']==[CONTEXT,WORK]
    spec=importlib.util.spec_from_file_location('_exec_materialize_original_transport',ROOT/'tools/author_disk_init_usercopy_transfer.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    assert module.PROFILE==PROFILE
    return module

def entry(t):
    t.line('fn f0(table_status:u64,handoff_status:u64,context:u64,context_bytes:u64,work:u64,work_bytes:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(table_status:u64,handoff_status:u64,context:u64,context_bytes:u64,work:u64,work_bytes:u64)')
    exact=t.all([t.eq('context_bytes',CONTEXT),t.eq('work_bytes',WORK)])
    t.line('  branch '+exact+' statuses(table_status,handoff_status,context,work) invalid()')
    t.line('block statuses(ts:u64,hs:u64,cs:u64,ws:u64)')
    t.line('  branch '+t.eq('ts',0)+' handoff(hs,cs,ws) forward(ts)')
    t.line('block handoff(h:u64,c:u64,w:u64)')
    t.line('  branch '+t.eq('h',0)+' geometry(c,w) forward(h)')
    t.line('block geometry(gc:u64,gw:u64)')
    good=t.all([t.call('bool','av_numeric','gc',t.c(CONTEXT),t.c(4095)),
                t.call('bool','av_numeric','gw',t.c(WORK),t.c(7)),
                t.call('bool','av_disjoint','gc',t.c(CONTEXT),'gw',t.c(WORK))])
    t.line('  branch '+good+' mode(gc,gw) invalid()')
    t.line('block mode(mc:u64,mw:u64)')
    flags=t.op('u64','x86.rflags.read');clear=t.eq(t.op('u64','bit.and',flags,t.c(1536)),0)
    t.line('  branch '+clear+' cpu(mc,mw) busy()')
    t.line('block cpu(cc:u64,cw:u64)')
    t.line('  branch '+t.call('bool','av_mode')+' context_check(cc,cw) stale()')
    t.line('block context_check(kc:u64,kw:u64)')
    t.line('  branch '+t.call('bool','xm_context','kc','kw')+' lease(kc,kw) stale()')
    t.line('block lease(lc:u64,lw:u64)')
    t.line('  branch '+t.call('bool','xm_lease','lc','lw')+' frames(lc,lw) stale()')
    t.line('block frames(fc:u64,fw:u64)')
    t.line('  branch '+t.call('bool','xm_frames','fc','fw')+' contents(fc,fw) stale()')
    t.line('block contents(pc:u64,pw:u64)')
    t.line('  branch '+t.call('bool','xm_contents','pc','pw')+' tables(pc,pw) stale()')
    t.line('block tables(tc:u64,tw:u64)')
    t.line('  branch '+t.call('bool','xm_tables','tc','tw')+' materialize(tw) stale()')
    t.line('block materialize(owned_work:u64)');t.ret(t.call('u64','xm_materialize','owned_work'))
    t.line('block forward(status:u64)');t.ret('status')
    for label,errno in [('invalid',22),('stale',5),('busy',16)]:
        t.line('block '+label+'()');t.ret(t.c((-errno)&MASK))
    t.line('end')

def context(t):
    t.line('fn xm_context(context:u64,work:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(context:u64,work:u64)')
    root=t.read('context',32);end=t.read('context',24);generation=t.read('context',8208);active=t.read('context',280)
    checks=[t.call('bool','av_numeric',root,t.c(24576),t.c(4095)),
        t.eq(t.op('u64','bit.and',end,t.c(4095)),0),t.op('bool','compare.le',end,t.c(0x5df000)),
        t.op('bool','compare.gt',end,t.c(0x100000)),t.between(generation,1,MASK-1),
        t.eq(t.read('context',272),generation),t.op('bool','compare.le',active,t.c(1)),
        t.eq(active,t.op('u64','bit.and',t.op('u64','int.sub.wrap',generation,t.c(1)),t.c(1)))]
    expected={0:magic('HKVMC001'),8:1,16:0x100000,40:t.add(root,4096),48:t.add(root,8192),
       56:t.add(root,16384),64:'context',72:40960,80:t.add('context',32768),88:t.add('context',36864),
       96:0x40200000,104:64,112:0xc01000,120:0x4000000,128:t.add('context',40960),136:12288,
       144:t.add('context',53312),152:12288,256:magic('HKVMR001'),264:1,8192:magic('HKVM0001'),8200:1,8216:64}
    for offset,value in expected.items():checks.append(t.eq(t.read('context',offset),value))
    for base,size in [('context',CONTEXT),('work',WORK)]:
        checks += [t.op('bool','compare.le',t.add(base,size),end),
                   t.call('bool','av_disjoint',base,t.c(size),root,t.c(24576))]
    checks.append(t.op('bool','compare.le',t.add(root,24576),end))
    checks += [t.eq(t.read('work',123040),0),t.eq(t.read('work',131912),0)]
    t.line('  branch '+t.all(checks)+' current(context,work,'+root+','+active+') no()')
    t.line('block current(rc:u64,rw:u64,root:u64,active:u64)')
    t.line('  branch '+t.eq(t.op('u64','x86.cr3.read'),'root')+' parents(rc,rw,root,active) no()')
    t.line('block parents(pc:u64,pw:u64,pr:u64,pa:u64)')
    pdpt=t.add('pr',4096);pd=t.add('pr',16384);pt=t.add('pr',20480);checks=[]
    for base,offset,target,flags in [('pr',0,pdpt,7),('pr',2048,pdpt,3),(pdpt,0,t.add('pr',8192),7),(pdpt,8,pd,7),(pd,0,pt,7)]:
        checks.append(t.call('bool','av_parent',base,t.c(offset),t.op('u64','bit.or',target,t.c(flags))))
    for base,size in [('pc',CONTEXT),('pw',WORK),('pr',24576)]:
        checks += [t.call('bool','ut_identity','pr',base),t.call('bool','ut_identity','pr',t.add(base,size-1))]
    t.ret(t.all(checks));t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')

def lease(t):
    t.line('fn xm_lease(context:u64,work:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(context:u64,work:u64)')
    fixed={0:magic('HKXJS001'),8:1,16:8,24:4096,64:1,72:4,80:0xc01000,88:0x4000000,96:2,104:0,112:0,120:0}
    checks=[t.eq(t.read('work',k),v) for k,v in fixed.items()]
    checks += [t.eq(t.read('work',32),t.read('context',40992)),t.eq(t.read('work',40),t.read('context',41000)),
        t.eq(t.read('work',56),t.op('u64','int.sub.wrap',t.read('work',48),t.c(8))),
        t.op('bool','compare.ge',t.read('work',48),t.c(8)),
        t.eq(t.read('work',20480),magic('HKXJB001')),t.eq(t.read('work',20488),1)]
    record=t.add('work',RECORD);gen=t.add(t.read('context',8208),1)
    fixed={0:magic('HKXMM001'),8:1,16:1,24:4096,32:8,40:6,48:2,56:4,64:gen,
        72:t.read('context',32),80:t.read('context',40),88:t.read('context',48),
        96:t.read('work',176),104:t.read('work',184),112:0,120:0}
    checks += [t.eq(t.read(record,k),v) for k,v in fixed.items()]
    checks.append(t.call('bool','xm_equal32',t.add('work',128),t.add(record,128),t.c(128)))
    checks.append(t.call('bool','xm_zero32',t.add(record,256),t.c(256)))
    checks.append(t.call('bool','xm_equal32',t.add('context',4096),t.add('work',16384),t.c(4096)))
    checks.append(t.call('bool','xm_zero32',t.add('context',10240),t.c(512)))
    t.ret(t.all(checks));t.line('end')

def frames(t):
    t.line('fn xm_frames(context:u64,work:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(context:u64,work:u64)');t.line('  jump loop(context,work,'+t.c(0)+')')
    t.line('block loop(lc:u64,lw:u64,index:u64)')
    t.line('  branch '+t.op('bool','compare.lt','index',t.c(8))+' frame(lc,lw,index) yes()')
    t.line('block frame(fc:u64,fw:u64,fi:u64)')
    pa=t.read('fw',t.add(t.op('u64','int.mul.wrap','fi',t.c(8)),128))
    bounded=t.all([t.eq(t.op('u64','bit.and',pa,t.c(4095)),0),t.between(pa,0xc01000,0x4000000)])
    t.line('  branch '+bounded+' owned(fc,fw,fi,'+pa+') no()')
    t.line('block owned(bc:u64,bw:u64,bi:u64,bp:u64)')
    checks=[t.call('bool','ut_identity',t.read('bc',32),'bp'),
        t.op('bool','compare.lt',t.read('bw',t.add(t.op('u64','int.mul.wrap','bi',t.c(8)),192)),t.read('bw',40)),
        t.call('bool','xm_not_old','bc','bp')]
    t.line('  branch '+t.all(checks)+' distinct(bc,bw,bi,bp,'+t.c(0)+') no()')
    t.line('block distinct(dc:u64,dw:u64,di:u64,pa:u64,prior:u64)')
    t.line('  branch '+t.op('bool','compare.lt','prior','di')+' pair(dc,dw,di,pa,prior) next(dc,dw,di)')
    t.line('block pair(pc:u64,pw:u64,pi:u64,pp:u64,pj:u64)')
    other=t.read('pw',t.add(t.op('u64','int.mul.wrap','pj',t.c(8)),128))
    t.line('  branch '+t.op('bool','compare.ne','pp',other)+' distinct(pc,pw,pi,pp,'+t.add('pj',1)+') no()')
    t.line('block next(nc:u64,nw:u64,ni:u64)');t.line('  jump loop(nc,nw,'+t.add('ni',1)+')')
    t.boolean_returns()
    t.line('fn xm_not_old(context:u64,page:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(context:u64,page:u64)');t.line('  jump loop(context,page,'+t.c(0)+')')
    t.line('block loop(lc:u64,lp:u64,i:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i',t.c(70))+' old(lc,lp,i) yes()')
    t.line('block old(oc:u64,op:u64,oi:u64)')
    first=t.op('bool','compare.lt','oi',t.c(6))
    boot=t.add(t.op('u64','int.mul.wrap','oi',t.c(8)),53440)
    anon=t.add(t.op('u64','int.mul.wrap',t.op('u64','int.sub.wrap','oi',t.c(6)),t.c(8)),8224)
    at=t.op('u64','select',first,boot,anon)
    t.line('  branch '+t.op('bool','compare.ne',t.read('oc',at),'op')+' loop(oc,op,'+t.add('oi',1)+') no()')
    t.boolean_returns()

def contents(t):
    t.line('fn xm_contents(context:u64,work:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(context:u64,work:u64)');checks=[]
    for i,offset in enumerate(PAGE_OFFSETS):
        checks.append(t.call('bool','xm_equal32',t.add('work',24576+4096*i),t.add('work',PACKET+offset),t.c(4096)))
        rec=t.add('work',20736+32*i)
        checks.extend([t.eq(t.read(rec,0),i),t.eq(t.read(rec,8),t.read('work',128+8*i)),
                       t.eq(t.read(rec,16),offset),t.eq(t.read(rec,24),24576+4096*i)])
    for i in (6,7):
        rec=t.add('work',20736+32*i)
        checks.extend([t.eq(t.read(rec,0),i),t.eq(t.read(rec,8),t.read('work',128+8*i)),
                       t.eq(t.read(rec,16),MASK-(i-6)),t.eq(t.read(rec,24),24576+4096*i)])
    checks.append(t.call('bool','xm_equal32',t.add('work',61440),t.add('context',4096),t.c(4096)))
    checks.append(t.call('bool','xm_equal32',t.add('work',57344),t.add('work',12288),t.c(4096)))
    t.ret(t.all(checks));t.line('end')

def tables(t):
    t.line('fn xm_tables(context:u64,work:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(context:u64,work:u64)')
    out=t.add('work',OUTPUT);old=t.read('context',8208);new=t.add(old,1)
    active=t.op('u64','bit.and',old,t.c(1));target=t.add('context',t.op('u64','select',t.eq(active,0),t.c(32768),t.c(36864)))
    pd=t.read('work',176);pt=t.read('work',184)
    fixed={0:magic('HKXTT001'),8:1,16:16384,24:4096,32:t.read('context',32),40:t.read('context',40),
        48:t.read('context',56),56:pd,64:pt,72:'context',80:t.add('context',32768),88:t.add('context',36864),
        96:old,104:new,112:t.read('context',280),120:active,128:target,
        136:t.op('u64','bit.or',pd,t.c(7)),144:t.op('u64','bit.or',target,t.c(7)),
        152:65600,160:RECORD,168:49152,176:4096,184:8192,192:12288,200:8,208:1}
    checks=[t.eq(t.read(out,k),v) for k,v in fixed.items()]
    checks.extend([t.call('bool','xm_zero32',t.add(out,216),t.c(3880)),
        t.call('bool','xm_zero32',t.add(out,12288),t.c(4096)),
        t.call('bool','xm_equal32',t.add('work',90176),t.add('work',53248),t.c(4096)),
        t.eq(t.read('work',86080),t.op('u64','bit.or',pt,t.c(7))),
        t.eq(t.read('work',86088),t.op('u64','bit.or',target,t.c(7))),
        t.call('bool','xm_zero32',t.add('work',86096),t.c(4080)),
        t.eq(t.read('work',49152),t.op('u64','bit.or',pt,t.c(7))),
        t.call('bool','xm_zero32',t.add('work',49160),t.c(4088))])
    t.line('  branch '+t.all(checks)+' leaves(work,'+t.c(0)+') no()')
    t.line('block leaves(lw:u64,li:u64)')
    t.line('  branch '+t.op('bool','compare.lt','li',t.c(512))+' leaf(lw,li) yes()')
    t.line('block leaf(pw:u64,pi:u64)');wanted=t.c(0)
    for slot,index in [(0,1),(2,0),(4,2),(5,3),(6,4),(7,5)]:
        value=t.op('u64','bit.or',t.read('pw',128+8*index),t.c(5 if index==1 else NX|7))
        wanted=t.op('u64','select',t.eq('pi',slot),value,wanted)
    at=t.add(t.op('u64','int.mul.wrap','pi',t.c(8)),90176)
    t.line('  branch '+t.eq(t.read('pw',at),wanted)+' leaves(pw,'+t.add('pi',1)+') no()')
    t.boolean_returns()

def byte_helpers(t):
    t.line('fn xm_equal32(left:u64,right:u64,size:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(left:u64,right:u64,size:u64)');t.line('  jump loop(left,right,size,'+t.c(0)+')')
    t.line('block loop(l:u64,r:u64,n:u64,i:u64)');t.line('  branch '+t.op('bool','compare.lt','i','n')+' word(l,r,n,i) yes()')
    t.line('block word(a:u64,b:u64,s:u64,j:u64)')
    x=t.op('u32','x86.mmio.read32',t.add('a','j'));y=t.op('u32','x86.mmio.read32',t.add('b','j'))
    t.line('  branch '+t.op('bool','compare.eq',x,y)+' loop(a,b,s,'+t.add('j',4)+') no()');t.boolean_returns()
    t.line('fn xm_zero32(base:u64,size:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(base:u64,size:u64)');t.line('  jump loop(base,size,'+t.c(0)+')')
    t.line('block loop(b:u64,n:u64,i:u64)');t.line('  branch '+t.op('bool','compare.lt','i','n')+' word(b,n,i) yes()')
    t.line('block word(wb:u64,wn:u64,wi:u64)')
    good=t.op('bool','compare.eq',t.op('u32','x86.mmio.read32',t.add('wb','wi')),t.c(0,'u32'))
    t.line('  branch '+good+' loop(wb,wn,'+t.add('wi',4)+') no()');t.boolean_returns()
    t.line('fn xm_copy32(source:u64,target:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(source:u64,target:u64)');t.line('  jump loop(source,target,'+t.c(0)+')')
    t.line('block loop(s:u64,d:u64,i:u64)');t.line('  branch '+t.op('bool','compare.lt','i',t.c(4096))+' word(s,d,i) done()')
    t.line('block word(ws:u64,wd:u64,wi:u64)')
    value=t.op('u32','x86.mmio.read32',t.add('ws','wi'))
    t.line('  _ = x86.mmio.write32('+t.add('wd','wi')+','+value+')')
    t.line('  jump loop(ws,wd,'+t.add('wi',4)+')')
    t.line('block done()');t.ret(t.c(0));t.line('end')
    t.line('fn xm_materialize(work:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(work:u64)')
    for i in range(8):
        at=24576+4096*i if i<6 else 86080+4096*(i-6)
        t.call('u64','xm_copy32',t.add('work',at),t.read('work',128+8*i))
    t.ret(t.c(0));t.line('end')

def compose():
    base=original();t=base.Text()
    for build in [entry,context,lease,frames,contents,tables,byte_helpers]:build(t)
    old=functions((ROOT/'src/disk_init_usercopy_transfer.hepta').read_bytes())
    retained=b''.join(old[name] for name in HELPERS)
    source=('hia-asm.v1 '+PROFILE+' selfhost_elf\nexports(f0)\n').encode()+t.text()+retained
    fs=functions(source)
    calls=set(x.decode() for x in re.findall(rb'"function":"([A-Za-z0-9_]+)"',source))
    assert calls<=set(fs) and len(fs)==17
    assert source.count(b'x86.mmio.write32(')==1 and b'x86.cr3.write' not in source
    assert b'x86.tlb.' not in source and not re.findall(rb'^import ',source,re.M)
    assert b'x86.mmio.write32(' in fs['xm_copy32']
    for name in HELPERS:assert fs[name]==old[name]
    assert fs['f0'].count(b'"function":"xm_materialize"')==1
    abi=dict(schema='heptakernel.disk-init-exec-materialize-v1-abi.v1',profile=PROFILE,
        source=str(SOURCE.relative_to(ROOT)),source_bytes=len(source),source_sha256=sha(source),source_git_blob=blob(source),
        native_export='f0',linked_export=EXPORT,parameters=['u64']*6,machine_argument_words=6,result='u64',
        argument_names=['current_table_status','current_handoff_status','context','context_bytes','work','work_bytes'],
        exact_root_bytes=[CONTEXT,WORK],root_alignments=[4096,8],effects=['privilege','read','write','trap'],effect_mask=30,
        table_provider='native_disk_init_exec_terminal_tables_v1',handoff_provider='native_disk_init_exec_joint_handoff_v1',
        sole_lease=[0,20480],terminal_owned_stage=2,frame_count=8,physical_page_bytes=4096,
        frame_order=['stack','code','data0','data1','data2','data3','user_pd','user_pt'],
        data_sources=[[24576+4096*i,28672+4096*i] for i in range(6)],table_sources=[[86080,90176],[90176,94272]],
        actual_stores_on_success=dict(operation='x86.mmio.write32',count=8192,bytes=32768,aligned=True),
        ordinary_refusal_stores=0,context_writes=0,work_writes=0,embedded_anonymous_table_writes=0,
        cr3_or_page_parent_writes=0,old_page_release_calls=0,syscall_frame_writes=0,
        forwarding='Both nonzero current provider statuses are tested and returned as complete u64 values before payload reads.',
        shape_refusal='Wrong extents return -22 before payload or privileged accesses.',
        selected_checks=[
          'Exact root geometry and kernel identity leaves; actual CR3 and selected old parents.',
          'Full pending record-to-lease frame/arena binding, TERMINAL_OWNED2 and complete official after-metadata equality.',
          'Eight distinct aligned physical frames in the fixed pool window, outside all six old and 64 anonymous owners.',
          'Six complete source pages match the admitted packet, all eight binder records match the lease.',
          'Complete new table header, PD, PT, reserved tail and zero anonymous candidate; exact code/stack/data role permissions.',
          'All of the above precede the single materialization path and all8192 stores.'],
        caller_preconditions=[
          'Called only by a separately qualified exclusive terminal immediately after the actual current table builder and original joint handoff, in that order, using these same original allocations and complete returned statuses.',
          'The handoff consumed the only authoritative eight-frame lease. No copied lease, old status, magic or report provides authority. No PMM consumer or owner/mapping mutation may intervene.',
          'The eight frames have never been published to any CPU or DMA consumer. Context, workspace, source pages, code, stack and complete translations remain resident and stable.',
          'One BSP with IF and DF clear; no nested entry, NMI work, synchronous fault, preemption, SMP, DMA interference or concurrent mapping mutation. No page-fault recovery is provided.',
          'All capture/prepare loans ended and both original capture READY words were revoked. No raw user pointer reaches this terminal.',
          'Any refusal after handoff leaves the lease TERMINAL_OWNED. The caller owns cleanup; the old phase1 abort is forbidden and no phase rewriting is permitted.',
          'A later terminal must zero the selected inactive embedded anonymous table, install actual parents, retire low/high aliases and TLB entries, settle old ownership, publish exact current state and the syscall frame. This function does none of those operations.'],
        source_bindings=PINS,
        retained_complete_helpers={name:dict(bytes=len(old[name]),sha256=sha(old[name]),complete_byte_equal=True) for name in HELPERS},
        source_relation_only=True,native_compilation_qualified=False,native_behavior_qualified=False,guest_execution_qualified=False,
        actual_provider_composition_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD',
        original_profiles_allowlists_and_consumers_changed=False)
    return source,abi

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
    source,abi=compose();raw=(json.dumps(abi,sort_keys=True,indent=2)+'\n').encode()
    if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==raw
    else:SOURCE.write_bytes(source);ABI.write_bytes(raw)
    print(json.dumps(dict(status='SOURCE_BOUND',source_bytes=len(source),source_sha256=sha(source),
        source_git_blob=blob(source),native_calls=0,guest_executions=0),sort_keys=True))

if __name__=='__main__':main()
