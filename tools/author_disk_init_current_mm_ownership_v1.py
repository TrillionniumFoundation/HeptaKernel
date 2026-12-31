#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author explicit pending-bootstrap / committed-eight current-MM ownership.

This source generator preserves the complete original six-frame guard through
an exact inverse. The new read-only entry accounts for all live allocations;
it does not allocate, publish page tables, execute hardware, or grant a lease.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from author_disk_init_usercopy_plan import Text, functions

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT/'src/disk_init_anon_ownership.hepta'
ORIGINAL_SHA = '31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf'
SOURCE = ROOT/'src/disk_init_current_mm_ownership_v1.hepta'
ABI = ROOT/'compatibility/disk-init-current-mm-ownership-v1-abi.json'
EXPORT = 'native_disk_init_current_mm_ownership_v1'
MAGIC = int.from_bytes(b'HKXMM001','little')
RECORD = 6144
STATE_BYTES = 8192
MASK = (1 << 64)-1
sha = lambda raw: hashlib.sha256(raw).hexdigest()


class Writer(Text):
    def read(self, root, offset):
        return self.call('u64','cm_l_f1',root,self.c(offset) if isinstance(offset,int) else offset)

    def yes(self, value):
        return self.eq(value,1)

    def add(self, a, b):
        return self.op('u64','int.add.wrap',a,self.c(b) if isinstance(b,int) else b)

    def mul(self, a, b):
        return self.op('u64','int.mul.wrap',a,self.c(b) if isinstance(b,int) else b)

    def reject(self):
        self.line('block no()')
        self.line('  ret('+self.c(0)+')')
        self.line('end')


def unique_block_parameters(raw):
    output=[]
    for name,body in functions(raw).items():
        text=body.decode().splitlines();header=text[0]
        label=re.search(r'entry\((\w+)\)',header)[1]
        entry=re.search(r'^block '+label+r'\(([^)]*)\)$',body.decode(),re.M)[1]
        def declaration(params,label):
            rows=[p.split(':') for p in params.split(',') if p]
            return ','.join('bp_'+label+'_'+n+':'+typ for n,typ in rows),{n:'bp_'+label+'_'+n for n,_ in rows}
        args,_=declaration(entry,label)
        header=re.sub(r'^(fn \w+\()[^)]*(\))',lambda m:m[1]+args+m[2],header)
        lines=[header];mapping={}
        for line in text[1:]:
            match=re.fullmatch(r'block (\w+)\(([^)]*)\)',line)
            if match:
                params,mapping=declaration(match[2],match[1]);lines.append('block '+match[1]+'('+params+')')
            elif line=='end':lines.append(line)
            else:
                line=re.sub(r'\(([^()]*)\)',lambda m:'('+','.join(mapping.get(x,x) for x in m[1].split(','))+')',line)
                line=re.sub(r'^(  branch )(\w+)',lambda m:m[1]+mapping.get(m[2],m[2]),line)
                lines.append(line)
        output.append(('\n'.join(lines)+'\n').encode())
    assert len(output)==len(functions(raw))
    return b''.join(output)


def entry(t):
    t.line('fn '+EXPORT+'(pool:readbuf,claim:readbuf,state:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(pool:readbuf,claim:readbuf,state:readbuf)')
    checks=[]
    for root,size in [('pool',12288),('claim',12288),('state',STATE_BYTES)]:
        checks.append(t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.c(size,'usize')))
    t.line('  branch '+t.all(checks)+' pool_header(pool,claim,state) invalid()')
    t.line('block pool_header(p:readbuf,c:readbuf,s:readbuf)')
    t.line('  branch '+t.yes(t.call('u64','cm_l_f3','p'))+' pool_meta(p,c,s) invalid()')
    t.line('block pool_meta(p:readbuf,c:readbuf,s:readbuf)')
    used=t.read('p',32)
    t.line('  branch '+t.yes(t.call('u64','cm_l_f4','p',t.c(4416),used))+' pristine(p,c,s) invalid()')
    t.line('block pristine(p:readbuf,c:readbuf,s:readbuf)')
    t.line('  branch '+t.yes(t.call('u64','cm_l_f5','p'))+' headers(p,c,s) invalid()')
    t.line('block headers(p:readbuf,c:readbuf,s:readbuf)')
    good=t.all([t.yes(t.call('u64','cm_l_f6','p','c')),
                t.yes(t.call('u64','cm_l_f7','s')),
                t.yes(t.call('u64','cm_record','s'))])
    t.line('  branch '+good+' metadata(p,c,s) invalid()')
    t.line('block metadata(p:readbuf,c:readbuf,s:readbuf)')
    used=t.read('p',32)
    good=t.all([t.yes(t.call('u64','cm_l_f4','c',t.c(320),used)),
                t.yes(t.call('u64','cm_l_f4','s',t.c(0),used))])
    t.line('  branch '+good+' layout(p,c,s) mismatch()')
    t.line('block layout(p:readbuf,c:readbuf,s:readbuf)')
    used=t.read('p',32)
    good=t.all([t.yes(t.call('u64','cm_l_f8','p',t.c(4416),'c',t.c(320))),
                t.yes(t.call('u64','cm_l_f8','p',t.c(4416),'s',t.c(0))),
                t.yes(t.call('u64','cm_l_f2','s',used,t.op('u64','int.sub.wrap',t.c(4096),used)))])
    t.line('  branch '+good+' historical(p,c,s) mismatch()')
    t.line('block historical(p:readbuf,c:readbuf,s:readbuf)')
    good=t.all([t.yes(t.call('u64','cm_l_f11','c',t.c(0),'c',t.c(320))),
                t.yes(t.call('u64','cm_l_f12','c')),
                t.yes(t.call('u64','cm_l_f15','c')),
                t.yes(t.call('u64','cm_l_f11','s',t.c(1),'s',t.c(0)))])
    t.line('  branch '+good+' current(c,s) mismatch()')
    t.line('block current(c:readbuf,s:readbuf)')
    t.line('  branch '+t.yes(t.call('u64','cm_frames','s','c'))+' mode(c,s) mismatch()')
    t.line('block mode(c:readbuf,s:readbuf)')
    t.line('  branch '+t.eq(t.read('s',RECORD+16),1)+' bootstrap(c,s) counts(c,s)')
    t.line('block bootstrap(c:readbuf,s:readbuf)')
    good=t.all([t.yes(t.call('u64','cm_l_f11','c',t.c(0),'s',t.c(0))),
                t.yes(t.call('u64','cm_l_f13','c','s'))])
    t.line('  branch '+good+' counts(c,s) mismatch()')
    t.line('block counts(c:readbuf,s:readbuf)')
    t.line('  branch '+t.yes(t.call('u64','cm_counts','s','c'))+' success() mismatch()')
    for label,status in [('invalid',MASK-21),('mismatch',MASK-4),('success',0)]:
        t.line('block '+label+'()')
        t.line('  ret('+t.c(status)+')')
    t.line('end')


def record(t):
    t.line('fn cm_record(state:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(state:readbuf)')
    checks=[t.eq(t.read('state',RECORD+at),value) for at,value in
        [(0,MAGIC),(8,1),(24,4096),(32,8),(40,6),(48,2),(56,4),(112,0),(120,0)]]
    phase=t.read('state',RECORD+16)
    checks.append(t.op('bool','bool.or',t.eq(phase,1),t.eq(phase,2)))
    gen=t.read('state',RECORD+64)
    checks += [t.op('bool','compare.ge',gen,t.c(2)),
               t.op('bool','compare.lt',gen,t.c(MASK))]
    pml4=t.read('state',RECORD+72)
    checks += [t.between(pml4,0x100000,0x5d9001),t.eq(t.op('u64','bit.and',pml4,t.c(4095)),0),
               t.op('bool','compare.eq',t.read('state',RECORD+80),t.add(pml4,4096)),
               t.op('bool','compare.eq',t.read('state',RECORD+88),t.add(pml4,8192)),
               t.op('bool','compare.eq',t.read('state',RECORD+96),t.read('state',RECORD+176)),
               t.op('bool','compare.eq',t.read('state',RECORD+104),t.read('state',RECORD+184)),
               t.yes(t.call('u64','cm_l_f2','state',t.c(RECORD+256),t.c(256)))]
    t.line('  branch '+t.all(checks)+' generation(state,'+phase+','+gen+') no()')
    t.line('block generation(s:readbuf,phase:u64,generation:u64)')
    old=t.read('s',4112)
    pending=t.all([t.op('bool','compare.lt',old,t.c(MASK)),
                   t.op('bool','compare.eq','generation',t.add(old,1))])
    committed=t.op('bool','compare.ge',old,'generation')
    okay=t.op('bool','select',t.eq('phase',1),pending,committed)
    t.line('  ret('+t.op('u64','select',okay,t.c(1),t.c(0))+')')
    t.reject()


def distinct(t):
    t.line('fn cm_distinct(state:readbuf,claim:readbuf,pa:u64,index:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(state:readbuf,claim:readbuf,pa:u64,index:u64)')
    t.line('  jump prior(state,claim,pa,index,'+t.c(0)+')')
    t.line('block prior(s:readbuf,c:readbuf,p:u64,n:u64,i:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i','n')+' previous(s,c,p,n,i) anonymous(s,c,p,'+t.c(0)+')')
    t.line('block previous(s:readbuf,c:readbuf,p:u64,n:u64,i:u64)')
    other=t.read('s',t.add(t.mul('i',8),RECORD+128))
    t.line('  branch '+t.op('bool','compare.ne','p',other)+' prior(s,c,p,n,'+t.add('i',1)+') no()')
    t.line('block anonymous(s:readbuf,c:readbuf,p:u64,i:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i',t.c(64))+' anon_slot(s,c,p,i) mode(s,c,p)')
    t.line('block anon_slot(s:readbuf,c:readbuf,p:u64,i:u64)')
    other=t.read('s',t.add(t.mul('i',8),4128))
    t.line('  branch '+t.op('bool','compare.ne','p',other)+' anonymous(s,c,p,'+t.add('i',1)+') no()')
    t.line('block mode(s:readbuf,c:readbuf,p:u64)')
    t.line('  branch '+t.eq(t.read('s',RECORD+16),1)+' old(c,p,'+t.c(0)+') yes()')
    t.line('block old(c:readbuf,p:u64,i:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i',t.c(6))+' old_slot(c,p,i) yes()')
    t.line('block old_slot(c:readbuf,p:u64,i:u64)')
    other=t.read('c',t.add(t.mul('i',8),128))
    t.line('  branch '+t.op('bool','compare.ne','p',other)+' old(c,p,'+t.add('i',1)+') no()')
    t.line('block yes()')
    t.line('  ret('+t.c(1)+')')
    t.reject()


def frames(t):
    t.line('fn cm_frames(state:readbuf,claim:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(state:readbuf,claim:readbuf)')
    t.line('  jump loop(state,claim,'+t.c(0)+')')
    t.line('block loop(s:readbuf,c:readbuf,i:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i',t.c(8))+' frame(s,c,i) yes()')
    t.line('block frame(s:readbuf,c:readbuf,i:u64)')
    pa=t.read('s',t.add(t.mul('i',8),RECORD+128))
    arena=t.call('u64','cm_l_f10','s',t.c(0),pa)
    good=t.all([t.op('bool','compare.ne',arena,t.c(MASK)),
        t.op('bool','compare.eq',arena,t.read('s',t.add(t.mul('i',8),RECORD+192)))])
    t.line('  branch '+good+' present(s,c,i,'+pa+','+arena+') no()')
    t.line('block present(s:readbuf,c:readbuf,i:u64,pa:u64,arena:u64)')
    offset=t.read('s',t.add(t.mul('arena',8),24))
    base=t.read('s',t.add(offset,16))
    page=t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','pa',base),t.c(12))
    byteat=t.add(t.add(offset,64),t.op('u64','int.shr.checked',page,t.c(3)))
    # The checked arena geometry bounds this byte before a usize conversion.
    at=t.value('usize','int.cast('+byteat+') {"mode":"wrap"}')
    byte=t.op('u8','buffer.load','s',at)
    wide=t.value('u64','int.cast('+byte+') {"mode":"wrap"}')
    bit=t.op('u64','bit.and',t.op('u64','int.shr.checked',wide,
          t.op('u64','bit.and',page,t.c(7))),t.c(1))
    good=t.all([t.eq(bit,1),t.yes(t.call('u64','cm_distinct','s','c','pa','i'))])
    t.line('  branch '+good+' loop(s,c,'+t.add('i',1)+') no()')
    t.line('block yes()')
    t.line('  ret('+t.c(1)+')')
    t.reject()


def counts(t):
    t.line('fn cm_count_frames(state:readbuf,base:u64,pages:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(state:readbuf,base:u64,pages:u64)')
    end=t.add('base',t.mul('pages',4096))
    t.line('  jump loop(state,base,'+end+','+t.c(0)+','+t.c(0)+')')
    t.line('block loop(s:readbuf,base:u64,end:u64,i:u64,total:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i',t.c(8))+' frame(s,base,end,i,total) done(total)')
    t.line('block frame(s:readbuf,base:u64,end:u64,i:u64,total:u64)')
    pa=t.read('s',t.add(t.mul('i',8),RECORD+128))
    inside=t.all([t.op('bool','compare.ge',pa,'base'),t.op('bool','compare.lt',pa,'end')])
    total=t.add('total',t.op('u64','select',inside,t.c(1),t.c(0)))
    t.line('  jump loop(s,base,end,'+t.add('i',1)+','+total+')')
    t.line('block done(total:u64)')
    t.line('  ret(total)')
    t.line('end')

    t.line('fn cm_counts(state:readbuf,claim:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(state:readbuf,claim:readbuf)')
    t.line('  jump loop(state,claim,'+t.read('state',16)+','+t.c(0)+')')
    t.line('block loop(s:readbuf,c:readbuf,n:u64,i:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i','n')+' arena(s,c,n,i) yes()')
    t.line('block arena(s:readbuf,c:readbuf,n:u64,i:u64)')
    at=t.read('s',t.add(t.mul('i',8),24))
    pages=t.read('s',t.add(at,8));base=t.read('s',t.add(at,16));free=t.read('s',t.add(at,32))
    current=t.call('u64','cm_count_frames','s',base,pages)
    anon=t.call('u64','cm_l_f14','s',t.c(1),base,pages)
    old=t.call('u64','cm_l_f14','c',t.c(0),base,pages)
    old=t.op('u64','select',t.eq(t.read('s',RECORD+16),1),old,t.c(0))
    occupied=t.add(t.add(current,anon),old)
    good=t.all([t.op('bool','compare.le',occupied,pages),
                t.op('bool','compare.eq',free,t.op('u64','int.sub.wrap',pages,occupied))])
    t.line('  branch '+good+' loop(s,c,n,'+t.add('i',1)+') no()')
    t.line('block yes()')
    t.line('  ret('+t.c(1)+')')
    t.reject()


def compose():
    original=ORIGINAL.read_bytes()
    assert sha(original)==ORIGINAL_SHA
    old_header=original[:original.index(b'fn ')]
    oldnames=list(functions(original))
    rename={n:('cm_l_entry' if n=='native_disk_init_anon_ownership' else 'cm_l_'+n) for n in oldnames}
    legacy=original[len(old_header):]
    for name,new in rename.items():
        legacy=re.sub(rb'\b'+name.encode()+rb'\b',new.encode(),legacy)
    t=Writer()
    for emit in (entry,record,distinct,frames,counts): emit(t)
    added=unique_block_parameters(t.text())
    header=('hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+EXPORT+')\n').encode()
    wire=header+legacy+added
    inverse=wire[len(header):len(header)+len(legacy)]
    for name,new in rename.items(): inverse=re.sub(rb'\b'+new.encode()+rb'\b',name.encode(),inverse)
    inverse=old_header+inverse
    assert inverse==original
    assert not re.search(rb'x86\.|buffer.store|buffer.fill_range|effects\([^)]*write',wire)
    abi=dict(schema='heptakernel.disk-init-current-mm-ownership.v1',status='SOURCE_ONLY',
        export=EXPORT,profile='hepta.hia.program.link-views.v1',roots=[
          dict(name='pool',bytes=12288,access='read'),dict(name='boot_claim',bytes=12288,access='read'),
          dict(name='state',bytes=STATE_BYTES,access='read')],
        state=dict(pmm=[0,4096],anonymous_book=[4096,4640],record=[RECORD,RECORD+512],
                   unassigned_bytes='Opaque; this consumer never writes them.'),
        record=dict(magic='HKXMM001',version=1,bytes=512,page_bytes=4096,purpose=4,
          phase_1='Pending bootstrap: exact old six plus current anonymous plus eight prospective frames.',
          phase_2='Committed: exact current eight plus current anonymous; the boot claim is historical.',
          roles=['stack','code','data0','data1','data2','data3','user_pd','user_pt'],
          fields={str(k):v for k,v in [(0,'magic'),(8,'version'),(16,'phase'),(24,'page_bytes'),
           (32,'eight_frames'),(40,'six_user_frames'),(48,'two_table_frames'),(56,'purpose'),
           (64,'exec_generation'),(72,'pml4'),(80,'pdpt'),(88,'kernel_pd'),
           (96,'user_pd=frame6'),(104,'user_pt=frame7'),(112,'zero16'),(128,'eight_PAs'),
           (192,'eight_arena_indices'),(256,'zero256')]}),
        statuses={'0':'Exact accepted owner set.','-22':'Shape, immutable pool/claim, book or record schema.',
                  '-5':'Metadata, geometry, bit, distinctness or exact occupancy mismatch.'},
        invariants=['All eight PAs are distinct, aligned, allocated, in their declared arenas.',
          'No current frame overlaps an anonymous frame.',
          'Pending bootstrap also separates the prospective eight from all original six.',
          'Per-arena bit counts equal exactly the selected owners; unlisted allocations fail.',
          'Committed historical six may be retired or reused; they are not counted as extra live owners.',
          'No hardware, PMM operation, context publication or ownership transfer occurs.'],
        source_sha256=sha(wire),source_bytes=len(wire),functions=len(functions(wire)),
        authored_block_parameters_functionwide_unique=True,
        original=dict(path='src/disk_init_anon_ownership.hepta',sha256=ORIGINAL_SHA,
                      bytes=len(original),full_inverse_equal=True,retained_functions=oldnames),
        holds=['No privileged terminal, alias or TLB qualification.',
          'No repeated-exec pending-current-eight mode; unsupported phases fail.',
          'No default or qualified source pins changed.'])
    return wire,abi


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check',action='store_true')
    args=p.parse_args()
    raw,abi=compose(); encoded=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==encoded
    else:
        SOURCE.write_bytes(raw); ABI.write_bytes(encoded)
    print(json.dumps(dict(source_sha256=sha(raw),source_bytes=len(raw),functions=abi['functions'],
                          full_inverse_equal=True,mode='source-only'),sort_keys=True))


if __name__=='__main__': main()
