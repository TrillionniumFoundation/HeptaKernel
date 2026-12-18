#!/usr/bin/env python3
"""Read existing brk guest evidence; never load repository code or execute ELF."""
import gzip,hashlib,json,struct,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
G=Path('/data/heptakernel-284970-build/brk-coordinator-guest-03/output')
N=Path('/data/heptakernel-284970-build/brk-coordinator-native-05/output/native')
OLD=Path('/data/heptakernel-284970-build/brk-coordinator-native-03/output/native')
MASK=(1<<64)-1;PAGE=4096;POOL=0xc01000;PAGES=32;OWNER=65600;PAGING=24576;KS=65536;FS=4096
RECORD=128+OWNER+PAGING+PAGES*PAGE+KS+FS
HEAP=0x40008000;CEILING=0x40048000;DATA=0x40004000;ANON=0x40200000;NX=1<<63
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def bound(row):
    assert set(row)=={'path','bytes','sha256'} and identity(row['path'])==row,row
    return Path(row['path']).read_bytes()
def u64(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value)
def elf(raw):
    assert raw[:4]==b'\x7fELF' and raw[5:7]==b'\x01\x01'
    width=raw[4];assert width in (1,2)
    if width==2:
        off=struct.unpack_from('<Q',raw,40)[0];stride,num,names=struct.unpack_from('<HHH',raw,58)
        assert stride==64;fmt='<IIQQQQIIQQ';entry=struct.unpack_from('<Q',raw,24)[0]
    else:
        off=struct.unpack_from('<I',raw,32)[0];stride,num,names=struct.unpack_from('<HHH',raw,46)
        assert stride==40;fmt='<IIIIIIIIII';entry=struct.unpack_from('<I',raw,24)[0]
    assert 0<num<4096 and names<num and off+num*stride<=len(raw)
    rows=[struct.unpack_from(fmt,raw,off+i*stride) for i in range(num)]
    table=rows[names];strings=raw[table[4]:table[4]+table[5]]
    sections={};ordered=[]
    for i,row in enumerate(rows):
        end=strings.index(0,row[0]);name=strings[row[0]:end].decode()
        assert name not in sections
        if row[1]!=8:assert row[4]+row[5]<=len(raw)
        data=b'' if row[1]==8 else raw[row[4]:row[4]+row[5]]
        item=dict(index=i,name=name,type=row[1],flags=row[2],address=row[3],offset=row[4],size=row[5],link=row[6],info=row[7],align=row[8],entry_size=row[9],data=data)
        sections[name]=item;ordered.append(item)
    symbols={};records=[]
    if width==2 and '.symtab' in sections:
        symtab=sections['.symtab'];strings=ordered[symtab['link']]['data'];assert symtab['entry_size']==24
        for at in range(0,symtab['size'],24):
            name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symtab['data'],at)
            text=strings[name:strings.index(0,name)].decode()
            row=dict(name=text,info=info,other=other,section=section,value=value,size=size)
            records.append(row)
            if text:symbols[text]=row
    return dict(width=width,type=struct.unpack_from('<H',raw,16)[0],machine=struct.unpack_from('<H',raw,18)[0],entry=entry,sections=sections,ordered=ordered,symbols=symbols,records=records)
def section_equal(a,b):
    return all(a[k]==b[k] for k in ('type','flags','address','size','data'))
def relocated(source,section,target,final,*,architecture=False):
    raw=bytearray(section['data']);rel=source['sections'].get('.rela'+section['name'])
    changes=[]
    if rel:
        assert rel['entry_size']==24
        for at in range(0,rel['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',rel['data'],at);kind=info&0xffffffff
            symbol=source['records'][info>>32]
            if symbol['section']==0:
                if architecture:assert symbol['name'] in ('native_disk_init_brk_attach','native_disk_init_brk_syscall')
                value=final['symbols'][symbol['name']]['value']
            elif symbol['section']==0xfff1:value=symbol['value']
            else:value=final['sections'][source['ordered'][symbol['section']]['name']]['address']+symbol['value']
            if kind in (2,4):
                value=value+addend-(target['address']+offset);assert -(1<<31)<=value<(1<<31);patch=struct.pack('<i',value)
            elif architecture and kind==1:patch=struct.pack('<Q',value+addend)
            elif architecture and kind==10:patch=struct.pack('<I',value+addend)
            elif architecture and kind==11:patch=struct.pack('<i',value+addend)
            else:raise AssertionError(('unsupported relocation',kind,section['name']))
            assert offset+len(patch)<=len(raw);raw[offset:offset+len(patch)]=patch
            changes.append(dict(offset=offset,kind=kind,symbol=symbol['name']))
    return bytes(raw),changes
def initial_paging(owner,claims):
    raw=bytearray(PAGING)
    pointers={0:0x201007,2048:0x201003,4096:0x202007,4104:0x204007,16384:0x205007,
        16392:0x280000+32768+u64(owner,280)*PAGE+7}
    for at,value in pointers.items():put(raw,at,value)
    for i in range(512):put(raw,8192+i*8,i*0x200000|0x83)
    put(raw,20480,claims[1]|5);put(raw,20496,claims[0]|NX|7)
    for i in range(4):put(raw,20512+i*8,claims[2+i]|NX|7)
    return raw
def normalize_paging(raw,expected):
    value=bytearray(raw)
    for base,mask in ((0,0x20),(4096,0x20),(16384,0x20),(8192,0x60),(20480,0x60)):
        for i in range(512):
            at=base+i*8
            if u64(expected,at):put(value,at,u64(value,at)&~mask)
    return bytes(value)
def records(raw):
    assert raw and len(raw)%RECORD==0
    for ordinal,start in enumerate(range(0,len(raw),RECORD)):
        h=struct.unpack_from('<16Q',raw,start)
        assert raw[start:start+8]==b'HKBKQ001' and h[1]==ordinal and h[11]==RECORD-128 and h[14:]==(0,0)
        at=start+128;row={}
        for name,size in (('owner',OWNER),('paging',PAGING),('pool',PAGES*PAGE),('kernel_stack',KS),('fault_stack',FS)):
            row[name]=raw[at:at+size];at+=size
        yield h,row
def extent(raw,marker):
    first=next((i for i,b in enumerate(raw) if b!=marker),len(raw));return len(raw)-first
def inspect_history(program,raw):
    directory=Path(program['output']);input_owner=(directory/'owner.bin').read_bytes();plan=(directory/'plan.bin').read_bytes()
    assert len(input_owner)==OWNER and plan[:8]==b'BRKPLN01' and len(plan)==64+32*u64(plan,8)
    assert plan[16:64]==bytes(48)
    rows=[struct.unpack_from('<4Q',plan,at) for at in range(64,len(plan),32)]
    assert program['plan']==[list(row) for row in rows]
    linked=elf((directory/'guest64.elf').read_bytes());code=linked['sections']['.user']['data'];symbols=linked['symbols']
    expected_rip={key:0x40000000+symbols[key]['value']-symbols['user_code_start']['value'] for key in ('user_after_syscall','user_probe_fault','user_after_done')}
    claims=struct.unpack_from('<6Q',input_owner,53312+128);anonymous=struct.unpack_from('<64Q',input_owner,8224)
    assert len(set(claims))==6 and not set(claims)&set(anonymous)
    pool_frames=set(range(POOL,POOL+PAGES*PAGE,PAGE));assert set(claims)<=pool_frames and set(anonymous)-{0}<=pool_frames
    free=pool_frames-set(claims)-set(anonymous);free.discard(0);capacity=len(free)
    assert capacity==(26 if program['variant']=='cold' else 24)
    pool=bytearray(b'\xa5'*(PAGES*PAGE))
    for frame in claims:pool[frame-POOL:frame-POOL+PAGE]=bytes(PAGE)
    pool[claims[1]-POOL:claims[1]-POOL+len(code)]=code
    pool[claims[2]-POOL:claims[2]-POOL+len(plan)]=plan
    paging=initial_paging(input_owner,claims);heap=[];current=HEAP;fault=(0,0,0);observed=list(records(raw));cursor=0
    counts=dict(syscalls=0,faults=0,transactions=0,zeroed=0,released=0,pool_snapshot_bytes=0)
    physical=[]
    def address(virtual):
        page=virtual//PAGE*PAGE;offset=virtual%PAGE
        fixed={0x40000000:claims[1],0x40002000:claims[0],**{DATA+i*PAGE:claims[2+i] for i in range(4)}}
        if page in fixed:frame=fixed[page]
        elif HEAP<=page<CEILING:
            index=(page-HEAP)//PAGE;assert index<len(heap);frame=heap[index]
        elif ANON<=page<ANON+64*PAGE:
            frame=anonymous[(page-ANON)//PAGE];assert frame
        else:raise AssertionError(('unmapped input address',virtual))
        return frame-POOL+offset
    def write(virtual,data):
        for i,value in enumerate(data):pool[address(virtual+i)]=value
    def observe(kind,step,nr,status,rip,rsp):
        nonlocal cursor
        h,actual=observed[cursor];cursor+=1
        assert h[2:7]==(kind,step,nr,status,0x200000) and h[7:10]==fault
        assert h[10]==0x310000-16 and h[12:14]==(rip,rsp)
        owner=actual['owner']
        assert u64(owner,784)==current and u64(owner,368)==len(heap)
        assert struct.unpack_from('<64Q',owner,8768)==tuple(heap+[0]*(64-len(heap)))
        assert owner[8192:8736]==input_owner[8192:8736]
        assert owner[272:312]==input_owner[272:312] and owner[320:360]==input_owner[320:360]
        assert owner[:8]==b'HKVMC002' and owner[256:264]==b'HKVMR002'
        assert normalize_paging(actual['paging'],paging)==bytes(paging)
        assert actual['pool']==bytes(pool),('complete32page mismatch',program['variant'],step,kind)
        assert extent(actual['kernel_stack'],0xcc)<=program['stack']['maximum_with_entry_return_bytes']
        assert extent(actual['fault_stack'],0xa7)<=160
        assert actual['kernel_stack'][:PAGE]==b'\xcc'*PAGE and actual['fault_stack'][:PAGE-160]==b'\xa7'*(PAGE-160)
        counts['pool_snapshot_bytes']+=len(actual['pool'])
    observe(1,MASK,0,0,0,0)
    for step,(kind,a,b,c) in enumerate(rows):
        if kind==0:
            assert b==c==0
            requested_pages=(a-HEAP+PAGE-1)//PAGE if HEAP<=a<=CEILING else None
            success=requested_pages is not None and requested_pages<=capacity
            target=requested_pages if success else len(heap)
            old=heap[:];zero=[];released=[]
            if target>len(heap):
                for unused in range(target-len(heap)):
                    frame=min(free);free.remove(frame);heap.append(frame);zero.append(frame)
                    pool[frame-POOL:frame-POOL+PAGE]=bytes(PAGE)
            elif target<len(heap):
                released=heap[target:];free.update(released);heap=heap[:target]
            if success:current=a
            if old!=heap:
                counts['transactions']+=1;counts['zeroed']+=len(zero);counts['released']+=len(released)
                physical.append(dict(step=step,requested=a,zero_frames=zero,released_frames=released))
            for index in range(64):put(paging,20480+(8+index)*8,(heap[index]|NX|7) if index<len(heap) else 0)
            observe(2,step,12,current,expected_rip['user_after_syscall'],0x40003000)
            counts['syscalls']+=1;write(DATA+24,struct.pack('<Q',current))
        elif kind==1:
            assert 0<=b<=255 and 1<=c<=PAGE;write(a,bytes([b])*c)
        elif kind==2:
            assert 1<=b<=PAGE and c==0;value=bytes(pool[address(a+i)] for i in range(b));write(DATA+PAGE,value)
        elif kind==3:
            assert b==c==0 and HEAP<=a<CEILING and (a-HEAP)//PAGE>=len(heap)
            fault=(a,4,expected_rip['user_probe_fault'])
            observe(3,step,14,4,expected_rip['user_probe_fault'],0x40003000);counts['faults']+=1
        else:raise AssertionError(('unknown input kind',kind))
    observe(4,len(rows),0x7fff0001,0,expected_rip['user_after_done'],0x40003000)
    assert cursor==len(observed)
    assert (counts['syscalls'],counts['faults'],counts['transactions'],counts['zeroed'],counts['released'])==((22 if program['variant']=='cold' else 25),2,7,5,4)
    return dict(counts=counts,records=cursor,physical=physical,original_free_pages=capacity,
        allocator_lowest_free_frames_recomputed=True,all_32_physical_pages_compared_per_record=True,
        all_six_paging_pages_recomputed=True,recorded_expected_returns_not_used=True)
def main():
    start=time.monotonic();result=dict(schema='heptakernel.brk-independent-saved-physical-readback.v1',status='FAIL',
        new_guest_executions=0,new_native_executions=0,new_Linux_executions=0,repository_code_executed=False,
        repository_verifier_reexecuted=False,static_stack_analyzer_reexecuted=False,default_syscall_12_route=False,
        full_default_runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        assert not sys.flags.optimize and __debug__
        expected={'guest03':(G/'report.json','0dc7a00c947d3d6b436d8f556dd52c402503f9b34febfbed87a6deb6efc81d5d'),
            'native05':(N/'report.json','444be59750fedb9bfbafe5df471f686c21935a0f35e59530167de7173ace3d38'),
            'native03':(OLD/'report.json','67c3b43a3ab30328a2062a93f31055181e02c0299c7bb8eced550fa225c8226c')}
        originals={}
        for name,(path,digest) in expected.items():
            item=identity(path);assert item['sha256']==digest;originals[name]=item
        guest=json.loads((G/'report.json').read_bytes());native=json.loads((N/'report.json').read_bytes());old=json.loads((OLD/'report.json').read_bytes())
        assert guest['status']=='PASS' and guest['native_report']==originals['native05']
        assert guest['scope']['default_syscall_12_route'] is False and guest['scope']['linux_brk_reference_executions']==0
        before={str(p.relative_to(G)):identity(p) for p in sorted(G.rglob('*')) if p.is_file() and p!=G/'report.json'}
        assert guest['artifacts']==before
        for key,row in guest['source_inputs'].items():
            raw=bound(row);assert key==row['path'];assert bound(guest['source_snapshots'][key])==raw
        order=native['native_text_binding']['object_order'];assert len(order)==len(set(order))==8 and order[-1]=='coordinator'
        objects={};old_equal=[]
        for name in order:
            row=native['selected_objects'][name];raw=Path(row['path']).read_bytes();assert sha(raw)==row['sha256']
            objects[name]=elf(raw)
            assert objects[name]['width']==2 and objects[name]['type']==1 and objects[name]['machine']==62
            if name!='coordinator':
                original=old['selected_objects'][name];assert Path(original['path']).read_bytes()==raw
                assert original['sha256']==row['sha256'];old_equal.append(name)
        assert len(old_equal)==7
        programs={};object_bindings={}
        for variant,row in guest['programs'].items():
            program=json.loads(bound(row));directory=Path(program['output']);assert directory==G/'programs'/variant
            final=elf((directory/'guest64.elf').read_bytes());projected=elf((directory/'guest32.elf').read_bytes())
            assert final['type']==projected['type']==2 and final['machine']==62 and projected['machine']==3
            assert final['entry']==projected['entry']
            allocated={n:s for n,s in final['sections'].items() if s['flags']&2 and s['size']}
            assert set(allocated)=={n for n,s in projected['sections'].items() if s['flags']&2 and s['size']}
            for name,section in allocated.items():assert section_equal(section,projected['sections'][name])
            binding=program['native_binding'];assert binding['object_order']==order and len(binding['all_object_text'])==8
            text=final['sections']['.text'];cursor=text['address'];selected=[]
            for name,item in zip(order,binding['all_object_text'],strict=True):
                source=objects[name];section=source['sections']['.text']
                assert item['base']==cursor and item['object_sha256']==native['selected_objects'][name]['sha256']
                target=dict(address=cursor);raw,changes=relocated(source,section,target,final)
                assert text['data'][cursor-text['address']:cursor-text['address']+len(raw)]==raw
                assert item['text_bytes']==len(raw) and item['original_text_sha256']==sha(section['data']) and item['linked_text_sha256']==sha(raw)
                assert len(changes)==(9 if name=='coordinator' else 0)
                selected.append(dict(name=name,bytes=len(raw),raw_object=native['selected_objects'][name],relocations=changes))
                cursor+=len(raw)
            assert cursor==text['address']+text['size']
            architecture=elf((directory/'guest.o').read_bytes());arch={n:s for n,s in architecture['sections'].items() if s['flags']&2 and s['size']}
            assert set(allocated)==set(arch)|{'.text'}
            for name,section in arch.items():
                target=final['sections'][name]
                assert all(section[k]==target[k] for k in ('type','flags','size'))
                if section['type']!=8:
                    raw,changes=relocated(architecture,section,target,final,architecture=True);assert raw==target['data']
            for key,filename in (('.owner','owner.bin'),('.userplan','plan.bin')):
                assert final['sections'][key]['data']==(directory/filename).read_bytes()
            assert program['sealed_object_sha256']==[native['selected_objects'][n]['sha256'] for n in order]
            stack=program['stack'];assert stack['required_stack_bytes']==61744 and stack['fixed_stack_bytes']==65536
            assert stack['policy']==native['stack']['policy']
            assert bound(stack['policy'])==bound(old['stack']['policy'])
            assert stack['maximum_with_entry_return_bytes']==19216 and stack['fault_hardware_and_transport_bytes']==160
            assert stack['full_default_runtime_stack_proved'] is False
            programs[variant]=program;object_bindings[variant]=selected
        assert [(g['variant'],g['board']) for g in guest['guests']]==[('cold','pc'),('cold','q35'),('retained-anon','pc'),('retained-anon','q35')]
        histories=[];totals=dict(syscalls=0,faults=0,transactions=0,zeroed=0,released=0,pool_snapshot_bytes=0)
        for row in guest['guests']:
            directory=G/'guests'/(row['variant']+'-'+row['board']);command=row['command']
            assert command==json.loads((directory/'command.json').read_bytes()) and command['returncode']==33
            argv=command['argv'];assert argv[1:3]==['-machine',row['board']+',accel=tcg']
            assert argv[argv.index('-kernel')+1]==str(G/'programs'/row['variant']/'guest32.elf')
            assert '-nodefaults' in argv and argv[argv.index('-monitor')+1]=='none'
            assert command['started_ns']<=command['ended_ns']
            assert bound(command['stdout'])==bound(command['stderr'])==b''
            raw=bound(row['trace']);assert gzip.decompress(bound(row['trace_gzip']))==raw
            checked=inspect_history(programs[row['variant']],raw)
            original_observation=json.loads(bound(row['observation']))
            for actual,saved in (('syscalls','real_ring3_syscalls'),('faults','real_page_faults'),('transactions','physical_transactions'),('zeroed','zeroed_pages'),('released','released_pages')):
                assert checked['counts'][actual]==original_observation[saved]
            for key,value in checked['counts'].items():totals[key]+=value
            histories.append(dict(variant=row['variant'],board=row['board'],trace=row['trace'],**checked))
        assert totals==dict(syscalls=94,faults=8,transactions=28,zeroed=20,released=16,pool_snapshot_bytes=110*32*PAGE)
        assert before=={str(p.relative_to(G)):identity(p) for p in sorted(G.rglob('*')) if p.is_file() and p!=G/'report.json'}
        assert all(identity(row['path'])==row for row in originals.values())
        result.update(status='PASS',original_reports=originals,guest_artifact_files=len(before),original_seven_objects_byte_equal=old_equal,
            linked_object_bindings=object_bindings,histories=histories,totals=totals,
            input_only_expected_history_recomputed=True,all_original_artifacts_unchanged=True,
            observer_expected_returns_or_buffers_injected=False,original_physical_component_qualification_preserved=True)
    except BaseException as error:
        result['error']=repr(error);traceback.print_exc();raise
    finally:
        result['duration_seconds']=time.monotonic()-start
        (TASK/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        print(json.dumps({k:result[k] for k in ('status','error','duration_seconds','guest_artifact_files','totals') if k in result},sort_keys=True),flush=True)
if __name__=='__main__':main()
