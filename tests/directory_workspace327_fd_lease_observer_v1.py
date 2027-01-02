#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent relations over QEMU physical captures and the complete call log.

Models are used only to check bytes captured from an executed guest. They do
not provide the boot, pool, claim, page tables, CR3, or lease state to that guest.
"""
from __future__ import annotations
import struct
from pathlib import Path
import test_disk_boot_memory as boot_ref
import default_task_pool_pair_oracle as pool
import default_task_domain_owner_oracle as owner
import default_task_domain_paging_oracle as paging
import directory_workspace327_memory_reference as memory
import directory_workspace327_mapping_reference as mapping
import directory_workspace327_claim_retirement_reference as retirement
import directory_workspace327_lease_reference as lease
from directory_workspace327_owner_v2_adoption_build import sha,elf
MASK=(1<<64)-1
LEASE_SEQUENCE=((30,0,1,-5,0),(31,1,0,-22,0),(32,0,0,0,0),(33,0,0,-16,0),
 (34,0,4,-22,0),(35,0,1,0,0),(36,1,2,0,0),(37,0,1,-11,0),
 (38,1,2,-11,1),(39,1,3,-11,1),(40,0,1,-11,1),(41,1,3,0,0),(42,1,2,-11,0),
 (43,4,1,0,1),(44,7,2,0,1),(45,7,3,-11,0),(46,7,3,0,1),(47,8,1,0,0),
 (48,9,2,-5,0),(49,9,2,-5,0),(50,9,2,-11,2),(51,9,2,-16,0),(52,9,2,-22,0),
 (53,MASK-3,1,-75,0),(54,9,1,-22,0),(55,9,3,0,0),(56,12,1,0,1),(57,15,2,0,1),(58,15,3,0,1))
INITIAL_IDS=(1,2,3,4,5,6,10,12,11,13,14,15,16,17,20,21,22,23,24,25,26)
SIZES={'boot':16384,'pool_work':53504,'pair':49408,'claim':24640,'contexts':245760,
 'images':57344,'copies':16384,'guards':8192,'configs':128,'ramwork':24576,
 'mapping_input':221696,'mapping_record':271104,'phase_input':320320,
 'retirement_record':369728,'before_tables':49152,'candidate_tables':49152,
 'lease_config':128,'lease_state':256,'observations':128+32*32+64*608,'active_event':8}

def walk(raw,root,virtual):
    address=root;entries=[]
    for level,shift in enumerate((39,30,21,12)):
        word=struct.unpack_from('<Q',raw,address+((virtual>>shift)&511)*8)[0]
        entries.append(word)
        if not word&1:return None
        if level==2 and word&128:return ((word&0x000fffffffe00000)+(virtual&0x1fffff),entries)
        address=word&0x000ffffffffff000
    return address+(virtual&4095),entries

def observe(path,symbols,*,executable=None,frames=None,registers=None,initial_state,final_payload):
    raw=Path(path).read_bytes();assert len(raw)==0x768000
    spans=[]
    def get(name,n=None):
        at=symbols[name];size=SIZES[name] if n is None else n
        assert 0x400000<=at<at+size<=symbols['resident_end']<=0x5de000
        return raw[at:at+size]
    for name,size in SIZES.items():spans.append((symbols[name],symbols[name]+size,name));get(name)
    spans.append((symbols['stack_bottom'],symbols['stack_top'],'stack'))
    spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),spans
    assert symbols['stack_top']-symbols['stack_bottom']==65536
    if executable is not None:
        parsed=elf(Path(executable).read_bytes())
        for name in ('.text','.rodata'):
            sec=parsed['sections'][name];actual=bytearray(raw[sec['address']:sec['address']+sec['size']])
            if name=='.rodata':
                # Loading segment selectors may set only the descriptor A bit.
                for index in (1,2,3):
                    at=symbols['gdt']+index*8+5-sec['address']
                    expected=sec['data'][at]
                    assert actual[at]&~1==expected&~1 and actual[at]|expected==actual[at]
                    actual[at]=expected
            assert actual==sec['data'],name
    boot=get('boot');initial=boot[:32]+bytes(16384-32)
    code,receipt,canonical=boot_ref.reference(raw[:1048576],raw[symbols['resident_end']:0x5df000],initial)
    assert code==0 and boot[32:160]==receipt
    assert boot[3800:3800+len(canonical)]==canonical and boot[6896:6896+len(canonical)]==canonical
    decoded=pool.admitted_boot(boot);assert decoded is not None
    pcode,candidate,provider_trace=pool.build_candidate(boot)
    assert pcode==0 and get('pair')==candidate[:49408] and get('pool_work')==candidate
    domains=[]
    for task in (0,1):
        domain=get('contexts')[task*122880+40960:task*122880+57344]
        actual_owner=get('contexts')[task*122880+4096:task*122880+8736]
        assert domain==get('pair')[16640+task*16384:33024+task*16384]
        code,after,_=owner.predict('domain_init',(domain,bytes(4640)))
        assert code==0 and after[1]==actual_owner
        domains.append(domain)
        config=get('configs')[task*64:(task+1)*64]
        context=get('contexts')[task*122880:task*122880+65600]
        at=mapping.IMAGE_OFFSETS[task]
        initial_image=get('mapping_input')[at:at+24704]
        assert initial_image==paging.canonical_image(config,context)
    code,after,_=memory.predict('admit',(boot,bytes(24576)))
    assert code==0 and get('claim')[64:]==after[1]
    assert struct.unpack_from('<8Q',get('claim'))==lease.CLAIM
    code,after,_=mapping.predict('prepare',(get('mapping_input'),bytes(271104),bytes(24576)))
    assert code==0 and after[1]==get('mapping_record')
    code,after,_=retirement.predict('validate',(get('phase_input'),get('retirement_record'),bytes(24576)))
    assert code==0 and after[2]==get('ramwork')
    assert get('retirement_record')==retirement.canonical_record(get('phase_input'))
    table_bytes=tuple(get('images')[task*28672:task*28672+24576] for task in (0,1))
    refs=tuple(get('candidate_tables')[task*24576:(task+1)*24576] for task in (0,1))
    for task in (0,1):
        candidate_at=retirement.CANDIDATE_OFFSETS[task]
        assert refs[task]==get('retirement_record')[candidate_at:candidate_at+24576]
        assert lease._table(table_bytes[task],refs[task],symbols['images']+task*28672)
        root=symbols['images']+task*28672
        for page in range(327):
            virtual=0x620000+page*4096;physical,entries=walk(raw,root,virtual)
            assert physical==virtual and entries[-1]&~96==virtual|0x8000000000000003
            assert all(e&2 for e in entries) and not all(e&4 for e in entries)
        for virtual in (0x61f000,0x767000,*range(0x610000,0x615000,4096)):assert walk(raw,root,virtual) is None
        for role,virtual in enumerate((0x40000000,0x40002000,0x40004000,0x40005000,0x40006000,0x40007000)):
            physical,entries=walk(raw,root,virtual)
            expected=struct.unpack_from('<Q',domains[task],128+role*8)[0]
            assert physical==expected and all(e&4 for e in entries)
            assert entries[-1]&~96==expected|(5 if role==0 else 0x8000000000000007)
            if frames is not None:
                frame=Path(frames[f'{task}-{role}']).read_bytes()
                assert frame==struct.pack('<512Q',*(0x5245414c00000000+(task<<20)+(role<<12)+q for q in range(512)))
    obs=get('observations');header=struct.unpack_from('<16Q',obs)
    assert header[:8]==(0x3156473732334b48,1,50,16,1,0,1339392,30),header
    assert header[8:]==tuple(symbols[n] for n in ('images','images1','candidate_tables','candidate_tables1','claim','lease_config','lease_state','resident_end'))
    faults=[]
    expected_faults=[(t,a,0,symbols['probe_read_site']) for t in (0,1) for a in range(0x610000,0x615000,4096)]
    expected_faults += [(t,a,e,rip) for t in (0,1) for a,e,rip in ((0x61f000,0,symbols['probe_read_site']),(0x767000,0,symbols['probe_read_site']),(0x620000,17,0x620000))]
    for i,(task,address,error,rip) in enumerate(expected_faults):
        actual=struct.unpack_from('<4Q',obs,128+i*32)
        assert actual==(address,error,rip,symbols['images']+task*28672),actual
        faults.append(dict(address=address,error=error,rip=rip,actual_cr3=actual[3]))
    events=[];prior=bytes(256);sequence={row[0]:row for row in LEASE_SEQUENCE}
    expected_ids=INITIAL_IDS+tuple(r[0] for r in LEASE_SEQUENCE)
    for i,identifier in enumerate(expected_ids):
        start=128+32*32+i*608;v=struct.unpack_from('<12Q',obs,start)
        before=obs[start+96:start+352];after=obs[start+352:start+608]
        assert v[0]==identifier and v[3]==v[4] and v[7]==1
        assert before==prior;prior=after
        assert struct.unpack_from('<Q',before,64)[0]==v[5] and struct.unpack_from('<Q',after,64)[0]==v[6]
        if identifier<30:
            wanted=MASK-15 if identifier==6 else 0
            assert v[1]==v[2]==wanted and before==after
        else:
            _,expected,operation,wanted,task=sequence[identifier]
            root=symbols['bootstrap_root'] if task==2 else symbols['images']+task*28672
            assert v[3]==root and v[1]==v[2]==wanted&MASK
            references=list(refs);claim=get('claim')
            if identifier==48:references[1]=lease.changed(references[1],3071,1)
            if identifier==49:claim=lease.changed(claim,0,4)
            code,predicted,detail=lease.predict(get('lease_config'),before,table_bytes,references,claim,
              config_address=symbols['lease_config'],state_address=symbols['lease_state'],
              expected=expected,operation=operation,cr3=v[3],cr3_after=v[4],cr0=v[8],cr4=v[9],efer=v[10],rflags=v[11])
            assert code==v[1] and predicted==after,(identifier,detail)
        if v[1]:assert before==after
        events.append(dict(id=identifier,result=v[1],cr3=v[3],before_token=v[5],after_token=v[6],
          cr0=v[8],cr4=v[9],efer=v[10],rflags=v[11],state_before_sha256=sha(before),state_after_sha256=sha(after)))
    assert prior==initial_state and struct.unpack_from('<Q',prior,64)[0]==16
    assert len(final_payload)==1339392 and raw[0x620000:0x767000]==final_payload
    if registers is not None:assert 'CR3='+format(symbols['images1'],'016x') in registers
    return dict(status='PASS',public_hia_calls=50,lease_calls=29,hardware_page_faults=16,
       complete_workspace_bytes_observed=1339392,logical_bytes=1336192,tail_bytes=3200,final_token=16,
       cold_boot_mmap_rows=len(decoded['rows']),independent_pool_provider_relations=len(provider_trace),
       physical_task_frames_observed=12 if frames is not None else 0,complete_table_words_compared=6144,
       actual_cr3_roots=[symbols['images'],symbols['images1']],events=events,faults=faults,
       raw_physical_capture=True,default_runtime_adopted=False,full_linux_acceptance='HOLD')
