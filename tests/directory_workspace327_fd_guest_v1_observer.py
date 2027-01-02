#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte relations for real 327-page leases and ordinary FD calls."""
from __future__ import annotations
import struct
from pathlib import Path
import directory_workspace327_lease_guest_v1_observer as original
import directory_workspace327_fd_lease_observer_v1 as lease_phase
import ext2_dir_fd_owner_reference as directory
from directory_workspace327_owner_v2_adoption_build import sha
MASK=(1<<64)-1
LENGTH=1339392
OWNER=1336192
RECORD=192+256+256+LENGTH+4096
MAGIC=0x3130444637323344

def inputs():
    """Author a bounded raw-format volume; no tested native code runs here."""
    payload=directory.coordinator.tombstone_payload()
    image=bytearray(128*1024)
    for offset,value in {0:32,4:128,12:116,16:21,20:1,24:0,28:0,
            32:8192,36:8192,40:32,72:0,76:1,84:11,92:0,96:2,100:0}.items():
        struct.pack_into('<I',image,1024+offset,value)
    for offset,value in {56:0xef53,58:1,88:128}.items():
        struct.pack_into('<H',image,1024+offset,value)
    struct.pack_into('<IIIHHH',image,2048,3,4,5,116,21,1)
    root=5*1024+128;regular=5*1024+10*128
    for at,mode,size,links,blocks,pointers in (
        (root,0o40755,2048,2,4,[26,99]+[0]*13),
        (regular,0o100644,4,1,2,[100]+[0]*14)):
        struct.pack_into('<H',image,at,mode);struct.pack_into('<I',image,at+4,size)
        struct.pack_into('<H',image,at+26,links);struct.pack_into('<I',image,at+28,blocks)
        struct.pack_into('<15I',image,at+40,*pointers)
    for physical in (*range(1,9),26,99,100):
        bit=physical-1;image[3*1024+bit//8]|=1<<(bit%8)
    for inode in range(11):image[4*1024+inode//8]|=1<<(inode%8)
    image[26*1024:27*1024]=payload[:1024]
    image[99*1024:100*1024]=payload[1024:]
    image[100*1024:100*1024+4]=b'data'
    assert len(image)==131072 and len(payload)==2048
    canonical=directory.canonical()
    return bytes(image),payload,canonical

def initial_payload():
    return bytes((i*37+11)&255 for i in range(LENGTH))

def seeded(canonical,prior):
    value=bytearray(prior);value[:OWNER]=b'\x5a'*OWNER
    value[128:704]=bytes(576);value[9696:18688]=bytes(8992)
    value[18784:19200]=bytes(416);value[704:9696]=canonical
    return bytes(value)

# Each row fixes the exact event kind, entry/request, lease request and CR3.
def plan():
    rows=[(0,0,0,0,0,0,16,0,0,1),(1,0,0,0,0,0,16,1,0,1),
          (0,1,0,0,0,0,19,0,0,1)]
    def call(entry,nr,fd,arg,count,token,result,root):
        rows.append((1,0,0,0,0,0,token,2,0,root))
        rows.append((2,entry,nr,fd,arg,count,token,0,result,root))
    call(0,0,0,0,0,19,0,1)
    call(1,0,2,524288,0,19,0,1)
    call(2,217,0,0,4096,19,80,1)
    call(2,217,0,0,4096,19,0,1)
    rows.extend([(1,0,0,0,0,0,19,2,-11,0),(1,0,0,0,0,0,19,3,0,1),
                 (1,0,0,0,0,0,20,1,0,0)])
    call(2,217,0,0,4096,21,0,0)
    call(2,8,0,0,0,21,0,0)
    call(2,217,0,0,4096,21,80,0)
    rows.append((1,0,0,0,0,0,21,3,0,0))
    assert len(rows)==21
    return rows

def phase_source_binding():
    before=Path(original.__file__).read_text()
    after=Path(lease_phase.__file__).read_text()
    replacements={
      'def observe(path,symbols,*,executable=None,frames=None,registers=None):':
        'def observe(path,symbols,*,executable=None,frames=None,registers=None,initial_state,final_payload):',
      "assert prior==get('lease_state') and struct.unpack_from('<Q',prior,64)[0]==16":
        "assert prior==initial_state and struct.unpack_from('<Q',prior,64)[0]==16",
      'assert raw[0x620000:0x767000]==bytes((i*37+11)&255 for i in range(1339392))':
        'assert len(final_payload)==1339392 and raw[0x620000:0x767000]==final_payload'}
    expected=before
    for old,new in replacements.items():
        assert expected.count(old)==1 and new not in expected
        expected=expected.replace(old,new,1)
    assert after==expected,'Original lease observer changed outside three phase-boundary substitutions'
    return dict(original_sha256=sha(before.encode()),adapted_sha256=sha(after.encode()),
       exact_substitutions=3,all_original_phase_relations_preserved=True)

def observe(trace,physical,symbols,*,executable,frames,registers):
    phase_binding=phase_source_binding()
    raw=Path(physical).read_bytes();assert len(raw)==0x768000
    data=Path(trace).read_bytes() if isinstance(trace,(str,Path)) else trace
    assert len(data)==len(plan())*RECORD
    image,payload,canonical=inputs()
    owner=initial_payload();tail=owner[OWNER:];output=bytes(4096)
    tables=tuple(raw[symbols['images']+t*28672:symbols['images']+t*28672+24576] for t in (0,1))
    refs=tuple(raw[symbols['candidate_tables']+t*24576:symbols['candidate_tables']+(t+1)*24576] for t in (0,1))
    config=raw[symbols['lease_config']:symbols['lease_config']+128]
    claim=raw[symbols['claim']:symbols['claim']+24640]
    prior=data[192:448];initial_state=prior
    assert len(prior)==256 and struct.unpack_from('<Q',prior,64)[0]==16
    rows=[];directory_count=0;lease_count=0;approved=None
    for index,expected in enumerate(plan()):
        at=index*RECORD;h=struct.unpack_from('<24Q',data,at)
        before=data[at+192:at+448];after=data[at+448:at+704]
        captured=data[at+704:at+704+LENGTH]
        emitted=data[at+704+LENGTH:at+RECORD]
        kind,entry,nr,fd,argument,count,token,operation,result,root=expected
        assert h[:3]==(MAGIC,1,index) and h[3:12]==tuple(x&MASK for x in expected[:9])
        assert h[12]==symbols['images']+root*28672
        assert h[17:20]==(LENGTH,4096,256) and h[22:]==(0,0)
        assert before==prior and h[20]==struct.unpack_from('<Q',before,64)[0]
        assert h[21]==struct.unpack_from('<Q',after,64)[0]
        if kind==0:
            assert after==before
            if entry==1:owner=seeded(canonical,owner);output=b'\xa5'*4096
        elif kind==1:
            code,predicted,detail=original.lease.predict(config,before,tables,refs,claim,
              config_address=symbols['lease_config'],state_address=symbols['lease_state'],
              expected=token,operation=operation,cr3=h[12],cr3_after=h[12],
              cr0=h[13],cr4=h[14],efer=h[15],rflags=h[16])
            assert code==result&MASK and after==predicted,(index,detail)
            if result:assert after==before
            lease_count+=1
            approved=(token,h[12]) if operation==2 and result==0 else None
        else:
            assert kind==2 and approved==(token,h[12]) and after==before
            assert struct.unpack_from('<Q',before,64)[0]==token
            requested=directory.request(owner[:OWNER],nr,fd,argument,count)
            code,next_owner,next_output=directory.oracle(directory.EXPORTS[entry],image,requested,output,
                 linear_return=len(payload),linear_payload=payload)
            assert code==result&MASK
            owner=next_owner+owner[OWNER:];output=next_output
            approved=None;directory_count+=1
        assert captured==owner,('complete 327-page owner',index)
        assert emitted==output,('complete output',index)
        assert owner[OWNER:]==tail
        rows.append(dict(index=index,kind=kind,result=result&MASK,actual_cr3=h[12],
          token_before=h[20],token_after=h[21],owner_sha256=sha(owner),
          output_sha256=sha(output),state_sha256=sha(after)))
        prior=after
    assert (directory_count,lease_count)==(7,12)
    assert struct.unpack_from('<Q',prior,64)[0]==24
    assert raw[symbols['lease_state']:symbols['lease_state']+256]==prior
    assert raw[symbols['directory_lease_before']:symbols['directory_lease_before']+256]==before
    assert raw[symbols['directory_output']:symbols['directory_output']+4096]==output
    assert raw[symbols['directory_header']:symbols['directory_header']+192]==data[-RECORD:-RECORD+192]
    for name,wanted in [('directory_events',21),('directory_calls',7),('directory_lease_calls',12)]:
        assert struct.unpack_from('<Q',raw,symbols[name])[0]==wanted
    extra=[(symbols[n],symbols[n]+z,n) for n,z in {
        'directory_output':4096,'directory_lease_before':256,'directory_events':8,
        'directory_calls':8,'directory_lease_calls':8,'directory_header':192}.items()]
    spans=[(symbols[n],symbols[n]+z,n) for n,z in original.SIZES.items()]+extra
    spans.append((symbols['stack_bottom'],symbols['stack_top'],'original-stack'))
    spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    assert all(0x400000<=a<b<=symbols['resident_end']<=0x5de000 for a,b,_ in extra)
    assert symbols['directory_stack_bottom']==0x300000 and symbols['directory_stack_top']==0x340000
    for root in (symbols['images'],symbols['images1']):
        for page in range(64):
            at=0x300000+page*4096;physical_address,entries=original.walk(raw,root,at)
            assert physical_address==at and all(e&2 for e in entries) and not all(e&4 for e in entries)
    phase=lease_phase.observe(physical,symbols,executable=executable,frames=frames,registers=registers,
        initial_state=initial_state,final_payload=owner)
    return dict(status='PASS',original_lease_phase=phase,phase_observer_binding=phase_binding,
       original_phase_hia_calls=50,original_phase_lease_calls=29,new_directory_calls=7,new_lease_calls=12,
       actual_public_hia_calls=69,complete_trace_events=21,complete_owner_bytes_per_event=LENGTH,
       logical_owner_bytes=OWNER,preserved_tail_bytes=3200,final_token=24,
       actual_cr3_roots=[symbols['images'],symbols['images1']],rows=rows,
       immutable_image_bytes=len(image),immutable_image_sha256=sha(image),
       snapshot_source='independently-authored-linked-readonly-raw-format-input',
       native_device_reads=0,cpl3_entries=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
