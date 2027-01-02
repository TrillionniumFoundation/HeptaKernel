#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Input-only whole-call matrix composition over the unchanged v1 HIA graph."""
from __future__ import annotations
import json,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
import directory_workspace327_fd_cpl3_guest_v1_support as original
import directory_workspace327_fd_cpl3_guest_v2_cases as cases
ROOT=original.ROOT
PREFIX='directory_workspace327_fd_cpl3_guest_v2'
OWN=('tests/'+PREFIX+'.c','tests/'+PREFIX+'.ld','tests/'+PREFIX+'_cases.py',
 'tests/'+PREFIX+'_support.py','tests/'+PREFIX+'_observer.py','tests/'+PREFIX+'_transport.py',
 'tests/test_'+PREFIX+'.py','tests/test_directory_workspace327_fd_cpl3_matrix_v2.py')
sha,identity,elf=original.sha,original.identity,original.elf

def paths():
    found=set(original.paths())|set(cases.complete.source_paths())|set(cases.linear.source_paths())
    found|={Path(cases.original.__file__).resolve(),Path(cases.fd_guest.__file__).resolve()}
    found|={ROOT/p for p in OWN}
    return sorted(original.domain_plan.local_imports(found))

def replace_once(source,old,new):
    assert source.count(old)==1,old
    changed=source.replace(old,new,1)
    assert changed.replace(new,old,1)==source
    return changed

def c_source():
    path=ROOT/'tests/directory_workspace327_fd_cpl3_guest_v1.c'
    source=path.read_text()
    assert sha(source.encode())=='b966cdb9fcc5c0e2cf756997baca08024d8d452fb36c6cdefb97a918635a73c1'
    source=replace_once(source,'directory_workspace327_fd_cpl3_guest_v1_lease.inc',
                                  'directory_workspace327_fd_cpl3_guest_v2_lease.inc')
    source=replace_once(source,'u64 directory_capture_descriptor[2] ALIGNED(16);',
      'extern const u64 directory_case[],directory_setup[];\n'
      'extern const u8 directory_case_end[],directory_setup_end[];\n'
      'u64 directory_setup_index;\nu64 directory_capture_descriptor[2] ALIGNED(16);')
    source=replace_once(source,'h[0]=0x3130334c50433344ULL;h[1]=1;',
                                  'h[0]=0x3230334c50433344ULL;h[1]=2;')
    source=replace_once(source,'h[30]=192;h[31]=64;',
      'h[30]=192;h[31]=64;h[38]=directory_case[2];h[39]=directory_case[3];')
    source=replace_once(source,'directory_fd_calls++;directory_trace(4,entry,r,token,0);return r;',
      'directory_fd_calls++;directory_trace(4,entry,r,token,directory_setup_index);return r;')
    source=replace_once(source,' require(read_cr3()==(u64)images[1] && lease_state[8]==16,18003);',
      ' require(read_cr3()==(u64)images[1] && lease_state[8]==16,18003);\n'
      ' require(directory_case[0]==0x323054414d433344ULL && directory_case[1]==2,18500);\n'
      ' require(directory_case[2]<10 && directory_case[3]>=2 && directory_case[3]<=6,18501);\n'
      ' require(directory_case[4]==1 && directory_case[5]>=2 && directory_case[5]<=3,18502);\n'
      ' require(directory_case[6]==(u64)(directory_image_end-directory_image) && !directory_case[7],18503);\n'
      ' require((u64)directory_image==0x4000000 && directory_case[6]<=0x800000,18504);\n'
      ' require((u64)directory_case_end-(u64)directory_case==64,18505);\n'
      ' require((u64)directory_setup_end-(u64)directory_setup==40*directory_case[5],18506);')
    source=replace_once(source,
      ' require(directory_fd_call(0,0,0,0,0)==0,18321);\n'
      ' require(directory_fd_call(1,0,2,524288,0)==0,18322);',
      ' for(directory_setup_index=0;directory_setup_index<directory_case[5];directory_setup_index++) {\n'
      '  const u64 *q=directory_setup+directory_setup_index*5;\n'
      '  require(q[0]<3,18321);(void)directory_fd_call(q[0],q[1],q[2],q[3],q[4]);\n'
      ' }')
    marker='NOINLINE u64 directory327_fd_cpl3_callback(u64 *frame) {'
    assert source.count(marker)==1
    source=source[:source.index(marker)]+CALLBACK
    assert source.count('native_ext2_dir_whole_call_dispatch_v1(')==1
    assert source.count('directory_control<8')==1
    return source

CALLBACK="""NOINLINE u64 directory327_fd_cpl3_callback(u64 *frame) {
 require((u64)frame==(u64)directory_stack_top-160,18400);
 directory_capture_pointer=(u64)frame;directory_capture_entries++;
 bytes_copy(directory_raw_before,frame,160);bytes_copy(directory_raw_after,frame,160);
 require(frame[16]==0x43 && frame[19]==0x3b && frame[18]==0x40002ff0,18401);
 if(frame[14]==0x800000000000ff00ULL) {
  require(frame[9]==(directory_task?1:directory_case[3]-1),18402);
  directory_before();directory_trace(6,directory_task,0,lease_state[8],0);
  if(directory_task) {
   switch_root(images[0]);require(directory_lease_call(19,2)==(u64)-11,18403);
   switch_root(images[1]);require(directory_lease_call(19,3)==0,18404);
   switch_root(images[0]);require(directory_lease_call(20,1)==0,18405);
   directory_task=0;
   for(u64 i=0;i<20;i++) frame[i]=0;
   frame[15]=0x40000000;frame[16]=0x43;frame[17]=0x202;frame[18]=0x40002ff0;frame[19]=0x3b;
   bytes_copy(directory_raw_after,frame,160);directory_before();directory_trace(0,2,0,21,0);
   return (u64)frame;
  }
  require(directory_lease_call(21,3)==0 && lease_state[8]==24,18406);
  switch_root(images[1]);directory_before();directory_trace(7,0,0,24,0);
  require(directory_capture_entries==directory_case[3]+2 && directory_normal_returns==directory_case[3] &&
    directory_whole_calls==directory_case[3] && directory_fd_calls==directory_case[5] &&
    directory_lease_calls==directory_case[5]+directory_case[3]+5 &&
    directory_plan_calls==8 && directory_terminal_calls==8 && directory_vm_calls==4 &&
    directory_start_calls==1 && directory_task_calls[1]==1 &&
    directory_task_calls[0]==directory_case[3]-1,18407);
  emit("D327C:DONE\\n");return 0;
 }
 require((frame[14]&0xffffffffULL)==217,18408);
 u64 token=directory_task?19:21;
 require(directory_lease_call(token,2)==0,18410);
 bytes_copy(contexts[directory_task]+122880,frame,160);directory_before();
 u64 r=native_ext2_dir_whole_call_dispatch_v1(directory_image,directory_image_end-directory_image,
   contexts[directory_task],123040,(void *)BASE,1336192);
 directory_whole_calls++;require(r==0,18411);
 bytes_copy(frame,contexts[directory_task]+122880,160);bytes_copy(directory_raw_after,frame,160);
 directory_normal_returns++;directory_task_calls[directory_task]++;
 directory_trace(5,217,r,token,0);return (u64)frame;
}
"""

def ld_source():
    source=(ROOT/'tests/directory_workspace327_fd_cpl3_guest_v1.ld').read_text()
    source=replace_once(source,'data PT_LOAD FLAGS(6); }','data PT_LOAD FLAGS(6); snapshot PT_LOAD FLAGS(4); }')
    source=replace_once(source,' .hia.abi 0 : { *(.hia.abi) } :NONE',
      ' .directory_snapshot 0x4000000 : { KEEP(*(.directory_snapshot)) } :snapshot\n'
      ' ASSERT(ADDR(.directory_snapshot) == 0x4000000, "fixed immutable snapshot address")\n'
      ' ASSERT(SIZEOF(.directory_snapshot) > 0 && SIZEOF(.directory_snapshot) <= 0x800000, "snapshot outside two managed arenas")\n'
      ' .hia.abi 0 : { *(.hia.abi) } :NONE')
    return source

def boot_source(inputs):
    order=('directory_image','directory_canonical','directory_user0','directory_user1',
           'directory_case','directory_setup')
    assert set(inputs)==set(order)
    source=original.boot_source({k:inputs[k] for k in order[:4]})
    block=('.balign 64\n.global directory_image,directory_image_end\n'
      'directory_image:\n.incbin '+json.dumps(str(inputs['directory_image']))+'\ndirectory_image_end:\n')
    source=replace_once(source,block,'.pushsection .directory_snapshot,"a"\n'+block+'.popsection\n')
    source+='\n.pushsection .rodata,"a"\n'
    for label in order[4:]:
        source+='.balign 64\n.global '+label+','+label+'_end\n'+label+':\n.incbin '
        source+=json.dumps(str(inputs[label]))+'\n'+label+'_end:\n'
    return source+'.popsection\n'

def compile_users(out,case,command):
    result={}
    for task in (0,1):
        d=out/('user-'+str(task));d.mkdir()
        inputs=list(cases.task_frames(case,task))
        source=d/'user.S';source.write_text(original.cpl3.user_source({'input_frames':inputs}))
        obj,linked,binary=(d/n for n in ('user.o','user.elf','user.bin'))
        for label,args in [('assemble',['as','--64','-o',obj,source]),
          ('link',['ld','-nostdlib','-Ttext',hex(original.cpl3.USER_CODE),'-e','user_start','-o',linked,obj]),
          ('binary',['objcopy','-O','binary','-j','.text',linked,binary])]:
            command('user-'+str(task)+'-'+label,args)
        parsed=elf(linked.read_bytes());code=parsed['sections']['.text']
        assert code['address']==original.cpl3.USER_CODE and 0<len(code['data'])<=4096 and code['flags']==6
        assert binary.read_bytes()==code['data']
        assert not any(s['type'] in (4,9) and s['size'] for s in parsed['sections'].values())
        frames=[];sites=[]
        for index,raw in enumerate(inputs):
            site=parsed['symbols']['user_syscall_'+str(index)]['value']
            after=parsed['symbols']['user_after_'+str(index)]['value']
            assert after==site+2 and original.cpl3.block.section_bytes_at(parsed,site,2)==b'\x0f\x05'
            changed=bytearray(raw);struct.pack_into('<Q',changed,96,after);struct.pack_into('<Q',changed,120,after)
            frames.append(bytes(changed).hex());sites.append(after)
        site=parsed['symbols']['user_finish']['value'];after=parsed['symbols']['user_finish_after']['value']
        assert after==site+2 and original.cpl3.block.section_bytes_at(parsed,site,4)==b'\x0f\x05\x0f\x0b'
        finish=bytearray(original.cpl3.finish_frame(len(frames)))
        struct.pack_into('<Q',finish,96,after);struct.pack_into('<Q',finish,120,after)
        result[str(task)]=dict(code_path=str(binary),code_sha256=sha(binary.read_bytes()),frames=frames,
          finish=bytes(finish).hex(),return_sites=sites,finish_site=site,
          inputs=[r.hex() for r in inputs],source=identity(source),object=identity(obj),linked=identity(linked),
          binary=identity(binary),user_cs=0x43,user_ss=0x3b,user_rsp=0x40002ff0,return_store_stride=160,
          complete_source_binding=True)
    original.verify_users(result);verify_users(case,result)
    return result

def verify_users(case,users):
    original.verify_users(users)
    assert set(users)=={'0','1'}
    for task in (0,1):
        assert users[str(task)]['inputs']==[raw.hex() for raw in cases.task_frames(case,task)]
        assert len(users[str(task)]['frames'])==len(cases.task_frames(case,task))
    return True

def source_contract():
    assert (ROOT/'tests'/str(PREFIX+'.c')).read_text()==c_source()
    assert (ROOT/'tests'/str(PREFIX+'.ld')).read_text()==ld_source()
    return dict(original_c=identity(ROOT/'tests/directory_workspace327_fd_cpl3_guest_v1.c'),
      derived_c=identity(ROOT/'tests'/str(PREFIX+'.c')),
      original_linker=identity(ROOT/'tests/directory_workspace327_fd_cpl3_guest_v1.ld'),
      derived_linker=identity(ROOT/'tests'/str(PREFIX+'.ld')),
      original_whole_hia_source_unchanged=True,original_eight_terminal_controls_retained=True,
      original_lease_geometry=original.geometry_binding()[2],
      resident_fence=0x5de000,original_stack=65536,cpl3_stack=262144,
      snapshot_address=cases.SNAPSHOT_ADDRESS,snapshot_capacity=cases.SNAPSHOT_CAPACITY)

def snapshot_layout(parsed,raw,case):
    """Bind the loaded segment, complete payload, and original resident fences."""
    assert parsed['kind']==2 and parsed['bits'] in (32,64)
    sec=parsed['sections']['.directory_snapshot']
    assert sec['address']==cases.SNAPSHOT_ADDRESS and sec['flags']==2 and sec['type']==1
    assert sec['data']==case['image'] and sec['size']==len(case['image'])
    assert len(raw[sec['offset']:sec['offset']+sec['size']])==sec['size']
    assert raw[sec['offset']:sec['offset']+sec['size']]==case['image']
    symbols=parsed['symbols']
    assert symbols['directory_image']['value']==sec['address']
    assert symbols['directory_image_end']['value']==sec['address']+sec['size']
    assert symbols['resident_end']['value']<=0x5de000
    assert symbols['stack_top']['value']-symbols['stack_bottom']['value']==65536
    assert symbols['directory_stack_top']['value']-symbols['directory_stack_bottom']['value']==262144
    loads=[row for row in parsed['segments'] if row['type']==1]
    assert len(loads)==4 and [r['flags'] for r in loads]==[5,6,6,4]
    assert all(row['type']==1 for row in parsed['segments'])
    for i,row in enumerate(loads):
        address,size=row['address'],row['memory_bytes']
        assert row['physical']==address and size>0
        assert row['file_bytes']<=size and row['offset']+row['file_bytes']<=len(raw)
        align=row['alignment']
        assert type(align) is int and align>=64 and align&(align-1)==0
        assert row['offset']%align==address%align
        for other in loads[:i]:
            assert other['address']+other['memory_bytes']<=address or address+size<=other['address']
        if row is not loads[-1]:assert 0x100000<=address<address+size<=0x5de000
    segment=loads[-1]
    assert segment['address']==segment['physical']==cases.SNAPSHOT_ADDRESS
    assert segment['file_bytes']==segment['memory_bytes']==len(case['image'])
    assert segment['offset']==sec['offset']
    assert raw[segment['offset']:segment['offset']+segment['file_bytes']]==case['image']
    assert segment['flags']==4
    for name,row in parsed['sections'].items():
        if not row['flags']&2 or not row['size']:continue
        address,size=row['address'],row['size']
        matching=[r for r in loads if r['address']<=address and address+size<=r['address']+r['memory_bytes']]
        assert len(matching)==1,(name,address,size)
        parent=matching[0]
        if row['type']!=8:
            assert row['offset']-parent['offset']==address-parent['address']
            assert row['offset']+size<=parent['offset']+parent['file_bytes']
        if name!='.directory_snapshot':assert address+size<=0x5de000
    return dict(address=sec['address'],bytes=sec['size'],sha256=sha(sec['data']),
      complete_immutable_image_preserved=True,elf_bits=parsed['bits'],section_flags=sec['flags'],
      loaded_segment=dict(segment),load_segments=[dict(row) for row in loads],
      all_load_segments_disjoint=True,all_load_addresses_identity=True,
      original_resident_fence=0x5de000,original_stack_bytes=65536,cpl3_stack_bytes=262144,
      two_task_arena_upper_bound=0x4000000,outside_both_task_arenas=True,
      elf_snapshot_write_flag=False,hardware_readonly_snapshot_claimed=False,
      default_allocator_reservation_claimed=False,native_device_snapshot_claimed=False)

def snapshot_binding(image,case):
    from virtio_blk_legacy_support import elf as image_elf
    raw=Path(image).read_bytes()
    return snapshot_layout(image_elf(raw),raw,case)


def _elf32_projection_inputs(raw,case):
    """Validate the full linked image before selecting any load records."""
    from virtio_blk_legacy_support import elf as image_elf
    assert isinstance(raw,bytes)
    parsed=image_elf(raw)
    snapshot_layout(parsed,raw,case)
    header=struct.unpack_from('<16sHHIIIIIHHHHHH',raw)
    assert header[0][:7]==b'\x7fELF\x01\x01\x01'
    assert header[1:4]==(2,3,1) and header[8:11]==(52,32,4)
    phoff=header[5]
    assert 52<=phoff and phoff+128<=len(raw)
    assert parsed['entry']==parsed['symbols']['_start']['value']==header[4]
    for index,row in enumerate(parsed['segments']):
        words=struct.unpack_from('<8I',raw,phoff+index*32)
        assert words==(1,row['offset'],row['address'],row['physical'],
          row['file_bytes'],row['memory_bytes'],row['flags'],row['alignment'])
    headers=[]
    for offset in range(0,min(len(raw),8192)-48,4):
        magic,flags,checksum=struct.unpack_from('<3I',raw,offset)
        if magic==0x1badb002 and (magic+flags+checksum)&0xffffffff==0:
            headers.append((offset,flags))
    assert len(headers)==1 and headers[0][1]==3
    low_end=max(r['address']+r['memory_bytes'] for r in parsed['segments'][:3])
    assert (low_end+4095)&~4095==parsed['symbols']['resident_end']['value']
    return parsed,header

def load_projection_bytes(raw,case):
    """Two exact program-header views; all other original file bytes survive."""
    parsed,header=_elf32_projection_inputs(raw,case)
    boot=bytearray(raw);snapshot=bytearray(raw)
    struct.pack_into('<H',boot,44,3)
    struct.pack_into('<I',snapshot,24,0)
    struct.pack_into('<I',snapshot,28,header[5]+3*32)
    struct.pack_into('<H',snapshot,44,1)
    return bytes(boot),bytes(snapshot)

def verify_projection_bytes(raw,boot,snapshot,case):
    """Replay actual ELF payload partitioning, independent of an outer hash."""
    from virtio_blk_legacy_support import elf as image_elf
    expected_boot,expected_snapshot=load_projection_bytes(raw,case)
    assert isinstance(boot,bytes) and boot==expected_boot,'exact low ELF projection'
    assert isinstance(snapshot,bytes) and snapshot==expected_snapshot,'exact snapshot ELF projection'
    source,header=_elf32_projection_inputs(raw,case)
    low,high=image_elf(boot),image_elf(snapshot)
    assert low['bits']==high['bits']==32 and low['kind']==high['kind']==2
    assert low['entry']==source['entry'] and high['entry']==0
    assert low['segments']==source['segments'][:3]
    assert high['segments']==source['segments'][3:]
    low_end=max(r['address']+r['memory_bytes'] for r in low['segments'])
    assert 0x100000<low_end<=source['symbols']['resident_end']['value']<=0x5de000
    assert (low_end+4095)&~4095==source['symbols']['resident_end']['value']
    assert high['segments'][0]['address']>=0x4000000
    partitions=[]
    for name,projection in (('boot',low),('snapshot',high)):
        projected_raw=boot if name=='boot' else snapshot
        for row in projection['segments']:
            payload=projected_raw[row['offset']:row['offset']+row['file_bytes']]
            assert payload==raw[row['offset']:row['offset']+row['file_bytes']]
            partitions.append(dict(projection=name,segment=dict(row),
              payload_sha256=sha(payload),file_bytes=len(payload),
              zero_fill_bytes=row['memory_bytes']-row['file_bytes']))
    assert [row['segment'] for row in partitions]==source['segments']
    assert sum(row['file_bytes'] for row in partitions)==sum(row['file_bytes'] for row in source['segments'])
    assert sum(row['file_bytes']+row['zero_fill_bytes'] for row in partitions)==sum(
      row['memory_bytes'] for row in source['segments'])
    return dict(complete_source_elf_bytes=len(raw),original_load_segments=4,
      boot_load_segments=3,snapshot_load_segments=1,partitions=partitions,
      complete_original_load_partition=True,no_added_load_bytes=True,
      no_overlapping_load_bytes=True,no_missing_load_bytes=True,
      boot_entry=low['entry'],snapshot_elf_entry=0,snapshot_loader_cpu_num=None,
      snapshot_loader_sets_pc=False,multiboot_kernel_high=low_end,
      expected_loader_metadata_address=(low_end+4095)&~4095,
      original_high_segment_end=cases.SNAPSHOT_ADDRESS+len(case['image']),
      boot_changed_header_fields=['e_phnum'],
      snapshot_changed_header_fields=['e_entry','e_phoff','e_phnum'],
      other_source_bytes_unchanged=True)

def projection_binding(image,boot,snapshot,case):
    image,boot,snapshot=map(Path,(image,boot,snapshot))
    assert image.name=='guest32.elf' and boot.name=='boot32.elf' and snapshot.name=='snapshot32.elf'
    assert image.parent==boot.parent==snapshot.parent
    proof=verify_projection_bytes(image.read_bytes(),boot.read_bytes(),snapshot.read_bytes(),case)
    assert proof['expected_loader_metadata_address']+len(str(boot).encode())+2+5<=0x5df000
    return dict(source=identity(image),boot=identity(boot),snapshot=identity(snapshot),proof=proof)

def projection_controls(raw,boot,snapshot,case):
    """Mutate saved actual ELF bytes and rerun the complete shared partition check."""
    parsed,header=_elf32_projection_inputs(raw,case)
    text=parsed['sections']['.text'];segment=parsed['segments'][-1]
    ph=header[5];high=ph+96
    controls=(
      ('boot-includes-high-snapshot','boot',44,'H',4),
      ('boot-uses-high-program-table','boot',28,'I',high),
      ('boot-entry-replaced','boot',24,'I',header[4]+1),
      ('boot-loaded-code-byte','boot',text['offset'],'B',boot[text['offset']]^1),
      ('snapshot-loads-low-segment','snapshot',28,'I',ph),
      ('snapshot-adds-load-record','snapshot',44,'H',2),
      ('snapshot-physical-alias','snapshot',high+12,'I',segment['physical']-4096),
      ('snapshot-write-flag','snapshot',high+24,'I',6),
      ('snapshot-file-byte-missing','snapshot',high+16,'I',segment['file_bytes']-1),
      ('snapshot-memory-byte-added','snapshot',high+20,'I',segment['memory_bytes']+1),
      ('snapshot-first-payload-byte','snapshot',segment['offset'],'B',snapshot[segment['offset']]^1),
      ('snapshot-last-payload-byte','snapshot',segment['offset']+segment['file_bytes']-1,'B',
        snapshot[segment['offset']+segment['file_bytes']-1]^1),
      ('snapshot-entry-may-set-pc','snapshot',24,'I',header[4]),
      ('boot-omitted-source-file-byte','boot',len(boot)-1,'B',boot[-1]^1))
    verify_projection_bytes(raw,boot,snapshot,case)
    result=[]
    for name,target,offset,kind,value in controls:
        changed=bytearray(boot if target=='boot' else snapshot)
        struct.pack_into('<'+kind,changed,offset,value)
        try:verify_projection_bytes(raw,bytes(changed) if target=='boot' else boot,
              bytes(changed) if target=='snapshot' else snapshot,case)
        except (AssertionError,ValueError,KeyError,IndexError,struct.error):
            result.append(dict(name=name,status='DETECTED',semantic_reconstruction=True,
              outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(('ELF projection mutation accepted',name))
    assert len(result)==14
    return result
