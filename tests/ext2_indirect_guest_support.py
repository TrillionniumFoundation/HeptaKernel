#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent request, byte-stream and layout checks for indirect ext2 guests."""
from __future__ import annotations
from pathlib import Path
import struct
import ext2_virtio_support as common
import ext2_indirect_fixture_support as fixtures
import virtio_blk_legacy_support as block

ROOT = common.ROOT
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_indirect.S'
LINKER = common.LINKER
IMAGE_BASE, IMAGE_BYTES = 0x800000, 4194304
OUTPUT_BASE, OUTPUT_MAX = 0x600000, 1048576 + 37
REQUEST_BASE, REQUEST_MAX = 0x720000, 128
CTX_BASE, CTX_BYTES = 0x500000, 256
DMA_BASE, DMA_BYTES = 0x400000, 0x9000
SECTORS = IMAGE_BYTES // 512
sha, identity, elf, write_json = common.sha, common.identity, common.elf, common.write_json
CALLEE_SAVED = (0x1122334455667788,0x2233445566778899,0x33445566778899aa,
                0x445566778899aabb,0x5566778899aabbcc,0x66778899aabbccdd)


def request_plan(block_size):
    """Geometry-only packets: constructed before payload/disk creation."""
    plans = [dict(label='stat:'+path,path=path,op=0,offset=0,count=0,capacity=64)
             for path in ('/wide.bin','/root-hole.bin')]
    for label,path,offset,count in fixtures.windows(block_size):
        plans.append(dict(label=label,path=path,op=1,offset=offset,count=count,capacity=count+37))
    for row in plans:
        row['request'] = common.request(row['op'],row['offset'],row['count'],row['path'])
        assert len(row['request']) <= REQUEST_MAX and row['capacity'] <= OUTPUT_MAX
    return plans


def assembly_requests(block_size):
    rows = request_plan(block_size)
    lines = ['.section .rodata,"a",@progbits','.balign 8',
             '.global request_table,request_table_end','request_table:']
    for i,row in enumerate(rows):
        lines.append('    .quad '+','.join(map(str,('packet_'+str(i),len(row['request']),row['capacity'],row['op']))))
    lines.append('request_table_end:')
    for i,row in enumerate(rows):
        lines.append('packet_'+str(i)+':')
        raw = row['request']
        for start in range(0,len(raw),16):
            lines.append('    .byte '+','.join(str(b) for b in raw[start:start+16]))
    return ('\n'.join(lines)+'\n').encode()


def expected_requests(manifest):
    rows = request_plan(manifest['block_size'])
    for row in rows:
        payload = (struct.pack('<6Q',*manifest['metadata'][row['path']]) if row['op']==0
                   else fixtures.expected(manifest,row['path'],row['offset'],row['count']))
        assert len(payload) <= row['capacity']
        row.update(payload=payload,result=len(payload),output=payload+b'\xa5'*(row['capacity']-len(payload)))
    return rows


def physical_binding(linked):
    p = elf(linked)
    regions = [(f'PT_LOAD-{i}',s['physical'],s['memory_bytes'])
               for i,s in enumerate(p['segments']) if s['type']==1]
    for name,base,size in (('dma',DMA_BASE,DMA_BYTES),('context',CTX_BASE,CTX_BYTES),
                          ('output',OUTPUT_BASE,OUTPUT_MAX),('request',REQUEST_BASE,REQUEST_MAX),
                          ('snapshot',IMAGE_BASE,IMAGE_BYTES)):
        regions.append((name+'-with-canaries',base-32,size+64))
    ordered = sorted(regions,key=lambda row:row[1])
    assert all(0x100000<=start<start+size<=32*1024*1024 for _,start,size in ordered)
    assert all(a[1]+a[2]<=b[1] for a,b in zip(ordered,ordered[1:])),ordered
    roots = {name:p['symbols'][name]['value'] for name in ('stack','stack_top','stack_guard_low','stack_guard_high','pml4','pdpt','pd_low','idt')}
    assert roots['stack_top']-roots['stack']==262144
    assert roots['stack_guard_low']+32==roots['stack'] and roots['stack_guard_high']==roots['stack_top']
    internal = [('stack-with-canaries',roots['stack_guard_low'],262208)]
    internal += [(name,roots[name],4096) for name in ('pml4','pdpt','pd_low','idt')]
    internal.sort(key=lambda row:row[1])
    bss = p['sections']['.bss']
    assert all(bss['address']<=at and at+size<=bss['address']+bss['size'] for _,at,size in internal)
    assert all(a[1]+a[2]<=b[1] for a,b in zip(internal,internal[1:]))
    return dict(physical_regions=[dict(name=n,start=a,bytes=s,end=a+s) for n,a,s in ordered],
                boot_internal_regions=[dict(name=n,start=a,bytes=s) for n,a,s in internal],
                all_physical_intervals_disjoint=True,identity_mapping_bytes=32*1024*1024,symbols=roots)


def observe(trace,disk,manifest,built):
    expected = expected_requests(manifest)
    cursor,rows,compared = 0,[],0
    symbols = built['physical_binding']['symbols']
    parser = built['executable_binding']['native']['parser']
    for ordinal,wanted in enumerate(expected):
        for phase in (0,1):
            start = cursor
            header = trace[cursor:cursor+256]
            values = struct.unpack('<32Q',header)
            assert header[:8]==b'HXINR001'
            assert values[1:6]==(1,512+wanted['capacity'],ordinal,len(wanted['request']),wanted['capacity'])
            assert values[6:11]==(wanted['result'] if phase else 0,ordinal+phase,ordinal+phase,1,1)
            assert values[11:14]==(parser['call_site'],parser['return_site'],0)
            if phase:
                assert values[14]==values[15] and values[14]%16==0
                assert symbols['stack']+128<=values[14]<symbols['stack_top']
                assert values[16]&0x600==0 and values[16]&2
            else:
                assert values[14:17]==(0,0,0)
            assert values[17:20]==(0x18,OUTPUT_BASE,REQUEST_BASE)
            assert values[20:26]==CALLEE_SAVED
            assert values[26:]==(manifest['block_size'],wanted['op'],IMAGE_BYTES,0,phase,256)
            cursor += 256
            request = b'\xe1'*32+wanted['request'].ljust(REQUEST_MAX,b'\xcc')+b'\xe2'*32
            assert trace[cursor:cursor+len(request)]==request,('request',ordinal,phase)
            cursor += len(request)
            data = wanted['output'] if phase else b'\xa5'*wanted['capacity']
            output = b'\xb1'*32+data+b'\xb2'*32
            actual = trace[cursor:cursor+len(output)]
            assert actual==output,('output',ordinal,phase,wanted['label'],
                next((i for i,(a,b) in enumerate(zip(actual,output)) if a!=b),None))
            cursor += len(output)
            assert cursor-start==512+wanted['capacity']
        compared += len(wanted['payload'])
        rows.append(dict(ordinal=ordinal,label=wanted['label'],path=wanted['path'],op=wanted['op'],
            offset=wanted['offset'],count=wanted['count'],result=wanted['result'],capacity=wanted['capacity'],
            output_sha256=sha(wanted['output']),request_sha256=sha(wanted['request']),
            untouched_suffix_bytes=wanted['capacity']-wanted['result'],before_and_after_guards_checked=True))
    footer_start = cursor
    footer = trace[cursor:cursor+256]
    values = struct.unpack('<32Q',footer)
    assert footer[:8]==b'HXINEND1'
    assert values[1:10]==(1,4207424,IMAGE_BYTES,SECTORS,1,1,len(expected),len(expected),0)
    assert values[10]>=SECTORS and values[11]==len(expected)
    assert values[12:17]==tuple(symbols[n] for n in ('pml4','pdpt','pd_low','stack','stack_top'))
    snapshot = built['executable_binding']['native']['snapshot']
    assert values[17:20]==(snapshot['call_site'],snapshot['return_site'],symbols['pml4'])
    assert values[20:25]==(manifest['block_size'],OUTPUT_MAX,OUTPUT_BASE,REQUEST_BASE,IMAGE_BASE)
    assert values[25] & 0x80010001 == 0x80010001
    assert values[26:]==(0,0,0,0,0,256)
    cursor += 256
    assert trace[cursor:cursor+32]==b'\xa1'*32
    context = dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',trace[cursor+32:cursor+288])))
    assert trace[cursor+288:cursor+320]==b'\xa2'*32
    cursor += 320
    assert trace[cursor:cursor+64]==b'\xf1'*32+b'\xf2'*32
    cursor += 64
    assert trace[cursor:cursor+32]==b'\x91'*32
    cursor += 32
    assert trace[cursor:cursor+IMAGE_BYTES]==disk,'complete immutable native snapshot'
    cursor += IMAGE_BYTES
    assert trace[cursor:cursor+32]==b'\x92'*32
    cursor += 32
    assert trace[cursor:cursor+64]==b'\xb1'*32+b'\xb2'*32
    cursor += 64
    assert trace[cursor:cursor+64]==b'\x71'*32+b'\x72'*32
    cursor += 64
    paging = struct.unpack('<1536Q',trace[cursor:cursor+12288])
    assert paging[0]&~0x20==symbols['pdpt']|3 and paging[512]&~0x20==symbols['pd_low']|3
    assert all(v==0 for v in paging[1:512]+paging[513:1024]+paging[1040:])
    for i,entry in enumerate(paging[1024:1040]):
        assert entry&~0x60==(i<<21)|0x83
    cursor += 12288
    assert cursor-footer_start==4207424 and cursor==len(trace)
    controlled = dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,
        guest_features=0,queue_size=1024,queue_pfn=DMA_BASE>>12,capacity_sectors=SECTORS,
        avail_idx=SECTORS,last_used_idx=SECTORS,request_sector=SECTORS-1,request_op=1,
        submissions=SECTORS,completions=SECTORS,polls=values[10],last_used_head=0,last_used_len=513,
        last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011AF4,failure_code=0)
    assert {name:context[name] for name in controlled}==controlled
    assert context['last_isr'] in (0,1)
    return dict(parser_calls=len(expected),native_snapshot_calls=1,native_sector_reads=SECTORS,
        native_polls=values[10],returned_file_and_stat_bytes_compared=compared,
        complete_output_bytes_compared=2*sum(row['capacity'] for row in expected),
        request_storage_bytes_compared=2*len(expected)*REQUEST_MAX,
        full_native_snapshot_bytes_compared=IMAGE_BYTES,all_input_bytes_unchanged=True,
        all_output_suffixes_and_canaries_unchanged=True,actual_callee_registers_compared=True,
        stack_if_df_guards=True,actual_cr3_and_identity_page_tables_checked=True,cpl=0,
        largest_positive_read_end=max(r['offset']+r['result'] for r in expected if r['op'] and r['result']),
        results=rows,context=context)
