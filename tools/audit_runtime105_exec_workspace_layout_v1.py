#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read actual runtime105 ELF allocation without admitting mutable ownership."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Allocation inspection requires assertions')
sys.dont_write_bytecode = True
WORKSPACE_BYTES = 522800
ARENA_LIMIT = 0x5DF000
WRITABLE_FLOOR = 0x400000
STACKS = {'boot': 65536, 'fault': 16384, 'syscall': 262144, 'irq': 262144}

def require(value, message):
    if not value:
        raise ValueError(message)

def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def data_at(raw, offset, size):
    require(type(offset) is int and type(size) is int and offset >= 0 and size >= 0
            and offset <= len(raw) and size <= len(raw)-offset, 'ELF file span outside input')
    return raw[offset:offset+size]

def string_at(strings, offset):
    require(0 <= offset < len(strings), 'ELF string offset outside table')
    end = strings.find(b'\0', offset)
    require(end >= offset, 'ELF string is not terminated')
    return strings[offset:end].decode('utf-8')

def parse_elf(path):
    raw = Path(path).read_bytes()
    require(raw[:4] == b'\x7fELF' and raw[5:7] == b'\x01\x01', 'Little-endian ELF required')
    bits = {1:32, 2:64}.get(raw[4])
    require(bits in (32,64), 'Unsupported ELF class')
    fmt = '<16sHHIQQQIHHHHHH' if bits == 64 else '<16sHHIIIIIHHHHHH'
    header = struct.unpack(fmt, data_at(raw,0,struct.calcsize(fmt)))
    require(header[1] == 2 and header[2] == (62 if bits == 64 else 3), 'Expected x86 executable ELF')
    phoff,shoff,phentsize,phnum,shentsize,shnum,shstrndx = (
        header[5],header[6],header[9],header[10],header[11],header[12],header[13])
    phfmt = '<IIQQQQQQ' if bits == 64 else '<IIIIIIII'
    shfmt = '<IIQQQQIIQQ' if bits == 64 else '<IIIIIIIIII'
    require(phentsize == struct.calcsize(phfmt) and shentsize == struct.calcsize(shfmt), 'Unexpected ELF table entry size')
    require(0 < phnum < 64 and 0 < shnum < 4096 and shstrndx < shnum, 'Unexpected ELF table counts')
    segments = []
    for index in range(phnum):
        row = struct.unpack(phfmt, data_at(raw,phoff+index*phentsize,phentsize))
        if bits == 64:
            kind,flags,offset,address,physical,file_bytes,memory_bytes,alignment = row
        else:
            kind,offset,address,physical,file_bytes,memory_bytes,flags,alignment = row
        require(file_bytes <= memory_bytes, 'ELF segment file size exceeds memory size')
        data_at(raw,offset,file_bytes)
        segments.append(dict(index=index,type=kind,flags=flags,offset=offset,address=address,
                             physical=physical,file_bytes=file_bytes,memory_bytes=memory_bytes,alignment=alignment))
    raw_sections = [struct.unpack(shfmt,data_at(raw,shoff+i*shentsize,shentsize)) for i in range(shnum)]
    names_row = raw_sections[shstrndx]
    names = data_at(raw,names_row[4],names_row[5])
    sections = []
    for index,row in enumerate(raw_sections):
        name = string_at(names,row[0])
        kind,flags,address,offset,size,link,info,alignment,entry_size = row[1:]
        body = None if kind == 8 else data_at(raw,offset,size)
        sections.append(dict(index=index,name=name,type=kind,flags=flags,address=address,
                             offset=offset,bytes=size,link=link,info=info,alignment=alignment,
                             entry_size=entry_size,sha256=None if body is None else hashlib.sha256(body).hexdigest()))
    symbols = {}
    for section in sections:
        if section['type'] != 2:
            continue
        sfmt = '<IBBHQQ' if bits == 64 else '<IIIBBH'
        ssize = struct.calcsize(sfmt)
        require(section['entry_size'] == ssize and section['bytes'] % ssize == 0, 'Unexpected symbol table')
        strings_row = sections[section['link']]
        strings = data_at(raw,strings_row['offset'],strings_row['bytes'])
        for at in range(section['offset'],section['offset']+section['bytes'],ssize):
            fields = struct.unpack(sfmt,data_at(raw,at,ssize))
            if bits == 64:
                name_at,info,other,ndx,value,size = fields
            else:
                name_at,value,size,info,other,ndx = fields
            name = string_at(strings,name_at)
            if name and ndx != 0:
                symbols.setdefault(name,[]).append(dict(value=value,bytes=size,bind=info>>4,
                    type=info&15,other=other,section_index=ndx))
    return dict(bits=bits,identity=identity(path),entry=header[4],segments=segments,sections=sections,symbols=symbols)

def symbol(elf,name):
    values = {row['value'] for row in elf['symbols'].get(name,[])}
    require(len(values) == 1, 'Missing or ambiguous symbol: '+name)
    return next(iter(values))

def disjoint(a,b):
    return a[1] <= b[0] or b[1] <= a[0]

def align_up(value,alignment):
    return (value+alignment-1)//alignment*alignment

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-root',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--historical-root',type=Path)
    args = parser.parse_args()
    runtime = args.runtime_root.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report = dict(schema='heptakernel.exec-workspace-real-allocation-audit.v1',status='FAIL',
        tool_commands=[],hia_compiler_invocations=0,native_subject_calls=0,guest_executions=0,
        original_image_mutated=False,workspace_currently_allocated=False,current_mutbuf_ownership_admitted=False,
        runtime_qualified=False,full_linux_acceptance='HOLD',reader=identity(Path(__file__)))
    before = {}
    def run(label,argv):
        row = dict(label=label,argv=[str(x) for x in argv],exitcode=None)
        report['tool_commands'].append(row)
        try:
            done = subprocess.run(row['argv'],capture_output=True,timeout=30,
                                  env={'PATH':'','LANG':'C','LC_ALL':'C'})
        except OSError as error:
            row['launch_error'] = repr(error)
            raise
        else:
            row['exitcode'] = done.returncode
            for name,data in (('stdout',done.stdout),('stderr',done.stderr)):
                target = output/(label+'.'+name)
                target.write_bytes(data)
                row[name] = identity(target)
            require(done.returncode == 0,label+' failed')
            return done.stdout
    try:
        build_path = runtime/'report.json'
        built = json.loads(build_path.read_bytes())
        require(built['status'] == 'BUILT' and built['native_linked_object_count'] == 105,
                'The newer actual BUILT runtime105 report is required')
        require(built['runtime_qualified'] is False,'Unexpected adopted input report')
        physical = built['proofs']['physical_binding']
        images = {}
        before[str(build_path)] = identity(build_path)
        report['original_build_report'] = before[str(build_path)]
        for name in ('linked','image'):
            original = built['executable'][name]
            path = runtime/Path(original['path']).name
            observed = identity(path)
            require((observed['bytes'],observed['sha256']) == (original['bytes'],original['sha256']),
                    'Actual image differs from original report: '+name)
            before[str(path)] = observed
            images[name] = parse_elf(path)
        require([images[name]['bits'] for name in ('linked','image')] == [64,32],'Both ELF classes required')
        report['images'] = images
        tools = {}
        for name in ('nm','objdump'):
            expected = built['tools'][name]
            path = Path(expected['path'])
            require(identity(path) == expected,'Original pinned reader differs: '+name)
            tools[name] = path
        report['tools'] = {name:identity(path) for name,path in tools.items()}
        (output/'original-physical-binding.json').write_text(json.dumps(physical,indent=2,sort_keys=True)+'\n')
        root_rows = physical['resident_roots']
        requested = {root['name'] for root in root_rows}
        requested.update({'__kernel_start','__kernel_end','__writable_start','system_context_end'})
        requested.update(name+suffix for name in STACKS for suffix in ('_stack','_top'))
        selected,all_allocated = {},{}
        for name,elf in images.items():
            path = Path(elf['identity']['path'])
            nm_text = run(name+'-symbols',[tools['nm'],'-n','--defined-only',path]).decode()
            run(name+'-sections-and-program-headers',[tools['objdump'],'-h','-p',path])
            nm_values = {}
            for line in nm_text.splitlines():
                fields = line.split()
                if len(fields) == 3 and fields[2] in requested:
                    nm_values.setdefault(fields[2],set()).add(int(fields[0],16))
            for key in requested:
                value = symbol(elf,key)
                require(nm_values.get(key) == {value},'Independent nm/ELF mismatch: '+key)
                require(physical['symbols'][key] == value,'Original physical symbol differs: '+key)
            selected[name] = {key:symbol(elf,key) for key in sorted(requested)}
            loads = [seg for seg in elf['segments'] if seg['type'] == 1]
            require(loads and all(seg['address'] == seg['physical'] for seg in loads),'Expected identity LOAD addresses')
            writable = [seg for seg in loads if seg['flags']&2]
            require(len(writable) == 1 and writable[0]['flags'] == 6 and
                    writable[0]['physical'] == symbol(elf,'__writable_start') >= WRITABLE_FLOOR,'Writable LOAD shape changed')
            kernel_end = symbol(elf,'__kernel_end')
            require(kernel_end == max(seg['physical']+seg['memory_bytes'] for seg in loads)
                    and kernel_end%4096 == 0 and kernel_end < ARENA_LIMIT,'LOAD maximum differs from kernel end')
            for root in root_rows:
                require(root['start'] == symbol(elf,root['name']) and root['end']-root['start'] == root['bytes'],
                        'Resident root symbol/extent differs')
                owners = [seg for seg in loads if seg['physical'] <= root['start'] < root['end'] <= seg['physical']+seg['memory_bytes']]
                require(len(owners) == 1 and owners[0]['flags'] == (5 if root['kind'] == 'readonly' else 6),
                        'Resident root lacks its exact LOAD owner')
            allocated = []
            for section in elf['sections']:
                if section['flags']&2 and section['bytes']:
                    owners = [seg for seg in loads if seg['address'] <= section['address']
                              < section['address']+section['bytes'] <= seg['address']+seg['memory_bytes']]
                    require(len(owners) == 1,'Allocated section lacks a unique LOAD owner')
                    allocated.append(dict(name=section['name'],start=section['address'],
                        end=section['address']+section['bytes'],type=section['type'],flags=section['flags'],
                        load_flags=owners[0]['flags'],sha256=section['sha256']))
            all_allocated[name] = allocated
        require(selected['linked'] == selected['image'],'ELF64/ELF32 selected symbols differ')
        require(all_allocated['linked'] == all_allocated['image'],'ELF64/ELF32 allocated bytes/layout differ')
        symbols = selected['linked']
        kernel_end = symbols['__kernel_end']
        workspace_start = align_up(kernel_end,16)
        workspace_end = workspace_start+WORKSPACE_BYTES
        candidate_end = align_up(workspace_end,4096)
        interval = (workspace_start,workspace_end)
        require(candidate_end < ARENA_LIMIT,'Workspace cannot fit with remaining metadata view')
        root_checks = [dict(root,disjoint_from_workspace=disjoint(interval,(root['start'],root['end']))) for root in root_rows]
        require(all(row['disjoint_from_workspace'] for row in root_checks),'Workspace overlaps resident root')
        require(all(disjoint(interval,(row['start'],row['end'])) for row in all_allocated['linked']),
                'Workspace overlaps allocated section')
        stacks = []
        for name,size in STACKS.items():
            start,end = symbols[name+'_stack'],symbols[name+'_top']
            require(end-start == size,'Stack extent differs')
            stacks.append(dict(name=name,start=start,end=end,bytes=size,disjoint_from_workspace=disjoint(interval,(start,end))))
        extras = [row for row in physical['native_memory_admit_views'] if row['name'] == 'extra']
        require(extras == [dict(name='extra',address=kernel_end,bytes=ARENA_LIMIT-kernel_end,readonly=True)],
                'Original loader extra differs from its readonly contract')
        require(kernel_end <= workspace_start < workspace_end < ARENA_LIMIT,'Candidate outside original extra interval')
        require(symbols['system_context_end']-symbols['system_context'] == 122880, 'System context extent differs')
        report.update(status='STATIC_ALLOCATION_PLAN',selected_symbols=symbols,
            allocated_sections=all_allocated['linked'],resident_roots=root_checks,stacks=stacks,
            system_context=dict(start=symbols['system_context'],end=symbols['system_context_end'],bytes=122880),
            original_ownership_reservations=physical['ownership_reservations'],original_readonly_extra=extras[0],
            candidate=dict(workspace_start=workspace_start,workspace_end=workspace_end,workspace_bytes=WORKSPACE_BYTES,
                kernel_end=candidate_end,loaded_growth_bytes=candidate_end-kernel_end,
                trailing_alignment_bytes=candidate_end-workspace_end,remaining_extra_bytes=ARENA_LIMIT-candidate_end,
                original_readonly_extra_overlap=True,requires_new_rw_load_extent=True,
                requires_readonly_extra_view_shrink=True,uses_existing_mutbuf=False),
            all_original_resident_roots_disjoint=True,all_original_allocated_sections_disjoint=True,
            original_report_and_images_unchanged=False)
        if args.historical_root:
            historical = args.historical_root.resolve(strict=True)
            report['historical_image_comparison'] = {
                name:dict(historical=identity(historical/Path(images[name]['identity']['path']).name),
                    newer=images[name]['identity'],
                    byte_identical=(historical/Path(images[name]['identity']['path']).name).read_bytes()
                    == Path(images[name]['identity']['path']).read_bytes()) for name in ('linked','image')}
        require({path:identity(path) for path in before} == before,'Original input changed')
        report['original_report_and_images_unchanged'] = True
    except Exception as error:
        report.update(status='FAIL',error=repr(error))
    finally:
        if before and {path:identity(path) for path in before} != before:
            report.update(status='FAIL',error='Original input bytes changed',original_report_and_images_unchanged=False)
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:report[key] for key in ('status','candidate','system_context','stacks',
                    'historical_image_comparison','error') if key in report},sort_keys=True))
    return 0 if report['status'] == 'STATIC_ALLOCATION_PLAN' else 1

if __name__ == '__main__':
    raise SystemExit(main())
