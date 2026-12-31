#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link an isolated data-only workspace candidate from the retained runtime105 objects."""
from __future__ import annotations
import argparse
from collections import Counter
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Static allocation experiment requires assertions')
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('layout_reader', HERE/'audit_runtime105_exec_workspace_layout_v1.py')
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
require, identity, parse_elf, symbol = reader.require, reader.identity, reader.parse_elf, reader.symbol
data_at, string_at = reader.data_at, reader.string_at
EXPECTED_REPORT = 'f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47'
WORKSPACE_BYTES = 522800
ARENA_LIMIT = 0x5DF000
ASSEMBLY = '''# SPDX-License-Identifier: GPL-2.0-only
# Isolated static allocation candidate; contains no executable instructions.
.section .exec_prepare_workspace,"aw",@nobits
.balign 16
.global exec_prepare_workspace
.type exec_prepare_workspace,@object
exec_prepare_workspace:
.skip 522800
.size exec_prepare_workspace, . - exec_prepare_workspace
.global exec_prepare_workspace_end
exec_prepare_workspace_end:
.section .note.GNU-stack,"",@progbits
'''
def object_tables(path):
    raw = Path(path).read_bytes()
    h = struct.unpack('<16sHHIQQQIHHHHHH', data_at(raw,0,64))
    require(h[0][:7] == b'\x7fELF\x02\x01\x01' and h[1:4] == (1,62,1),
            'Expected original ELF64 relocatable object')
    require(h[11] == 64 and 0 < h[12] < 4096 and h[13] < h[12], 'Object section table shape')
    rows = [struct.unpack('<IIQQQQIIQQ',data_at(raw,h[6]+64*i,64)) for i in range(h[12])]
    names = data_at(raw,rows[h[13]][4],rows[h[13]][5])
    sections = [dict(index=i,name=string_at(names,r[0]),type=r[1],flags=r[2],address=r[3],
                offset=r[4],bytes=r[5],link=r[6],info=r[7],alignment=r[8],entry_size=r[9])
                for i,r in enumerate(rows)]
    symbols_by_table = {}
    for s in sections:
        if s['type'] != 2:
            continue
        require(s['entry_size'] == 24 and s['bytes']%24 == 0, 'Object symbol table shape')
        strings = sections[s['link']]
        strings = data_at(raw,strings['offset'],strings['bytes'])
        symbols_by_table[s['index']] = []
        for at in range(s['offset'],s['offset']+s['bytes'],24):
            name,info,other,ndx,value,size = struct.unpack('<IBBHQQ',data_at(raw,at,24))
            symbols_by_table[s['index']].append(dict(name=string_at(strings,name),value=value,
                bytes=size,bind=info>>4,type=info&15,other=other,section_index=ndx))
    relocations = []
    for s in sections:
        require(s['type'] != 9, 'Unexpected implicit-addend object relocation')
        if s['type'] != 4:
            continue
        require(s['entry_size'] == 24 and s['bytes']%24 == 0 and
                s['link'] in symbols_by_table and s['info'] < len(sections), 'Object relocation table shape')
        symbols = symbols_by_table[s['link']]
        for at in range(s['offset'],s['offset']+s['bytes'],24):
            offset,info,addend = struct.unpack('<QQq',data_at(raw,at,24))
            require(info>>32 < len(symbols), 'Object relocation symbol index')
            target = symbols[info>>32]
            relocations.append(dict(section=sections[s['info']]['name'],section_index=s['info'],
                offset=offset,type=info&0xffffffff,addend=addend,target=target['name']))
    return dict(raw=raw,sections=sections,symbols=[s for tab in symbols_by_table.values() for s in tab],
                relocations=relocations)
def unique_section(elf,name):
    rows = [s for s in elf['sections'] if s['name'] == name]
    require(len(rows) == 1,'Missing or ambiguous output section: '+name)
    return rows[0]
def section_bytes(path,section):
    return data_at(Path(path).read_bytes(),section['offset'],section['bytes'])
def at_address(elf,address,size):
    rows = [s for s in elf['sections'] if s['type'] != 8 and s['flags']&2
            and s['address'] <= address and address+size <= s['address']+s['bytes']]
    require(len(rows) == 1,'Address does not have one file-backed allocated section')
    s = rows[0]
    return data_at(Path(elf['identity']['path']).read_bytes(),s['offset']+address-s['address'],size)
def relocation_bytes(kind,value,addend,site):
    if kind == 1:
        return struct.pack('<Q',value+addend)
    if kind == 2:
        return struct.pack('<i',value+addend-site)
    if kind == 10:
        return struct.pack('<I',value+addend)
    if kind == 11:
        return struct.pack('<i',value+addend)
    raise ValueError('Unsupported __kernel_end relocation type: '+str(kind))
def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime-root',required=True,type=Path)
    ap.add_argument('--output',required=True,type=Path)
    args = ap.parse_args()
    runtime = args.runtime_root.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(parents=True,exist_ok=False)
    report = dict(schema='heptakernel.exec-workspace-isolated-layout.v1',status='FAIL',
        reader=identity(HERE/'audit_runtime105_exec_workspace_layout_v1.py'),builder=identity(Path(__file__)),
        tool_commands=[],hia_compiler_invocations=0,native_subject_calls=0,guest_executions=0,
        default_image_mutated=False,default_abi_mutated=False,default_source_pins_mutated=False,
        live_workspace_lifetime_admitted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    before, fds = {}, []
    def pin(path,expected=None):
        observed = identity(path)
        if expected is not None:
            require(observed['bytes'] == expected['bytes'] and observed['sha256'] == expected['sha256'],
                    'Pinned input differs: '+str(path))
        before[str(Path(path).resolve())] = observed
        return observed
    def run(label,argv,pass_fds=()):
        row = dict(label=label,argv=[str(x) for x in argv],started=False,exitcode=None)
        report['tool_commands'].append(row)
        try:
            p = subprocess.Popen(row['argv'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                pass_fds=pass_fds,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
            row.update(started=True,pid=p.pid)
            try:
                stdout,stderr = p.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                p.kill()
                stdout,stderr = p.communicate()
                row['timeout'] = True
            row['exitcode'] = p.returncode
            for name,data in (('stdout',stdout),('stderr',stderr)):
                path = out/(label+'.'+name)
                path.write_bytes(data)
                row[name] = identity(path)
            require(not row.get('timeout') and p.returncode == 0,'Tool failed: '+label)
            return stdout
        except OSError as error:
            row['launch_error'] = repr(error)
            raise
    def seal(path):
        raw = Path(path).read_bytes()
        fd = os.memfd_create('retained-runtime105-'+str(len(fds)),os.MFD_ALLOW_SEALING)
        fds.append(fd)
        at = 0
        while at < len(raw):
            wrote = os.write(fd,raw[at:])
            require(wrote > 0,'Short sealed object write')
            at += wrote
        os.lseek(fd,0,0)
        required = fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,required)
        actual = fcntl.fcntl(fd,fcntl.F_GET_SEALS)
        require(actual == required == 15,'Input not fully sealed')
        require(os.pread(fd,len(raw),0) == raw,'Sealed input byte mismatch')
        return dict(source=str(path),descriptor='/proc/self/fd/'+str(fd),fd=fd,seals=actual,
                    bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    try:
        original_report = runtime/'report.json'
        require(identity(original_report)['sha256'] == EXPECTED_REPORT,'Different newer retained BUILT report')
        report['original_build_report'] = pin(original_report)
        built = json.loads(original_report.read_bytes())
        require(built['status'] == 'BUILT' and built['native_linked_object_count'] == 105
                and built['runtime_qualified'] is False,'Unexpected retained runtime105 state')
        physical = built['proofs']['physical_binding']
        tools = {}
        for name in ('python','cc','ld','objcopy','nm','objdump'):
            expected = built['tools'][name]
            require(identity(expected['path']) == expected,'Original tool identity differs: '+name)
            tools[name] = Path(expected['path'])
        require(Path(sys.executable).resolve() == tools['python'],'Different Python executable')
        report['tools'] = {name:identity(path) for name,path in tools.items()}
        assembler = Path('/usr/bin/x86_64-linux-gnu-as')
        report['assembly_backend'] = identity(assembler)
        report['expected_assembly_backend_container_identity'] = 'sha256:1acd5999cb033719ea0e953e78b71e455c5c7329a4e5a7d026ad2729d469c970'
        originals = {}
        for name in ('linked','image'):
            path = runtime/Path(built['executable'][name]['path']).name
            pin(path,built['executable'][name])
            originals[name] = parse_elf(path)
        old_end = symbol(originals['linked'],'__kernel_end')
        new_end = reader.align_up(old_end+WORKSPACE_BYTES,4096)
        require(old_end%4096 == 0 and new_end < ARENA_LIMIT,'Candidate cannot fit')
        report['original_kernel_end'] = old_end
        object_paths = [Path(p) for p in built['inventory_extension']['object_paths']]
        hashes = built['inventory_extension']['object_sha256']
        require(len(object_paths) == len(hashes) == 105 and len(set(object_paths)) == 105,
                'Original object inventory is not exactly 105 unique paths')
        observer = runtime/'runtime.o'
        pin(observer,built['executable']['observer'])
        for path,digest in zip(object_paths,hashes):
            observed = pin(path)
            require(observed['sha256'] == digest,'Original HIA object hash differs')
            require(not any(r['target'] == '__kernel_end' for r in object_tables(path)['relocations']),
                    'Native object unexpectedly references layout boundary')
        report['original_native_objects'] = [before[str(p.resolve())] for p in object_paths]
        report['observer'] = before[str(observer.resolve())]
        original_linker = runtime/'user-entry-runtime.ld'
        pin(original_linker,built['executable']['linker'])
        command_path = runtime/'link.command.json'
        pin(command_path)
        original_command = json.loads(command_path.read_bytes())['argv']
        expected_prefix = [str(tools['ld']), '-nostdlib', '-z', 'noexecstack', '-z',
            'max-page-size=0x1000', '-T', str(original_linker), '-o', str(runtime/'guest.elf')]
        require(original_command == expected_prefix + ['/proc/self/fd/'+str(i) for i in range(3,109)],
                'Original link executable, options, paths or sealed input ordering changed')
        split = len(expected_prefix)
        report['original_link_command_prefix_admitted'] = expected_prefix
        sealed = [seal(observer)]+[seal(p) for p in object_paths]
        report['sealed_original_inputs'] = sealed
        descriptors = [s['descriptor'] for s in sealed]
        metadata = built['executable']['metadata_descriptors']
        require(metadata == original_command[-4:],'Original metadata descriptor order differs')
        baseline_text = original_linker.read_text()
        for old,new in zip(metadata,descriptors[-4:]):
            require(baseline_text.count('"'+old+'"') == 1,'Missing metadata selector')
            baseline_text = baseline_text.replace('"'+old+'"','"'+new+'"')
        base_ld = out/'baseline-replay.ld'
        base_ld.write_text(baseline_text)
        def link_and_convert(prefix,linker_path,inputs):
            linked,image = out/(prefix+'.elf'),out/(prefix+'32.elf')
            argv = list(original_command[:split])
            argv[argv.index('-T')+1] = str(linker_path)
            argv[argv.index('-o')+1] = str(linked)
            run(prefix+'-link',argv+inputs,tuple(fds))
            run(prefix+'-convert',[tools['objcopy'],'-O','elf32-i386',linked,image])
            return dict(linked=parse_elf(linked),image=parse_elf(image))
        baseline = link_and_convert('baseline-replay',base_ld,descriptors)
        report['baseline_replay'] = {}
        for name in ('linked','image'):
            same = Path(baseline[name]['identity']['path']).read_bytes() == Path(originals[name]['identity']['path']).read_bytes()
            report['baseline_replay'][name] = dict(identity=baseline[name]['identity'],byte_identical=same)
            require(same,'Original sealed link not byte reproducible: '+name)
        assembly = out/'exec-prepare-workspace.S'
        assembly.write_text(ASSEMBLY)
        workspace_object = out/'exec-prepare-workspace.o'
        run('workspace-assemble',[tools['cc'],'-c','-m64','-fno-pie','-nostdlib','-x','assembler',
                                 assembly,'-o',workspace_object])
        obj = object_tables(workspace_object)
        bodies = [s for s in obj['sections'] if s['flags']&2 and s['bytes']]
        require(len(bodies) == 1 and bodies[0]['name'] == '.exec_prepare_workspace'
                and bodies[0]['type'] == 8 and bodies[0]['flags'] == 3
                and bodies[0]['bytes'] == WORKSPACE_BYTES and bodies[0]['alignment'] == 16,
                'Workspace object is not exact data-only NOBITS')
        require(not obj['relocations'],'Workspace object has relocations')
        report['workspace_object'] = identity(workspace_object)
        report['workspace_assembly'] = identity(assembly)
        require(baseline_text.count('        __kernel_end = .;') == 1,'Kernel boundary assignment changed')
        candidate_text = baseline_text.replace('        __kernel_end = .;',
            '        __exec_prepare_previous_kernel_end = .;\n'
            '        KEEP(*(.exec_prepare_workspace))\n'
            '        . = ALIGN(4096);\n'
            '        __kernel_end = .;')
        anchor = '    ASSERT(__writable_start >= 0x400000,'
        require(candidate_text.count(anchor) == 1,'Writable assertion changed')
        candidate_text = candidate_text.replace(anchor,
            '    ASSERT(exec_prepare_workspace == __exec_prepare_previous_kernel_end, "workspace must follow original image")\n'
            '    ASSERT(exec_prepare_workspace_end - exec_prepare_workspace == 522800, "workspace extent changed")\n'
            '    ASSERT((exec_prepare_workspace & 15) == 0, "workspace alignment changed")\n'+anchor)
        candidate_ld = out/'candidate-workspace.ld'
        candidate_ld.write_text(candidate_text)
        report['candidate_linker'] = identity(candidate_ld)
        workspace_seal = seal(workspace_object)
        report['sealed_workspace_input'] = workspace_seal
        candidates = link_and_convert('candidate-workspace',candidate_ld,descriptors+[workspace_seal['descriptor']])
        report['candidate_images'] = {name:{key:elf[key] for key in ('bits','identity','entry','segments','sections')}
                                      for name,elf in candidates.items()}
        observer_tables = object_tables(observer)
        changed = [r for r in observer_tables['relocations'] if r['target'] == '__kernel_end']
        require(changed,'No observer relocations bind __kernel_end')
        run('observer-relocations',[tools['objdump'],'-r',observer])
        permitted_changes = []
        for r in changed:
            source = observer_tables['sections'][r['section_index']]
            anchors = []
            for s in observer_tables['symbols']:
                if s['section_index'] != source['index'] or not s['name']:
                    continue
                values = {x['value'] for x in originals['linked']['symbols'].get(s['name'],[])}
                if len(values) == 1:
                    anchors.append(next(iter(values))-s['value'])
            require(anchors and len(set(anchors)) == 1,'Observer section placement is not uniquely anchored')
            site = anchors[0]+r['offset']
            old_bytes = relocation_bytes(r['type'],old_end,r['addend'],site)
            new_bytes = relocation_bytes(r['type'],new_end,r['addend'],site)
            require(0 <= r['offset'] <= source['bytes']-len(old_bytes),'Relocation escapes observer input section')
            require(at_address(originals['linked'],site,len(old_bytes)) == old_bytes,
                    'Original bytes do not match exact boundary relocation')
            permitted_changes.append(dict(r,address=site,bytes=len(old_bytes),
                old_bytes=old_bytes.hex(),new_bytes=new_bytes.hex(),observer_input_section_base=anchors[0]))
        occupied = set()
        for row in permitted_changes:
            span = set(range(row['address'],row['address']+row['bytes']))
            require(not occupied&span,'Boundary relocations overlap')
            occupied |= span
        report['allowed_kernel_end_relocations'] = permitted_changes
        invariants = {}
        for name,elf in candidates.items():
            original = originals[name]
            require(elf['entry'] == original['entry'],'Entry address moved')
            require(symbol(elf,'exec_prepare_workspace') == old_end
                    and symbol(elf,'exec_prepare_workspace_end') == old_end+WORKSPACE_BYTES
                    and symbol(elf,'__exec_prepare_previous_kernel_end') == old_end
                    and symbol(elf,'__kernel_end') == new_end,'Candidate workspace/end symbols differ')
            for key,old_rows in original['symbols'].items():
                expected = Counter((new_end if key == '__kernel_end' else row['value'],
                    row['bytes'],row['bind'],row['type'],row['other']) for row in old_rows)
                actual = Counter((row['value'],row['bytes'],row['bind'],row['type'],row['other'])
                                 for row in elf['symbols'].get(key,[]))
                require(actual == expected,'Original symbol moved or changed: '+key)
            old_sections = {s['name']:s for s in original['sections'] if s['flags']&2 and s['bytes']}
            new_sections = {s['name']:s for s in elf['sections'] if s['flags']&2 and s['bytes']}
            require(set(new_sections) == set(old_sections),'Unexpected allocated output section')
            section_checks = []
            for key,old in old_sections.items():
                new = new_sections[key]
                require(all(old[k] == new[k] for k in ('type','flags','address','alignment')),
                        'Existing allocated section moved or changed: '+key)
                require(new['bytes'] == old['bytes']+(new_end-old_end if key == '.bss' else 0),
                        'Unexpected section size change: '+key)
                if old['type'] == 8:
                    require(key == '.bss','Unexpected extra NOBITS section')
                    section_checks.append(dict(name=key,existing_prefix_unchanged=True,bytes_added=new_end-old_end))
                    continue
                expected = bytearray(section_bytes(original['identity']['path'],old))
                applicable = []
                for change in permitted_changes:
                    offset = change['address']-old['address']
                    if 0 <= offset < old['bytes']:
                        require(offset+change['bytes'] <= old['bytes'],'Boundary relocation crosses output section')
                        require(expected[offset:offset+change['bytes']].hex() == change['old_bytes'],'Boundary preimage differs')
                        expected[offset:offset+change['bytes']] = bytes.fromhex(change['new_bytes'])
                        applicable.append(change['address'])
                require(section_bytes(elf['identity']['path'],new) == bytes(expected),
                        'Allocated bytes changed outside explicit __kernel_end relocations: '+key)
                section_checks.append(dict(name=key,bytes_equal_after_only_boundary_relocations=True,
                                           boundary_relocation_addresses=applicable))
            metadata_checks = []
            for old in original['sections']:
                if old['name'].startswith('.hia.'):
                    new = unique_section(elf,old['name'])
                    require(old['bytes'] == new['bytes'] and section_bytes(original['identity']['path'],old)
                            == section_bytes(elf['identity']['path'],new),'HIA metadata changed')
                    metadata_checks.append(dict(name=old['name'],bytes=old['bytes'],sha256=old['sha256']))
            require(len(elf['segments']) == len(original['segments']) == 2,'Program header count changed')
            for old,new in zip(original['segments'],elf['segments']):
                expected = dict(old)
                if old['flags'] == 6:
                    expected['memory_bytes'] += new_end-old_end
                require(new == expected,'Program header changed outside writable memory extent')
            loads = [s for s in elf['segments'] if s['type'] == 1]
            owners = [s for s in loads if s['address'] <= old_end < old_end+WORKSPACE_BYTES
                      <= s['address']+s['memory_bytes']]
            require(len(owners) == 1 and owners[0]['flags'] == 6,'Workspace lacks its unique RW LOAD')
            for root in physical['resident_roots']:
                require(symbol(elf,root['name']) == root['start'],'Resident root moved')
                require(reader.disjoint((old_end,old_end+WORKSPACE_BYTES),(root['start'],root['end'])),
                        'Workspace overlaps a resident root')
            for reservation in physical['ownership_reservations']:
                if reservation['name'] != 'loader-extra-metadata':
                    require(reader.disjoint((old_end,old_end+WORKSPACE_BYTES),
                        (reservation['start'],reservation['end'])),'Workspace overlaps original reservation')
            for change in permitted_changes:
                require(at_address(elf,change['address'],change['bytes']).hex() == change['new_bytes'],
                        'Candidate boundary relocation differs')
            request = at_address(elf,symbol(elf,'boot_request'),32)
            invariants[name] = dict(all_original_symbols_preserved_except_kernel_end=True,
                original_symbol_names=len(original['symbols']),allocated_section_checks=section_checks,
                metadata_sections_unchanged=metadata_checks,resident_roots_disjoint=len(physical['resident_roots']),
                only_rw_load_memory_extent_changed=True,unique_workspace_owner=owners[0],
                boot_request_static_bytes=request.hex(),boot_request_static_u64=list(struct.unpack('<QQQQ',request)))
            run(name+'-candidate-symbols',[tools['nm'],'-n','--defined-only',elf['identity']['path']])
            run(name+'-candidate-sections',[tools['objdump'],'-h','-p',elf['identity']['path']])
        for old in candidates['linked']['sections']:
            if old['flags']&2 and old['bytes']:
                new = unique_section(candidates['image'],old['name'])
                require(all(old[k] == new[k] for k in ('address','bytes','type','flags','sha256')),
                        'Converted candidate allocated layout/bytes differ')
        report.update(status='STATIC_CANDIDATE_LAYOUT_PASS',invariants=invariants,
            workspace=dict(start=old_end,end=old_end+WORKSPACE_BYTES,bytes=WORKSPACE_BYTES,
                owner='isolated candidate RW PT_LOAD NOBITS',kernel_end=new_end,
                loaded_growth_bytes=new_end-old_end,trailing_alignment_bytes=new_end-old_end-WORKSPACE_BYTES),
            original_readonly_extra=dict(start=old_end,end=ARENA_LIMIT,bytes=ARENA_LIMIT-old_end),
            candidate_readonly_extra_required=dict(start=new_end,end=ARENA_LIMIT,bytes=ARENA_LIMIT-new_end),
            original_native_object_count=105,original_native_objects_recompiled=0,
            all_original_allocated_bytes_unchanged_except_bound_observer_end_relocations=True,
            candidate_elf32_elf64_allocated_bytes_identical=True,
            loader_metadata_placement_validated=False,live_workspace_lifetime_admitted=False,
            exec_caller_integrated=False,full_exec_graph_linked=False)
        report['unchanged_inputs'] = [identity(path) for path in before]
        require({path:identity(path) for path in before} == before,'Original input mutated')
    except Exception as error:
        report.update(status='FAIL',error=repr(error))
    finally:
        for fd in fds:
            os.close(fd)
        if before and {path:identity(path) for path in before} != before:
            report.update(status='FAIL',error='Original input bytes changed')
        (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:report[key] for key in ('status','workspace','candidate_readonly_extra_required',
        'allowed_kernel_end_relocations','error') if key in report},sort_keys=True))
    return 0 if report['status'] == 'STATIC_CANDIDATE_LAYOUT_PASS' else 1

if __name__ == '__main__':
    raise SystemExit(main())
