#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, natively admit and bind the complete two-object bitmap graph."""
from __future__ import annotations
import ast
import ctypes as C
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_linux_bitmap_bulk_word_fill_v1 as author
import hia_primitives_native as native
from hia_link_scalar_support import elf,gate_call
from hia_link_views_support import abi_records,bundle
from hia_object_snapshot import sealed_objects,verify_originals

SCHEMA='heptakernel.linux-bitmap-bulk-word-fill-v1-build.v1'
ALL_EXPORTS={**author.EXPORTS,**author.PROVIDER_EXPORTS}
NOPS={bytes.fromhex(x) for x in ('90','6690','0f1f00','0f1f4000','0f1f440000',
    '660f1f440000','0f1f8000000000','0f1f840000000000','660f1f840000000000','662e0f1f840000000000')}
need,identity,sha,save=native.require,native.identity,native.sha,native.save


def dependency_paths():
    todo=[Path(__file__).resolve()];seen=set()
    while todo:
        path=todo.pop().resolve()
        if path in seen:continue
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[item.name for item in node.names] if isinstance(node,ast.Import) else []
            if isinstance(node,ast.ImportFrom) and node.module:names=[node.module]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file() and candidate not in seen:todo.append(candidate)
    for relative in ('compatibility/hia-toolchain-lock.json','compatibility/disk-init-boot-stack-abi.json',
                     'compatibility/hia-view-prelink24-lock.json','src/hia_view_prelink24.hepta',
                     'src/linux_bitmap_bulk_v1.hepta','src/linux_memset_words_v1.hepta',
                     'compatibility/native-linux-bitmap-bulk-word-fill-v1-abi.json'):
        seen.add(ROOT/relative)
    return sorted(seen)


def inspect_caller(path,source):
    raw=Path(path).read_bytes();parsed=elf(raw);text=parsed['sections']['.text']
    need(struct.unpack_from('<HHI',raw,16)==(1,62,1),'Caller is not x86-64 ET_REL')
    public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
    need(set(public)==set(author.EXPORTS),'Caller exports changed')
    unresolved={r['name'] for r in parsed['records'] if r['name'] and r['section']==0}
    need(unresolved==set(author.IMPORTS),'Caller imports changed')
    records=abi_records(path)
    need(len(records)==8 and len({r['name'] for r in records})==8,'Caller ABI records changed')
    for record in records:
        imported=record['name'] in author.IMPORTS
        spec=(author.IMPORTS if imported else author.EXPORTS)[record['name']]
        calls=source.count(('"function":"'+record['name']+'"').encode()) if imported else 0
        expected=dict(kind=1 if imported else 2,result=1,calls=calls,contract=1,
                      parameters=spec['parameters'],effects=spec['effects'],
                      register_words=sum(2 if p in (6,7) else 1 for p in spec['parameters']))
        need(all(record[k]==v for k,v in expected.items()),'Caller ABI differs')
    need(parsed['sections']['.rela.text']['size']==4*24,'Caller must contain four external calls')
    need(text['type']==1 and text['flags']==6 and text['size']>0,'Caller text geometry')
    return parsed


def bind_text(raws,library,decoder):
    raw=Path(library).read_bytes();linked=elf(raw)
    native.hia_ordinary_elf.validate(raw,linked,list(ALL_EXPORTS))
    section=linked['sections']['.text'];intervals=[];metadata={};rows=[];public_names=set()
    for object_raw in raws:
        original=elf(object_raw);text=original['sections']['.text']
        public={n:r for n,r in original['symbols'].items() if r['info']==18 and r['section']==text['index']}
        need(public and not public_names.intersection(public),'Duplicate/empty object exports')
        public_names.update(public)
        placements={linked['symbols'][n]['value']-r['value'] for n,r in public.items()}
        need(len(placements)==1,'Object functions moved independently')
        base=placements.pop();expected=bytearray(text['data']);relocations=[];written=set()
        for offset,info,addend in struct.iter_unpack('<QQq',original['sections']['.rela.text']['data']):
            need(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(expected),'Invalid call relocation')
            need(expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4),'Noncanonical call fixup')
            need(not written.intersection(range(offset,offset+4)),'Overlapping relocations')
            written.update(range(offset,offset+4));target=original['records'][info>>32]
            need(target['section']==0 and target['name'] in author.IMPORTS,'Unexpected call target')
            destination=linked['symbols'][target['name']]
            need(destination['info']==18 and destination['section']==section['index'],'Call target outside HIA text')
            displacement=destination['value']+addend-base-offset
            need(-(1<<31)<=displacement<(1<<31),'Call displacement overflow')
            struct.pack_into('<i',expected,offset,displacement)
            relocations.append(dict(offset=offset,target=target['name'],address=destination['value'],displacement=displacement))
        at=base-section['address']
        need(at>=0 and section['data'][at:at+len(expected)]==expected,'Complete linked object text differs')
        for name,symbol in public.items():
            final=linked['symbols'][name]
            need(final['value']==base+symbol['value'] and all(final[k]==symbol[k] for k in ('info','other','size')),
                 'Linked export differs')
        for name,row in original['sections'].items():
            if name.startswith('.hia.'):
                need((row['type'],row['flags'],row['alignment'])==(1,0,8),'Object HIA metadata shape')
                metadata[name]=metadata.get(name,b'')+row['data']
            if row['type'] in (4,9):need(row['size']==0 or name=='.rela.text','Unexpected relocation section')
            if row['flags']&2 and name!='.text':need(row['size']==0,'Unexpected allocated data')
        intervals.append((base,base+len(expected)))
        rows.append(dict(object_sha256=sha(object_raw),base=base,text_bytes=len(expected),
                         original_text_sha256=sha(text['data']),linked_text_sha256=sha(expected),relocations=relocations))
    need(len(rows)==2 and public_names==set(ALL_EXPORTS),'Wrong complete graph')
    need([len(row['relocations']) for row in rows]==[4,0],'Wrong graph edges')
    need(not any(r['name'] and r['section']==0 for r in linked['records']),'Unresolved linked symbol')
    intervals.sort()
    need(intervals[0][0]==section['address'] and intervals[-1][1]==section['address']+section['size'],'Unbound text prefix/suffix')
    instructions=native.stack.decode(section['data'],section['address'],decoder);gaps=[]
    for left,right in zip(intervals,intervals[1:]):
        need(left[1]<=right[0] and right[0]-left[1]<16,'Unbound text gap')
        at=left[1]
        while at<right[0]:
            instruction=instructions[at]
            need(instruction.raw in NOPS and at+len(instruction.raw)<=right[0],'Non-NOP linker gap')
            gaps.append(dict(address=at,bytes_hex=instruction.raw.hex()));at+=len(instruction.raw)
        need(at==right[0],'Partial linker gap')
    need({n for n in linked['sections'] if n.startswith('.hia.')}==set(metadata),'Missing/extra HIA metadata')
    for name,data in metadata.items():
        row=linked['sections'][name]
        need((row['type'],row['flags'],row['alignment'],row['address'])==(1,0,8,0) and row['data']==data,
             'Complete linked metadata differs')
    return dict(objects=rows,canonical_nop_gaps=gaps,complete_text_sha256=sha(section['data']),
                complete_text_bytes=section['size'],metadata={n:dict(bytes=len(d),sha256=sha(d)) for n,d in metadata.items()})


def gate_answer(answer):
    need(answer[:8]==b'HIALVO01' and len(answer)==256,'Wrong native prelink protocol')
    need(struct.unpack_from('<3Q',answer,8)==(2,11,4),'Wrong native prelink graph counts')
    order=list(struct.unpack_from('<2Q',answer,32))
    need(order==[1,0] and answer[48:]==bytes(208),'Provider must precede caller')
    return dict(objects=2,records=11,relocations=4,order=order)


def verify_build(report):
    need(not sys.flags.optimize,'Linked replay requires assertions')
    need(report['schema']==SCHEMA and report['status']=='COMPILED','Incomplete linked build')
    need(report['exports']==ALL_EXPORTS and report['guest_executions']==0 and
         report['default_runtime_integrated'] is False and report['full_linux_acceptance']=='HOLD','Changed linked scope')
    need(report['subject_compiler_invocations']==4 and report['gate_compiler_invocations']==1 and
         report['subject_calls']==0 and report['subject_library_loads']==0,'Changed build execution counts')
    dependencies={str(p.relative_to(ROOT)):identity(p) for p in dependency_paths()}
    need(report['dependencies']==dependencies,'Changed linked build dependencies')
    for key in ('core','compiler','decoder','linker','library','helper'):
        need(report[key]==identity(report[key]['path']),'Changed linked input: '+key)
    need(report['helper']==identity(__file__),'Wrong linked build helper')
    need(native.disjoint.validate_compiler(Path(report['compiler']['path']).parent)==report['compiler_qualification'],
         'Compiler qualification changed')
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    need(report['core']['sha256']==lock['compiler_sha256'],'Changed core compiler')
    output=Path(report['output']);raws=[]
    for role in ('caller','provider'):
        row=report['objects'][role]
        need(row['source']==identity(row['source']['path']) and row['object']==identity(row['object']['path']),
             'Changed graph source/object')
        raw=Path(row['object']['path']).read_bytes();source=Path(row['source']['path']).read_bytes()
        text=elf(raw)['sections']['.text']['data']
        expected_receipt=dict(path=row['object']['path'],source_sha256=sha(source),object_sha256=sha(raw),
            text_sha256=sha(text),text_bytes=len(text),compiler_sha256=report['compiler']['sha256'],
            empty_PATH_identical_compiles=2,abi=abi_records(row['object']['path']))
        need(row['compile_receipt']==expected_receipt,'Changed graph compiler receipt')
        need((output/f'objects/{role}.hepta').read_bytes()==source,'Copied graph source differs')
        for index in range(2):
            need((output/f'objects/{role}.compile-{index}.stdout').read_bytes()==raw,'Graph recompilations differ')
            need((output/f'objects/{role}.compile-{index}.stderr').read_bytes()==b'','Graph compiler diagnostics')
        if role=='caller':inspect_caller(row['object']['path'],source)
        else:native.inspect_object(row['object']['path'],author.PROVIDER_EXPORTS)
        raws.append(raw)
    need((output/'admission/bundle.bin').read_bytes()==bundle(raws),'Admitted objects differ from link objects')
    need(type(report['prelink']['code']) is int and report['prelink']['code']==0 and report['prelink']['graph']==gate_answer((output/'admission/gate-output.bin').read_bytes()),
         'Changed prelink result')
    need(report['prelink']['immutable_link_inputs'] is True and
         report['prelink']['admitted_object_sha256']==[sha(raw) for raw in raws],'Mutable/different link inputs')
    gate_lock=native.prelink.load_lock();receipt=report['prelink']['receipt']
    gate_object=(output/'admission/gate.o').read_bytes()
    need(sha(gate_object)==gate_lock['object_sha256'] and
         (output/'admission/gate.stdout').read_bytes()==gate_object and
         (output/'admission/gate.stderr').read_bytes()==b'' and
         (output/'admission/gate.hepta').read_bytes()==native.prelink.SOURCE.read_bytes(),
         'Saved native gate compilation differs')
    gate_text=elf((output/'admission/gate.so').read_bytes())['sections']['.text']['data']
    need(sha(gate_text)==gate_lock['text_sha256'] and gate_text==elf(gate_object)['sections']['.text']['data'],
         'Saved linked gate text differs')
    need(receipt['source_sha256']==gate_lock['source_sha256'] and receipt['object_sha256']==gate_lock['object_sha256'] and
         receipt['loaded_complete_text_sha256']==gate_lock['text_sha256'] and receipt['loaded_complete_text_unchanged'] is True,
         'Changed gate qualification')
    need(report['binding']==bind_text(raws,report['library']['path'],report['decoder']['path']),'Changed complete text binding')
    linked=elf(Path(report['library']['path']).read_bytes())
    need(report['stack']==native.reconstruct_stack(linked,ALL_EXPORTS,report['decoder']['path']),
         'Saved whole-call-graph stack differs')
    need(set(report['artifacts'])=={str(p.relative_to(output)) for p in output.rglob('*') if p.is_file() and p.name!='report.json'},
         'Changed artifact inventory')
    for name,row in report['artifacts'].items():need(identity(output/name)==row,'Changed linked artifact: '+name)
    return linked


def build(output,core_compiler,compiler_directory,*,caller=author.SOURCE,provider=author.PROVIDER):
    need(not sys.flags.optimize and sys.platform=='linux' and platform.machine().lower() in ('x86_64','amd64'),
         'Linux x86-64 without optimized assertions required')
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    core=Path(core_compiler).resolve();directory=Path(compiler_directory).resolve();compiler=directory/'compiler-rebuilt-2'
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),exports=ALL_EXPORTS,
                subject_calls=0,subject_library_loads=0,guest_executions=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')
    try:
        report.update(core=identity(core),compiler=identity(compiler),helper=identity(__file__),
            compiler_qualification=native.disjoint.validate_compiler(directory),
            dependencies={str(p.relative_to(ROOT)):identity(p) for p in dependency_paths()})
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        need(report['core']['sha256']==lock['compiler_sha256'],'Wrong core compiler')
        objects=output/'objects';admission=output/'admission';objects.mkdir();admission.mkdir();report['objects']={};paths=[]
        for role,source in (('caller',Path(caller).resolve()),('provider',Path(provider).resolve())):
            row=native.compile_twice(compiler,objects,role,source.read_bytes());path=Path(row['path']);paths.append(path)
            report['objects'][role]=dict(source=identity(source),object=identity(path),compile_receipt=row)
            if role=='caller':inspect_caller(path,source.read_bytes())
            else:native.inspect_object(path,author.PROVIDER_EXPORTS)
        with sealed_objects(paths,[identity(p)['sha256'] for p in paths]) as sealed:
            gate_library,gate,receipt=native.prelink.load_gate(admission,core)
            payload=bundle(sealed['payloads']);code,answer,workspace=gate_call(gate,payload)
            for name,data in (('bundle.bin',payload),('gate-output.bin',answer),('gate-workspace.bin',workspace)):
                (admission/name).write_bytes(data)
            need(code==0,'Native prelink refused graph')
            report['prelink']=dict(code=code,receipt=receipt,graph=gate_answer(answer),
                immutable_link_inputs=True,admitted_object_sha256=sealed['sha256'],seals=sealed['seals'])
            linker=shutil.which('ld');need(linker is not None,'GNU ld required');report['linker']=identity(linker)
            library=output/'subject.so'
            argv=[linker,'-shared','--no-undefined','-Bsymbolic','--hash-style=gnu','--build-id=none','-z','noexecstack',
                  '-o',str(library),*map(str,sealed['paths'])]
            result=subprocess.run(argv,pass_fds=sealed['descriptors'],capture_output=True,timeout=60)
            (output/'link.stdout').write_bytes(result.stdout);(output/'link.stderr').write_bytes(result.stderr)
            save(output/'link.json',dict(argv=argv,exit_code=result.returncode,linker=identity(linker)))
            need(result.returncode==0 and result.stderr==b'','Graph linking failed')
            verify_originals(paths,sealed['payloads'])
        decoder=shutil.which('objdump');need(decoder is not None,'GNU objdump required')
        report.update(library=identity(library),decoder=identity(decoder))
        report['binding']=bind_text([p.read_bytes() for p in paths],library,decoder)
        report['stack']=native.reconstruct_stack(elf(library.read_bytes()),ALL_EXPORTS,decoder)
        report['artifacts']={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file()}
        report.update(status='COMPILED',subject_compiler_invocations=4,gate_compiler_invocations=1)
        verify_build(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',report)
    return report


class Loaded:
    def __init__(self,report):
        self.parsed=verify_build(report);self.library=C.CDLL(report['library']['path']);self.functions={}
        for name,spec in ALL_EXPORTS.items():
            function=getattr(self.library,name)
            function.argtypes=[typ for code in spec['parameters']
                for typ in ((C.c_void_p,C.c_size_t) if code in (6,7) else (C.c_uint64,))]
            function.restype=C.c_uint64;self.functions[name]=function
        first=next(iter(self.functions));address=C.cast(self.functions[first],C.c_void_p).value
        self.text=self.parsed['sections']['.text']['data']
        self.address=address-self.parsed['symbols'][first]['value']+self.parsed['sections']['.text']['address']
        self.check()
    def check(self):need(C.string_at(self.address,len(self.text))==self.text,'Loaded graph text changed')
    def __getitem__(self,name):return self.functions[name]
