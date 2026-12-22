#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual wait4 calls and retained-provider differential checks on all root bytes.

The shared graph contains the same 101 original objects and appended caller as
the separately verified image. No privileged provider is replaced. Only the
wait4 no-child route, ordinary identity/unknown routes and early shape/frame
refusals execute here. Actual VM/usercopy paths belong to the guest campaign.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import gzip
import importlib
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 native qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_wait4_nochild_oracle as oracle
import build_disk_init_wait4_nochild_runtime as image_owner
require,same,identity,sha=image_owner.require,image_owner.same,image_owner.identity,image_owner.sha
SCHEMA='heptakernel.disk-init-wait4-nochild-host.v1'
IDENTITIES={39:1,186:1,110:0,102:0,104:0,107:0,108:0}
# Preserve x32 and the sign bits of the low syscall word.  Neither the x32
# alias of wait4 nor a negative low32 number may enter the no-child route.
UNKNOWN=(56,57,58,435,9999,0xffffffff,0x4000003d,0x8000003d,0xffffff3d)
ORDINARY=tuple(IDENTITIES)+UNKNOWN
# These numbers are exercised only with invalid root lengths in this harness.
# Full production syscall behavior is observed in the separate guest campaign.
SHAPE_NUMBERS=(0,1,2,3,4,5,6,8,9,10,11,16,17,18,19,20,32,33,39,60,
               61,72,77,79,102,104,107,108,110,186,231,257,262,292,295,296,327,328)
HIGHS=(0,1<<32,1<<63,0xffffffff00000000)


def json_line(stream,value):
    stream.write(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n')


def with_tails(before):
    return tuple(value+bytes((i*17+j*7+29)%251 for j in range(17+i*5)) for i,value in enumerate(before))


def captured_sources(image):
    rows=dict(image['source_inputs'])
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if not filename:
            continue
        path=Path(filename).resolve()
        if path.is_file() and (path.is_relative_to(ROOT) or path.is_relative_to(image_owner.BASELINE_ROOT)):
            rows[str(path)]=identity(path)
    rows[str(Path(__file__).resolve())]=identity(__file__)
    return dict(sorted(rows.items()))


def bind_shared(inventory,path):
    """Bind every original text byte, external relocation, export and metadata."""
    raw=Path(path).read_bytes()
    require(raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',raw,16)==(3,62),
            'Expected an x86-64 shared image')
    final=image_owner.native.object_elf(raw);sections=final['sections'];text=sections['.text']
    require(text['type']==1 and text['flags']&7==6,'Shared text flags differ')
    for name,section in sections.items():
        if section['type'] in (4,9):
            require(section['size']==0,'Runtime relocations are forbidden: '+name)
        if name in ('.init','.fini','.init_array','.fini_array','.preinit_array'):
            require(section['size']==0,'Load-time executable callback is forbidden')
    dynamic=sections.get('.dynamic')
    if dynamic:
        require(dynamic['stride']==16,'Unexpected dynamic table')
        tags=[struct.unpack_from('<QQ',dynamic['data'],at)[0] for at in range(0,dynamic['size'],16)]
        require(1 not in tags,'Shared graph must not load an external dependency')
    require(not [r for r in final['records'] if r['name'] and r['section']==0 and r['info']>>4 in (1,2)],
            'Shared graph has unresolved imports')
    bound=[];metadata={};all_exports={}
    for index,(name,digest) in enumerate(zip(inventory['object_paths'],inventory['object_sha256'],strict=True)):
        payload=Path(name).read_bytes();require(sha(payload)==digest,'Original object changed')
        original=image_owner.native.object_elf(payload);part=original['sections']['.text']
        exports={n:r for n,r in original['symbols'].items() if r['info']==18 and r['section']==part['index']}
        require(exports,'Native object has no global function owner')
        bases=set()
        for export,symbol in exports.items():
            require(export not in all_exports,'Duplicate global native provider')
            actual=final['symbols'][export]
            require(actual['section']==text['index'] and all(actual[k]==symbol[k] for k in ('info','other','size')),
                    'Shared export ABI geometry differs')
            bases.add(actual['value']-symbol['value']);all_exports[export]=index
        require(len(bases)==1,'Original object exports disagree on text base')
        base=bases.pop();wanted=bytearray(part['data']);relocations=[];touched=set()
        for section_name,section in original['sections'].items():
            if section['flags']&2 and section['size']:
                require(section_name=='.text','Unexpected allocated native input section')
            if section['type'] not in (4,9) or not section['size']:
                continue
            require(section_name=='.rela.text' and section['type']==4 and section['stride']==24,
                    'Unexpected native relocation section')
            for at in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                kind=info&0xffffffff;symbol=original['records'][info>>32]
                require(kind in (2,4) and 0<=offset and offset+4<=len(wanted),
                        'Unexpected host relocation encoding')
                span=set(range(offset,offset+4));require(not span&touched,'Overlapping relocation');touched|=span
                if symbol['section']==part['index']:
                    target=base+symbol['value']
                else:
                    require(symbol['section']==0 and symbol['name'] in final['symbols'],'Unresolved provider')
                    selected=final['symbols'][symbol['name']]
                    require(selected['info']==18 and selected['section']==text['index'],'Provider is not native text')
                    target=selected['value']
                displacement=target+addend-base-offset
                require(-(1<<31)<=displacement<(1<<31),'Host relocation overflows')
                struct.pack_into('<i',wanted,offset,displacement)
                relocations.append(dict(offset=offset,type=kind,addend=addend,target=symbol['name'],address=target))
        start=base-text['address'];require(0<=start and start+len(wanted)<=text['size'],'Native text escaped shared image')
        same(text['data'][start:start+len(wanted)],bytes(wanted),'Complete linked native text differs')
        bound.append(dict(index=index,path=name,object_sha256=digest,text_base=base,text_bytes=len(wanted),
                          loaded_text_sha256=sha(wanted),exports=sorted(exports),relocations=relocations))
        for section_name,section in original['sections'].items():
            if not section_name.startswith('.hia.'):
                continue
            require(section['type']==1 and section['flags']==0,'Native metadata flags differ')
            row=metadata.setdefault(section_name,dict(data=bytearray(),alignment=1,inputs=[]))
            alignment=section['alignment'];require(alignment>0 and alignment&(alignment-1)==0,'Metadata alignment differs')
            row['data'].extend(bytes((-len(row['data']))%alignment))
            row['inputs'].append(dict(object_index=index,offset=len(row['data']),bytes=section['size'],sha256=sha(section['data'])))
            row['data'].extend(section['data']);row['alignment']=max(row['alignment'],alignment)
    require(len(bound)==102 and all(a['text_base']+a['text_bytes']<=b['text_base'] for a,b in zip(bound,bound[1:])),
            'Native input order or complete text spans changed')
    require(set(metadata)=={n for n in sections if n.startswith('.hia.')},'Shared metadata inventory changed')
    summaries={}
    for name,row in metadata.items():
        actual=sections[name]
        require(actual['type']==1 and actual['flags']==0 and actual['alignment']==row['alignment'] and
                actual['data']==row['data'],'Complete shared metadata differs: '+name)
        summaries[name]=dict(bytes=len(row['data']),sha256=sha(row['data']),inputs=row['inputs'])
    require(all_exports[image_owner.PREDECESSOR]==75 and all_exports[image_owner.EXPORT]==101,'Entry owner changed')
    return dict(status='BOUND',native_objects=bound,metadata=summaries,global_exports=all_exports,
                complete_text_bytes=text['size'],complete_text_sha256=sha(text['data']),
                original_provider_objects_retained=101,no_substitute_provider=True),final


def differential_campaign():
    result=[]
    for number in ORDINARY:
        for high in HIGHS:
            result.append(dict(label=f'ordinary/{number}/{high}',before=oracle.roots(number=high|number),
                               lengths=oracle.SIZES,expected_linux=IDENTITIES.get(number,-38)))
    # Shape refusal takes precedence over stopped-process, malformed capture,
    # invalid options, and unsafe pointers for every existing route family.
    for number in SHAPE_NUMBERS:
        before=list(oracle.roots(number=number,pid=0x80000000,options=4,status=oracle.MASK64,rusage=1))
        before[0]=oracle.changed(before[0],128,0);before[2]=oracle.changed(before[2],79280,1)
        for root,extent in enumerate(oracle.SIZES):
            for delta in (-1,1):
                lengths=list(oracle.SIZES);lengths[root]=extent+delta
                result.append(dict(label=f'shape-priority/{number}/{root}/{delta}',before=tuple(before),
                                   lengths=tuple(lengths),expected_status=1,unchanged=True))
    for number in ORDINARY:
        before=oracle.roots(number=number)
        for at,value in ((128,0),(152,0),(120,4095),(144,1<<47),(136,2),(136,0x80000202),(96,0),(32,0)):
            result.append(dict(label=f'capture/{number}/{at}/{value}',
                before=(oracle.changed(before[0],at,value),before[1],before[2]),lengths=oracle.SIZES))
        for at in (79280,79288,79296,79304):
            result.append(dict(label=f'process/{number}/{at}',
                before=(before[0],before[1],oracle.changed(before[2],at,1)),lengths=oracle.SIZES,
                expected_status=17,unchanged=True))
    return result


class Guarded:
    def __init__(self,payload,index):
        self.prefix=bytes((i*11+index*17+37)%251 for i in range(64))
        self.suffix=bytes((i*13+index*23+51)%251 for i in range(64))
        self.size=len(payload);self.before=self.prefix+payload+self.suffix
        self.memory=C.create_string_buffer(self.before,len(self.before))
        self.address=C.addressof(self.memory);self.pointer=self.address+64
    def all(self):return C.string_at(self.address,len(self.before))
    def payload(self):
        raw=self.all();require(raw[:64]==self.prefix and raw[-64:]==self.suffix,'Root allocation guard changed')
        return raw[64:-64]


def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),commands=[],native_calls_attempted=0,native_calls_completed=0,
        wait4_oracle_calls=0,differential_pairs=0,complete_root_bytes_compared=0,guard_bytes_compared=0,
        compiler_invocations=0,guest_executions=0,actual_privileged_instructions=0,full_linux_acceptance='HOLD',
        default_runtime_integrated=False,providers_replaced=False)
    allocations=[];save=lambda:image_owner.write_json(output/'report.json',report)
    try:
        require(C.sizeof(C.c_size_t)==C.sizeof(C.c_void_p)==8 and sys.byteorder=='little','Host ABI differs')
        image_path=args.image_report.resolve();image_bytes=image_path.read_bytes();image=json.loads(image_bytes)
        # This calls the untouched original101 verifier, complete source checks,
        # old/new linked-byte binding, and full static stack proof again.
        report['image_readback']=image_owner.verify(image)
        report['image_report']=identity(image_path)
        require(image_path.read_bytes()==image_bytes,'Image report changed during readback')
        inventory=image['inventory'];sources=captured_sources(image);report['source_inputs']=sources
        inputs=output/'inputs';inputs.mkdir()
        for path,row in sources.items():
            p=Path(path);relative=(Path('candidate')/p.relative_to(ROOT) if p.is_relative_to(ROOT)
                                  else Path('original')/p.relative_to(image_owner.BASELINE_ROOT))
            destination=inputs/relative;destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(image_owner.read_receipt(row))
        report['inventory']=inventory;shared=output/'wait4-nochild-complete.so'
        with image_owner.sealed_objects(inventory['object_paths'],inventory['object_sha256']) as objects:
            image_owner.run(output,'link-shared',[image['tools']['ld']['path'],'-shared','-Bsymbolic','--no-undefined',
                '-z','text','-z','noexecstack','-o',shared,*objects['paths']],report['commands'],pass_fds=objects['descriptors'])
            image_owner.verify_originals(inventory['object_paths'],objects['payloads'])
            report['sealing']=dict(object_sha256=objects['sha256'],seals=objects['seals'],descriptors=list(objects['descriptors']))
        require(not image_owner.run(output,'undefined',[image['tools']['nm']['path'],'-u',shared],report['commands']).strip(),
                'Shared graph has unresolved imports')
        binding,parsed=bind_shared(inventory,shared);report.update(shared=identity(shared),shared_binding=binding)
        library=C.CDLL(str(shared));functions={}
        for name in (image_owner.EXPORT,image_owner.PREDECESSOR):
            function=getattr(library,name);function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint32
            functions[name]=function
        load=C.cast(functions[image_owner.EXPORT],C.c_void_p).value-parsed['symbols'][image_owner.EXPORT]['value']
        text=parsed['sections']['.text'];require(C.string_at(load+text['address'],text['size'])==text['data'],
                                              'Loaded complete graph differs from verified shared text')
        require(C.cast(functions[image_owner.PREDECESSOR],C.c_void_p).value==load+parsed['symbols'][image_owner.PREDECESSOR]['value'],
                'Retained provider address differs')
        report['loaded_binding']=dict(base=load,bytes=text['size'],sha256=sha(text['data']),whole_text_equal=True)
        counts=collections.Counter();journal=(output/'journal.jsonl').open('w',encoding='utf-8',buffering=1)
        with journal,gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8',compresslevel=6) as trace:
            def invoke(label,provider,before,lengths):
                ordinal=report['native_calls_attempted']
                buffers=[Guarded(value,ordinal*3+i) for i,value in enumerate(before)]
                spans=sorted((b.address,b.address+len(b.before)) for b in buffers)
                require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),'Native roots overlap')
                report['native_calls_attempted']+=1
                row=dict(index=ordinal,label=label,provider=provider,lengths=list(lengths),
                         root_addresses=[b.pointer for b in buffers],before_sha256=[sha(x) for x in before])
                json_line(journal,dict(event='before-call',**row));start=time.monotonic_ns()
                arguments=[x for b,length in zip(buffers,lengths,strict=True) for x in (b.pointer,length)]
                status=int(functions[provider](*arguments));elapsed=time.monotonic_ns()-start
                after=tuple(b.payload() for b in buffers);report['native_calls_completed']+=1
                json_line(journal,dict(event='after-call',index=ordinal,status=status,after_sha256=[sha(x) for x in after],elapsed_ns=elapsed))
                json_line(trace,dict(**row,status=status,elapsed_ns=elapsed,
                    before=[x.hex() for x in before],after=[x.hex() for x in after],
                    allocations=[dict(address=b.address,pointer=b.pointer,bytes=len(b.before),prefix=b.prefix.hex(),
                                      suffix=b.suffix.hex(),before=b.before.hex(),after=b.all().hex()) for b in buffers]))
                allocations.extend(dict(call=ordinal,root=i,address=b.address,pointer=b.pointer,bytes=len(b.before),
                                        abi_bytes=oracle.SIZES[i],backing_bytes=b.size) for i,b in enumerate(buffers))
                report['complete_root_bytes_compared']+=sum(map(len,after));report['guard_bytes_compared']+=3*128
                return status,after
            for case in oracle.campaign():
                before=with_tails(case['before']);expected_status,expected,info=oracle.prediction(before,case['lengths'])
                status,after=invoke(case['label'],image_owner.EXPORT,before,case['lengths'])
                same(status,expected_status,'Component result differs: '+case['label'])
                same(after,expected,'Complete oracle roots differ: '+case['label'])
                counts['component/'+str(status)]+=1
                if info['linux_return_present']:counts['linux/'+str(info['linux_result'])]+=1
                report['wait4_oracle_calls']+=1
            for case in differential_campaign():
                before=with_tails(case['before'])
                old_status,old_after=invoke(case['label']+'/retained',image_owner.PREDECESSOR,before,case['lengths'])
                new_status,new_after=invoke(case['label']+'/candidate',image_owner.EXPORT,before,case['lengths'])
                same((new_status,new_after),(old_status,old_after),'Actual predecessor differential differs: '+case['label'])
                if 'expected_status' in case:same(new_status,case['expected_status'],'Refusal status differs')
                if case.get('unchanged'):same(new_after,before,'Early refusal wrote a root')
                if 'expected_linux' in case:
                    same(new_status,0,'Ordinary provider did not complete');same(oracle.u64(new_after[0],112),
                        case['expected_linux']&oracle.MASK64,'Ordinary Linux result differs')
                report['differential_pairs']+=1
        require(report['wait4_oracle_calls']==len(oracle.campaign())==2380,'Oracle campaign was filtered')
        require(report['differential_pairs']==len(differential_campaign()),'Differential campaign was filtered')
        require(report['native_calls_attempted']==report['native_calls_completed']==
                report['wait4_oracle_calls']+2*report['differential_pairs'],'Native counters differ')
        same(C.string_at(load+text['address'],text['size']),text['data'],'Loaded native text changed during calls')
        same(identity(shared),report['shared'],'Shared file changed during calls')
        for path,row in sources.items():same(identity(path),row,'Source changed during host execution')
        for path,digest in zip(inventory['object_paths'],inventory['object_sha256'],strict=True):
            require(sha(Path(path).read_bytes())==digest,'Native provider object changed during calls')
        report.update(status='PASS',counts=dict(counts),ordinary_differential_numbers=list(ORDINARY),
                      shape_refusal_numbers=list(SHAPE_NUMBERS),source_and_objects_reread=True,
                      complete_loaded_text_reread=True,unsafe_privileged_routes_not_executed=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        image_owner.write_json(output/'allocations.json',allocations)
        for name in ('calls.jsonl.gz','journal.jsonl','allocations.json'):
            if (output/name).exists():report.setdefault('artifacts',{})[name]=identity(output/name)
        save()
    return report


def verify_saved(path):
    path=Path(path).resolve();report_bytes=path.read_bytes();report=json.loads(report_bytes)
    require(report['schema']==SCHEMA and report['status']=='PASS','Expected a completed host campaign')
    output=Path(report['output']);require(output==path.parent,'Host output path differs')
    image=json.loads(image_owner.read_receipt(report['image_report']))
    image_owner.verify(image)
    require(report['compiler_invocations']==report['guest_executions']==report['actual_privileged_instructions']==0,
            'Host report promoted compilation or guest execution')
    require(report['providers_replaced'] is False and report['default_runtime_integrated'] is False and
            report['full_linux_acceptance']=='HOLD','Host scope changed')
    require(report['source_and_objects_reread'] is True and report['complete_loaded_text_reread'] is True and
            report['unsafe_privileged_routes_not_executed'] is True,'Host completion checks missing')
    for source,row in report['source_inputs'].items():
        p=Path(source);relative=(Path('candidate')/p.relative_to(ROOT) if p.is_relative_to(ROOT)
                              else Path('original')/p.relative_to(image_owner.BASELINE_ROOT))
        same((output/'inputs'/relative).read_bytes(),image_owner.read_receipt(row),'Captured host source differs')
    require(str(Path(__file__).resolve()) in report['source_inputs'],'Host verifier source is not captured')
    same(report['inventory'],image['inventory'],'Host native object inventory differs')
    binding,_=bind_shared(report['inventory'],report['shared']['path'])
    same(binding,report['shared_binding'],'Saved complete host binding differs')
    image_owner.read_receipt(report['shared'])
    for name,row in report['artifacts'].items():
        require(row['path']==str(output/name),'Host artifact escaped output');image_owner.read_receipt(row)
    for row in report['commands']:
        require(row['exit_code']==0 and row['timed_out'] is False,'Host tool did not complete')
        for stream in ('stdout','stderr'):image_owner.read_receipt(row[stream])
    same(json.loads((output/'commands.json').read_bytes()),report['commands'],'Host command journal differs')
    events=[json.loads(line) for line in (output/'journal.jsonl').read_text().splitlines()]
    allocation_rows=json.loads((output/'allocations.json').read_bytes());allocations=[]
    stimuli=[]
    for case in oracle.campaign():
        stimuli.append((case,image_owner.EXPORT,case['label'],True))
    for case in differential_campaign():
        for provider,suffix in ((image_owner.PREDECESSOR,'retained'),(image_owner.EXPORT,'candidate')):
            stimuli.append((case,provider,case['label']+'/'+suffix,False))
    require(len(events)==2*len(stimuli),'Native journal count differs')
    counts=collections.Counter();root_bytes=guard_bytes=0;previous=None
    with gzip.open(output/'calls.jsonl.gz','rt',encoding='utf-8') as trace:
        for ordinal,(case,provider,label,is_wait4) in enumerate(stimuli):
            line=trace.readline();require(line,'Missing complete native observation');row=json.loads(line)
            before=with_tails(case['before']);after=tuple(bytes.fromhex(x) for x in row['after'])
            same(tuple(bytes.fromhex(x) for x in row['before']),before,'Saved before roots differ')
            require(row['index']==ordinal and row['label']==label and row['provider']==provider and
                    row['lengths']==list(case['lengths']),'Saved call identity differs')
            require(type(row['status']) is int and 0<=row['status']<(1<<32),'Saved return is not u32')
            require(type(row['elapsed_ns']) is int and row['elapsed_ns']>=0,'Saved invocation clock differs')
            before_event=events[2*ordinal];after_event=events[2*ordinal+1]
            same(before_event,dict(event='before-call',**{key:row[key] for key in (
                'index','label','provider','lengths','root_addresses','before_sha256')}),'Before-call journal differs')
            same(after_event,dict(event='after-call',index=ordinal,status=row['status'],
                                 after_sha256=[sha(x) for x in after],elapsed_ns=row['elapsed_ns']),
                 'After-call journal differs')
            same(row['before_sha256'],[sha(x) for x in before],'Saved root identities differ')
            require(len(row['allocations'])==len(after)==3,'Saved root count differs')
            spans=[]
            for i,(allocation,before_root,after_root) in enumerate(zip(row['allocations'],before,after,strict=True)):
                prefix=bytes((j*11+(ordinal*3+i)*17+37)%251 for j in range(64))
                suffix=bytes((j*13+(ordinal*3+i)*23+51)%251 for j in range(64))
                require(allocation['prefix']==prefix.hex() and allocation['suffix']==suffix.hex() and
                        allocation['before']==(prefix+before_root+suffix).hex() and
                        allocation['after']==(prefix+after_root+suffix).hex(),'Complete guarded allocation differs')
                require(len(after_root)==len(before_root) and allocation['bytes']==len(before_root)+128 and
                        allocation['pointer']==allocation['address']+64==row['root_addresses'][i],
                        'Saved native allocation geometry differs')
                spans.append((allocation['address'],allocation['address']+allocation['bytes']))
                allocations.append(dict(call=ordinal,root=i,address=allocation['address'],pointer=allocation['pointer'],
                    bytes=allocation['bytes'],abi_bytes=oracle.SIZES[i],backing_bytes=len(before_root)))
            spans.sort();require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),'Saved native roots overlap')
            if is_wait4:
                status,wanted,info=oracle.prediction(before,case['lengths'])
                same((row['status'],after),(status,wanted),'Saved wait4 oracle mismatch: '+label)
                counts['component/'+str(status)]+=1
                if info['linux_return_present']:counts['linux/'+str(info['linux_result'])]+=1
            elif provider==image_owner.PREDECESSOR:
                previous=(row['status'],after)
            else:
                same((row['status'],after),previous,'Saved actual predecessor differential mismatch')
                if 'expected_status' in case:same(row['status'],case['expected_status'],'Saved refusal differs')
                if case.get('unchanged'):same(after,before,'Saved early refusal wrote a root')
                if 'expected_linux' in case:
                    require(row['status']==0 and oracle.u64(after[0],112)==case['expected_linux']&oracle.MASK64,
                            'Saved ordinary result differs')
            root_bytes+=sum(map(len,after));guard_bytes+=384
        require(trace.readline()=='','Extra native observations')
    same(allocations,allocation_rows,'Allocation inventory differs')
    same(dict(counts),report['counts'],'Wait4 outcome counters differ')
    expected=dict(wait4_oracle_calls=2380,differential_pairs=len(differential_campaign()),
                  native_calls_attempted=len(stimuli),native_calls_completed=len(stimuli),
                  complete_root_bytes_compared=root_bytes,guard_bytes_compared=guard_bytes)
    for name,value in expected.items():require(type(report[name]) is int and report[name]==value,'Saved counter differs: '+name)
    require(path.read_bytes()==report_bytes,'Saved host report changed during review')
    return dict(status='READBACK_PASS',observed_native_calls=len(stimuli),observed_wait4_calls=2380,
                observed_differential_pairs=len(differential_campaign()),new_native_calls=0,guest_executions=0,
                complete_root_bytes_compared=root_bytes,report=identity(path))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args()
    if args.verify_report:
        require(args.image_report is None and args.output is None,'Readback accepts only its saved report')
        print(json.dumps(verify_saved(args.verify_report),sort_keys=True));return
    require(args.image_report is not None and args.output is not None,'Image report and output are required')
    result=run(args)
    print(json.dumps({k:result[k] for k in ('status','wait4_oracle_calls','differential_pairs','native_calls_completed',
                                         'complete_root_bytes_compared','guest_executions')},sort_keys=True))


if __name__=='__main__':main()
