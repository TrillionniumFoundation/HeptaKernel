#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build callback result dispatch with the independently qualified original finish provider."""
from __future__ import annotations
import argparse,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_callback_finish_build_support as finish
from hia_link_views_support import abi_records
disjoint,stack=finish.disjoint,finish.stack
sha,identity,elf=finish.sha,finish.identity,finish.elf
unified,write_json=finish.unified,finish.write_json
SOURCE=ROOT/'src/disk_init_callback_dispatch.hepta'
ABI=ROOT/'compatibility/disk-init-callback-dispatch-abi.json'
EXPORT='native_disk_init_callback_dispatch'
PROVIDER=finish.EXPORT
CALL_TARGETS={EXPORT:[PROVIDER],PROVIDER:[]}
SCHEMA='heptakernel.disk-init-callback-dispatch-native.v1'

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),*finish.own_source_paths()}

def source_paths():
    return sorted(own_source_paths()|set(finish.source_paths()))

def source_binding():
    raw=SOURCE.read_bytes();c=json.loads(ABI.read_bytes())
    assert c['schema']=='heptakernel.disk-init-callback-dispatch-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT
    assert c['parameters']==['readbuf','mutbuf','u64','u64'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['public_register_words']==6
    assert c['normal_provider_root_bytes']==[160,512]
    assert c['provider']==PROVIDER and c['provider_source']==str(finish.SOURCE.relative_to(ROOT))
    assert c['provider_source_sha256']==sha(finish.SOURCE.read_bytes())=='ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330'
    assert c['provider_abi']==str(finish.ABI.relative_to(ROOT))
    assert c['provider_abi_sha256']==sha(finish.ABI.read_bytes())=='57680ba51706d1a559ae6d8b9384347982ea2bbd748d99a691e3a84669be3693'
    provider=finish.source_binding()
    assert c['provider_results']==[provider['contract']['success'],provider['contract']['shape_refusal']]==[0,-22]
    assert (c['bridge_classification_bits'],c['terminal_bridge_low32'],c['terminal_action'],
            c['normal_bridge_low32'],c['reserved_provider_result'],c['provider_protocol_refusal'])==(32,16,16,0,16,-71)
    assert c['decision_order']==[
        'bridge low32 equals16: return canonical u64 terminal action16 without inspecting roots',
        'bridge low32 nonzero: return original full u64 bridge status without inspecting roots',
        'bridge low32 equals0: call unchanged finish provider exactly once with original roots and frame scalar',
        'provider exact u64 result16: refuse with full u64 -71 to prevent terminal-action collision',
        'all other provider results: return original full u64 provider status']
    assert c['closed_graph']==dict(objects=2,abi_records=3,rel32_calls=1,native_gate_capacity=24)
    for key in ('terminal_and_bridge_error_before_root_shape_check_or_access',
                'only_original_provider_admits_normal_root_shapes','complete_frame_root_unchanged',
                'original_provider_body_and_specification_unchanged','full_u64_nonterminal_diagnostics',
                'provider_effects_preserved_without_rollback','terminal_action_requires_exact_u64_match_in_caller',
                'frame_address_is_opaque_scalar'):
        assert c[key] is True
    for key in ('frame_scalar_dereferenced','frame_address_matches_root_proved','privileged_operations',
                'intermediate_publication_order_observed','field_updates_are_atomic',
                'runtime_qualified','host_physical_authority_claimed'):
        assert c[key] is False
    assert len(c['caller_preconditions'])==7 and all(isinstance(x,str) and x for x in c['caller_preconditions'])
    assert c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[EXPORT.encode()]
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[PROVIDER.encode()]
    assert raw.count(b'"function":"'+PROVIDER.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.',b'borrow.'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,original_provider=provider)

def text_bindings(rows,library):
    final=elf(Path(library).read_bytes());result={};intervals=[]
    assert set(rows)==set(CALL_TARGETS)
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=elf(raw);section=parsed['sections']['.text']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)=={name}
        address=final['symbols'][name]['value']-exports[name]['value']
        wanted=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocation['size']==24*len(CALL_TARGETS[name])
        assert all(not v['size'] or n=='.rela.text' for n,v in parsed['sections'].items() if v['type'] in (4,9))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in CALL_TARGETS[name]
            destination=final['symbols'][target]['value'];displacement=destination+addend-address-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert [r['target'] for r in calls]==CALL_TARGETS[name]
        assert finish.prior.fetch.disk.block.section_bytes_at(final,address,len(wanted))==wanted
        intervals.append((address,address+len(wanted)))
        result[name]=dict(object_sha256=sha(raw),text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]);policy=stack.load_policy()
    standalone=measured['bytes']+8
    required=standalone*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        export_stack_bytes=measured['bytes'],with_one_call_return_bytes=standalone,
        required_stack_bytes=required,fixed_stack_bytes=65536,standalone_only=True,
        full_runtime_stack_proof_required=True,callback_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])

def provider_build(output,*,core_compiler,disjoint_compiler_dir,original_provider_report=None):
    if original_provider_report is None:
        original=finish.build(Path(output)/'original-finish',core_compiler=core_compiler,
            disjoint_compiler_dir=disjoint_compiler_dir)
        receipt=identity(Path(output)/'original-finish/report.json')
    else:
        path=Path(original_provider_report).resolve()
        receipt=identity(path)
        raw=path.read_bytes()
        assert len(raw)==receipt['bytes'] and sha(raw)==receipt['sha256']
        original=json.loads(raw)
        assert path==(Path(original['output'])/'report.json').resolve()
        finish.verify(original)
        assert identity(path)==receipt
    assert original['compilers']==dict(core=identity(Path(core_compiler).resolve()),
        disjoint=identity(Path(disjoint_compiler_dir).resolve()/'compiler-rebuilt-2'))
    assert json.loads(Path(receipt['path']).read_bytes())==original
    assert identity(receipt['path'])==receipt
    return original,receipt

def build(output,*,core_compiler,disjoint_compiler_dir,original_provider_report=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        original,provider_receipt=provider_build(output,core_compiler=core_compiler,
            disjoint_compiler_dir=disjoint_compiler_dir,original_provider_report=original_provider_report)
        core=Path(original['compilers']['core']['path'])
        compiler=Path(original['compilers']['disjoint']['path'])
        objects=output/'objects';objects.mkdir()
        caller=unified.strict.compile_twice(compiler,objects,'callback-dispatch',SOURCE.read_bytes())
        provider=original['caller']
        rows=[caller,provider];paths=[r['path'] for r in rows];hashes=[r['object_sha256'] for r in rows]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            providers={PROVIDER:provider},original_provider_build=original,
            original_provider_report=provider_receipt,
            compilers=original['compilers'],compiler_qualification=original['compiler_qualification'],
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=2,
            original_provider_count=1,provider_object_shared_without_recompilation=True,
            shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller,PROVIDER:provider},graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    original=finish.verify(result['original_provider_build'])
    assert Path(result['original_provider_report']['path']).resolve()==(Path(original['output'])/'report.json').resolve()
    assert identity(result['original_provider_report']['path'])==result['original_provider_report']
    assert json.loads(Path(result['original_provider_report']['path']).read_bytes())==original
    assert result['compilers']==original['compilers']
    assert result['compiler_qualification']==original['compiler_qualification']
    assert result['providers']=={PROVIDER:original['caller']}
    caller,graph=result['caller'],result['graph'];provider=result['providers'][PROVIDER]
    raw=Path(caller['path']).read_bytes();assert sha(raw)==caller['object_sha256']
    assert caller['empty_PATH_identical_compiles']==2
    text=elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(caller['text_bytes'],caller['text_sha256'])
    records=abi_records(Path(caller['path']));assert records==caller['abi'] and len(records)==2
    expected=[dict(kind=2,name=EXPORT,parameters=[6,7,1,1],result=1,effects=14,register_words=6,calls=0,contract=1),
        dict(kind=1,name=PROVIDER,parameters=[6,7,1],result=1,effects=14,register_words=5,calls=1,contract=1)]
    assert [{key:r[key] for key in e} for r,e in zip(records,expected,strict=True)]==expected
    assert caller['source_sha256']==sha(SOURCE.read_bytes())
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'callback-dispatch.compile-{generation}.stdout']
        stderr=result['compile_files'][f'callback-dispatch.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    rows=[caller,provider]
    assert graph['object_paths']==[r['path'] for r in rows] and graph['object_sha256']==[r['object_sha256'] for r in rows]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller,PROVIDER:provider},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==2 and result['original_provider_count']==1
    assert result['provider_object_shared_without_recompilation'] is True
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--original-provider-report',type=Path)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir,
        original_provider_report=args.original_provider_report)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
