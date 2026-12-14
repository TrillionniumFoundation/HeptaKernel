#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary two-entry NONBLOCK owner without executing a privileged frame."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('NONBLOCK qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_nonblock.hepta'
ABI=ROOT/'compatibility/disk-init-nonblock-abi.json'
EXPORTS=('native_disk_init_nonblock_begin','native_disk_init_nonblock_end')
EXPORT=EXPORTS[0]
SCHEMA='heptakernel.disk-init-nonblock-native.v1'
SOURCE_SHA256='43b1912f0f7ff0f4f192ab381d4003789bd2ea7a68fc33b3411e994469ab4eef'
ABI_SHA256='20c40be20f203d754a998c171a7df4acd1228ae05b837df77b526e7b5da96a67'
PROVIDER_SOURCES={
    "src/disk_init_usercopy_frame.hepta": "d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e",
    "src/disk_init_vm_frame.hepta": "58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774",
    "src/x86_vfs_frame_bridge.hepta": "3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778",
    "src/x86_linux_vfs_dispatch.hepta": "0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc",
    "src/x86_vfs_open_packet.hepta": "a0bb1ddfcb41151281741bbc55fcc5f28f86aca632b7cfe5f650034d5d31448b",
    "src/x86_vfs_open_syscalls.hepta": "fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635",
    "src/x86_vfs_legacy_open.hepta": "eb451cfc06531cdf6671b5b9b437356de9c3e9f6f1f28ccbba9c1051e4e20df7",
    "src/x86_vfs_status_flags_syscalls.hepta": "a2e29f191442b21f3e7651b21f6035d21e5efdf88e5987132afc72be6deebfb5",
    "src/vfs_open_owner.hepta": "b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8",
    "src/vfs_open_owner_rwf.hepta": "916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d",
    "src/x86_vfs_lifecycle_syscalls.hepta": "f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a",
    "src/x86_vfs_dupfd_syscalls.hepta": "9e6e5956d768eb88c8a621f4a4f724bcef1be2a217bbe2c93480cea11078410e",
    "src/x86_vfs_replace_syscalls.hepta": "3b00a3a5ed73396bb08cf624694c08955b13259d36c8525e506c6811ee43d1b0",
    "src/x86_vfs_close_range_syscalls.hepta": "43ae3ed9f08d31b432b190155de3e27bfbf833d4b700e3f74fc493be577083cc",
    "src/vfs_exec_image.hepta": "1e70fed7eb3f7709f26a43e1a3d90e5a22d15ffd43ea0a41199dcc98faded39f"
}
FUNCTIONS=["native_disk_init_nonblock_begin","native_disk_init_nonblock_end","nb_flags_valid","nb_zero_words","nb_idle","nb_live_mask","nb_target","nb_has_live","nb_arg_offset","nb_owned_open","nb_active_valid","nb_begin_publish","nb_projection_valid","nb_checked_target","nb_end_plan","nb_open_plan","nb_status_plan","nb_set_plan","nb_getter_plan","nb_restore","nb_reconcile","nb_clear_transaction","nb_finish","nb_read_word","nb_write_word"]

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),
        ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths(),
        *(ROOT/name for name in PROVIDER_SOURCES)}

def source_paths():
    paths=own_source_paths()|set(disjoint.input_paths())|set(unified.prelink_input_paths())
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.disk-init-nonblock-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['profile']=='hepta.hia.program.disjoint.v1' and list(c['exports'])==list(EXPORTS)
    assert c['exports'][EXPORTS[0]]==dict(parameters=['mutbuf','mutbuf'],result='u64',machine_argument_words=4)
    assert c['exports'][EXPORTS[1]]==dict(parameters=['mutbuf','mutbuf','u32'],result='u64',machine_argument_words=5)
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[160,122880]
    assert c['context']['sidecar']==dict(offset=119040,bytes=160)
    assert c['canonical_ofd']['allowed_flags']==[0,1024] and c['nonblock_bit']==2048
    assert c['provider_sources']==PROVIDER_SOURCES
    providers={name:identity(ROOT/name) for name in PROVIDER_SOURCES}
    assert {name:row['sha256'] for name,row in providers.items()}==PROVIDER_SOURCES
    assert raw.startswith(('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n').encode())
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[name.encode() for name in FUNCTIONS]
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    assert c['closed_graph']==dict(objects=1,abi_records=2,rel32_calls=0,native_gate_capacity=24)
    assert c['ordinary_router_composition']==dict(original_objects=23,original_abi_records=53,
        original_rel32_calls=36,combined_objects=24,combined_abi_records=55,
        combined_rel32_calls=36,native_gate_capacity=24,all_original_objects_unchanged=True)
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,
        preserved_provider_sources=providers,source_only_lifecycle_and_tail_assumptions=True,
        original_provider_objects_not_built_by_this_component=True,
        whole_original_router_required_by_separate_host_campaign=True)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=elf(raw);section=parsed['sections']['.text']
    exports={name:r for name,r in parsed['symbols'].items() if r['info']==18 and r['section']==section['index']}
    assert set(exports)==set(EXPORTS)
    assert all(0<=r['value']<r['value']+r['size']<=section['size'] for r in exports.values())
    assert all(not r['size'] for r in parsed['sections'].values() if r['type'] in (4,9))
    records=abi_records(Path(row['path']));by_name={r['name']:r for r in records}
    assert len(records)==2 and set(by_name)==set(EXPORTS)
    for name,params in zip(EXPORTS,([7,7],[7,7,3])):
        record=by_name[name]
        assert (record['kind'],record['parameters'],record['result'],record['effects'],
                record['register_words'],record['calls'],record['contract'])==(2,params,1,14,len(params)+2,0,1)
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'])==(1,0,8)
    assert metadata['size']==32+2*320
    return raw,parsed,exports,records

def text_binding(caller,library):
    """Bind the one complete caller object, including both export wrappers.

    This helper can also inspect an explicit ordinary 24-object linked image.
    The native gate and separate host campaign must bind that complete inventory.
    """
    raw,parsed,exports,records=inspect_caller(caller);final=elf(Path(library).read_bytes())
    section=parsed['sections']['.text']
    bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()}
    assert len(bases)==1
    address=bases.pop()
    assert prior.fetch.disk.block.section_bytes_at(final,address,section['size'])==section['data']
    return dict(object_sha256=sha(raw),text_base=address,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        relocations=[],exports={name:dict(address=final['symbols'][name]['value'],
            object_offset=row['value'],bytes=row['size']) for name,row in exports.items()},
        abi_records=records,both_exports_bound_to_same_whole_object=True)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured={name:analyzer.function(symbols[name]) for name in EXPORTS};policy=stack.load_policy()
    worst=max(EXPORTS,key=lambda name:measured[name]['bytes'])
    standalone=measured[worst]['bytes']+8
    required=standalone*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports={name:dict(export_stack_bytes=row['bytes'],with_one_call_return_bytes=row['bytes']+8,
            critical_chain=row['chain']) for name,row in measured.items()},
        maximum_export=worst,maximum_with_one_call_return_bytes=standalone,
        required_stack_bytes=required,fixed_stack_bytes=65536,standalone_only=True,
        full_runtime_stack_proof_required=True,callback_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True,reachable_functions=len(analyzer.functions))

def compile_source(output,compiler,source,*,name='nonblock'):
    """Two identical empty-PATH compiles, including separate semantic controls."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        original_privileged_provider_host_calls=0,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        dd=Path(disjoint_compiler_dir).resolve()
        qualification=disjoint.validate_compiler(dd)
        compilers=dict(core=identity(core),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,dd/'compiler-rebuilt-2',SOURCE.read_bytes())
        inspect_caller(caller)
        paths=[caller['path']];hashes=[caller['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=1,
            external_provider_count=0,shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_binding(caller,graph['linked']['path']),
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
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    caller,graph=result['caller'],result['graph']
    raw,parsed,exports,records=inspect_caller(caller)
    assert caller['empty_PATH_identical_compiles']==2 and caller['abi']==records
    text=parsed['sections']['.text']['data']
    assert (len(text),sha(text))==(caller['text_bytes'],caller['text_sha256'])
    assert caller['source_sha256']==SOURCE_SHA256
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'nonblock.compile-{generation}.stdout']
        stderr=result['compile_files'][f'nonblock.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,2,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_binding(caller,graph['linked']['path'])
    assert elf(Path(graph['linked']['path']).read_bytes())['sections']['.hia.abi']['data']==parsed['sections']['.hia.abi']['data']
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1 and result['external_provider_count']==0
    assert result['runtime_qualified'] is False and result['original_privileged_provider_host_calls']==0
    assert result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],exports=list(EXPORTS),
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
