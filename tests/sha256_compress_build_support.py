#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the one-block SHA-256 compression primitive with exact native custody."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('SHA-256 compression qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/sha256_compress.hepta'
ABI=ROOT/'compatibility/sha256-compress-abi.json'
EXPORT='native_sha256_compress'
CALL_TARGETS={EXPORT:[]}
SCHEMA='heptakernel.sha256-compress-native.v1'

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),
        ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths()}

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
    raw=SOURCE.read_bytes();c=json.loads(ABI.read_bytes())
    assert c['schema']=='heptakernel.sha256-compress-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT
    assert c['parameters']==['readbuf','mutbuf','mutbuf'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['register_words']==6
    assert c['exact_root_bytes']==[64,32,256]
    assert c['roots']==[
        dict(name='message',bytes=64,access='read',encoding='16 big-endian 32-bit message words'),
        dict(name='state',bytes=32,access='read-write',encoding='8 little-endian 32-bit chaining words'),
        dict(name='workspace',bytes=256,access='write then read',
             encoding='64 little-endian 32-bit message-schedule words')]
    assert (c['success'],c['shape_refusal'],c['rounds'],c['addition_modulus'])==(0,-22,64,'2^32')
    assert c['closed_graph']==dict(objects=1,abi_records=1,rel32_calls=0,native_gate_capacity=24)
    assert c['external_imports']==[]
    for name in ('shape_refusal_before_any_read_or_write','physical_disjointness_is_caller_precondition',
                 'read_root_unchanged','workspace_fully_defined_on_success',
                 'arbitrary_chaining_state_supported','one_512_bit_block_per_call'):
        assert c[name] is True
    for name in ('workspace_cleared_on_return','message_padding_performed','initial_state_installed',
                 'final_digest_encoding_performed','privileged_operations','runtime_qualified',
                 'security_certification_claimed','constant_time_verified'):
        assert c[name] is False
    assert c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert c['specification']==dict(publisher='NIST',publication='FIPS PUB 180-4, August 2015',
        url='https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf',
        sections=['4.1.2','4.2.2','6.2.2'])
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    functions=[EXPORT,'sha256_read_be32','sha256_read_le32','sha256_write_le32',
        'sha256_rotr32','sha256_small0','sha256_small1','sha256_big0','sha256_big1',
        'sha256_choose','sha256_majority','sha256_round_constant']
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[n.encode() for n in functions]
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c)


def text_bindings(rows,library):
    final=elf(Path(library).read_bytes());result={};intervals=[]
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
        assert [row['target'] for row in calls]==CALL_TARGETS[name]
        assert prior.fetch.disk.block.section_bytes_at(final,address,len(wanted))==wanted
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
    boot=measured['bytes']+8
    required=boot*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        export_stack_bytes=measured['bytes'],with_one_boot_call_return_bytes=boot,
        required_stack_bytes=required,fixed_stack_bytes=65536,runtime_stack_binding_qualified=False,standalone_export_only=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,full_linux_acceptance='HOLD')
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
        caller=unified.strict.compile_twice(dd/'compiler-rebuilt-2',objects,'sha256-compress',SOURCE.read_bytes())
        paths=[caller['path']];hashes=[caller['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=1,
            external_provider_count=0,shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller},graph['linked']['path']),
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
    raw=Path(caller['path']).read_bytes();assert sha(raw)==caller['object_sha256']
    assert caller['empty_PATH_identical_compiles']==2
    text=elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(caller['text_bytes'],caller['text_sha256'])
    assert abi_records(Path(caller['path']))==caller['abi']
    assert caller['source_sha256']==sha(SOURCE.read_bytes())
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'sha256-compress.compile-{generation}.stdout']
        stderr=result['compile_files'][f'sha256-compress.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1 and result['external_provider_count']==0
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
