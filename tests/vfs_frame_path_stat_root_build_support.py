#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the additive root-stat frame with all its real ordinary HIA providers."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root path-stat frame qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_vfs_frame_path_stat_root as author
import vfs_path_stat_root_build_support as component
import build_hia_linux_vfs_dispatch as native
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_disjoint as disjoint
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records,bundle

SOURCE,ABI,EXPORT=author.SOURCE,author.ABI,author.EXPORT
identity,sha,write_json=component.identity,component.sha,component.write_json
LEAVES={'packet':ROOT/'src/x86_vfs_open_packet.hepta',
        'staging':ROOT/'src/x86_vfs_user_staging.hepta'}


def source_paths():
    paths=set(component.source_paths())|{SOURCE,ABI,Path(author.__file__).resolve(),
        Path(__file__).resolve(),Path(native.__file__).resolve(),*LEAVES.values(),
        *native.prelink_input_paths(),author.predecessor.COMPONENT_SOURCE,author.predecessor.COMPONENT_ABI}
    paths.update(ROOT/name for name in author.PINS)
    # Previous authors read these fixed files without importing their modules.
    paths.update(author.predecessor_metadata.PINNED)
    paths.update(author.predecessor_metadata.previous.PINNED)
    paths.add(ROOT/'compatibility/linux-source-lock.json')
    for support in (views,subviews,disjoint):paths.update(support.input_paths())
    return sorted(paths)


def binding():
    contract=author.check();source=SOURCE.read_bytes()
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['exact_root_bytes']==[160,4096,13712] and contract['result']=='u32'
    assert author.undo(source)==author.OLD_SOURCE.read_bytes()
    assert contract['source_counts']['public_abi_records']==6
    assert contract['source_counts']['external_call_sites']==6
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(Path(author.__file__).resolve()),
        contract=contract,complete_owner_body_unchanged=True,complete_predecessor_inverse=True)


def inspect_frame(path,contract):
    rows=abi_records(Path(path));expected=contract['expected_records']
    assert len(rows)==6 and {row['name'] for row in rows}==set(expected)
    for row in rows:
        assert {key:row[key] for key in expected[row['name']]}==expected[row['name']]
    assert elf(Path(path).read_bytes())['sections']['.rela.text']['size']==6*24
    return rows


def closure(paths):
    exports={};imports=[];records=[]
    for path in paths:
        for row in abi_records(Path(path)):
            records.append(row)
            assert row['contract']==1 and row['register_words']<=6
            if row['kind']==2:
                assert row['name'] not in exports,'Duplicate native export'
                exports[row['name']]=row
            else:
                assert row['kind']==1;imports.append(row)
    for row in imports:
        provider=exports[row['name']]
        for key in ('parameters','result','effects','register_words','contract'):
            assert row[key]==provider[key],(row['name'],key)
    return dict(objects=len(paths),records=len(records),exports=sorted(exports),
                import_records=len(imports),closed=True,contract=1)


def linked_bindings(paths,library_path):
    final=elf(Path(library_path).read_bytes());target=final['sections']['.text'];observed=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    for path in paths:
        raw=Path(path).read_bytes();original=elf(raw);text=original['sections']['.text']
        exports={name:row for name,row in original['symbols'].items() if row['info']==18 and row['section']==1}
        assert exports
        bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()}
        assert len(bases)==1;base=bases.pop();wanted=bytearray(text['data']);relocations=[]
        rel=original['sections']['.rela.text']
        for at in range(0,rel['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
            symbol=original['records'][info>>32]['name']
            assert info&0xffffffff==4 and addend==-4
            assert 1<=offset and offset+4<=len(wanted) and wanted[offset-1]==0xe8
            assert wanted[offset:offset+4]==bytes(4)
            displacement=final['symbols'][symbol]['value']+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            relocations.append(dict(offset=offset,symbol=symbol,displacement=displacement))
        start=base-target['address'];assert start>=0
        assert target['data'][start:start+len(wanted)]==wanted
        observed.append(dict(object_sha256=sha(raw),original_text_sha256=sha(text['data']),
            linked_text_sha256=sha(wanted),only_declared_rel32_changed=True,relocations=relocations))
    return observed


def object_rows(document):
    found={}
    def visit(value):
        if isinstance(value,dict):
            if {'path','source_sha256','object_sha256','compiler_sha256','text_sha256','abi'}<=set(value):
                old=found.setdefault(value['path'],value)
                assert old['object_sha256']==value['object_sha256']
            for child in value.values():visit(child)
        elif isinstance(value,list):
            for child in value:visit(child)
    visit(document);return found


def compilation_evidence(row):
    object_path=Path(row['path']);prefix=object_path.with_suffix('')
    source=prefix.with_suffix('.hepta')
    outputs=[Path(str(prefix)+f'.compile-{index}.stdout') for index in range(2)]
    return dict(native=row,source=identity(source),compile_outputs=[identity(path) for path in outputs])


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.native-vfs-frame-path-stat-root-build.v1',status='COMPILING',
        output=str(output),runtime_integrated=False,runtime_qualified=False,actual_runtime_graph=False,
        guest_executions=0,privileged_executions=0,frame_native_calls=0,full_linux_acceptance='HOLD')
    try:
        report['binding']=binding()
        sources={str(path):identity(path) for path in source_paths()}
        compilers=dict(core=Path(args.core_compiler).resolve(),
            views=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',
            subviews=Path(args.subviews_compiler_dir).resolve()/'compiler-rebuilt-2',
            disjoint=Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2')
        report['toolchains']={name:support.validate_compiler(compilers[name].parent)
                             for name,support in (('views',views),('subviews',subviews),('disjoint',disjoint))}
        core_lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(compilers['core'].read_bytes())==core_lock['compiler_sha256']
        report['compiler_identities']={name:identity(path) for name,path in compilers.items()}
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        original=native.build_bundle(compilers['subviews'],compilers['views'],compilers['core'],
            output/'providers',disjoint_compiler_dir=compilers['disjoint'].parent)
        assert original['status']=='PASS' and original['production'] and original['production_provider_bodies_unchanged']
        assert (original['prelink']['objects'],original['prelink']['records'],original['prelink']['relocations'])==(23,53,36)
        for name,digest in original['source_inputs'].items():
            path=ROOT/name;row=identity(path);assert row['sha256']==digest
            assert str(path) not in sources or sources[str(path)]==row
            sources[str(path)]=row
        report['source_inputs']=sources
        report['providers_report']=identity(output/'providers/report.json')
        objects=output/'objects';objects.mkdir();extras={}
        for name,path in (*LEAVES.items(),('frame',SOURCE)):
            compiler=compilers['disjoint' if name=='frame' else 'views']
            row=native.strict.compile_twice(compiler,objects,name,path.read_bytes())
            row['original_source']=identity(path);extras[name]=row
        inspect_frame(extras['frame']['path'],report['binding']['contract'])
        paths=list(original['object_paths'])+[extras[name]['path'] for name in ('packet','staging','frame')]
        rows=object_rows(original);rows.update({row['path']:row for row in extras.values()})
        assert set(paths)<=set(rows) and len(paths)==26
        report['objects']={path:compilation_evidence(rows[path]) for path in paths}
        report['extras']=extras
        hashes=[rows[path]['object_sha256'] for path in paths]
        admission=output/'admission';admission.mkdir()
        admitted=native.admit_and_link(compilers['core'],admission,list(map(Path,paths)),
                                      exported=EXPORT,expected_object_sha256=hashes)
        report['graph']=dict(object_paths=paths,object_sha256=hashes,**admitted)
        report['closure']=closure(paths)
        report['shared_library']=identity(admitted['linked']['path'])
        report['gate_files']={name:identity(admission/name) for name in
                             ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        for name,row in sources.items():
            path=Path(name);target=output/'inputs'/path.relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True);data=path.read_bytes()
            assert sha(data)==row['sha256'];target.write_bytes(data)
        verify(report)
        report.update(status='COMPILED',native_prelink_pass=True,all_real_native_providers=True,
            complete_native_text_bound=True,complete_source_and_tools_reread=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def verify(report):
    assert report['schema']=='heptakernel.native-vfs-frame-path-stat-root-build.v1'
    assert report['status'] in ('COMPILING','COMPILED') and report['binding']==binding()
    assert set(map(str,source_paths()))<=set(report['source_inputs'])
    for name,row in report['source_inputs'].items():
        assert identity(name)==row
        assert sha((Path(report['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    for key in ('compiler_identities','tools'):
        for row in report[key].values():assert identity(row['path'])==row
    for name,support in (('views',views),('subviews',subviews),('disjoint',disjoint)):
        assert support.validate_compiler(Path(report['compiler_identities'][name]['path']).parent)==report['toolchains'][name]
    assert report['compiler_identities']['core']['sha256']==json.loads(
        (ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    receipt=report['providers_report'];assert identity(receipt['path'])==receipt
    original=json.loads(Path(receipt['path']).read_bytes())
    assert original['status']=='PASS' and original['production'] and original['all_source_and_tool_inputs_reread']
    assert original['production_provider_bodies_unchanged']
    for name,digest in original['source_inputs'].items():assert report['source_inputs'][str(ROOT/name)]['sha256']==digest
    compiler_hashes={row['sha256'] for row in report['compiler_identities'].values()}
    graph=report['graph'];paths=graph['object_paths'];extras=report['extras']
    assert paths==original['object_paths']+[extras[name]['path'] for name in ('packet','staging','frame')]
    assert set(report['objects'])==set(paths) and len(paths)==26
    for path,evidence in report['objects'].items():
        row=evidence['native'];raw=Path(path).read_bytes();source=evidence['source']
        assert row['path']==path and sha(raw)==row['object_sha256']
        assert row['compiler_sha256'] in compiler_hashes and row['empty_PATH_identical_compiles']==2
        assert identity(source['path'])==source and source['sha256']==row['source_sha256']
        assert len(evidence['compile_outputs'])==2
        for output in evidence['compile_outputs']:
            assert identity(output['path'])==output and Path(output['path']).read_bytes()==raw
        text=elf(raw)['sections']['.text']['data']
        assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256'])
        assert abi_records(Path(path))==row['abi']
    for name,path in (*LEAVES.items(),('frame',SOURCE)):
        row=extras[name];assert row['original_source']==identity(path)
        assert Path(report['objects'][row['path']]['source']['path']).read_bytes()==path.read_bytes()
    assert inspect_frame(extras['frame']['path'],report['binding']['contract'])==extras['frame']['abi']
    assert closure(paths)==report['closure']
    gate=graph['prelink']
    assert (gate['code'],gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'])==(0,26,62,42,32)
    assert graph['object_sha256']==[report['objects'][path]['native']['object_sha256'] for path in paths]
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        row=report['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert Path(report['gate_files']['bundle.bin']['path']).read_bytes()==bundle([Path(path).read_bytes() for path in paths])
    library=report['shared_library'];assert identity(library['path'])==library
    assert library['path']==graph['linked']['path'] and library['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['bindings']==linked_bindings(paths,library['path'])
    assert graph['linked']['complete_loaded_text_unchanged'] and graph['linked']['native_observations']==[]
    assert not any(report[name] for name in ('runtime_integrated','runtime_qualified','actual_runtime_graph',
                                           'guest_executions','privileged_executions','frame_native_calls'))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();report=build(args.output,args)
    print(json.dumps(dict(status=report['status'],report=str(Path(report['output'])/'report.json'),
                          objects=26,records=62,relocations=42,frame_native_calls=0)))


if __name__=='__main__':main()
