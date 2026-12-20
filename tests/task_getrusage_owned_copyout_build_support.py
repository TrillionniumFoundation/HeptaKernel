#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind owned-page getrusage without invoking its real terminal."""
from __future__ import annotations
import argparse, ast, hashlib, json, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getrusage qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import author_task_getrusage_owned_copyout as author
import task_getrusage_values_step_build_support as values
import disk_init_usercopy_plan_build_support as planner
import disk_init_usercopy_transfer_build_support as terminal
import bootstrap_hia_user_views as user_compiler
import bootstrap_hia_link_views as views_compiler
import bootstrap_hia_link_disjoint as disjoint_compiler
import bootstrap_hia_kernel as kernel_compiler
import userviews_contract as user_contract
import check_stack_unsigned_core_arithmetic as stack
import build_hia_linux_vfs_dispatch as linking
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
from hia_object_snapshot import sealed_objects, verify_originals
usage = values.usage
sha, identity, write_json = usage.sha, usage.identity, usage.write_json
SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
ORDINARY_ROLES = ('values', 'rusage', 'planner', 'ownership')
ORDINARY_SOURCES = dict(values=values.SOURCE, rusage=usage.SOURCE,
    planner=planner.SOURCE, ownership=planner.ownership.SOURCE)
CALLER_IMPORTS = {author.PROVIDER:([1,6,7],1,14,1),
    author.PLANNER:([6,6,7],1,14,1), author.TERMINAL:([6,6,7],1,30,1)}
CALLER_EXPORTS = {EXPORT:([6,6,7],1,30,0)}
ORDINARY_RECORDS = dict(values=values.RECORDS, rusage=usage.RECORDS,
    planner=[[author.PLANNER,2,[6,6,7],1,14,6,0,1],
             [planner.author.IMPORT,1,[6,6,6],1,10,6,1,1]],
    ownership=[[planner.author.IMPORT,2,[6,6,6],1,10,6,0,1]])
ORDINARY_EXPORTS = (author.PROVIDER, *usage.EXPORTS, author.PLANNER, planner.author.IMPORT)
EXPORTS = (EXPORT, *ORDINARY_EXPORTS, author.TERMINAL)
SCHEMA = 'heptakernel.task-getrusage-owned-copyout-native.v1'


def source_paths():
    """Discover at qualification boundaries; per-entry checks use its manifest."""
    seeds = set(values.source_paths()) | set(user_compiler.input_paths())
    seeds |= set(terminal.source_paths()) | set(stack.source_paths())
    seeds |= set(planner.author.ORIGINALS.values()) | set(planner.author.resource_layout.source_paths())
    seeds |= {SOURCE, ABI, Path(__file__).resolve(), Path(author.__file__).resolve(),
        author.STACK_SOURCE, author.STACK_POLICY,
        Path(planner.__file__).resolve(), Path(planner.ownership.__file__).resolve(),
        Path(planner.author.__file__).resolve(), planner.ownership.AUTHOR,
        ROOT/'docs/native-task-getrusage-owned-copyout.md',
        ROOT/'tests/test_task_getrusage_owned_copyout.py',
        ROOT/'tools/author_disk_init_usercopy_frame.py', ROOT/'src/disk_init_usercopy_frame.hepta',
        ROOT/'compatibility/disk-init-usercopy-frame-abi.json', user_compiler.LOCK}
    seeds |= {ROOT/p for _, source, abi in author.PROVIDERS for p in (source, abi)}
    pending, found = list(seeds), set()
    while pending:
        path = pending.pop()
        assert not path.is_symlink(), path
        path = path.resolve()
        assert path.is_file() and path.is_relative_to(ROOT), path
        if path in found: continue
        found.add(path)
        if path.suffix != '.py': continue
        names = []
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import): names.extend(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.append(node.module.split('.')[0])
        for name in names:
            for folder in (ROOT, ROOT/'tools', ROOT/'tests'):
                candidate = folder/(name+'.py')
                if candidate.is_file(): pending.append(candidate)
    return sorted(found)


def source_binding():
    contract = json.loads(ABI.read_bytes())
    assert SOURCE.read_bytes() == author.source() and contract == author.contract()
    assert contract['root_bytes'] == [288,65600,4640]
    assert contract['root_alignments'] == [1,4096,8]
    assert contract['profile'] == user_contract.PROFILE
    assert contract['graph']['ordinary_gate_capacity'] == 24
    assert not contract['graph']['unified_mixed_profile_gate_claimed']
    assert contract['stack']==author.stack_contract()
    raw = SOURCE.read_bytes()
    assert not any(token in raw for token in (b'x86.', b'buffer.address', b'borrow.address'))
    assert raw.count(b'\nimport ') == 3
    for name in CALLER_IMPORTS:
        assert raw.count(('"function":"'+name+'"').encode()) == 1
    return dict(source=identity(SOURCE), abi=identity(ABI), author=identity(Path(author.__file__)),
        contract=contract, values=values.source_binding(), planner=planner.binding(),
        terminal=terminal.binding())


def input_manifest(paths):
    return {str(path.relative_to(ROOT)): identity(path) for path in paths}


def check_inputs(rows, output=None):
    for name, row in rows.items():
        assert identity(ROOT/name) == row
        if output is not None:
            assert (Path(output)/'inputs'/name).read_bytes() == (ROOT/name).read_bytes()
    return dict(source_count=len(rows), current_and_saved_equal=output is not None)


def artifacts(output):
    root = Path(output)
    return {str(p.relative_to(root)):identity(p) for p in sorted(root.rglob('*'))
        if p.is_file() and p != root/'report.json' and not p.is_relative_to(root/'inputs')}


def compile_pair(directory, compiler, name, source):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    target = directory/(name+'.o'); original = directory/(name+'.hepta')
    original.write_bytes(source); outputs = []
    for index in range(2):
        process = subprocess.run([str(compiler)], input=source, env={'PATH':''},
            capture_output=True, timeout=180)
        for stream in ('stdout','stderr'):
            (directory/f'{name}.compile-{index}.{stream}').write_bytes(getattr(process,stream))
        assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF'), (name,process.returncode,process.stderr)
        assert not process.stderr
        outputs.append(process.stdout)
    assert outputs[0] == outputs[1]
    target.write_bytes(outputs[0])
    return dict(path=str(target), object_sha256=sha(outputs[0]), source=identity(original),
        compiler=identity(compiler), source_sha256=sha(source), empty_PATH_identical_compiles=2)


def verify_pair(row, original):
    path = Path(row['path']); raw = path.read_bytes()
    assert sha(raw) == row['object_sha256']
    assert identity(row['source']['path']) == row['source']
    assert Path(row['source']['path']).read_bytes() == original
    assert row['source_sha256'] == sha(original) and row['empty_PATH_identical_compiles'] == 2
    assert identity(row['compiler']['path']) == row['compiler']
    for index in range(2):
        assert path.with_name(path.stem+f'.compile-{index}.stdout').read_bytes() == raw
        assert path.with_name(path.stem+f'.compile-{index}.stderr').read_bytes() == b''
    return raw


def inspect_ordinary(role, path):
    records = abi_records(Path(path))
    keys = ('name','kind','parameters','result','effects','register_words','calls','contract')
    assert [[row[k] for k in keys] for row in records] == ORDINARY_RECORDS[role]
    parsed = elf(Path(path).read_bytes())
    meta = parsed['sections']['.hia.abi']
    assert (meta['type'],meta['flags'],meta['alignment']) == (1,0,8)
    assert len(meta['data']) == 32+320*len(records)
    assert meta['data'][:8] == b'HIALVW01'
    assert struct.unpack_from('<3Q',meta['data'],8) == (1,len(records),320)
    exports = {r['name'] for r in records if r['kind']==2}
    imports = {r['name'] for r in records if r['kind']==1}
    assert {n for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==1} == exports
    assert {n for n,r in parsed['symbols'].items() if n and r['section']==0} == imports
    rel = parsed['sections']['.rela.text']
    assert rel['size'] == 24*sum(r['calls'] for r in records)
    for at in range(0,rel['size'],24):
        offset,info,addend = struct.unpack_from('<QQq',rel['data'],at)
        assert info&0xffffffff == 4 and addend == -4
        text = parsed['sections']['.text']['data']
        assert text[offset-1] == 0xe8 and text[offset:offset+4] == bytes(4)
        assert parsed['records'][info>>32]['name'] in imports
    return records


def linked_binding(paths, library, expected_exports):
    """Bind every original text byte and every declared relocation, without loading."""
    final = elf(Path(library).read_bytes()); text = final['sections']['.text']
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {n for n,r in final['symbols'].items() if n and r['section']==0}
    intervals, rows, observed_exports, metadata = [], [], set(), {'.hia.abi':[], '.hia.uabi':[]}
    for path in paths:
        raw = Path(path).read_bytes(); parsed = elf(raw); original = parsed['sections']['.text']
        exports = {n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==1}
        assert exports and not observed_exports.intersection(exports)
        observed_exports.update(exports)
        bases = {final['symbols'][n]['value']-r['value'] for n,r in exports.items()}
        assert len(bases)==1
        base = bases.pop(); start = base-text['address']; expected = bytearray(original['data'])
        assert 0 <= start and start+len(expected) <= text['size']
        rel = parsed['sections'].get('.rela.text', dict(size=0,data=b'')); calls = []
        for at in range(0,rel['size'],24):
            offset,info,addend = struct.unpack_from('<QQq',rel['data'],at)
            assert info&0xffffffff==4 and addend==-4
            assert 1<=offset and offset+4<=len(expected)
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target = parsed['records'][info>>32]['name']
            displacement = final['symbols'][target]['value']+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,displacement=displacement))
        assert text['data'][start:start+len(expected)]==expected
        for name,row in exports.items():
            assert final['symbols'][name]['size']==row['size'] and final['symbols'][name]['info']==18
        for section in metadata:
            if section in parsed['sections']:metadata[section].append(parsed['sections'][section]['data'])
        intervals.append((base,base+len(expected)))
        rows.append(dict(object=identity(path),original_text_sha256=sha(original['data']),
            linked_text_sha256=sha(expected),text_base=base,text_bytes=len(expected),relocations=calls))
    intervals.sort()
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert observed_exports==set(expected_exports)
    assert {n for n,r in final['symbols'].items() if r['info']==18 and r['section']==text['index']}==observed_exports
    for name,parts in metadata.items():
        if parts:
            section = final['sections'][name]
            assert section['data']==b''.join(parts)
            assert (section['type'],section['flags'],section['alignment'])==(1,0,8)
        else:assert name not in final['sections']
    return dict(objects=rows,complete_original_texts=True,only_declared_rel32_changed=True,
        text=dict(address=text['address'],bytes=text['size'],sha256=sha(text['data'])),
        metadata={n:dict(bytes=sum(map(len,p)),sha256=sha(b''.join(p))) for n,p in metadata.items() if p})


def measure_stack(path, exports):
    before=identity(path); parsed=elf(Path(path).read_bytes()); text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump')).resolve(); decoder_identity=identity(decoder)
    policy=stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    reservation=author.stack_contract();capacity=reservation['reservation_bytes']
    assert capacity==262144 and reservation['standalone_65536_status']=='HOLD'
    instructions=stack.decode(text['data'],text['address'],decoder); measured={}
    for name in exports:
        analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,capacity)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        required=3*(bound['bytes']+8)+4096
        assert 0<required<=capacity,(name,required)
        measured[name]=dict(export_stack_bytes=bound['bytes'],required_stack_bytes=required,
            measured_fits_65536=required<=65536,
            critical_chain=bound['chain'],reachable_functions=len(analyzer.functions),
            explicit_trap_sites=sorted(analyzer.trap_sites),possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites))
    assert identity(path)==before and identity(decoder)==decoder_identity
    return dict(exports=measured,maximum_required_stack_bytes=max(r['required_stack_bytes'] for r in measured.values()),
        reference_syscall_reservation_bytes=capacity,reservation_binding=reservation,
        standalone_65536_status='HOLD',standalone_65536_qualified=False,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        decoder=decoder_identity,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        complete_export_graphs_analyzed=True,actual_syscall_stack_proved=False,
        integrated_caller_stack_proved=False,whole_image_qualified=False)


def link_complete(directory, paths, exported, expected_hashes):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=False)
    target=directory/(exported+'.so');ld=Path(shutil.which('ld')).resolve()
    with sealed_objects(list(map(str,paths)),expected_hashes) as snapshot:
        command=[str(ld),'-shared','-Bsymbolic','--no-undefined','-z','noexecstack','-o',str(target),
                 *map(str,snapshot['paths'])]
        process=subprocess.run(command,capture_output=True,pass_fds=snapshot['descriptors'],timeout=120)
        (directory/'link.stdout').write_bytes(process.stdout);(directory/'link.stderr').write_bytes(process.stderr)
        write_json(directory/'link-command.json',dict(argv=command,returncode=process.returncode,
            original_objects=list(map(str,paths)),expected_sha256=expected_hashes,
            linux_memfd_seals=snapshot['seals'],immutable_memfd_inputs=True))
        assert process.returncode==0,(process.returncode,process.stderr)
        verify_originals(list(map(str,paths)),snapshot['payloads'])
    return identity(target)


def qualifications(args):
    modules=dict(views=views_compiler,disjoint=disjoint_compiler,user_views=user_compiler,kernel=kernel_compiler)
    result={name:module.validate_compiler(Path(getattr(args,name+'_compiler_dir')).resolve())
            for name,module in modules.items()}
    paths={name:Path(getattr(args,name+'_compiler_dir')).resolve()/'compiler-rebuilt-2' for name in modules}
    paths['core']=Path(args.core_compiler).resolve()
    assert sha(paths['core'].read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    return result,{name:identity(path) for name,path in paths.items()}


def verify_gate(result):
    graph=result['ordinary_graph'];gate=graph['prelink'];output=Path(result['output'])/'ordinary-admission'
    paths=[Path(result['objects'][role]['path']) for role in ORDINARY_ROLES]
    raws=[p.read_bytes() for p in paths]
    assert graph['object_paths']==list(map(str,paths))
    assert graph['object_sha256']==list(map(sha,raws))
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(4,8,2,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15
    for name,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
        assert sha((output/name).read_bytes())==gate[field]
    assert (output/'bundle.bin').read_bytes()==linking.bundle(raws)
    answer=(output/'gate-output.bin').read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(4,8,2)
    order=list(struct.unpack_from('<4Q',answer,32));assert sorted(order)==[0,1,2,3]
    assert order.index(1)<order.index(0) and order.index(3)<order.index(2)
    assert order==gate['order'] and answer[64:]==bytes(192)
    lockpath=ROOT/'compatibility/hia-view-prelink24-lock.json';lock=json.loads(lockpath.read_bytes())
    raw=(output/'gate.o').read_bytes();text=elf(raw)['sections']['.text']['data'];tool=gate['native_gate']
    assert (output/'gate.stdout').read_bytes()==raw and not (output/'gate.stderr').read_bytes()
    assert (output/'gate.hepta').read_bytes()==(ROOT/lock['source']).read_bytes()
    assert tool['compiler_sha256']==lock['compiler_sha256']==result['compilers']['core']['sha256']
    assert tool['source_sha256']==lock['source_sha256']==sha((output/'gate.hepta').read_bytes())
    assert tool['object_sha256']==lock['object_sha256']==sha(raw)
    assert tool['loaded_complete_text_sha256']==lock['text_sha256']==sha(text)
    assert elf((output/'gate.so').read_bytes())['sections']['.text']['data']==text
    assert tool['loaded_complete_text_unchanged'] and tool['original_16_object_gate_and_locks_unchanged']
    assert tool['lock_sha256']==sha(lockpath.read_bytes()) and tool['undefined_symbols']==[]
    assert len((output/'gate-workspace.bin').read_bytes())==65536
    assert result['ordinary_text_binding']==linked_binding(paths,graph['linked']['path'],ORDINARY_EXPORTS)


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),native_subject_calls=0,
        privileged_host_calls=0,guest_executions=0,default_runtime_qualified=False,
        live_accounting_acquired=False,production_library_loaded=False,
        unified_mixed_profile_gate_claimed=False,full_linux_acceptance='HOLD')
    result.update(stack_profile=author.STACK_PROFILE,standalone_65536_status='HOLD',
        standalone_65536_qualified=False,component_graph_feasibility_only=True,
        integrated_caller_stack_proved=False,
        real_production_memory_copy=False)
    try:
        result['binding']=source_binding()
        paths=source_paths();result['source_inputs']=input_manifest(paths)
        for path in paths:
            saved=output/'inputs'/path.relative_to(ROOT);saved.parent.mkdir(parents=True,exist_ok=True)
            saved.write_bytes(path.read_bytes())
        result['source_check']=check_inputs(result['source_inputs'],output)
        result['compiler_qualifications'],result['compilers']=qualifications(args)
        result['tools']={name:identity(shutil.which(name)) for name in ('ld','nm','objcopy','objdump')}
        result['tools']['python']=identity(sys.executable)
        compiler_paths={name:Path(row['path']) for name,row in result['compilers'].items()}
        objects={}
        for role in ORDINARY_ROLES:
            compiler=compiler_paths['views' if role=='ownership' else 'disjoint']
            objects[role]=compile_pair(output/'objects',compiler,role,ORDINARY_SOURCES[role].read_bytes())
            objects[role]['abi']=inspect_ordinary(role,objects[role]['path'])
        objects['caller']=compile_pair(output/'objects',compiler_paths['user_views'],'caller',SOURCE.read_bytes())
        result['objects']=objects
        caller=user_contract.inspect_object(Path(objects['caller']['path']).read_bytes(),
            imports=CALLER_IMPORTS,exports=CALLER_EXPORTS)
        assert len(caller['records'])==4 and len(caller['relocations'])==3
        result['caller_contract']=caller
        ordinary_paths=[Path(objects[role]['path']) for role in ORDINARY_ROLES]
        ordinary_hashes=[objects[role]['object_sha256'] for role in ORDINARY_ROLES]
        admission=output/'ordinary-admission';admission.mkdir()
        graph=linking.admit_and_link(compiler_paths['core'],admission,ordinary_paths,
            exported=author.PLANNER,expected_object_sha256=ordinary_hashes)
        result['ordinary_graph']=dict(object_paths=list(map(str,ordinary_paths)),object_sha256=ordinary_hashes,**graph)
        result['ordinary_text_binding']=linked_binding(ordinary_paths,graph['linked']['path'],ORDINARY_EXPORTS)
        records=[r for role in ORDINARY_ROLES for r in objects[role]['abi']]
        result['ordinary_import_binding']=user_contract.bind_ordinary_providers(caller,records)
        assert {r['name'] for r in result['ordinary_import_binding']}=={author.PROVIDER,author.PLANNER}
        result['terminal']=terminal.build(output/'terminal',args)
        terminal_path=Path(result['terminal']['object_paths'][0])
        all_paths=[Path(objects['caller']['path']),*ordinary_paths,terminal_path]
        hashes=[sha(p.read_bytes()) for p in all_paths]
        result['production_library']=link_complete(output/'production',all_paths,EXPORT,hashes)
        result['production_object_paths']=list(map(str,all_paths))
        result['production_text_binding']=linked_binding(all_paths,result['production_library']['path'],EXPORTS)
        result['caller_link_binding']=user_contract.linked_binding(Path(objects['caller']['path']).read_bytes(),
            result['production_library']['path'],imports=CALLER_IMPORTS,exports=CALLER_EXPORTS)
        result['production_stack']=measure_stack(result['production_library']['path'],EXPORTS)
        result.update(status='COMPILED',objects_total=6,completed_source_pairs=6,completed_source_compiles=12,
            ordinary_records=8,caller_records=4,all_artifacts=artifacts(output))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    assert result['source_check']==check_inputs(result['source_inputs'],result['output'])
    for name,row in result['tools'].items():
        assert identity(sys.executable if name=='python' else shutil.which(name))==row
    arguments=argparse.Namespace(core_compiler=Path(result['compilers']['core']['path']))
    for name in ('views','disjoint','user_views','kernel'):
        setattr(arguments,name+'_compiler_dir',Path(result['compilers'][name]['path']).parent)
    qualification,compilers=qualifications(arguments)
    assert qualification==result['compiler_qualifications'] and compilers==result['compilers']
    records=[]
    for role in ORDINARY_ROLES:
        row=result['objects'][role]
        verify_pair(row,ORDINARY_SOURCES[role].read_bytes())
        assert row['compiler']==compilers['views' if role=='ownership' else 'disjoint']
        observed=inspect_ordinary(role,row['path']);assert row['abi']==observed
        records.extend(observed)
    caller=result['objects']['caller'];raw=verify_pair(caller,SOURCE.read_bytes())
    assert caller['compiler']==compilers['user_views']
    observed=user_contract.inspect_object(raw,imports=CALLER_IMPORTS,exports=CALLER_EXPORTS)
    assert observed==result['caller_contract']
    assert user_contract.bind_ordinary_providers(observed,records)==result['ordinary_import_binding']
    verify_gate(result)
    terminal.verify(result['terminal'])
    assert result['terminal']['compiler']==compilers['kernel']
    paths=[caller['path'],*[result['objects'][r]['path'] for r in ORDINARY_ROLES],result['terminal']['object_paths'][0]]
    assert result['production_object_paths']==paths
    library=result['production_library']['path']
    assert identity(library)==result['production_library']
    assert linked_binding(paths,library,EXPORTS)==result['production_text_binding']
    assert user_contract.linked_binding(raw,library,imports=CALLER_IMPORTS,exports=CALLER_EXPORTS)==result['caller_link_binding']
    assert measure_stack(library,EXPORTS)==result['production_stack']
    assert (result['objects_total'],result['completed_source_pairs'],result['completed_source_compiles'],
            result['ordinary_records'],result['caller_records'])==(6,6,12,8,4)
    assert result['all_artifacts']==artifacts(result['output'])
    assert result['native_subject_calls']==result['privileged_host_calls']==result['guest_executions']==0
    assert not result['default_runtime_qualified'] and not result['live_accounting_acquired']
    assert not result['production_library_loaded'] and not result['unified_mixed_profile_gate_claimed']
    assert result['stack_profile']==author.STACK_PROFILE and result['standalone_65536_status']=='HOLD'
    assert not result['standalone_65536_qualified'] and not result['integrated_caller_stack_proved']
    assert result['component_graph_feasibility_only'] is True
    assert not result['real_production_memory_copy']
    assert result['full_linux_acceptance']=='HOLD'
    return result


def terminal_double_source():
    """Separate ordinary HIA test terminal; no physical addresses are accessed.

    Stage tail4032/4040 selects automatic-prefix versus supplied return status.
    Tail4048/4056/4064/4072 records calls/prefix/address/marker. These explicit
    test writes are not behavior attributed to the production terminal.
    """
    f=author.Function(author.TERMINAL,(('plan','readbuf'),('owners','readbuf'),('stage','mutbuf')))
    checks=[]
    for name,size in (('plan',192),('owners',65600),('stage',4096)):
        checks.append(f.op('compare.eq','bool',(f.op('buffer.len','usize',(name,)),f.const(size,'usize'))))
    f.branch(f.all(checks),'admitted',('plan','stage'),'invalid')
    f.block('admitted',(('admitted_plan','readbuf'),('admitted_stage','mutbuf')))
    tail=author.borrow(f,'admitted_stage',4032,64,False)
    mode=f.read(tail,0);override=f.read(tail,8);calls=f.read(tail,16)
    author.end(f,tail)
    prefix=f.read('admitted_plan',40);address=f.read('admitted_plan',24)
    f.write('admitted_stage',4048,f.op('int.add.wrap','u64',(calls,f.const(1))))
    f.write('admitted_stage',4056,prefix);f.write('admitted_stage',4064,address)
    f.write('admitted_stage',4072,f.const(int.from_bytes(b'GOCDOUBL','little')))
    automatic=f.op('compare.eq','bool',(mode,f.const(0)))
    f.ret(f.op('select','u64',(automatic,prefix,override)))
    f.block('invalid');f.ret(f.const(author.INVALID))
    body=f.finish().replace('rr_read64','gocd_read64').replace('rr_write64','gocd_write64')
    helpers=author.HELPERS.replace('rr_read64','gocd_read64').replace('rr_write64','gocd_write64')
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+author.TERMINAL+')\n'+body+helpers).encode()


def planner_double_source():
    """Separate status/plan test provider; retained sources are never edited."""
    f=author.Function(author.PLANNER,(('request','readbuf'),('owners','readbuf'),('plan','mutbuf')))
    view=author.borrow(f,'plan',184,8,False);result=f.read(view,0);author.end(f,view);f.ret(result)
    helper=author.HELPERS.split('fn rr_write64',1)[0].replace('rr_read64','gocp_read64')
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+author.PLANNER+')\n'+
            f.finish().replace('rr_read64','gocp_read64')+helper).encode()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--verify-only',type=Path)
    p.add_argument('--output',type=Path)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','user-views-compiler-dir','kernel-compiler-dir'):
        p.add_argument('--'+name,type=Path)
    args=p.parse_args()
    if args.verify_only:
        result=verify(json.loads(args.verify_only.read_bytes()))
    else:
        assert args.output and all(getattr(args,n.replace('-','_')) for n in
            ('core-compiler','views-compiler-dir','disjoint-compiler-dir','user-views-compiler-dir','kernel-compiler-dir'))
        result=build(args.output,args)
    print(json.dumps(dict(status=result['status'],objects=result['objects_total'],
        production_library=result['production_library']['path'],native_subject_calls=0,
        stack_profile=result['stack_profile'],standalone_65536_status=result['standalone_65536_status'],
        privileged_host_calls=0,guest_executions=0),sort_keys=True))


if __name__=='__main__':main()
