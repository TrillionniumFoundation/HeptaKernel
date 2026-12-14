#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native HIA FS/GS selector reads; privileged objects are never called."""
from __future__ import annotations
import argparse,ctypes,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import hia_kernel_segments_overlay as overlay
if sys.flags.optimize or not __debug__:
    raise SystemExit('Selector qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
PIN='565ee9bb13c06e6aaf748611747617379b76c4c2'
def sha(data):return hashlib.sha256(data).hexdigest()
def identity(path):
    path=Path(path).resolve();data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=sha(data))
def write_json(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def sections(data):
    assert data[:6]==b'\x7fELF\x02\x01'
    offset=struct.unpack_from('<Q',data,40)[0]
    stride,count,names_index=struct.unpack_from('<HHH',data,58)
    assert stride==64 and names_index<count and offset+count*stride<=len(data)
    rows=[struct.unpack_from('<IIQQQQIIQQ',data,offset+i*stride) for i in range(count)]
    names=rows[names_index];strings=data[names[4]:names[4]+names[5]];out={}
    for row in rows:
        name=strings[row[0]:strings.index(0,row[0])].decode()
        if row[1]!=8:assert row[4]+row[5]<=len(data)
        out[name]=dict(type=row[1],address=row[3],size=row[5],entsize=row[9],data=data[row[4]:row[4]+row[5]])
    return out
def symbol_value(data,name):
    table=sections(data);symbols=table['.symtab'];strings=table['.strtab']['data']
    assert symbols['entsize']==24
    for at in range(0,symbols['size'],24):
        row=struct.unpack_from('<IBBHQQ',symbols['data'],at)
        if strings[row[0]:strings.index(0,row[0])].decode()==name:return row[4]
    raise AssertionError(('missing symbol',name))
def compile_cli(exe,source,output,label,expected=0):
    before=identity(exe);(output/(label+'.input')).write_bytes(source)
    result=subprocess.run([str(exe)],input=source,capture_output=True,env={'PATH':'','LC_ALL':'C'},timeout=120)
    (output/(label+'.stdout')).write_bytes(result.stdout);(output/(label+'.stderr')).write_bytes(result.stderr)
    assert result.returncode==expected and not result.stderr,(label,result.returncode,result.stderr[:200])
    assert identity(exe)==before
    if expected:assert not result.stdout
    return result.stdout

def qualify(output,compiler,original_kernel,fixtures):
    prior=[];assert len(fixtures['fixtures'])==35
    for row in fixtures['fixtures']:
        source=row['source'].encode();assert sha(source)==row['source_sha256']
        old=compile_cli(original_kernel,source,output,'previous-'+row['label'])
        assert len(old)==row['original_object_bytes'] and sha(old)==row['original_object_sha256']
        changed=source.replace(overlay.PREVIOUS_PROFILE.encode(),overlay.PROFILE.encode(),1)
        new=compile_cli(compiler,changed,output,'preserved-'+row['label'])
        assert new==old,row['label']
        prior.append(dict(label=row['label'],bytes=len(new),object_sha256=sha(new)))
    assembler=Path(shutil.which('as') or '').resolve();linker=Path(shutil.which('ld') or '').resolve()
    assert assembler.is_file() and linker.is_file()
    tool_ids={'as':identity(assembler),'ld':identity(linker)}
    encodings={'fs':bytes.fromhex('31c0668ce0'),'gs':bytes.fromhex('31c0668ce8')}
    asm='.text\n'
    for segment in ('fs','gs'):
        asm+=f'.global oracle_{segment}\n.type oracle_{segment},@function\noracle_{segment}:\nxorl %eax,%eax\nmovw %{segment},%ax\nret\n'
    oracle_asm,oracle_object,oracle_library=output/'oracle.s',output/'oracle.o',output/'oracle.so'
    oracle_asm.write_text(asm)
    subprocess.run([str(assembler),'--64','-o',str(oracle_object),str(oracle_asm)],check=True,capture_output=True)
    expected=b''.join(encodings[s]+b'\xc3' for s in ('fs','gs'))
    assert sections(oracle_object.read_bytes())['.text']['data']==expected
    subprocess.run([str(linker),'-shared','-z','noexecstack','-o',str(oracle_library),str(oracle_object)],check=True,capture_output=True)
    assert sections(oracle_library.read_bytes())['.text']['data']==expected
    oracle=ctypes.CDLL(str(oracle_library))
    oracle_address=ctypes.cast(oracle.oracle_fs,ctypes.c_void_p).value
    assert ctypes.string_at(oracle_address,len(expected))==expected
    reads,refusals={},[]
    for segment in ('fs','gs'):
        source=overlay.program(segment);obj=compile_cli(compiler,source,output,segment+'-1')
        assert obj==compile_cli(compiler,source,output,segment+'-2')
        text=sections(obj)['.text']['data']
        assert text.count(encodings[segment])==1 and encodings['gs' if segment=='fs' else 'fs'] not in text
        target,library=output/(segment+'.o'),output/(segment+'.so');target.write_bytes(obj)
        subprocess.run([str(linker),'-shared','-z','noexecstack','-o',str(library),str(target)],check=True,capture_output=True)
        linked=library.read_bytes();assert sections(linked)['.text']['data']==text
        assert not any(r['size'] for r in sections(linked).values() if r['type'] in (4,9))
        loaded=ctypes.CDLL(str(library));function=loaded.f0
        function.argtypes,function.restype=[],ctypes.c_uint64
        witness=getattr(oracle,'oracle_'+segment);witness.argtypes,witness.restype=[],ctypes.c_uint64
        address=ctypes.cast(function,ctypes.c_void_p).value
        begin=address-symbol_value(linked,'f0')+sections(linked)['.text']['address']
        assert ctypes.string_at(begin,len(text))==text
        observations=[]
        for _ in range(64):
            before=witness();actual=function();after=witness()
            assert actual==before==after and actual<=65535
            observations.append(actual)
        assert ctypes.string_at(begin,len(text))==text
        reads[segment]=dict(native_calls=64,oracle_calls=128,selector_observations=observations,
            object_sha256=sha(obj),library=identity(library),text_sha256=sha(text),
            complete_loaded_text_reread=True,encoding_hex=encodings[segment].hex())
        bad={
            'no-effect':overlay.program(segment,effects=''),
            'duplicate-effect':overlay.program(segment,effects='privilege,privilege'),
            'legacy':overlay.program(segment,profile='hepta.hia.program.v8',effects=''),
            'old-kernel-profile':overlay.program(segment,profile=overlay.PREVIOUS_PROFILE),
            'flat-module':overlay.program(segment,module='selfhost'),
            'no-exports':overlay.program(segment,exports=False),
            'wrong-result':overlay.program(segment,result='u32'),
            'no-result':overlay.program(segment,operation=f'  _ = x86.{segment}.selector.read()\n  value:u64 = const() {{"value":0}}\n'),
            'operand':overlay.program(segment,operation=f'  zero:u64 = const() {{"value":0}}\n  value:u64 = x86.{segment}.selector.read(zero)\n'),
            'attribute':overlay.program(segment,operation=f'  value:u64 = x86.{segment}.selector.read() {{"assume":true}}\n')}
        for label,malformed in bad.items():
            name=segment+'-'+label;compile_cli(compiler,malformed,output,name,expected=2);refusals.append(name)
    assert tool_ids=={'as':identity(assembler),'ld':identity(linker)}
    return dict(preserved_original_objects=prior,original_object_count=len(prior),selector_reads=reads,
        native_selector_calls=128,independent_oracle_calls=256,compiler_shape_refusals=refusals,
        refusal_count=len(refusals),tools=tool_ids,privileged_subject_executions=0,selector_writes=0,
        msr_accesses=0,guest_executions=0,memory_fault_probes=0,machine_code_mutations=0)

def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    upstream_root=args.upstream.resolve()
    head=subprocess.check_output(['git','-C',str(upstream_root),'rev-parse','HEAD'],text=True).strip()
    assert head==PIN
    assert subprocess.check_output(['git','-C',str(upstream_root),'status','--porcelain','--untracked-files=normal'])==b''
    sys.path.insert(0,str(upstream_root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    kernel_lock_path=ROOT/'compatibility/hia-kernel-toolchain-lock.json'
    producer_lock_path=ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json'
    fixture_path=ROOT/'tests/kernel_segments_reference.json'
    kernel_lock=json.loads(kernel_lock_path.read_text());producer_lock=json.loads(producer_lock_path.read_text())
    fixtures=json.loads(fixture_path.read_text())
    producer,original_kernel=args.producer.resolve(),args.kernel_compiler.resolve()
    producer_id,kernel_id=identity(producer),identity(original_kernel)
    assert producer_id['sha256']==producer_lock['compiler_sha256']
    assert kernel_id['sha256']==kernel_lock['compiler_sha256']==fixtures['original_compiler_sha256']
    assert fixtures['upstream_commit']==PIN==kernel_lock['commit']==producer_lock['commit']
    baseline,baseline_shape=upstream.candidate_source()
    assert sha(baseline)==kernel_lock['compiler_source_sha256']
    source,shape=overlay.candidate_source(upstream)
    assert shape['functions']<=192 and shape['blocks']<=2048 and shape['ops']<=11000
    assert len(source)<=1048576
    (output/'candidate.hepta').write_bytes(source)
    executable_source=source.replace(upstream.HEADER,upstream.HEADER.replace(b'selfhost\n',b'selfhost_exec\n'),1)
    (output/'compiler-input.hepta').write_bytes(executable_source)
    primary_source=ROOT/'src/hia_kernel_segments_compiler.hepta'
    experiment_path=ROOT/'compatibility/hia-kernel-segments-experiment.json'
    experiment=json.loads(experiment_path.read_text())
    assert primary_source.read_bytes()==executable_source
    assert sha(executable_source)==experiment['compiler_source_sha256']
    assert sha(source)==experiment['authoring_flat_source_sha256']
    assert experiment['runtime_qualified'] is False and experiment['production_locks_changed'] is False
    source_paths={Path(__file__).resolve(),Path(overlay.__file__).resolve(),kernel_lock_path,producer_lock_path,
        fixture_path,primary_source,experiment_path,ROOT/'docs/native-hia-kernel-segments.md',
        ROOT/'.github/workflows/native-hia-kernel-segments.yml'}
    upstream_paths=set()
    for module in list(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.suffix=='.py' and path.is_relative_to(upstream_root):upstream_paths.add(path)
    inputs={}
    for prefix,root,paths in (('project',ROOT,source_paths),('upstream',upstream_root,upstream_paths)):
        for path in sorted(paths):
            key=prefix+'/'+str(path.relative_to(root));data=path.read_bytes();target=output/'inputs'/key
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
            inputs[key]=dict(original_path=str(path),bytes=len(data),sha256=sha(data))
    stages,exe=[],producer
    for generation in range(4):
        blob=compile_cli(exe,executable_source,output,'compiler-generation-'+str(generation))
        assert blob.startswith(b'\x7fELF')
        target=output/('compiler-'+str(generation));target.write_bytes(blob);target.chmod(0o755)
        stages.append(dict(producer=identity(exe),output=identity(target),empty_PATH=True));exe=target
        assert stages[-1]['output']['sha256']==stages[0]['output']['sha256']
        assert stages[-1]['output']['sha256']==experiment['compiler_sha256']
        assert stages[-1]['output']['bytes']==experiment['compiler_bytes']
    result=qualify(output,exe,original_kernel,fixtures)
    for key,meta in inputs.items():
        for path in (Path(meta['original_path']),output/'inputs'/key):
            data=path.read_bytes();assert len(data)==meta['bytes'] and sha(data)==meta['sha256']
    assert identity(producer)==producer_id and identity(original_kernel)==kernel_id
    assert subprocess.check_output(['git','-C',str(upstream_root),'status','--porcelain','--untracked-files=normal'])==b''
    result.update(schema='heptakernel.hia-kernel-segments-qualification.v1',status='PASS',
        profile=overlay.PROFILE,upstream_commit=PIN,baseline_shape=baseline_shape,baseline_source_sha256=sha(baseline),
        candidate_shape=shape,candidate_source_sha256=sha(source),compiler=identity(exe),stages=stages,
        all_four_native_compilers_byte_identical=True,new_external_seed=False,python_machine_code_generation=False,
        source_inputs=inputs,complete_source_input_readback=True,production_locks_changed=False,
        instruction_capacity=11000,workspace_bytes=2097152,function_capacity=192,block_capacity=2048,
        relocation_capacity=16000,source_output_limit_bytes=1048576,tls_hardware_snapshot_qualified=False,
        tls_hardware_commit_qualified=False,runtime_qualified=False,full_hia_rewrite_complete=False,full_linux_acceptance='HOLD')
    artifacts={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file()}
    write_json(output/'artifacts.json',artifacts)
    for name,meta in artifacts.items():assert identity(output/name)==meta
    result['artifacts']=identity(output/'artifacts.json');result['artifact_files_reread']=len(artifacts)
    write_json(output/'report.json',result)
    print(json.dumps({k:result[k] for k in ('schema','status','compiler','candidate_shape','native_selector_calls',
        'independent_oracle_calls','original_object_count','refusal_count','artifact_files_reread','runtime_qualified','full_linux_acceptance')},sort_keys=True))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream',type=Path,required=True)
    parser.add_argument('--producer',type=Path,required=True)
    parser.add_argument('--kernel-compiler',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
