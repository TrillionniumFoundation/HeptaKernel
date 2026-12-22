#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the complete fixed-64-MiB snapshot with the original Kernel tool."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_x86_virtio_blk_snapshot64 as author
import bootstrap_hia_kernel as kernel
import hia_link_scalar_support as elf_reader
SCHEMA='heptakernel.x86-virtio-blk-snapshot64-compiled.v1'
ORIGINAL_BUILD_INPUTS={'tools/bootstrap_hia_kernel.py': (4799, 'abf680b69737560a408965e9e37ace51fcd04fafbc3f9887809175a7f8a0f998', 'bbf52e4621e97ecddbe90973a6573999f5a9b572'), 'compatibility/hia-kernel-toolchain-lock.json': (1063, 'a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba', '6006df26ed5fa12b6c6373a0c3aaf6d01dc74710'), 'tests/hia_link_scalar_support.py': (10416, 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7', 'def4050e08d9a2b64489d4c39e3739a8f0f7853e')}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def source_paths():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),author.SOURCE,author.ABI,
        Path(kernel.__file__).resolve(),kernel.LOCK,Path(elf_reader.__file__).resolve(),
        ROOT/'tests/test_x86_virtio_blk_snapshot64_source.py',
        ROOT/'tools/x86_virtio_blk_snapshot64.mk',
        ROOT/'docs/native-x86-virtio-blk-snapshot64.md'}
    paths.update(ROOT/name for name in author.PINS)
    assert all(p.is_file() and p.is_relative_to(ROOT) for p in paths)
    return sorted(paths)
def source_binding():
    for name,(size,digest,blob) in ORIGINAL_BUILD_INPUTS.items():
        raw=(ROOT/name).read_bytes()
        assert (len(raw),sha(raw))==(size,digest),name
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob,name
    value=author.check()
    assert value['provenance']['whole_function_inventory']==27
    assert value['provenance']['unchanged_complete_functions']==26
    assert value['provenance']['complete_source_inverse_equal'] is True
    assert all(r['complete_inverse_equal'] for r in value['provenance']['functions'])
    return value
def snapshot_sources(output):
    result={}
    for path in source_paths():
        raw=path.read_bytes();relative=str(path.relative_to(ROOT));dest=output/'inputs/source'/relative
        dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
        assert dest.read_bytes()==path.read_bytes()==raw
        result[relative]=identity(path)
    return result
def compiler_binding(directory,output=None):
    directory=Path(directory).resolve();qualification=kernel.validate_compiler(directory)
    names=sorted([*qualification['artifacts'],'report.json'])
    assert len(names)==len(set(names))==8
    rows={}
    for name in names:
        assert Path(name).name==name
        path=directory/name;raw=path.read_bytes();row=identity(path)
        if output is not None:
            dest=output/'inputs/kernel-toolchain'/name;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(raw);dest.chmod(stat.S_IMODE(path.stat().st_mode))
            assert dest.read_bytes()==path.read_bytes()==raw
        rows[name]=row
    return dict(directory=str(directory),qualification=qualification,inputs=rows,
        compiler=identity(directory/'compiler-rebuilt-2'))
def inspect_object(raw):
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf_reader.elf(raw);text=parsed['sections']['.text']
    assert text['type']==1 and text['flags']==6 and text['size']>0
    undefined={name for name,row in parsed['symbols'].items() if name and row['section']==0}
    assert not undefined,undefined
    assert not any(row['type'] in (4,9) and row['size'] for row in parsed['sections'].values())
    exports={name:row for name,row in parsed['symbols'].items() if row['info']==18 and row['section']==text['index']}
    assert set(exports)=={'f0'},exports
    return dict(object_bytes=len(raw),object_sha256=sha(raw),text_bytes=text['size'],
        text_sha256=sha(text['data']),export=exports['f0'],
        sections={name:dict(bytes=row['size'],sha256=sha(row['data']),type=row['type'],
            flags=row['flags'],alignment=row['alignment']) for name,row in parsed['sections'].items()},
        undefined_symbols=[],nonempty_relocation_sections=0,linked=False,loaded=False,privileged_entry_calls=0,
        whole_caller_stack_proved=False)
def output_files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p!=output/'report.json'}
def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED'
    output=Path(report['output']).resolve()
    assert report['source_binding']==source_binding()
    assert set(report['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for relative,row in report['source_inputs'].items():
        p=ROOT/relative;assert identity(p)==row
        assert (output/'inputs/source'/relative).read_bytes()==p.read_bytes()
    assert report['compiler_binding']==compiler_binding(report['compiler_binding']['directory'])
    assert report['python']==identity(Path(sys.executable).resolve())
    assert report['python_version']==sys.version
    for name,row in report['compiler_binding']['inputs'].items():
        assert (output/'inputs/kernel-toolchain'/name).read_bytes()==Path(row['path']).read_bytes()
    source=author.SOURCE.read_bytes()
    assert (output/'subject.hepta').read_bytes()==source
    assert (report['compiler_launch_attempts'],report['actual_hia_compiler_processes'],
        report['returned_compiler_processes'],report['identical_empty_PATH_compiles'])==(2,2,2,2)
    objects=[]
    for index,row in enumerate(report['compiles']):
        assert row['index']==index and row['returncode']==0 and row['timed_out'] is False
        assert row['argv']==[report['compiler_binding']['compiler']['path']]
        assert row['environment']=={'PATH':''} and row['cwd']==str(output)
        assert row['stdin']==identity(output/'subject.hepta')
        for stream in ('stdout','stderr'):
            p=output/f'compile-{index}.{stream}';assert identity(p)==row[stream]
        raw=(output/f'compile-{index}.stdout').read_bytes();objects.append(raw)
        assert inspect_object(raw)==report['object']
    assert len(objects)==2 and objects[0]==objects[1]==(output/'subject.o').read_bytes()
    assert report['actual_native_gate_calls']==report['actual_privileged_calls']==report['guest_executions']==0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['output_files']==output_files(output)
    return report
def build(output,compiler_directory):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(output),compiler_launch_attempts=0,
        actual_hia_compiler_processes=0,returned_compiler_processes=0,compiles=[],
        actual_native_gate_calls=0,actual_privileged_calls=0,guest_executions=0,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    write_json(output/'report.json',result)
    try:
        result['source_binding']=source_binding();result['source_inputs']=snapshot_sources(output)
        result['compiler_binding']=compiler_binding(compiler_directory,output)
        result['python']=identity(Path(sys.executable).resolve());result['python_version']=sys.version
        source=author.SOURCE.read_bytes();(output/'subject.hepta').write_bytes(source)
        objects=[]
        for index in range(2):
            argv=[result['compiler_binding']['compiler']['path']];start=time.monotonic()
            row=dict(index=index,argv=argv,environment={'PATH':''},cwd=str(output),
                stdin=identity(output/'subject.hepta'),timed_out=False,returncode=None)
            result['compiles'].append(row);result['compiler_launch_attempts']+=1
            write_json(output/'report.json',result)
            process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,env={'PATH':''},cwd=output,start_new_session=True)
            result['actual_hia_compiler_processes']+=1
            try:
                stdout,stderr=process.communicate(source,timeout=60)
            except subprocess.TimeoutExpired:
                row['timed_out']=True;process.kill();stdout,stderr=process.communicate()
            row['returncode']=process.returncode;row['elapsed_seconds']=time.monotonic()-start
            result['returned_compiler_processes']+=1
            for name,raw in (('stdout',stdout),('stderr',stderr)):
                path=output/f'compile-{index}.{name}';path.write_bytes(raw);row[name]=identity(path)
            write_json(output/'report.json',result)
            assert not row['timed_out'] and process.returncode==0,(index,row)
            parsed=inspect_object(stdout);objects.append(stdout)
            if index==0:result['object']=parsed
            else:assert parsed==result['object'] and objects[0]==objects[1]
        (output/'subject.o').write_bytes(objects[0])
        result.update(status='COMPILED',identical_empty_PATH_compiles=2)
        result['output_files']=output_files(output);verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['output_files']=output_files(output);write_json(output/'report.json',result)
    return result
def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit('Use python3 -I -S -B')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir');parser.add_argument('--output');parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        if args.kernel_compiler_dir or args.output:parser.error('--verify-report rejects build arguments')
        result=verify(json.loads(Path(args.verify_report).read_bytes()))
    else:
        if not args.kernel_compiler_dir or not args.output:parser.error('Build requires a qualified Kernel directory and fresh output')
        result=build(args.output,args.kernel_compiler_dir)
    print(json.dumps(dict(schema=SCHEMA,status=result['status'],object=result['object'],
        reported_hia_compiler_processes=result['actual_hia_compiler_processes'],
        new_hia_compiler_processes=0 if args.verify_report else result['actual_hia_compiler_processes'],
        actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD'),sort_keys=True))
if __name__=='__main__':main()
