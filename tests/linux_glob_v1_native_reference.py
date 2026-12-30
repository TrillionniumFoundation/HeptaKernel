#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile and bind the frozen bounded wrapper plus complete original glob.c.

The original source checker, all 29 staged inputs, and its exact flag profile
remain unchanged. Build and saved verification never load or call the reference.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Reference qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import check_linux_glob_v1_host_reference as checker
import hia_primitives_native as native
import runtime_build_processes as processes

SCHEMA='heptakernel.linux-glob-native-reference.v1'
FLAGS=tuple(checker.FLAGS)
EXPORTS=tuple(checker.EXPORTS)
exports=EXPORTS
TOOL_ROLES=('cc1','as','collect2','ld')

def require(value,message):
    if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def mode(path):return Path(path).stat().st_mode&0o777
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def source_paths():
    initial={Path(row['path']) for row in checker.check()['inputs'].values()}
    initial.update((Path(__file__).resolve(),Path(processes.__file__).resolve(),Path(native.__file__).resolve(),
                    ROOT/'tests/test_linux_glob_v1_native_reference.py'))
    pending=list(initial);found=set()
    while pending:
        path=Path(pending.pop()).resolve()
        if path in found:continue
        require(path.is_file() and path.is_relative_to(ROOT),'Missing local reference input: '+str(path))
        found.add(path)
        if path.suffix!='.py':continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=([item.name for item in node.names] if isinstance(node,ast.Import) else
                   [node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
            for name in names:
                for directory in (ROOT/'tests',ROOT/'tools'):
                    candidate=directory/(name.replace('.','/')+'.py')
                    if candidate.is_file():pending.append(candidate)
    return sorted(found)
def source_manifest():
    return {str(path.relative_to(ROOT)):dict(identity(path),mode=mode(path)) for path in source_paths()}
def environment(output):
    return dict(PATH='/usr/bin:/bin',LC_ALL='C',LANG='C',TMPDIR=str(Path(output)/'temporary'))
def stage_reference(stage):
    stage=Path(stage);require(not stage.exists(),'Fresh C staging root required');stage.mkdir(parents=True)
    inputs,lock=checker.reference_files();rows={}
    for staged,source_name in sorted(lock['compile_input_layout'].items()):
        source=Path(inputs[source_name]['path']);target=checker.local_path(stage,staged)
        target.parent.mkdir(parents=True,exist_ok=True);raw=source.read_bytes();target.write_bytes(raw)
        target.chmod(mode(source));require(target.read_bytes()==raw and mode(target)==mode(source),'Staged source differs')
        rows[staged]=dict(source=source_name,file=identity(target),mode=mode(target))
    require(len(rows)==29 and sorted(rows)==lock['required_actual_C_dependency_files'],'Wrong complete C staging set')
    return rows

def dependency_tokens(raw):
    """Read one GCC -MD rule, including escaped spaces, backslashes and dollars."""
    text=raw.decode('utf-8');require(text.startswith('reference.so:'),'Unexpected dependency target')
    text=text[len('reference.so:'):];words=[];word=[];index=0
    while index<len(text):
        char=text[index]
        if char=='\\':
            require(index+1<len(text),'Incomplete dependency escape');following=text[index+1]
            if following=='\n':index+=2;continue
            if following=='\r' and text[index+2:index+3]=='\n':index+=3;continue
            word.append(following);index+=2;continue
        if char=='$':
            require(text[index:index+2]=='$$','Unexpected make expansion in dependencies')
            word.append('$');index+=2;continue
        require(char not in ('\0','#'),'Unexpected dependency comment or NUL')
        if char.isspace():
            if word:words.append(''.join(word));word=[]
        else:word.append(char)
        index+=1
    if word:words.append(''.join(word))
    require(words,'Empty dependency rule');return words
def dependency_binding(depfile,stage,expected,cwd):
    stage=Path(stage).resolve();tokens=dependency_tokens(Path(depfile).read_bytes());observed={}
    require(len(tokens)==29,'Actual compiler dependency count differs')
    for token in tokens:
        path=Path(token);path=path if path.is_absolute() else Path(cwd)/path
        actual=path.resolve(strict=True)
        require(actual.is_relative_to(stage),'Actual compiler dependency escaped staging')
        name=str(actual.relative_to(stage));require(name not in observed,'Duplicate actual dependency')
        require(name in expected,'Unplanned actual dependency')
        require(checker.local_path(stage,name)==actual,'Noncanonical staged dependency')
        require(identity(actual)==expected[name]['file'] and mode(actual)==expected[name]['mode'],'Compiled source changed')
        observed[name]=dict(file=identity(actual),source=expected[name]['source'],mode=mode(actual))
    require(set(observed)==set(expected),'Actual dependency set differs from all staged inputs')
    return dict(file=identity(depfile),tokens=tokens,inputs=observed,count=len(observed),exact_set=True)
def elf_identity(path):
    parsed=native.inspect_oracle_library(path,EXPORTS);text=parsed['sections']['.text'];entries={}
    for name in EXPORTS:
        symbol=parsed['symbols'][name];start=symbol['value']-text['address'];length=symbol['size']
        require(0<=start<start+length<=len(text['data']),'Reference export escapes complete text')
        entries[name]=dict(address=symbol['value'],bytes=length,sha256=sha(text['data'][start:start+length]))
    return dict(file=identity(path),exports=entries,text_bytes=len(text['data']),text_sha256=sha(text['data']),
                undefined_symbols=[],needed_libraries=[],original_elf_gate='hia_primitives_native.inspect_oracle_library')

def artifacts(output):
    output=Path(output)
    return {str(path.relative_to(output)):dict(identity(path),mode=mode(path))
            for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
def tool_path(spelling,env):
    candidate=Path(spelling)
    if not candidate.is_absolute():
        require(candidate.name==spelling,'Unexpected relative compiler tool path')
        found=shutil.which(spelling,path=env['PATH']);require(found is not None,'Compiler tool missing: '+spelling)
        candidate=Path(found)
    return candidate.resolve(strict=True)
def compile_argv(compiler,output,index):
    output=Path(output);_,lock=checker.reference_files();stage=output/'stage'
    includes=[item for name in lock['compile_include_directories'] for item in ('-I',str(stage/name))]
    return [str(compiler),*FLAGS,*includes,'-MF',str(output/('reference-'+str(index)+'.d')),
            '-MT','reference.so','-o',str(output/('reference-'+str(index)+'.so')),str(stage/'oracle.c')]
def command(output,report,label,argv,*,compilation=False):
    output=Path(output);out=output/(label+'.stdout');err=output/(label+'.stderr')
    require(not out.exists() and not err.exists(),'Fresh process captures required')
    process=None;failure=None;stopped=False
    if compilation:report['original_c_compiler_attempts']+=1
    try:
        with out.open('xb') as stdout,err.open('xb') as stderr:
            process=subprocess.Popen(argv,cwd=output,stdout=stdout,stderr=stderr,
                                     env=report['environment'],start_new_session=True)
            report['compiler_driver_processes_started']+=1
            processes.wait_without_reaping(process,60)
    except BaseException as error:failure=error
    finally:
        stopped=processes.stop_process_group(process)
        row=dict(label=label,argv=list(argv),cwd=str(output),environment=report['environment'],
                 timeout_seconds=60,started=process is not None,compilation=compilation,
                 exit=None if process is None else process.returncode,process_group_stopped=stopped,
                 error=None if failure is None else repr(failure),stdout=identity(out),stderr=identity(err))
        report['commands'].append(row);save(output/'report.json',report)
    if failure is not None:raise failure
    require(row['exit']==0 and stopped,'Reference process failed: '+label)
    require(err.read_bytes()==b'','Reference compiler emitted diagnostics: '+label)
    return out.read_bytes()

def build(output,*,cc='/usr/bin/gcc'):
    output=Path(output).resolve();require(not output.exists() and not output.is_relative_to(ROOT),'Fresh external reference output required')
    preflight=checker.check();sources=source_manifest()
    output.mkdir(parents=True,mode=0o700);(output/'temporary').mkdir(mode=0o700)
    env=environment(output);compiler=tool_path(cc,env)
    staged=stage_reference(output/'stage')
    for name,row in sources.items():
        original=ROOT/name;copied=output/'inputs'/name;copied.parent.mkdir(parents=True,exist_ok=True)
        copied.write_bytes(original.read_bytes());copied.chmod(row['mode'])
    report=dict(schema=SCHEMA,status='BUILDING',output=str(output),commands=[],environment=env,
                source_inputs=sources,source_preflight=preflight,staged_inputs=staged,compiler=identity(compiler),
                toolchain={},exports=list(EXPORTS),original_c_compiler_attempts=0,original_c_compilations=0,
                compiler_driver_processes_started=0,original_c_calls=0,reference_wrapper_calls=0,
                reference_observation_calls=0,hia_calls=0,library_loads=0,guest_executions=0,
                actual_C_dependency_gate_passed=False,actual_ELF_gate_passed=False,
                default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(output/'report.json',report)
    try:
        version=command(output,report,'compiler-version',[str(compiler),'--version'])
        require(b'gcc' in version.lower() or b'free software foundation' in version.lower(),'GNU C compiler required')
        for role in TOOL_ROLES:
            spelling=command(output,report,'locate-'+role,[str(compiler),'-print-prog-name='+role]).decode().strip()
            report['toolchain'][role]=identity(tool_path(spelling,env))
        libraries=[];dependencies=[]
        for index in (1,2):
            command(output,report,'compile-'+str(index),compile_argv(compiler,output,index),compilation=True)
            report['original_c_compilations']+=1
            dependencies.append(dependency_binding(output/('reference-'+str(index)+'.d'),output/'stage',staged,output))
            libraries.append(elf_identity(output/('reference-'+str(index)+'.so')))
        require(Path(libraries[0]['file']['path']).read_bytes()==Path(libraries[1]['file']['path']).read_bytes(),
                'Two complete original-C library compilations differ')
        report.update(libraries=libraries,library=libraries[0]['file'],dependencies=dependencies,
                      actual_C_dependency_gate_passed=True,actual_ELF_gate_passed=True)
        report['output_files']=artifacts(output);report['status']='BUILT';save(output/'report.json',report)
        verify(output/'report.json');return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));save(output/'report.json',report);raise

def verify(report_path):
    report_path=Path(report_path).resolve(strict=True);report=checker.strict(report_path.read_bytes())
    require(report['schema']==SCHEMA and report['status']=='BUILT','Incomplete original glob reference')
    output=Path(report['output']);require(report_path==output/'report.json','Reference report location differs')
    require(report['source_preflight']==checker.check(),'Frozen original/reference binding changed')
    require(report['source_inputs']==source_manifest(),'Complete source closure changed')
    for name,row in report['source_inputs'].items():
        original=ROOT/name;copied=output/'inputs'/name
        require(copied.read_bytes()==original.read_bytes() and mode(copied)==row['mode']==mode(original),
                'Complete source snapshot or mode differs: '+name)
    inputs,lock=checker.reference_files();staged=report['staged_inputs']
    require(set(staged)==set(lock['compile_input_layout']) and len(staged)==29,'Staged source set differs')
    for name,row in staged.items():
        path=checker.local_path(output/'stage',name);source=ROOT/lock['compile_input_layout'][name]
        require(row==dict(source=lock['compile_input_layout'][name],file=identity(path),mode=mode(path)),
                'Staged source receipt changed')
        require(path.read_bytes()==source.read_bytes() and mode(path)==mode(source),'Original C input changed')
    require(report['environment']==environment(output),'Controlled reference environment changed')
    require(report['exports']==list(EXPORTS) and list(FLAGS)==lock['required_compiler_flags'],'Reference ABI/flags changed')
    require(identity(report['compiler']['path'])==report['compiler'],'Compiler changed')
    require(set(report['toolchain'])==set(TOOL_ROLES),'Incomplete compiler toolchain')
    for role,row in report['toolchain'].items():
        require(identity(row['path'])==row,'Compiler helper changed: '+role)
        spelling=(output/('locate-'+role+'.stdout')).read_text().strip()
        require(identity(tool_path(spelling,report['environment']))==row,'Actual located tool differs')
    compiler=report['compiler']['path']
    expected=[('compiler-version',[compiler,'--version'],False)]
    expected.extend(('locate-'+role,[compiler,'-print-prog-name='+role],False) for role in TOOL_ROLES)
    expected.extend(('compile-'+str(index),compile_argv(compiler,output,index),True) for index in (1,2))
    require(len(report['commands'])==len(expected)==7,'Wrong complete compiler-driver process inventory')
    for row,(label,argv,compilation) in zip(report['commands'],expected,strict=True):
        require(row['label']==label and row['argv']==argv and row['compilation'] is compilation,
                'Reference command differs')
        require(row['cwd']==str(output) and row['environment']==report['environment'] and
                row['timeout_seconds']==60 and row['started'] is True and row['exit']==0 and
                row['process_group_stopped'] is True and row['error'] is None,'Reference process did not complete')
        for stream in ('stdout','stderr'):
            require(row[stream]==identity(output/(label+'.'+stream)),'Process capture differs')
        require((output/(label+'.stderr')).read_bytes()==b'','Reference process diagnostics changed')
    version=(output/'compiler-version.stdout').read_bytes().lower()
    require(b'gcc' in version or b'free software foundation' in version,'GNU compiler provenance missing')
    dependencies=[dependency_binding(output/('reference-'+str(index)+'.d'),output/'stage',staged,output)
                  for index in (1,2)]
    require(report['dependencies']==dependencies,'Actual compiler dependency evidence differs')
    libraries=[elf_identity(output/('reference-'+str(index)+'.so')) for index in (1,2)]
    require(report['libraries']==libraries and report['library']==libraries[0]['file'],'Reference ELF evidence differs')
    require(libraries[0]['file']['sha256']==libraries[1]['file']['sha256'],'Repeated complete C outputs differ')
    require(report['original_c_compiler_attempts']==report['original_c_compilations']==2 and
            report['compiler_driver_processes_started']==7,'Actual compilation/process totals differ')
    require(report['actual_C_dependency_gate_passed'] is True and report['actual_ELF_gate_passed'] is True,
            'Missing actual compiler/ELF gates')
    require(all(report[key]==0 for key in ('original_c_calls','reference_wrapper_calls','reference_observation_calls',
            'hia_calls','library_loads','guest_executions')),'Reference build crossed a target-call boundary')
    require(report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Reference scope changed')
    require(report['output_files']==artifacts(output),'Complete reference artifact inventory changed')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__);choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output',type=Path);choice.add_argument('--verify-only',type=Path)
    parser.add_argument('--cc',default='/usr/bin/gcc');args=parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'Use isolated -I -S -B Python')
    result=verify(args.verify_only) if args.verify_only else build(args.output,cc=args.cc)
    print(json.dumps(dict(status=result['status'],library=result['library'],
        original_c_compilations=result['original_c_compilations'],actual_dependency_counts=[r['count'] for r in result['dependencies']],
        original_c_calls=0,reference_wrapper_calls=0,hia_calls=0,library_loads=0),sort_keys=True))

if __name__=='__main__':main()
