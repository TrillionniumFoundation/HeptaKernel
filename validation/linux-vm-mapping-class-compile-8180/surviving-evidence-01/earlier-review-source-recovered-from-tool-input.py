#!/usr/bin/env python3
"""Audit existing classifier compiler outputs as bytes; run no project code."""
from pathlib import Path
import hashlib
import json
import stat
import struct

WORK=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
STAGE=WORK/'vm-mapping-class-compile-work'
BUILD=Path('/tmp/heptakernel-8180-analysis/vm-mapping-class-original-compile-01')
OUT=Path(__file__).resolve().parent
SOURCE_REVIEW=Path('/tmp/heptakernel-8180-analysis/mapping-class-compile-independent-review/review.json')
COMPILER='399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936'
PINS={
    'data':dict(object='064f33559b77fb4562941463ab8182cb15aeda24',source='56e752e1c854af541b8b8b32c72fe4201ca36f2b',
                source_sha256='0035958517dbc1456240abb30e64b2ef2fd1fbfc4d19223605539300308ce9bd',mask=266,expected=2),
    'exec':dict(object='d4b9970764adb347e05e450c7703f278e93c01ff',source='021beac506326b19fb8aad18e655533b4a21ac70',
                source_sha256='84a6244487c4e2f8be5f535cae4102093779e8fa568128abbd462607c08e401f',mask=262,expected=4),
}
NAMES=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0'


def need(value,message):
    if not value:raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def projection(row):
    return {k:row[k] for k in ('bytes','sha256','git_blob')}


def unique(pairs):
    result={}
    for k,v in pairs:
        need(k not in result,'duplicate JSON member');result[k]=v
    return result


def parse(raw):
    return json.loads(raw,object_pairs_hook=unique)


def inspect_original(raw,export):
    need(len(raw)==1384,'complete original object length')
    header=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
    need(header[0]==b'\x7fELF\x02\x01\x01'+b'\0'*9 and header[1:4]==(1,62,1), 'ET_REL x86-64')
    shoff=header[6];rows=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+64*i) for i in range(8)]
    need(header[4:6]==(0,0) and header[8:]==(64,0,0,64,8,4),'closed nonloadable ELF header')
    names=raw[rows[4][4]:rows[4][4]+rows[4][5]];need(names==NAMES,'whole section-name table')
    names_by_index=[]
    for r in rows:
        end=names.find(b'\0',r[0]);need(0<=r[0]<=end<len(names),'section-name bounds')
        names_by_index.append(names[r[0]:end].decode())
    need(names_by_index==['','.text','.symtab','.strtab','.shstrtab','.note.GNU-stack','.rela.text','.hia.abi'], 'canonical eight sections')
    text=raw[64:64+rows[1][5]];need(len(text)==279,'whole original text length')
    symbols_at=(64+len(text)+7)&~7;strings=b'\0'+export.encode()+b'\0';strings_at=symbols_at+72
    names_at=strings_at+len(strings);abi_at=(names_at+len(NAMES)+7)&~7;headers_at=abi_at+352
    expected_header=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+b'\0'*9,1,62,1,0,0,headers_at,0,64,0,0,64,8,4)
    expected_rows=[(0,)*10,(1,1,6,0,64,len(text),0,0,16,0),(7,2,0,0,symbols_at,72,3,2,8,24),
        (15,3,0,0,strings_at,len(strings),0,0,1,0),(23,3,0,0,names_at,len(NAMES),0,0,1,0),
        (33,1,0,0,names_at+len(NAMES),0,0,0,1,0),(49,4,0,0,abi_at,0,2,1,8,24),(60,1,0,0,abi_at,352,0,0,8,0)]
    need(rows==expected_rows,'every raw section-header field')
    null=bytes(24);section=struct.pack('<IBBHQQ',0,3,0,1,0,0)
    exported=struct.unpack_from('<IBBHQQ',raw,symbols_at+48)
    need(exported==(1,18,0,1,230,49),'unique exact public export span')
    symbol=struct.pack('<IBBHQQ',*exported)
    record=struct.pack('<5Q',2,len(export),1,1,0)+struct.pack('<16Q',1,*([0]*15))
    record+=export.encode().ljust(128,b'\0')+struct.pack('<3Q',2,0,0)
    metadata=b'HIALNK01'+struct.pack('<3Q',1,1,320)+record
    complete=(expected_header+text+bytes(symbols_at-64-len(text))+null+section+symbol+strings+NAMES+
        bytes(abi_at-names_at-len(NAMES))+metadata+b''.join(struct.pack('<IIQQQQIIQQ',*r) for r in expected_rows))
    need(complete==raw,'complete canonical object reconstructed including all padding and tables')
    return text,metadata,dict(magic='HIALNK01',version=1,records=1,metadata_bytes=352,
        export=export,kind=2,parameters=[1],result=1,effects=0,symbol_index=2,source_call_sites=0,
        imports=0,external_relocations=0,complete_metadata_compared=True,complete_canonical_object_layout_checked=True,
        text_bytes=len(text),text_sha256=identity(text)['sha256'],metadata_sha256=identity(metadata)['sha256'],export_offset=230,export_bytes=49)


def main():
    cache={}
    def read(path,row=None):
        path=Path(path).absolute();need(not path.is_symlink() and stat.S_ISREG(path.stat().st_mode),'regular input')
        raw=path.read_bytes()
        if path in cache:need(cache[path]==raw,'changed while reading')
        cache[path]=raw
        if row is not None:
            need(identity(raw)==projection(row),'complete file identity: '+str(path))
            if 'path' in row:need(row['path']==str(path),'absolute identity path')
            if 'mode' in row:need(stat.S_IMODE(path.stat().st_mode)==row['mode'],'original mode')
        return raw
    rr=read(BUILD/'report.json');report=parse(rr)
    need(identity(rr)==dict(bytes=117340,git_blob='3a2d1a1e432743152490ca877cf2875b866d219c',sha256='d6efe79295c33d5aca3a904de5b77409abfef2aa465d6d7c6025e8cec6bd8556'),'fixed original receipt')
    need(report['schema']=='heptakernel.linux-vm-mapping-class-compile.v1' and report['status']=='PASS','original compile status')
    need(report['output']==str(BUILD) and report['scope']=='two-fixed-scalar-sources-original-compiler-only-no-link-no-subject','declared compile-only scope')
    sr=read(SOURCE_REVIEW);need(identity(sr)['git_blob']=='dbef465d0d98c22d23d48ed8ab0ad0b8990f66cc','independent source review identity')
    review=parse(sr);need(review['status']=='STATIC_SOURCE_REVIEW_PASS' and review['blocking_findings']==[],'complete earlier review')
    need(report['source_input_count']==len(report['source_inputs'])==40 and
         report['compiler_input_count']==len(report['compiler_inputs'])==26 and
         report['artifact_count']==len(report['artifact_inventory'])==82,'exact inventories')
    for group in ('source_inputs','compiler_inputs','tools','source_snapshots','compiler_snapshots','tool_snapshots'):
        for row in report[group].values():read(row['path'],row)
    need(report['source_input_paths']==list(report['source_inputs']) and set(report['source_inputs'])==set(review['source_inputs']), 'source review complete subject closure')
    for name,row in report['source_inputs'].items():
        need(projection(row)==review['source_inputs'][name],'reviewed source identity')
        need(read(row['path'])==read(report['source_snapshots'][name]['path']),'whole source snapshot')
    for group, snapshots in (('compiler_inputs','compiler_snapshots'),('tools','tool_snapshots')):
        for name,row in report[group].items():
            need(read(row['path'])==read(report[snapshots][name]['path']),'whole input snapshot '+name)
    catalog_name='validation/linux-vm-mapping-class-compile-8180/frozen-inputs.json'
    cr=read(report['source_inputs'][catalog_name]['path']);need(identity(cr)['git_blob']=='5cbcc369a0fbd8eec9f3659107bf146b120a8075','fixed catalog')
    catalog=parse(cr)
    for name,row in catalog['frozen_source_inputs'].items():need(projection(report['source_inputs'][name])==row,'frozen source catalog')
    need(set(report['compiler_inputs'])==set(catalog['scalar_compiler_files']),'whole original compiler inventory')
    for name,row in report['compiler_inputs'].items():need(projection(row)==catalog['scalar_compiler_files'][name],'original compiler file')
    compiler_dir=Path(report['scalar_compiler_directory'])
    need({p.relative_to(compiler_dir).as_posix() for p in compiler_dir.rglob('*') if p.is_file()}==set(report['compiler_inputs']), 'no added original compiler inputs')
    need(sum(x['bytes'] for x in report['compiler_inputs'].values())==7817818,'original compiler total bytes')
    bootstrap=parse(read(compiler_dir/'report.json'));need(bootstrap['status']=='PASS' and bootstrap['all_four_native_executables_byte_identical'] is True,'retained original bootstrap receipt')
    lock=parse(read(report['source_inputs']['compatibility/hia-link-scalar-toolchain-lock.json']['path']))
    need(lock['compiler_sha256']==COMPILER and lock['compiler_bytes']==762835,'unchanged compiler lock')
    for name in ('compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2'):
        raw=read(compiler_dir/name);need(len(raw)==762835 and identity(raw)['sha256']==COMPILER,'all original compiler generations')
        need(raw==read(compiler_dir/(name+'.stdout')) and not read(compiler_dir/(name+'.stderr')),'original bootstrap streams')
    need(identity(read(compiler_dir/'report.json'))['git_blob']=='075b3886ff1d3c629149e39f15a1f91a4a4c52eb','exact original bootstrap report')
    actual_inventory={p.relative_to(BUILD).as_posix() for p in BUILD.rglob('*') if p.is_file()}
    need(actual_inventory==set(report['artifact_inventory'])|{'report.json'} and report['artifact_inventory_excludes']==['report.json'],'exact complete output file set')
    for relative,row in report['artifact_inventory'].items():read(BUILD/relative,row)
    executable=Path(report['compiler_executable']['path']);exe=read(executable,report['compiler_executable'])
    need(identity(exe)['sha256']==COMPILER and exe==read(compiler_dir/'compiler-rebuilt-2'),'executed original compiler copy')
    need([x['path'] for x in report['artifact_inventory'].values() if x['mode']&0o111]==[str(executable)],'only original compiler snapshot executable')
    need(stat.S_IMODE(executable.stat().st_mode)==0o500,'read-execute original compiler snapshot')
    module_expected={'tools/hia_linux_scalar_compile.py':'038dbfc4f29edbac9016a25a4f3d798b3ed589d7',
                     'tools/bootstrap_hia_link_scalar.py':'40af5215a9a96202fe37c9ed48997266e6a50e5e'}
    need(set(report['verified_project_python_module_sources'])==set(module_expected),'exact module load report')
    for name,blob in module_expected.items():
        row=report['verified_project_python_module_sources'][name]
        need(row['git_blob']==blob and projection(row)==projection(report['source_inputs'][name]) and
             row['bytecode_cache_used'] is False and row['mode']=='verified-python-source-bytes','same-byte source loader attribution')
    need(report['project_dependency_modules_loaded_from_verified_bytes'] is True and
         report['original_bootstrap_main_called'] is False and report['shared_build_or_link_functions_called'] is False,'no bootstrap/link routes')
    need(report['native_compilations']==report['compiler_invocation_attempts']==report['compiler_successful_returns']==4 and
         len(report['commands'])==len(report['compile_runs'])==4 and report['commands']==report['compile_runs'],'exactly four retained compiler commands')
    need([x['label'] for x in report['commands']]==['data-compile-1','data-compile-2','exec-compile-1','exec-compile-2'],'fixed compilation order')
    objects={}
    for key,pin in PINS.items():
        row=report['component_objects'][key];export='native_linux_is_'+key+'_mapping'
        raw=read(row['original_object']['path'],row['original_object']);need(identity(raw)['git_blob']==pin['object'],'fixed original object')
        text,metadata,expected_metadata=inspect_original(raw,export)
        need(row['metadata']==expected_metadata,'full original metadata report matches independently parsed bytes')
        need(read(row['original_text']['path'],row['original_text'])==text and
             read(row['original_metadata']['path'],row['original_metadata'])==metadata,'complete section extractions')
        source=read(row['source']['path'],row['source']);need(len(source)==556 and identity(source)['git_blob']==pin['source'] and
             identity(source)['sha256']==pin['source_sha256'],'fixed full original source')
        need(row['compile_runs']==[x for x in report['commands'] if x['label'].startswith(key+'-')],'component command attribution')
        for cmd in row['compile_runs']:
            need(cmd['argv']==[str(executable)] and cmd['cwd']==str(BUILD) and cmd['environment']=={'PATH':''} and
                 cmd['started'] is True and cmd['exit_code']==0 and not cmd.get('timed_out',False),'original compiler-only invocation')
            need(cmd['stdin_bytes']==len(source) and cmd['stdin_sha256']==identity(source)['sha256'],'original source stdin')
            need(read(cmd['stdout']['path'],cmd['stdout'])==raw and not read(cmd['stderr']['path'],cmd['stderr']),'all original streams')
        need(row['identical_empty_PATH_compiles']==2 and row['complete_compiler_outputs_equal'] is True and row['complete_object_layout_checked'] is True,'two full identical compiles')
        need(row['machine_relation_qualified'] is row['subject_execution_qualified'] is row['stack_qualified'] is False,'compile result boundaries')
        need(stat.S_IMODE(Path(row['original_object']['path']).stat().st_mode)==0o600,'inert original object')
        objects[key]=dict(object=identity(raw),text=identity(text),metadata=identity(metadata),export=export,
            complete_raw_object_reconstructed=True,complete_source_bound=True,identical_original_compiles=2,
            source=identity(source),parameter_type_codes=[1],result_type_code=1,effects=0,metadata_contract=0,
            imports=0,relocations=0,export_offset=230,export_bytes=49,object_executed=False)
    for field in ('static_link_invocations','objdump_invocations','source_interpreter_calls','source_author_invocations',
                  'bootstrap_processes_executed','subject_entries_executed','provider_entries_executed','native_libraries_loaded',
                  'native_prelink_entries_executed','guest_executions','privileged_executions'):
        need(report[field]==0,'retained zero execution scope '+field)
    for field in ('complete_artifact_inventory_rechecked','complete_compiler_inventory_rechecked','complete_source_inventory_rechecked',
                  'command_streams_reread_unchanged','complete_input_readback','two_components_compiled_twice'):
        need(report[field] is True,'retained final gate '+field)
    need(report['full_linux_acceptance']=='HOLD' and report['runtime_activation'] is False and
         report['machine_relation_qualified'] is False and report['actual_runtime_config_authenticated'] is False,'unchanged full-system limits')
    outer={}
    for name in ('run-01.stdout','run-01.stderr'):
        path=STAGE/name;outer[name]=identity(read(path))
    need(not read(STAGE/'run-01.stderr'),'original outer empty error stream')
    outer_json=parse(read(STAGE/'run-01.stdout'));need(outer_json==report,'whole original printed report matches stored report data')
    for p,b in cache.items():need(p.read_bytes()==b,'final complete input/stream/artifact reread')
    result=dict(schema='heptakernel.linux-vm-mapping-class-independent-compile-review.v1',status='PASS',blocking_findings=[],
        original_report=identity(rr),observer=projection(report['source_inputs']['tools/check_linux_vm_mapping_class_compile.py']),
        independent_source_review=identity(sr),source_input_count=40,compiler_input_count=26,original_artifact_count=82,
        final_readback_paths=len(cache),readback_inputs={str(p):identity(b) for p,b in sorted(cache.items())},
        independently_checked_objects=objects,original_stdout_stderr_complete=True,original_outer_streams=outer,
        original_compiler_invocations=4,new_compiler_invocations=0,complete_original_object_bytes_compared=True,
        original_metadata_magic='HIALNK01',complete_352_byte_records_compared=True,complete_canonical_ELF_reconstructed=True,
        original_profiles_or_compiler_locks_changed=False,verified_source_module_identity_records_checked=True,
        own_execution=dict(project_imports=0,observer_calls=0,compiler_calls=0,linker_calls=0,objdump_calls=0,Analyzer_calls=0,
            source_model_calls=0,subject_calls=0,provider_calls=0,native_library_loads=0,guest_calls=0,ref_updates=0),
        claims=dict(compile_only=True,original_scalar_compiler_sha256=COMPILER,scalar_objects_not_added_to_views_graph=True,
            machine_relation_qualified=False,stack_qualified=False,actual_runtime_config_authenticated=False,
            live_VMA_or_MM_authority_qualified=False,runtime_activation=False,full_linux_acceptance='HOLD'))
    raw=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode();out=OUT/'independent-review.json'
    try:
        with out.open('xb') as f:need(f.write(raw)==len(raw),'complete receipt write')
        out.chmod(0o600);need(out.read_bytes()==raw,'complete receipt self-readback')
    except BaseException:
        out.unlink(missing_ok=True);raise
    print(json.dumps(dict(status='PASS',review=identity(raw),objects=objects,readback_paths=len(cache),new_compiler_subject_calls=0),sort_keys=True))


if __name__=='__main__':main()
