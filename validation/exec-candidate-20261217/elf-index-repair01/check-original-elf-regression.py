#!/usr/bin/env python3
"""Replay exact production binders over retained CI ELF bytes; execute no ELF."""
from pathlib import Path
from types import SimpleNamespace
import ast,hashlib,json,os,shutil,struct,subprocess,sys,traceback
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
BASE=Path('/tmp/heptakernel-284970/exec100-original-artifact01/selected-original-files/exec-vectors-qualification')
OUT=ROOT/'review/elf-regression-01'
OUT.mkdir(parents=True,exist_ok=False)
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_exec_elf_support as support
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save():
    (OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
def extract(path,name,namespace):
    raw=Path(path).read_bytes();node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name)
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),namespace)
    return namespace[name]
def run(label,argv):
    row=dict(command=argv);report['commands'][label]=row;save()
    p=subprocess.run(argv,capture_output=True,timeout=60,env={**os.environ,'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
    for kind,data in [('stdout',p.stdout),('stderr',p.stderr)]:
        path=OUT/(label+'.'+kind);path.write_bytes(data);row[kind]=identity(path)
    row['returncode']=p.returncode;save();assert p.returncode==0,(label,p.returncode,p.stderr)
    return p
source_names=[
 'tests/disk_init_exec_elf_support.py','tests/virtio_blk_legacy_support.py',
 'tests/disk_init_exec_vectors_build_support.py','tests/test_disk_init_exec_vectors.py',
 'tests/disk_init_exec_candidate_build_support.py','tests/test_disk_init_exec_candidate.py',
 'tests/fixtures/disk_init_exec_vectors_copy_double.c']
original_names=['tests/disk_init_exec_vectors_build_support.py','tests/test_disk_init_exec_vectors.py',
                'tests/disk_init_exec_candidate_build_support.py','tests/test_disk_init_exec_candidate.py']
original_paths={role:BASE/name for role,name in {
 'caller':'native/objects/exec-vectors.o',
 'usercopy_plan':'usercopy-plan/objects/usercopy-plan.o',
 'ownership':'usercopy-plan/ownership/objects/ownership.o',
 'transfer':'transfer/transfer/named.o'}.items()}
objects={r:identity(p) for r,p in original_paths.items()}
library=BASE/'native/exec-vectors-static-only.so'
preserved={str(p):identity(p) for p in [*original_paths.values(),library,BASE/'native/report.json',
             BASE/'usercopy-plan/report.json',BASE/'transfer/report.json']}
sources={n:identity(ROOT/n) for n in source_names}
old_sources={n:identity(ROOT/'review/original'/n) for n in original_names}
report=dict(schema='heptakernel.exec-elf-relocation-regression.v1',status='FAIL',
 output=str(OUT),sources=sources,original_sources=old_sources,original_ci_artifacts=preserved,
 source_commit='50d7de7d80539a6efa691cf6e66fd25d6134e039',source_workflow_run=50105428118,
 original_failed_native_report_preserved=True,native_report_requalified=False,
 binary_loading_performed=False,native_calls_executed=0,privileged_host_executions=0,guest_executions=0,
 original_failure_reproductions=[],positive_checks={},rejected_controls=[],commands={},
 full_linux_acceptance='HOLD')
save()
try:
    for name in source_names:
        if name.endswith('.py'):
            raw=(ROOT/name).read_bytes();ast.parse(raw);compile(raw,str(ROOT/name),'exec')
    report['all_five_revised_production_sources_AST_and_compile_pass']=True
    helpers=('identity','write_json','durable_json','flush_evidence','Guarded','guarded_record',
             'snapshot_trace','invoke_observed','check_plans')
    helper_receipts={}
    for kind in ('vectors','candidate'):
        path=Path('tests')/('test_disk_init_exec_'+kind+'.py')
        before=(ROOT/'review/original'/path).read_text();after=(ROOT/path).read_text()
        def bodies(s):
            return {n.name:ast.get_source_segment(s,n) for n in ast.parse(s).body
                    if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in helpers}
        a,b=bodies(before),bodies(after);assert set(a)==set(b)==set(helpers) and a==b
        helper_receipts[kind]={n:sha(a[n].encode()) for n in helpers}
    report['nine_complete_evidence_bodies_preserved_per_host']=helper_receipts
    vectors_host_sha=identity(ROOT/'tests/test_disk_init_exec_vectors.py')['sha256']
    assert "assert sha(old_host)=='"+vectors_host_sha+"'" in (ROOT/'tests/disk_init_exec_candidate_build_support.py').read_text()
    for name in ('disk_init_exec_vectors_build_support.py','disk_init_exec_candidate_build_support.py'):
        text=(ROOT/'tests'/name).read_text()
        assert '*relocation_support.source_paths()' in text
        assert 'sha,identity,elf=stack.sha,stack.identity,relocation_support.elf' in text
        assert "target=relocation_support.undefined_target(original,info)" in text
    for name in ('test_disk_init_exec_vectors.py','test_disk_init_exec_candidate.py'):
        assert "target=native.relocation_support.undefined_target(original,info)" in (ROOT/'tests'/name).read_text()
    report['both_builder_source_closures_include_shared_parser']=True
    ns=dict(Path=Path,struct=struct,identity=identity,sha=sha,elf=support.elf,
        relocation_support=support,ROLES=tuple(objects),EXPORT='native_disk_init_exec_vectors',
        EXPORTS={'native_disk_init_exec_vectors':None},
        IMPORTS={'native_disk_init_usercopy_plan':None,'native_disk_init_usercopy':None},
        PROVIDER_EXPORTS={'usercopy_plan':['native_disk_init_usercopy_plan'],
                         'ownership':['native_disk_init_anon_ownership'],'transfer':['native_disk_init_usercopy']})
    graph=extract(ROOT/'tests/disk_init_exec_vectors_build_support.py','graph_bindings',ns)
    host=extract(ROOT/'tests/test_disk_init_exec_vectors.py','bind_real_texts',ns)
    native=SimpleNamespace(**ns)
    old_ns={**ns,'elf':support.original.elf}
    old_graph=extract(ROOT/'review/original/tests/disk_init_exec_vectors_build_support.py','graph_bindings',old_ns)
    old_host=extract(ROOT/'review/original/tests/test_disk_init_exec_vectors.py','bind_real_texts',old_ns)
    for name,action in [('original_builder_graph_bindings',lambda:old_graph(objects,library)),
                        ('original_host_bind_real_texts',lambda:old_host(SimpleNamespace(**old_ns),objects,library))]:
        try:action()
        except KeyError as error:
            assert error.args==('records',);report['original_failure_reproductions'].append(dict(name=name,error=repr(error)))
        else:raise AssertionError(name+' unexpectedly passed')
    report['positive_checks']['actual_original_four_object_graph']=graph(objects,library)
    report['positive_checks']['host_binder_on_actual_static_graph']=host(native,objects,library)
    parsed=support.elf(original_paths['caller'].read_bytes())
    assert len(parsed['records'])==5 and len(parsed['symbols'])==3
    assert [r['name'] for r in parsed['records']]==['','','native_disk_init_exec_vectors',
        'native_disk_init_usercopy_plan','native_disk_init_usercopy']
    expected_targets=[support.undefined_target(parsed,info) for off,info,addend in
                      struct.iter_unpack('<QQq',parsed['sections']['.rela.text']['data'])]
    assert expected_targets==['native_disk_init_usercopy_plan','native_disk_init_usercopy']
    report['positive_checks']['exact_indexed_symbol_records']=parsed['records']
    report['positive_checks']['original_relocations']=expected_targets
    parsed_rows=[]
    for path in sorted(BASE.rglob('*')):
        if path.suffix in ('.o','.so'):
            raw=path.read_bytes();p=support.elf(raw);targets=[]
            for off,info,addend in struct.iter_unpack('<QQq',p['sections'].get('.rela.text',{'data':b''})['data']):
                targets.append(support.undefined_target(p,info))
            parsed_rows.append(dict(artifact=identity(path),record_count=len(p['records']),named_count=len(p['symbols']),targets=targets))
    report['positive_checks']['all_retained_original_elf']=parsed_rows
    # Normal-host C fixtures are compiled and linked but no ELF is loaded or executed.
    gcc=Path(shutil.which('gcc')).resolve();ld=Path(shutil.which('ld')).resolve()
    report['tools']={'python':identity(sys.executable),'gcc':identity(gcc),'ld':identity(ld)}
    fixture=ROOT/'tests/fixtures/disk_init_exec_vectors_copy_double.c'
    double=OUT/'copy-double.o';host_library=OUT/'host.so'
    run('compile-copy-double',[str(gcc),'-O2','-fPIC','-fno-stack-protector','-fno-builtin','-c',str(fixture),'-o',str(double)])
    linkage=[objects[r]['path'] for r in ('caller','usercopy_plan','ownership')]+[str(double)]
    common=[str(ld),'-shared','-Bsymbolic','--no-undefined','--build-id=none','-z','noexecstack','-e',ns['EXPORT']]
    run('link-copy-double',[*common,'-o',str(host_library),*linkage])
    report['positive_checks']['actual_host_copy_double_full_text']=host(native,objects,host_library)
    probe=OUT/'dynamic-probe.c'
    probe.write_text('extern unsigned long exec_vectors_double_calls(void);\nvoid *exec_vectors_dynamic_probe=(void *)&exec_vectors_double_calls;\n')
    probe_o=OUT/'dynamic-probe.o';dynamic_library=OUT/'host-dynamic.so'
    run('compile-dynamic-probe',[str(gcc),'-fPIC','-c',str(probe),'-o',str(probe_o)])
    run('link-dynamic-probe',[*common,'-o',str(dynamic_library),*linkage,str(probe_o)])
    final=support.elf(dynamic_library.read_bytes());dyn=final['sections']['.rela.dyn'];sym=final['sections']['.dynsym']
    assert dyn['type']==4 and dyn['size'] and dyn['link']==sym['index'] and dyn['link']!=final['symbol_table_index']
    report['positive_checks']['host_dynamic_relocation_preserved']=dict(
        library=identity(dynamic_library),relocation_bytes=dyn['size'],dynamic_table_index=sym['index'],
        static_table_index=final['symbol_table_index'],full_text_binding=host(native,objects,dynamic_library))
    cases=[]
    raw=original_paths['caller'].read_bytes();p=support.elf(raw);sections=p['sections']
    shoff=struct.unpack_from('<Q',raw,40)[0];shstride=struct.unpack_from('<H',raw,58)[0]
    def mutate(name,offset,fmt,value,*,role='caller',original=None,phase='original'):
        source=raw if original is None else original;data=bytearray(source);struct.pack_into(fmt,data,offset,value)
        assert bytes(data)!=source;cases.append((name,role,phase,bytes(data)))
    def section_case(name,section,field,fmt,value):
        mutate(name,shoff+sections[section]['index']*shstride+field,fmt,value)
    section_case('symtab-type','.symtab',4,'<I',11)
    section_case('symtab-stride','.symtab',56,'<Q',16)
    section_case('symtab-nonintegral-size','.symtab',32,'<Q',sections['.symtab']['size']-1)
    section_case('symtab-link-zero','.symtab',40,'<I',0)
    section_case('symtab-link-text','.symtab',40,'<I',sections['.text']['index'])
    section_case('symtab-local-boundary-zero','.symtab',44,'<I',0)
    section_case('symtab-local-boundary-unnamed-section','.symtab',44,'<I',1)
    section_case('strtab-wrong-type','.strtab',4,'<I',1)
    mutate('strtab-leading-nul',sections['.strtab']['offset'],'B',65)
    mutate('strtab-final-nul',sections['.strtab']['offset']+sections['.strtab']['size']-1,'B',65)
    imported=sections['.symtab']['offset']+3*24
    mutate('import-name-outside-linked-strtab',imported,'<I',sections['.strtab']['size'])
    mutate('import-name-empty',imported,'<I',0)
    section_case('rela-text-wrong-type','.rela.text',4,'<I',1)
    section_case('rela-text-wrong-stride','.rela.text',56,'<Q',16)
    section_case('rela-text-nonintegral-size','.rela.text',32,'<Q',sections['.rela.text']['size']-1)
    section_case('rela-text-link-zero','.rela.text',40,'<I',0)
    section_case('rela-text-link-strtab','.rela.text',40,'<I',sections['.strtab']['index'])
    section_case('rela-text-target-zero','.rela.text',44,'<I',0)
    section_case('rela-text-target-strtab','.rela.text',44,'<I',sections['.strtab']['index'])
    rel=sections['.rela.text']['offset']
    for name,index in [('null',0),('unnamed-section',1),('defined-export',2),('past-last',5),('maximum',0xffffffff)]:
        mutate('relocation-symbol-'+name,rel+8,'<Q',(index<<32)|4)
    mutate('relocation-wrong-type',rel+8,'<Q',(3<<32)|2)
    for name,field,fmt,value in [('weak',4,'B',34),('not-function',4,'B',16),('visibility',5,'B',2),
                               ('defined',6,'<H',sections['.text']['index']),('value',8,'<Q',1),('size',16,'<Q',1)]:
        mutate('import-symbol-'+name,imported+field,fmt,value)
    mutate('relocation-offset-zero',rel,'<Q',0)
    mutate('relocation-offset-short-tail',rel,'<Q',sections['.text']['size']-3)
    mutate('relocation-wrong-addend',rel+16,'<q',0)
    data=bytearray(raw);a=struct.unpack_from('<I',raw,imported)[0];b=struct.unpack_from('<I',raw,imported+24)[0]
    struct.pack_into('<I',data,imported,b);struct.pack_into('<I',data,imported+24,a)
    cases.append(('relocation-symbol-names-swapped','caller','original',bytes(data)))
    first_offset=struct.unpack_from('<Q',raw,rel)[0]
    mutate('call-opcode-changed',sections['.text']['offset']+first_offset-1,'B',0x90)
    mutate('complete-caller-text-tail',sections['.text']['offset']+sections['.text']['size']-1,
           'B',raw[sections['.text']['offset']+sections['.text']['size']-1]^1)
    mutate('caller-userview-metadata',sections['.hia.uabi']['offset']+8,'B',raw[sections['.hia.uabi']['offset']+8]^1)
    final_raw=library.read_bytes();fp=support.elf(final_raw);fs=fp['sections']
    export_index=next(i for i,r in enumerate(fp['records']) if r['name']==ns['EXPORT'])
    mutate('final-export-size',fs['.symtab']['offset']+export_index*24+16,'<Q',
           fp['symbols'][ns['EXPORT']]['size']+1,original=final_raw,phase='final')
    mutate('final-linked-call-displacement',fs['.text']['offset']+first_offset,'B',
           final_raw[fs['.text']['offset']+first_offset]^1,original=final_raw,phase='final')
    for meta in ('.hia.uabi','.hia.abi'):
        mutate('final-'+meta+'-whole-metadata',fs[meta]['offset']+8,'B',final_raw[fs[meta]['offset']+8]^1,
               original=final_raw,phase='final')
    assert len(cases)==len({c[0] for c in cases})
    controls=OUT/'controls';controls.mkdir()
    for name,role,phase,data in cases:
        path=controls/(name+('.so' if phase=='final' else '.o'));path.write_bytes(data)
        altered=dict(objects);chosen=library
        if phase=='original':altered[role]=identity(path)
        else:chosen=path
        row=dict(name=name,phase=phase,role=role,mutant=identity(path),rejections={})
        for label,action in [('graph',lambda:graph(altered,chosen)),('host',lambda:host(native,altered,chosen))]:
            try:action()
            except (AssertionError,UnicodeDecodeError,struct.error) as error:
                row['rejections'][label]=dict(type=type(error).__name__,message=str(error))
            else:raise AssertionError('control accepted: '+name+'/'+label)
        report['rejected_controls'].append(row);save()
    assert len(report['rejected_controls'])==42
    assert all(len(r['rejections'])==2 for r in report['rejected_controls'])
    report.update(rejected_control_variants=len(cases),production_binding_rejections=2*len(cases),
        all_original_artifacts_unchanged=True,all_new_source_inputs_unchanged=True,
        static_ELF_bytes_only=True,source_bound_functions_executed=['100.graph_bindings','100.bind_real_texts'],
        exec101_scope='shared exact parser and four consumer AST/source bindings; no seven-object native proof',
        status='PASS')
    assert all(identity(Path(p))==r for p,r in preserved.items())
    assert all(identity(ROOT/n)==r for n,r in sources.items())
    assert all(identity(ROOT/'review/original'/n)==r for n,r in old_sources.items())
except BaseException as error:
    report['error']=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
    raise
finally:
    report['artifacts']={str(p.relative_to(OUT)):identity(p) for p in sorted(OUT.rglob('*')) if p.is_file() and p.name!='report.json'}
    save()
print(json.dumps({k:report[k] for k in ('status','rejected_control_variants','production_binding_rejections','native_calls_executed','guest_executions')}))
