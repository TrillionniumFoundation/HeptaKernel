#!/usr/bin/env python3
"""Source-only equivalence, fresh reads, immutable parsing, and shape refusals."""
import ast
import copy
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import time
from collections import Counter
from types import FunctionType,SimpleNamespace

BASE=Path(__file__).resolve().parent
OLDROOT=BASE.parent/'recovery124/source'
PREP=BASE.parent/'recovery124'
OUT=BASE/'check-run-recovery124'
ROOT=OUT/'source'
VERIFY=OUT/'verify'

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def project_identity(path):
    row=identity(path);return {name:row[name] for name in ('path','bytes','sha256')}

def definitions(raw):
    return {node.name:node for node in ast.parse(raw).body if isinstance(node,ast.FunctionDef)}

def bind_definition(node,environment):
    unit=ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(node)],type_ignores=[]))
    local=dict(environment);exec(compile(unit,'source-only-definition','exec'),local)
    return local[node.name]

def main():
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2]==(3,12)
    OUT.mkdir(exist_ok=False);ROOT.mkdir();VERIFY.mkdir()
    preflight=json.loads((PREP/'source-inputs.json').read_bytes())
    assert preflight['status']=='RECOVERED_SOURCE_INPUT_BYTES_VERIFIED_ONLY'
    assert identity(sys.executable)==preflight['python']['executable']
    assert sys.version==preflight['python']['version']
    candidate_path=BASE/'source/tests/task_waitid_normal_siginfo_step_build_support.py'
    candidate_raw=candidate_path.read_bytes()
    frozen={};candidate_sources={}
    for name,row in preflight['complete_source_superset'].items():
        assert identity(OLDROOT/name)==row
        raw=(OLDROOT/name).read_bytes();frozen[name]=row
        if name=='tests/task_waitid_normal_siginfo_step_build_support.py':raw=candidate_raw
        target=ROOT/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        assert target.read_bytes()==raw and not target.is_symlink() and target.stat().st_nlink==1
        candidate_sources[name]=identity(target)
    allowed=sorted(os.sched_getaffinity(0));cpu=allowed[min(1,len(allowed)-1)]
    os.sched_setaffinity(0,{cpu});os.nice(15)
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    denied=[];active=None
    def audit(event,args):
        if event in ('subprocess.Popen','os.system','os.posix_spawn','os.fork','os.forkpty','os.exec','ctypes.dlopen'):
            denied.append(event);raise RuntimeError('Source-only candidate refuses '+event)
        if active is not None and event=='compile':active['AST_compile_events'][str(args[1])]+=1
        if active is not None and event=='open' and isinstance(args[0],str):
            path=Path(args[0])
            if path.is_relative_to(ROOT):active['current_source_opens'][str(path.relative_to(ROOT))]+=1
            elif path.is_relative_to(VERIFY/'inputs'):active['saved_input_opens'][str(path.relative_to(VERIFY/'inputs'))]+=1
    sys.addaudithook(audit)
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    import task_waitid_normal_siginfo_step_build_support as native
    import test_task_waitid_normal_siginfo_step as host
    assert native.ROOT==host.ROOT==ROOT
    old_raw=(OLDROOT/'tests/task_waitid_normal_siginfo_step_build_support.py').read_bytes()
    original_defs=definitions(old_raw);candidate_defs=definitions(candidate_raw)
    assert set(candidate_defs)==set(original_defs)|{'_dependency_import_names','_fresh_owner_source_paths'}
    for name,node in original_defs.items():
        if name!='source_paths':assert ast.dump(node,include_attributes=False)==ast.dump(candidate_defs[name],include_attributes=False)
    normalized=ast.parse(candidate_raw)
    normalized.body=[node for node in normalized.body if not
        (isinstance(node,ast.FunctionDef) and node.name in ('_dependency_import_names','_fresh_owner_source_paths')) and not
        (isinstance(node,ast.ImportFrom) and node.module=='functools')]
    for node in normalized.body:
        if isinstance(node,ast.Import):node.names=[alias for alias in node.names if alias.name!='ast']
        if isinstance(node,ast.FunctionDef) and node.name=='source_paths':node.body=copy.deepcopy(original_defs['source_paths'].body)
    assert ast.dump(normalized,include_attributes=False)==ast.dump(ast.parse(old_raw),include_attributes=False)
    original_paths_function=bind_definition(original_defs['source_paths'],native.__dict__)
    start=time.perf_counter();original_paths=original_paths_function()
    original_path_seconds=time.perf_counter()-start
    assert {str(path.relative_to(ROOT)) for path in original_paths}==set(preflight['declared_sources'])
    inputs={}
    for path in original_paths:
        name=str(path.relative_to(ROOT));inputs[name]=project_identity(path)
        saved=VERIFY/'inputs'/name;saved.parent.mkdir(parents=True,exist_ok=True);saved.write_bytes(path.read_bytes())
    binding=native.source_binding()
    cache=native._dependency_import_names
    assert cache.cache_parameters()==dict(maxsize=256,typed=False)
    cache.cache_clear();assert cache.cache_info().currsize==0
    measurements=[];verification_results=[]
    for label in ('cold','warm'):
        active=dict(AST_compile_events=Counter(),current_source_opens=Counter(),saved_input_opens=Counter())
        before=cache.cache_info()._asdict();start=time.perf_counter();cpu_start=time.process_time()
        checked=host.verify_inputs(VERIFY,inputs)
        elapsed=time.perf_counter()-start;cpu_elapsed=time.process_time()-cpu_start
        measured={name:dict(sorted(value.items())) for name,value in active.items()};active=None
        after=cache.cache_info()._asdict()
        assert checked['actual_source_file_count']==len(inputs)
        assert set(measured['saved_input_opens'])==set(inputs)
        assert all(count==1 for count in measured['saved_input_opens'].values())
        assert set(inputs)<=set(measured['current_source_opens'])
        assert all(measured['current_source_opens'][name]>=2 for name in inputs)
        for name in ('tests/test_task_waitid_normal_siginfo_step.py','tests/task_waitid_normal_siginfo_step_build_support.py'):
            assert measured['AST_compile_events'][str(ROOT/name)]==1
        measured.update(label=label,elapsed_seconds=elapsed,process_cpu_seconds=cpu_elapsed,
            cache_before=before,cache_after=after,source_file_count=len(inputs),
            fresh_host_and_builder_AST_checks=2,saved_input_read_count=sum(measured['saved_input_opens'].values()),
            current_source_open_count=sum(measured['current_source_opens'].values()))
        measurements.append(measured);verification_results.append(checked)
        print(json.dumps({key:measured[key] for key in ('label','elapsed_seconds','process_cpu_seconds','cache_before','cache_after','fresh_host_and_builder_AST_checks','saved_input_read_count')},sort_keys=True),flush=True)
    assert verification_results[0]==verification_results[1]
    assert measurements[1]['cache_after']['misses']==measurements[1]['cache_before']['misses']
    assert measurements[1]['cache_after']['hits']>measurements[1]['cache_before']['hits']
    owner_original=definitions(Path(native.owner.__file__).read_bytes())['source_paths']
    fixture_results=[]
    def fixture_walks(directory):
        seed=directory/'tests/owner_seed.py';seed.parent.mkdir(parents=True,exist_ok=True)
        provider=SimpleNamespace(ROOT=directory,__file__=str(seed),own_source_paths=lambda:{seed},
            disjoint=SimpleNamespace(input_paths=lambda:[]),unified=SimpleNamespace(prelink_input_paths=lambda:[]))
        reference=bind_definition(owner_original,dict(ROOT=directory,Path=Path,ast=ast,__file__=str(seed),
            own_source_paths=provider.own_source_paths,disjoint=provider.disjoint,unified=provider.unified))
        proposed=FunctionType(native._fresh_owner_source_paths.__code__,
            dict(native.__dict__,ROOT=directory,owner=provider),'_fresh_owner_source_paths')
        return seed,reference,proposed
    def compare_fixture(label,directory,reference,proposed,expected):
        before=cache.cache_info()._asdict();wanted=reference();actual=proposed()
        assert actual==wanted
        names=[str(path.relative_to(directory)) for path in actual]
        assert set(names)==set(expected),(label,names,expected)
        row=dict(label=label,paths=names,cache_before=before,cache_after=cache.cache_info()._asdict())
        fixture_results.append(row);return row
    graph=OUT/'dependency-fixtures/graph-a';seed,reference,proposed=fixture_walks(graph)
    seed.write_bytes(b'import alpha\n')
    compare_fixture('initially-absent-module',graph,reference,proposed,['tests/owner_seed.py'])
    alpha=graph/'alpha.py';alpha.write_bytes(b'import beta\n')
    compare_fixture('module-appears-with-unchanged-importer',graph,reference,proposed,['tests/owner_seed.py','alpha.py'])
    beta=graph/'tools/beta.py';beta.parent.mkdir(parents=True);beta.write_bytes(b'value=1\n')
    compare_fixture('transitive-module-appears',graph,reference,proposed,['tests/owner_seed.py','alpha.py','tools/beta.py'])
    beta.unlink()
    compare_fixture('module-removed-with-unchanged-importer',graph,reference,proposed,['tests/owner_seed.py','alpha.py'])
    stamp=alpha.stat();alpha.write_bytes(b'import zeta\n');os.utime(alpha,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
    assert alpha.stat().st_mtime_ns==stamp.st_mtime_ns and alpha.stat().st_size==len(b'import beta\n')
    (graph/'tests/zeta.py').write_bytes(b'value=2\n')
    compare_fixture('same-length-content-change-with-same-mtime',graph,reference,proposed,['tests/owner_seed.py','alpha.py','tests/zeta.py'])
    alpha.write_bytes(b'import (\n');syntax=[];syntax_start=cache.cache_info()._asdict()
    for iteration in range(2):
        for label,call in (('reference',reference),('candidate',proposed)):
            try:call()
            except SyntaxError as error:syntax.append(dict(iteration=iteration,implementation=label,error_type=type(error).__name__,message=error.msg))
            else:raise AssertionError('Syntax error incorrectly reused a previous parse')
    assert len(syntax)==4
    assert syntax[0]['message']==syntax[1]['message']==syntax[2]['message']==syntax[3]['message']
    syntax_end=cache.cache_info()._asdict()
    assert syntax_end['misses']==syntax_start['misses']+2 and syntax_end['currsize']==syntax_start['currsize']
    alpha.write_bytes(b'import beta\n')
    compare_fixture('restored-content-with-removed-imported-file',graph,reference,proposed,['tests/owner_seed.py','alpha.py'])
    other=OUT/'dependency-fixtures/graph-b';other_seed,other_ref,other_proposed=fixture_walks(other)
    other_seed.write_bytes(b'import first\nimport second\n')
    (other/'tools').mkdir();(other/'tools/first.py').write_bytes(b'import leaf\n')
    (other/'tests/second.py').write_bytes(b'import leaf\n');(other/'leaf.py').write_bytes(b'value=3\n')
    shared=compare_fixture('same-content-at-different-paths',other,other_ref,other_proposed,
        ['tests/owner_seed.py','tools/first.py','tests/second.py','leaf.py'])
    assert shared['cache_after']['hits']>shared['cache_before']['hits']
    twin=OUT/'dependency-fixtures/graph-c';twin_seed,twin_ref,twin_proposed=fixture_walks(twin)
    twin_seed.write_bytes(b'import first\nimport second\n');(twin/'tools').mkdir()
    (twin/'first.py').write_bytes(b'import leaf\n');(twin/'second.py').write_bytes(b'import leaf\n')
    (twin/'tools/leaf.py').write_bytes(b'value=3\n')
    compare_fixture('identical-content-with-different-root-resolution',twin,twin_ref,twin_proposed,
        ['tests/owner_seed.py','first.py','second.py','tools/leaf.py'])
    twin_seed.write_bytes(b'import duplicate\n')
    for relative in ('duplicate.py','tools/duplicate.py','tests/duplicate.py'):(twin/relative).write_bytes(b'pass\n')
    compare_fixture('all-three-existing-import-candidates',twin,twin_ref,twin_proposed,
        ['tests/owner_seed.py','duplicate.py','tools/duplicate.py','tests/duplicate.py'])
    twin_seed.write_bytes(b'from pkg import thing as alias\ndef nested():\n    import inner as local\n')
    (twin/'pkg.py').write_bytes(b'pass\n');(twin/'pkg').mkdir();(twin/'pkg/thing.py').write_bytes(b'pass\n')
    (twin/'inner.py').write_bytes(b'pass\n')
    before_clear=compare_fixture('nested-import-and-from-alias',twin,twin_ref,twin_proposed,
        ['tests/owner_seed.py','pkg.py','pkg/thing.py','inner.py'])
    cache.cache_clear();assert cache.cache_info().currsize==0
    cleared=compare_fixture('cache-clear-preserves-paths',twin,twin_ref,twin_proposed,before_clear['paths'])
    assert cleared['cache_after']['misses']>0
    parsed=cache(b'import immutable_name\nfrom package import member as alias\n')
    assert type(parsed) is tuple and all(type(name) is str for name in parsed)
    assert parsed==('immutable_name','package','package.member')
    try:parsed[0]='altered'
    except TypeError:tuple_assignment_refused=True
    else:raise AssertionError('Cached tuple was mutable')
    combined=parsed+('not-in-cache',)
    assert combined!=parsed and cache(b'import immutable_name\nfrom package import member as alias\n')==parsed
    assert not hasattr(cache,'cache') and not hasattr(cache,'_cache')
    allowed_metadata={'cache_parameters','__module__','__name__','__qualname__','__doc__','__annotations__','__wrapped__','__type_params__'}
    assert set(vars(cache))<=allowed_metadata
    for index in range(257):assert cache(('# bounded eviction '+str(index)+'\nimport immutable_name\n').encode())==('immutable_name',)
    assert cache.cache_info().currsize<=cache.cache_info().maxsize==256
    compare_fixture('bounded-eviction-preserves-paths',twin,twin_ref,twin_proposed,before_clear['paths'])
    modules=dict(normal=native.normal,admission=native.normal.admission,formatter=native.formatter,owner=native.owner)
    module_raw={role:Path(module.__file__).read_bytes() for role,module in modules.items()}
    shape_controls=[]
    for role in modules:
        for change in ('add-dependency','remove-dependency','replace-dependency-expression'):
            tree=ast.parse(module_raw[role]);fn=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='source_paths')
            returned=next(node for node in fn.body if isinstance(node,ast.Return));old_value=returned.value
            if change=='replace-dependency-expression':
                returned.value=ast.Call(func=ast.Name(id='sorted',ctx=ast.Load()),args=[ast.Set(elts=[ast.BinOp(
                    left=ast.Name(id='ROOT',ctx=ast.Load()),op=ast.Div(),right=ast.Constant(value='tests/replacement.py'))])],keywords=[])
            else:
                path=ast.BinOp(left=ast.Name(id='ROOT',ctx=ast.Load()),op=ast.Div(),right=ast.Constant(value=
                    'tests/introduced.py' if change=='add-dependency' else 'tests/task_terminal_wait_build_support.py'))
                value=ast.BinOp(left=ast.Call(func=ast.Name(id='set',ctx=ast.Load()),args=[old_value],keywords=[]),
                    op=ast.BitOr() if change=='add-dependency' else ast.Sub(),right=ast.Set(elts=[path]))
                returned.value=ast.Call(func=ast.Name(id='sorted',ctx=ast.Load()),args=[value],keywords=[])
            ast.fix_missing_locations(fn)
            lines=module_raw[role].decode().splitlines(keepends=True)
            changed=(''.join(lines[:fn.lineno-1])+ast.unparse(fn)+'\n'+''.join(lines[fn.end_lineno:])).encode();ast.parse(changed)
            controlled_root=OUT/'shape-controls'/(role+'-'+change)/'source'
            for name,module in modules.items():
                path=controlled_root/Path(module.__file__).relative_to(ROOT);path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(changed if name==role else module_raw[name])
            proxies={name:SimpleNamespace(**dict(module.__dict__)) for name,module in modules.items()}
            for name,proxy in proxies.items():
                proxy.ROOT=controlled_root;proxy.__file__=str(controlled_root/Path(modules[name].__file__).relative_to(ROOT))
            for name in ('normal','admission','formatter'):proxies[name].owner=proxies['owner']
            proxies['normal'].admission=proxies['admission'];walks=[]
            def forbidden_walk():
                walks.append(True);raise AssertionError('Changed shape reached the dependency walker')
            context=dict(native.__dict__,ROOT=controlled_root,normal=proxies['normal'],formatter=proxies['formatter'],
                owner=proxies['owner'],_fresh_owner_source_paths=forbidden_walk)
            call=FunctionType(native.source_paths.__code__,context,'source_paths')
            expected='provider source_paths AST shape changed: '+str(Path(modules[role].__file__).relative_to(ROOT))
            try:call()
            except AssertionError as error:
                assert str(error)==expected and not walks,(str(error),expected,walks)
                shape_controls.append(dict(role=role,change=change,error=str(error),walks_started=0,
                    changed_source=identity(controlled_root/Path(modules[role].__file__).relative_to(ROOT))))
            else:raise AssertionError('Changed provider or owner AST was silently accepted')
    assert len(shape_controls)==12
    try:parsed[0][0]='X'
    except TypeError:string_assignment_refused=True
    else:raise AssertionError('Cached name string was mutable')
    dual_copy_controls=[]
    name='docs/native-task-waitid-normal-siginfo-step.md'
    for role,path in (('saved',VERIFY/'inputs'/name),('current',ROOT/name)):
        original=path.read_bytes()
        try:
            path.write_bytes(original+b'\nsource-only deliberate byte difference\n')
            try:host.verify_inputs(VERIFY,inputs)
            except AssertionError:dual_copy_controls.append(dict(copy=role,path=str(path),rejected=True))
            else:raise AssertionError('A full-byte source-copy mismatch was accepted')
        finally:path.write_bytes(original)
        assert path.read_bytes()==original
    assert len(dual_copy_controls)==2 and not denied
    assert candidate_path.read_bytes()==candidate_raw
    for name,row in frozen.items():assert identity(OLDROOT/name)==row,name
    for name,row in candidate_sources.items():assert identity(ROOT/name)==row,name
    for row in preflight['original_compiler_files']:assert identity(row['path'])==row
    assert (ROOT/'tests/test_task_waitid_normal_siginfo_step.py').read_bytes()==(OLDROOT/'tests/test_task_waitid_normal_siginfo_step.py').read_bytes()
    report=dict(schema='heptakernel.composition118-pure-import-cache-source-check.v1',
        status='SOURCE_ONLY_PARSE_EQUIVALENCE_AND_FRESH_VALIDATION_PASS',candidate=identity(candidate_path),
        candidate_in_test_root=identity(ROOT/'tests/task_waitid_normal_siginfo_step_build_support.py'),
        original_builder=identity(OLDROOT/'tests/task_waitid_normal_siginfo_step_build_support.py'),
        script=identity(__file__),recovered_source_inputs=identity(PREP/'source-inputs.json'),source_root=str(ROOT),
        historical_preflight_not_rebased=preflight['original_historical_preflight'],current_uname=list(os.uname()),
        selected_cpu=cpu,original_three_walk_path_seconds=original_path_seconds,
        source_binding=binding,actual_dependency_count=len(inputs),available_source_count=len(candidate_sources),
        complete_original_reference_dependency_paths=[str(path.relative_to(ROOT)) for path in original_paths],
        complete_set_equality_checked_by_unchanged_host_assertion=True,
        full_host_verify_inputs_measurements=measurements,positive_verification_results=verification_results,
        unchanged_host_source=True,unconditional_dual_copy_controls=dual_copy_controls,
        dependency_fixture_results=fixture_results,syntax_failure_checks=syntax,
        failed_parse_cache_before=syntax_start,failed_parse_cache_after=syntax_end)
    report.update(immutable_result=dict(tuple_assignment_refused=tuple_assignment_refused,
        string_assignment_refused=string_assignment_refused,concatenation_did_not_change_cached_value=True,
        no_public_backing_cache_dictionary=True,bounded_max_entries=256),
        cache_clear_and_eviction_compared_to_uncached_reference=True,
        provider_and_owner_shape_controls=shape_controls,
        original_source_and_compiler_bytes_unchanged=True,candidate_test_source_final_bytes_restored=True,
        global_module_monkeypatches=0,path_or_validation_result_caches=0,
        cache_value_scope='Immutable tuples of import names parsed from newly read exact bytes only',
        primary_source_python_bytes_upper_bound=sum(row['bytes'] for name,row in candidate_sources.items() if name.endswith('.py')),
        process_peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
        full_host_verify_inputs_positive_calls=2,full_host_verify_inputs_negative_calls=2,
        full_driver_executions=0,HIA_compiler_executions=0,C_compiler_executions=0,
        native_component_entries=0,h_calls=0,Git_calls=0,denied_execution_events=denied,
        native_qualification=False,host_10800_second_budget_qualified=False,full_linux_acceptance='HOLD')
    path=OUT/'report.json'
    with path.open('x') as stream:stream.write(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],report=identity(path),candidate=identity(candidate_path)),sort_keys=True),flush=True)

if __name__=='__main__':main()
