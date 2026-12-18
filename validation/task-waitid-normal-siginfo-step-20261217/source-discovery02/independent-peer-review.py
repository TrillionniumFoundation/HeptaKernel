#!/usr/bin/env python3
"""Independent source/receipt review; only isolated pure import-name parsing runs."""
import ast,copy,functools,hashlib,json,pathlib,sys
BASE=pathlib.Path(__file__).resolve().parent
CAND=BASE.parent/'sourcepaths-candidate02'
REPORT=CAND/'check-run-recovery124/report.json'
def ident(path):
    path=pathlib.Path(path).resolve();b=path.read_bytes()
    return dict(path=str(path),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def dump(node):return ast.dump(node,include_attributes=False)
def definitions(raw):return {n.name:n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)}
def main():
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    raw=REPORT.read_bytes();assert len(raw)==147512 and hashlib.sha256(raw).hexdigest()=='c181c7d3df5d91111504a37bf3168d98d5179912fd7b6d095bbf044eae8bab60'
    r=json.loads(raw)
    assert r['status']=='SOURCE_ONLY_PARSE_EQUIVALENCE_AND_FRESH_VALIDATION_PASS'
    for k in ('candidate','candidate_in_test_root','original_builder','script','recovered_source_inputs','historical_preflight_not_rebased'):assert ident(r[k]['path'])==r[k]
    assert (CAND/'check-recovery124.exit').read_bytes()==b'0\n' and (CAND/'check-recovery124.stderr').read_bytes()==b''
    stdout=[json.loads(x) for x in (CAND/'check-recovery124.stdout').read_bytes().splitlines()]
    assert stdout[-1]['report']==ident(REPORT) and stdout[-1]['candidate']==r['candidate']
    assert r['candidate']['git_blob']=='e4ddbac4d21ff3f1b39fd943004ac41ed08736c9'
    original=pathlib.Path(r['original_builder']['path']).read_bytes();candidate=pathlib.Path(r['candidate']['path']).read_bytes()
    old=definitions(original);new=definitions(candidate)
    assert set(new)==set(old)|{'_dependency_import_names','_fresh_owner_source_paths'}
    unchanged=[]
    for name,node in old.items():
        if name!='source_paths':assert dump(node)==dump(new[name]);unchanged.append(name)
    normalized=ast.parse(candidate)
    normalized.body=[n for n in normalized.body if not (isinstance(n,ast.FunctionDef) and n.name in ('_dependency_import_names','_fresh_owner_source_paths')) and not (isinstance(n,ast.ImportFrom) and n.module=='functools')]
    for n in normalized.body:
        if isinstance(n,ast.Import):n.names=[a for a in n.names if a.name!='ast']
        if isinstance(n,ast.FunctionDef) and n.name=='source_paths':n.body=copy.deepcopy(old['source_paths'].body)
    assert dump(normalized)==dump(ast.parse(original))
    preflight=json.loads(pathlib.Path(r['recovered_source_inputs']['path']).read_bytes())
    source=pathlib.Path(r['source_root']);oldroot=pathlib.Path(r['original_builder']['path']).parent.parent
    verified_files=[]
    for rel,row in preflight['complete_source_superset'].items():
        assert ident(oldroot/rel)==row
        expected=candidate if rel=='tests/task_waitid_normal_siginfo_step_build_support.py' else (oldroot/rel).read_bytes()
        assert (source/rel).read_bytes()==expected
        verified_files.append(dict(relative_path=rel,original=row,candidate=ident(source/rel)))
    for row in preflight['original_compiler_files']:assert ident(row['path'])==row
    assert len(verified_files)==r['available_source_count']==203
    declared=set(preflight['declared_sources'])
    assert declared==set(r['complete_original_reference_dependency_paths']) and len(declared)==202
    for rel in declared:assert (source/rel).read_bytes()==(CAND/'check-run-recovery124/verify/inputs'/rel).read_bytes()
    hostraw=(source/'tests/test_task_waitid_normal_siginfo_step.py').read_bytes()
    assert hostraw==(oldroot/'tests/test_task_waitid_normal_siginfo_step.py').read_bytes()
    hostfn=definitions(hostraw)['verify_inputs']
    assert hashlib.sha256(dump(hostfn).encode()).hexdigest()=='3f1dd607e599dc777b879e332bcb41755e0dd6c12d6f23ea5b2454c66a1ca7e8'
    providers={
      'tests/task_waitid_normal_step_build_support.py':'f215616b9c871c87d576b78bc1ebefc880660f688be5b194df85bf7caceade30',
      'tests/task_waitid_admit_build_support.py':'53df73e00887203ae16430c46fa095b85d8532a1ca057b35f8b66e9f0b272e53',
      'tests/task_waitid_siginfo_normal_build_support.py':'7c6be2684207fcf9eac98412c63cfbc98a708a43baf236374b6512c5ed0c4cfa',
      'tests/task_terminal_wait_build_support.py':'7d84c2af3ac156f79ceeb25eea05997ce348fd874c17dc44fc946b283228635c'}
    for rel,sha in providers.items():
        node=definitions((source/rel).read_bytes())['source_paths']
        assert hashlib.sha256(dump(node).encode()).hexdigest()==sha and sha.encode() in candidate
    original_owner=definitions((source/'tests/task_terminal_wait_build_support.py').read_bytes())['source_paths']
    fresh=copy.deepcopy(new['_fresh_owner_source_paths']);fresh.name='source_paths';fresh.body=fresh.body[1:]
    class RemoveOwner(ast.NodeTransformer):
        def visit_Attribute(self,node):
            node=self.generic_visit(node)
            if isinstance(node.value,ast.Name) and node.value.id=='owner':return ast.Name(id=node.attr,ctx=node.ctx)
            return node
    fresh=RemoveOwner().visit(fresh)
    before=next(n for n in original_owner.body if isinstance(n,ast.While));after=next(n for n in fresh.body if isinstance(n,ast.While))
    assert dump(after.body[-2])==dump(ast.parse('raw=path.read_bytes()').body[0])
    cachedloop=copy.deepcopy(after.body[-1])
    assert dump(cachedloop.iter)==dump(ast.parse('_dependency_import_names(raw)',mode='eval').body)
    cachedloop.iter=ast.Name(id='names',ctx=ast.Load())
    reference_loop=before.body[-1].body[-1]
    assert dump(cachedloop)==dump(reference_loop)
    after.body[-2:]=[copy.deepcopy(before.body[-1])]
    assert dump(fresh)==dump(original_owner)
    # Compile only the audited pure bytes->immutable tuple definition into a private namespace.
    denied=[]
    def audit(event,args):
        if event in ('subprocess.Popen','os.system','os.posix_spawn','os.fork','os.forkpty','os.exec','ctypes.dlopen'):
            denied.append(event);raise RuntimeError('pure-review refuses '+event)
    sys.addaudithook(audit)
    env={'ast':ast,'lru_cache':functools.lru_cache}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(new['_dependency_import_names'])],type_ignores=[])),'peer-pure-import-definition','exec'),env)
    cached=env['_dependency_import_names'];assert cached.cache_parameters()==dict(maxsize=256,typed=False)
    def reference(raw):
        result=[]
        for node in ast.walk(ast.parse(raw)):
            names=[]
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module,*(node.module+'.'+a.name for a in node.names)]
            result.extend(names)
        return tuple(result)
    samples=[b'',b'pass\n',b'import alpha\n',b'import alpha as a, beta.gamma\n',b'from pkg import a as alias,b\n',b'from .pkg import z\n',b'from . import z\n',b'from pkg import *\n',b'def f():\n import inside\n',b'try:\n import a\nexcept ImportError:\n import b\n',b'import a\nimport a\n',b'# coding: latin-1\n# \xe9\nimport a\n','import 模块\n'.encode()]
    parsed_samples=[]
    for raw in samples:
        want=reference(raw);got=cached(raw);assert type(got) is tuple and all(type(x) is str for x in got) and got==want==cached(raw)
        parsed_samples.append({'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'names':list(got)})
    syntax=[]
    for raw in (b'import (\n',b'def x(:\n',b'from p import\n',b'if True\n pass\n'):
        for i in range(2):
            info=cached.cache_info();errors=[]
            for call in (reference,cached):
                try:call(raw)
                except SyntaxError as e:errors.append((type(e).__name__,e.msg,e.lineno,e.offset))
                else:raise AssertionError('invalid parse succeeded')
            assert errors[0]==errors[1] and cached.cache_info().currsize==info.currsize and cached.cache_info().misses==info.misses+1
            syntax.append(dict(sha256=hashlib.sha256(raw).hexdigest(),iteration=i,error=errors[0]))
    raw=b'import immutable\n';result=cached(raw)
    for change in (lambda:result.__setitem__(0,'x'),lambda:result[0].__setitem__(0,'x')):
        try:change()
        except (TypeError,AttributeError):pass
        else:raise AssertionError('mutable result')
    assert result+('other',)!=cached(raw) and cached(raw)==result
    cached.cache_clear();first=b'# sample0\nimport v\n'
    for i in range(257):assert cached(('# sample'+str(i)+'\nimport v\n').encode())==('v',)
    info=cached.cache_info();assert info.currsize==256;cached(first);assert cached.cache_info().misses==info.misses+1
    cached.cache_clear();assert cached.cache_info().currsize==0
    for raw in samples:assert cached(raw)==reference(raw)
    # Independently audit original measurement arrays and all persisted negative fixture identities.
    for i,m in enumerate(r['full_host_verify_inputs_measurements']):
        assert set(m['saved_input_opens'])==declared and set(m['saved_input_opens'].values())=={1}
        assert m['saved_input_read_count']==202 and m['current_source_open_count']==560
        assert declared<=set(m['current_source_opens']) and all(m['current_source_opens'][n]>=2 for n in declared)
        assert m['source_file_count']==202 and m['fresh_host_and_builder_AST_checks']==2
        for name in ('tests/test_task_waitid_normal_siginfo_step.py','tests/task_waitid_normal_siginfo_step_build_support.py'):
            assert m['AST_compile_events'][str(source/name)]==1
        for k,v in stdout[i].items():assert m[k]==v
    cold,warm=r['full_host_verify_inputs_measurements']
    assert cold['cache_after']['misses']==150 and warm['cache_after']['misses']==warm['cache_before']['misses']==150
    assert warm['cache_after']['hits']-warm['cache_before']['hits']==150
    assert sum(cold['AST_compile_events'].values())==156 and sum(warm['AST_compile_events'].values())==6
    assert len(r['dependency_fixture_results'])==12 and len(r['syntax_failure_checks'])==4
    assert len(r['provider_and_owner_shape_controls'])==12
    for c in r['provider_and_owner_shape_controls']:
        assert c['walks_started']==0 and c['error'].startswith('provider source_paths AST shape changed: ')
        assert ident(c['changed_source']['path'])==c['changed_source']
    assert {c['copy'] for c in r['unconditional_dual_copy_controls']}=={'current','saved'}
    assert all(c['rejected'] for c in r['unconditional_dual_copy_controls']) and not denied and not r['denied_execution_events']
    for k in ('C_compiler_executions','HIA_compiler_executions','native_component_entries','full_driver_executions','h_calls','Git_calls','global_module_monkeypatches','path_or_validation_result_caches'):assert r[k]==0
    answer=dict(schema='heptakernel.composition-import-cache-independent-peer.v2',status='SOURCE_ONLY_EQUIVALENCE_PUBLICATION_RECOMMENDED',
      original_report_restoration=False,new_independent_review_revision=126,
      previous_peer123_original_bytes_unavailable=True,previous_peer123_claimed_hash_not_recreated='02165bf2ea16619f30d88054fcd3d5188043629ba268bb826881a30a02e75b17',
      candidate=ident(r['candidate']['path']),reviewed_report=ident(REPORT),reviewed_checker=ident(r['script']['path']),
      review_script=ident(__file__),unchanged_original_functions=unchanged,complete_other_module_AST_unchanged=True,
      fresh_owner_walk_normalized_to_exact_original_AST=True,four_fresh_provider_and_owner_AST_guards=providers,
      host_verify_inputs_original_AST_hash='3f1dd607e599dc777b879e332bcb41755e0dd6c12d6f23ea5b2454c66a1ca7e8',
      all203_original_and_candidate_files_rehashed=True,all202_saved_current_bytes_rechecked=True,
      original_compiler_files_rehashed=len(preflight['original_compiler_files']),source_file_checks=verified_files,
      fresh_full_host_verify_inputs_evidence=dict(calls=2,current_opens_each=560,saved_files_each=202,cold_ASTs=156,warm_ASTs=6,critical_ASTs_each=2),
      reviewed_dependency_fixture_labels=[x['label'] for x in r['dependency_fixture_results']],reviewed_shape_rejections=12,reviewed_dual_copy_rejections=2,
      independently_executed_pure_parser_samples=parsed_samples,independently_repeated_syntax_failures=syntax,
      immutable_tuple_and_string_and_concatenation_verified=True,actual256_entry_LRU_eviction_and_clear_verified=True,
      source_optimization_publishable=True,native_qualification=False,host_runtime_budget_qualified=False,
      instrumented_warm_seconds=warm['elapsed_seconds'],instrumented_warm_projection_3652_checks_seconds=warm['elapsed_seconds']*3652,
      blockers_remaining=['Fresh full native composition run and saved verification not performed by this review.','Measured instrumented warm projection exceeds 10800 seconds; separate timing evidence and CI budget review remain.'],
      full_linux_acceptance='HOLD',HIA_C_native_CI_h_Git_executions=0,project_module_imports_by_this_review=0,
      global_module_monkeypatches_by_this_review=0,denied_execution_events=denied,
      reasoning='Only exact fresh raw Python bytes are cache keys; values are immutable import-name tuples. Every source_paths call recomputes membership/is_file and freshly guards four dependency functions. Unchanged host verifier still checks current and saved bytes for all202 files and freshly parses builder/host. No source validation/path-set result is cached.')
    (BASE/'report.json').write_text(json.dumps(answer,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':answer['status'],'report':ident(BASE/'report.json'),'candidate':answer['candidate'],'host_runtime_budget_qualified':False}))
if __name__=='__main__':main()
