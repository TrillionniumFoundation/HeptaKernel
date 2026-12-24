#!/usr/bin/env python3
"""Exact upstream source/build roster vs ordinary numerical evidence, no kernel build."""
import hashlib,json,pathlib,re,subprocess,sys
P=pathlib.Path
linux,repo=map(P,sys.argv[1:3]);linux=linux.resolve();repo=repo.resolve()
UP='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
HEAD='52c27d00c9efd09a1f477f3dfb3e421845881629'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def git(g,*a):return subprocess.check_output(['git','-C',str(g),*a])
up={}
for path,h in [('lib/math/Makefile','9a3850d55b79f7516785858bab16cad747361ffc'),('lib/math/Kconfig','0e6d9cffc5d6603ecea297757f075c863fa0c320'),('lib/math/tests/Makefile','85e1ad59f29dac3fde26a00a42c22181a72520b6'),('lib/math/tests/prime_numbers_kunit.c','55ac160c6dfa2026dedde97a19eb62f0ad2f329c')]:
 b=git(linux,'show',UP+':'+path);assert blob(b)==h;up[path]=b.decode()
manifest={}
def evidence(path,expected):
 local=(repo/path).read_bytes();assert blob(local)==expected
 assert git(repo,'rev-parse',HEAD+':'+path).decode().strip()==expected
 manifest[path]={'blob':expected,'sha256':sha(local)};return json.loads(local)
old=evidence('validation/native-linux-math-function-coverage-20261224/coverage-v2.json','b21e310f82d74baf7330d250d4e6a338906234a1')
graph=evidence('validation/native-linux-math-closure-v15-20261224/receipt.json','61849f43657bfaab738e8995b6a48b46ba0611f7')
k=evidence('validation/native-linux-upstream-kunit-math-vectors-20261224/receipt.json','042596539edd1139e9d9bec55f81c57657e00669')
ki=evidence('validation/native-linux-upstream-kunit-i386-vectors-20261224/receipt.json','aa89305b32ea29c638d2e841c189b4a419194b78')
dv=evidence('validation/native-linux-upstream-div-math-vectors-20261224/receipt.json','b82681a5609617b6fb2609a2926ccb761bb0dabc')
gd=evidence('validation/native-linux-generic32-do-div-const-values-20261224/receipt.json','e80b8cda32498f1684ca7b85559fef71ac1b6d4e')
wi=evidence('validation/native-linux-upstream-wide-i386-vectors-20261224/receipt.json','e596501b1e9c268644b3bcd2757375b8b7805cfd')
slow=evidence('validation/native-linux-slow-prime-v1-20261224/receipt.json','19473695337d7b581ae9ff5e8770e2e4d3bfea52')
cold=evidence('validation/native-linux-upstream-math-cold-replay-20261224/receipt.json','2744822bab744777fa49c4a74359baeccb1bfb9c')
pack=evidence('validation/native-linux-math-pack-v15-20261224/receipt.json','0339590db7be6d1744a95c7cbfc4408bb0a003b3')
dual=evidence('validation/native-linux-math-pack-cross-lane-dual-20261224/receipt.json','2ea22859c578081b98921a05744b8100311a3a5e')
assert all(x['exact_bytes'] for x in cold['actual_replayed_suites']) and cold['bad_source_blob_rejected']
assert pack['historical_forward_link_byte_identical'] and pack['library_sha256']==dual['provider_pack_sha256']==ki['native_pack_sha256']
sources=set()
modules=[]
for line in up['lib/math/Makefile'].splitlines():
 if not line.startswith('obj-'):continue
 names=re.findall(r'\b(\w+)\.o\b',line)
 for n in names:
  if n.startswith('test_'):modules.append(n)
  else:sources.add('lib/math/'+n+'.c')
assert sources==set(old['source_roster']) and len(sources)==11
assert sorted(modules)==['test_div64','test_mul_u64_u64_div_u64']
kt=re.findall(r'obj-\$\(CONFIG_(\w+)\)\s*\+=\s*(\w+)_kunit\.o',up['lib/math/tests/Makefile'])
assert len(kt)==7 and {f for _,f in kt}==set(k['upstream_test_blobs'])|{'prime_numbers'}
bycount=ki['original_family_counts']
rows=[]
for cfg,f in kt:
 name='lib/math/tests/'+f+'_kunit.c'
 if f=='prime_numbers':
  assert 'is_prime_number(x)' in up[name] and 'next_prime_number(last)' in up[name] and 'with_primes(suite, dump_primes)' in up[name]
  rows.append({'upstream':name,'config':cfg,'original_blob':blob(up[name].encode()),'ordinary_status':'HOLD_STATEFUL_ORIGINAL_TEST','independent_slow_numeric_prior_rows':slow['predicate_rows'],'kernel_test_executed':False,'remaining':'Original test explicitly compares slow value to cache-dependent public functions and dumps cache; no full test or cache path executed. Prior independent slow candidate range 0..65535 already measured.'})
 else:
  n=bycount['gcd32' if f=='gcd' else f] if f!='int_log' else bycount['intlog2']+bycount['intlog10']
  assert git(linux,'rev-parse',UP+':'+name).decode().strip()==k['upstream_test_blobs'][f]
  rows.append({'upstream':name,'config':cfg,'original_blob':k['upstream_test_blobs'][f],'ordinary_status':'PASS_SELECTED_ORIGINAL_NUMERIC_VECTORS','unique_original_vectors':n,'original_C_profiles':['LP64 O0/O2/UBSan','actual ordinary i386 O0/O2'],'kernel_test_executed':False,'remaining':'Original kernel KUnit harness, real call-site and other architecture/native HIA backend not executed or qualified.'})
for n,cfg,num in [('test_div64','TEST_DIV64',dv['div_table_rows']),('test_mul_u64_u64_div_u64','TEST_MULDIV64',dv['wide_table_rows'])]:
 name='lib/math/'+n+'.c'
 assert git(linux,'rev-parse',UP+':'+name).decode().strip()==dv['upstream_test_blobs'][n+'.c']
 rows.append({'upstream':name,'config':cfg,'original_blob':dv['upstream_test_blobs'][n+'.c'],'ordinary_status':'PASS_SELECTED_ORIGINAL_NUMERIC_VECTORS','unique_original_vectors':num,'original_C_profiles':['LP64 O0/O2 and strict profiles where defined','actual ordinary i386 original x86 and generic32 constant/dynamic' if n=='test_div64' else 'actual ordinary i386 original generic16 floor/ceil'],'kernel_test_executed':False,'remaining':'Original module init/timing/kernel execution not attempted. High-divisor generic32 original strict signed shift UB separately recorded.' if n=='test_div64' else 'Original timing/module and other architecture overrides not qualified.'})
assert len(rows)==9 and sum(x['ordinary_status'].startswith('PASS') for x in rows)==8
assert old['counts']=={'excluded_advanced':1,'excluded_non_numeric':7,'partial_value_candidate':25}
print(json.dumps({'upstream_commit':UP,'evidence_head':HEAD,'exact_build_roster_blobs':{p:blob(v.encode()) for p,v in up.items()},'original_math_implementation_files':sorted(sources),'original_routine_counts_unchanged':old['counts'],'implementation_files_with_some_numeric_candidate':11,'implementation_files_fully_rewritten':0,'actual_kernel_production_replacements':0,'original_math_test_translation_units':len(rows),'ordinary_selected_original_values_pass':8,'stateful_original_test_hold':1,'actual_kernel_KUnit_or_module_runs_pass':0,'tests':rows,'ordinary_exact_graph':{'source_head':graph['checkout'],'objects':len(graph['sources']),'exports':graph['exports'],'typed_edges':graph['typed_edge_count'],'actual_plt32_sites':graph['actual_plt32_sites'],'native_pack_sha256':pack['library_sha256'],'actual_cross_lane_caller_DSOs':dual['actual_loader_distinct_caller_DSOs'],'actual_single_provider_init_observation':dual['actual_loader_provider_init_count']},'verified_evidence':manifest,'counting_scope':'Every original implementation routine, test translation unit and candidate ELF export is counted separately. Selected fixture equivalence does not establish a kernel test PASS, full original function/implementation replacement, native target completeness, boot or production. No unsafe stateful or advanced path attempted.'},indent=2,sort_keys=True))
