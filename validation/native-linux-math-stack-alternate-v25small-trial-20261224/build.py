#!/usr/bin/env python3
"""Fifty-one ordinary value-object alternates; exact 41 old object reuse."""
import pathlib,hashlib,json,re,subprocess,sys,shutil
P=pathlib.Path
repo,oldpack,out,cc=map(lambda p:P(p).resolve(),sys.argv[1:5]);out.mkdir(exist_ok=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*args):return subprocess.check_output(list(map(str,args)),text=True)
locked=(repo/'validation/native-linux-math-stack-alternate-v25small-trial-20261224/build.json').read_bytes()
assert blob(locked)=='35ab870043546ecbd113b5eae5c82fab59e78546'
expected=json.loads(locked)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
assert sha((oldpack/'ordinary_math_v15.so').read_bytes())=='6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8'
closure=repo/'validation/native-linux-math-closure-v15-20261224'
rraw=(closure/'receipt.json').read_bytes();assert blob(rraw)=='61849f43657bfaab738e8995b6a48b46ba0611f7';r=json.loads(rraw)
praw=(closure/'paths.txt').read_bytes();assert blob(praw)=='dc8846b97fc65dd3348f7cb8098e4d1a9e3046f8'
paths=praw.decode().splitlines()+['external/pr434/src/linux_bit_scan_v1.hepta'];assert len(paths)==92
oldcatalog=(oldpack/'catalog.json').read_bytes();assert sha(oldcatalog)=='5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6';cat=json.loads(oldcatalog)
overrides={'src/linux_log2_round_power_typed_v1.hepta':'validation/native-linux-log2-round-power-stack-v2-20261224/candidate.hepta','src/linux_int_log_v1.hepta':'validation/native-linux-intlog-buffer-compact-20261224/candidate.hepta','src/linux_integer_promotion_scalar_v1.hepta':'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta','src/linux_minmax_proven_triple_scalar_v1.hepta':'validation/native-linux-minmax-triple-stack-candidate-20261224/candidate.hepta','src/linux_ilog2_typed_projection_v1.hepta':'validation/native-linux-ilog2-stack-candidate-20261224/candidate.hepta','src/linux_signed_mul_shift_scalar_v1.hepta':'validation/native-linux-signed-mul-shift-buffer-stack-candidate-20261224/scalar.hepta','src/linux_type_fit_scalar_v1.hepta':'validation/native-linux-type-fit-stack-candidate-20261224/candidate.hepta','src/linux_generic32_division_scalar_v1.hepta':'validation/native-linux-generic32-div-stack-candidate-20261224/candidate.hepta','src/linux_div64_alias_scalar_v1.hepta':'validation/native-linux-div64-alias-stack-candidate-20261224/candidate.hepta','src/linux_i128_type_fit_scalar_v1.hepta':'validation/native-linux-i128-type-fit-stack-candidate-20261224/candidate.hepta','src/linux_i128_minmax_scalar_v1.hepta':'validation/native-linux-i128-minmax-stack-candidate-20261224/candidate.hepta','src/linux_gcd_lcm32_typed_v1.hepta':'validation/native-linux-lcm32-typed-stack-candidate-20261224/candidate.hepta','src/linux_log2_32_values_scalar_v1.hepta':'validation/native-linux-log2-32-stack-candidate-20261224/candidate.hepta','src/linux_minmax_proven_pair_scalar_v1.hepta':'validation/native-linux-minmax-pair-stack-candidate-20261224/candidate.hepta','src/linux_cordic_scalar_v1.hepta':'validation/native-linux-cordic-stack-candidate-20261224/candidate.hepta','src/linux_min_not_zero_proven_scalar_v1.hepta':'validation/native-linux-min-not-zero-stack-candidate-20261224/candidate.hepta','src/linux_round_closest_mixed_scalar_v1.hepta':'validation/native-linux-round-closest-stack-candidate-20261224/scalar.hepta','src/linux_round_closest_mixed_linked_v1.hepta':'validation/native-linux-round-closest-stack-candidate-20261224/linked.hepta','src/linux_minmax_explicit_type_scalar_v1.hepta':'validation/native-linux-minmax-explicit-stack-candidate-20261224/candidate.hepta','src/linux_div_s64_round_closest_width_scalar_v1.hepta':'validation/native-linux-div-s64-round-closest-width-stack-candidate-20261224/candidate.hepta'}
overrides['src/linux_sector_numeric_alias_scalar_v1.hepta']='validation/native-linux-sector-numeric-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_mult_frac_mixed_scalar_v1.hepta']='validation/native-linux-mult-frac-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_align_mixed_scalar_v1.hepta']='validation/native-linux-align-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_round_up_mixed_scalar_v1.hepta']='validation/native-linux-round-up-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_log2_order_bits_typed_v1.hepta']='validation/native-linux-log2-order-bits-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_math64_round_mixed_scalar_v1.hepta']='validation/native-linux-math64-round-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_round_power2_mixed_scalar_v1.hepta']='validation/native-linux-round-power2-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_roundup_mixed_scalar_v1.hepta']='validation/native-linux-roundup-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_ull_round_mixed_scalar_v1.hepta']='validation/native-linux-ull-round-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_div_round_up_pow2_mixed_scalar_v1.hepta']='validation/native-linux-div-round-up-pow2-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_narrow_math_values_v1.hepta']='validation/native-linux-narrow-math-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_rational_best_approximation_v1.hepta']='validation/native-linux-rational-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_minmax_mixed_scalar_v1.hepta']='validation/native-linux-minmax-mixed-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_wide_mul_div_values_v1.hepta']='validation/native-linux-wide-mul-div-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_wide_mul_div_scalar_v1.hepta']='validation/native-linux-wide-mul-div-stack-v2-20261224/candidate.hepta'
overrides['src/linux_wide_mul_div_linked_values_v1.hepta']='validation/native-linux-wide-mul-div-linked-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_wide_mul_div_linked_scalar_v1.hepta']='validation/native-linux-wide-mul-div-linked-buffer-stack-candidate-20261224/scalar.hepta'
overrides['src/linux_math_align_values_v1.hepta']='validation/native-linux-math-align-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_integer_overflow_values_v1.hepta']='validation/native-linux-integer-overflow-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_slow_prime_scalar_v1.hepta']='validation/native-linux-slow-prime-buffer-compact-20261224/candidate.hepta'
overrides['src/linux_wide_mul_shift_scalar_v1.hepta']='validation/native-linux-wide-mul-shift-buffer-stack-candidate-20261224/scalar.hepta'
overrides['src/linux_wide_mul_shift_values_v1.hepta']='validation/native-linux-wide-mul-shift-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_signed_mul_shift_values_v1.hepta']='validation/native-linux-signed-mul-shift-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_math64_round_values_v1.hepta']='validation/native-linux-math64-round-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_mixed_integer_overflow_values_v1.hepta']='validation/native-linux-mixed-overflow-buffer-compact-20261224/candidate.hepta'
overrides['src/linux_cordic_values_v1.hepta']='validation/native-linux-cordic-buffer-compact-20261224/candidate.hepta'
overrides['src/linux_mult_frac_scalar_v1.hepta']='validation/native-linux-math-abs-frac-buffer-stack-candidate-20261224/scalar.hepta'
overrides['src/linux_math_abs_frac_values_v1.hepta']='validation/native-linux-math-abs-frac-buffer-stack-candidate-20261224/candidate.hepta'
overrides['src/linux_polynomial_calc_v1.hepta']='validation/native-linux-ordinary-polynomial-small-domain-trial-20261224/candidate.hepta'
overrides['src/linux_polynomial_calc_linked_v1.hepta']='validation/native-linux-ordinary-polynomial-small-domain-trial-20261224/linked.hepta'
overrides['src/linux_polynomial_calc32_linked_v1.hepta']='validation/native-linux-polynomial32-buffer-compact-20261224/candidate.hepta'
obj=[];over=[];old=[];typed=cat['typed_edges'];sites=0
for i,p in enumerate(paths):
 o=oldpack/'objects'/f'{i:02d}.o';q=r['sources'][p];assert sha(o.read_bytes())==q['object_sha256']
 if p not in overrides:obj.append(o);old.append(q['object_sha256']);sites+=sum(q['plt32_import_counts'].values());continue
 s=repo/overrides[p];raw=s.read_bytes();lock=next(x for x in expected['replacements'] if x['old_path']==p);assert blob(raw)==lock['candidate_source_blob'];
 dst=out/f'{i:02d}.o'
 dst.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));assert dst.read_bytes()==subprocess.check_output([str(cc)],input=raw,env={'PATH':''})
 v=sha(dst.read_bytes());assert v==lock['candidate_obj_sha256'];obj.append(dst)
 definitions={n:(a,r0,e) for n,a,r0,e in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',raw.decode(),re.M)}
 names=re.search(r'^exports\((.*?)\)',raw.decode(),re.M).group(1).split(',');assert names==q['exports']
 for n in names:
  a,r0,e=definitions[n];x=cat['exports'][n];assert [t.split(':')[1] for t in a.split(',') if t]==x['hia_arguments'] and r0==x['hia_result'] and (e.split(',') if e else [])==x['effects']
  x.update(source=overrides[p],source_blob=blob(raw),object_sha256=v)
 imports={n:[a,r0,e] for n,a,r0,e in re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',raw.decode(),re.M)}
 actual={l.split()[-1] for l in run('nm','-u',dst).splitlines() if l.strip()};assert actual==set(imports)
 rel=run('readelf','-Wr',dst);counts={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in actual};assert all(counts.values());sites+=sum(counts.values())
 typed=[e for e in typed if e['caller']!=p]
 for n,signature in imports.items():
  x=cat['exports'][n];assert signature==[','.join(x['hia_arguments']),x['hia_result'],','.join(x['effects'])]
  typed.append({'caller':overrides[p],'symbol':n,'provider':x['source'],'signature':signature})
 over.append({'old_path':p,'old_source_blob':q['blob'],'old_object_sha256':q['object_sha256'],'candidate_path':overrides[p],'candidate_source_blob':blob(raw),'candidate_obj_sha256':v,'actual_plt32':counts,'source_functions':len(definitions)})
assert len(old)==41 and len(over)==51
for edge in typed:
 edge['provider']=overrides.get(edge['provider'],edge['provider'])
 symbol=cat['exports'][edge['symbol']]
 assert edge['provider']==symbol['source'] and edge['signature']==[','.join(symbol['hia_arguments']),symbol['hia_result'],','.join(symbol['effects'])]
cat['typed_edges']=sorted(typed,key=lambda x:(x['caller'],x['symbol']))
# Same external ABI, separate new catalog. Never overwrite original v15.
cat['alternate_for_guard_evaluation_only']=True
(out/'catalog.json').write_text(json.dumps(cat,sort_keys=True,indent=2)+'\n')
shutil.copyfile(oldpack/'ordinary_math_v15.h',out/'ordinary_math_v15.h')
lib=out/'ordinary_math_v15.so'
for order,name in [(obj,lib),(list(reversed(obj)),out/'reverse.so')]:
 subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(name),*map(str,order)])
 assert not run('nm','-u',name).strip() and 'NEEDED' not in run('readelf','-Wd',name)
 assert {l.split()[-1] for l in run('nm','-D','--defined-only',name).splitlines()}==set(cat['exports'])
rec={'old_pack_sha256':sha((oldpack/'ordinary_math_v15.so').read_bytes()),'old_exact_reuse':len(old),'old_object_sha_list_digest':sha(json.dumps(old).encode()),'replacements':over,'library_sha256':sha(lib.read_bytes()),'reverse_sha256':sha((out/'reverse.so').read_bytes()),'typed_edges':len(typed),'actual_plt32_sites':sites,'exports':len(cat['exports']),'catalog_sha256':sha((out/'catalog.json').read_bytes()),'source_graph_original_unchanged':True}
assert rec==expected
(out/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(rec,sort_keys=True,indent=2))
