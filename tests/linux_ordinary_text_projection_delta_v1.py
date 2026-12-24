#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only mapping of already qualified ordinary text/value evidence; never read new adjacent source."""
from linux_string_native_v1 import ROOT,sha
import argparse,json
from pathlib import Path
OUT=ROOT/'compatibility/native-linux-ordinary-text-projection-delta-v1.json'
BASE={
 'generic_string':('compatibility/native-linux-string-v1-coverage.json','f6c948782f0dde8c6531ab2c6cb48e03d50b9e3ad57f772c19d888384de0dbb3'),
 'string_helpers':('compatibility/native-linux-string-helpers-v3-coverage.json','6851db55dd8bc1f68dcc043ec826ba5f7c01a1be801bff0758bccd6b1e84f015'),
 'string_kunit':('compatibility/native-linux-string-kunit-shape-coverage-v1.json','366ad4535f0d9b2940cfeaf50c1fcc050627ecae9afdcbd72e0a252dab847837'),
 'helpers_kunit':('compatibility/native-linux-string-helpers-kunit-shape-coverage-v1.json','809ca63444631b3341a094443a6b193747b6a0b4c493b8dcc6668560cc88973c'),
 'printf_kunit':('compatibility/native-linux-printf-kunit-literal-coverage-v3.json','fb30755facca4729c7c0faa6e7c140385ac89a30216d7afc8b349225b26c7c19'),
 'inventory':('compatibility/native-linux-ordinary-post-v8-coverage-v32.json','43c59d198c75fbf12c6866e83ad1c43924aecb26a198c359d72bd827acb6cfdd')
}
def bind(path,pin=None):
    raw=(ROOT/path).read_bytes();s=sha(raw)
    if pin:assert s==pin,(path,s,pin)
    return json.loads(raw),dict(path=path,sha256=s)
def validate(name,file='report.json',pin=None):
    return bind('validation/native-linux-'+name+'-20261224/'+file,pin)
def gen():
    meta={};pins={}
    for k,(p,s) in BASE.items():meta[k],pins[k]=bind(p,s)
    g,h,ks,kh,kp,inv=(meta[n] for n in ('generic_string','string_helpers','string_kunit','helpers_kunit','printf_kunit','inventory'))
    assert (g['actual_c_function_definitions'],g['global_functions_with_ordinary_bounded_hia_candidate'])==(35,34)
    assert (h['source_function_definitions'],h['global_functions_with_ordinary_candidate'],h['global_functions_unimplemented'],h['explicit_header_inline_profiles'])==(34,10,13,9)
    assert (ks['upstream_registered_cases'],ks['nonbenchmark_host_operation_shape_cases'],ks['benchmarks_HOLD'],ks['stock_KUnit_runtime_cases_run'])==(28,24,4,0)
    assert (kh['host_shape_cases'],kh['stock_KUnit_cases_run'],kp['registered_body_count'])==(4,0,28)
    assert (inv['combined_graph_modules'],inv['combined_graph_unique_symbols'],inv['recorded_relocations'],len(inv['additional_mutually_exclusive_variants']))==(189,642,347,21)
    evidence={};mapping=[]
    def take(name,file='report.json',pin=None):
        d,p=validate(name,file,pin);evidence[name]=p;return d
    def add(group,original_entrances,scoped_natives,kind,receipts,hold):
        mapping.append(dict(group=group,original_entrances=original_entrances,scoped_HIA_exports=scoped_natives,qualification_kind=kind,receipt_names=receipts,remaining_HOLD=hold))
    # Generic byte/string algorithm scope and two already-existing same-ABI alternate objects.
    d=take('string-nul-scan-unrolled-v1',pin='9fcfdde7c98ad776fc344061d15c0b7fec9ae902af4c97a7ff9ebd6f5704d7bf');assert d['native_actual_valid_rows']==248728 and d['actual_original_C_calls']==746184
    d=take('string-literal-cost-v1',pin='c687fd1765bc9748e61ac45515ba45c790af13f13306d749c3654458125cf7c1');assert d['actual_timed_calls']==12027936
    c=take('string-nul-scan-unrolled-cost-v1',pin='e01fafdf33f98ecaeac1c8c61066456ee018cd5d7f1915ca31c83c5975d176f7');assert c['actual_timed_calls']==27062856
    d=take('string-nul-scan-machine-cost-v1',pin='b950688a7453c133ff8639ea43e233229a249989fd942e54c03bd6e4b808d53e')
    add('lib/string.c generic bounded leaf', ['strlen','strnlen','strchr','strrchr','strchrnul','memchr','memchr_inv','memcmp'],[x for o in ('strlen','strnlen','strchr','strrchr','strchrnul','memchr','memchr_inv','memcmp') for x in ['native_linux_'+o+'_v1']], 'already existing original functions; two mutually exclusive same-ABI alternatives, zero new original and unique export count; all prior complete C semantic streams equal', ['string-nul-scan-unrolled-v1','string-literal-cost-v1','string-nul-scan-unrolled-cost-v1','string-nul-scan-machine-cost-v1'],'Host measured performance still materially slower than generic C; no full Linux or target kernel benchmark')
    # Newly qualified original inline aliases, no new core algorithms.
    d=take('string-inline-values-v1',pin='ffe758915600cd8de83383ea5903f294a301fba0b508abc912751ce755b979ba');assert d['native_actual_calls']==6340 and d['actual_original_C_calls']==9510
    alt=take('string-inline-stack-alt-v1',pin='ee43068b61d1d6e49c7042625f7f28394b2ad90fffc207809998b1c1fc45775c')
    be=take('string-inline-be-v1',pin='51d28c72ffe2b2c9c9c23e93239b14837766f1e6db7d15d58793b3fd32166672')
    add('include/linux/string.h ordinary aliases',['mem_is_zero','memset_l','strstrip'],['native_linux_mem_is_zero_values_v1','native_linux_memset_l_values_v1','native_linux_strstrip_values_v1'],'three original inline wrappers; exact typed prior base algorithms, not three newly rewritten base algorithms. Original C actual LE32/LE64 and BE32/BE64 profiles separately. Old typed strstrip actual guard failure, one independent actual-guard PASS alternative', ['string-inline-values-v1','string-inline-stack-alt-v1','string-inline-be-v1'],'Whole selected old/alternate strict decoder HOLD due preexisting provider cld/jbe/rep; real region/actual pointer/security state excluded')
    take('memset-l-be-values-v1',pin='7b29a4949b10edef9758174770b84f163324063bd4e0e892da607791bca917f3')
    take('memset-l-be-stack-alt-v1',pin='9b41e2762fe142502dc5099ff406dcf4ef7efb4e9c891f340c953bb788863d6c')
    add('include/linux/string.h explicit BE alias projection',['memset_l'],['native_linux_memset_l_be_values_v1'],'existing original inline alias again; explicit BE numeric byte sequence projection at LE HIA, actual original BE C comparison; one same-ABI alt conservative PASS, old typed 18040 HOLD separately', ['memset-l-be-values-v1','memset-l-be-stack-alt-v1'],'No native BE architecture execution or static/production adoption')
    for name in ('strprefix-values-v1','strprefix-stack-alt-v1','strends-values-v1','string-array-values-v1','string-choices-literal-v1'):take(name)
    add('ordinary header literal projections',['str_has_prefix','strstarts','strends'],['native_linux_str_has_prefix_v1','native_linux_strstarts_v1','native_linux_strends_v1'],'existing qualified original literal inline value functions; one same-ABI prefix alt; no path/command predicate use', ['strprefix-values-v1','strprefix-stack-alt-v1','strends-values-v1'],'No actual path, command, filtering, policy or system dispatch')
    add('ordinary fixed-size byte array macros',['strtomem','strtomem_pad','memtostr','memtostr_pad'],['native_linux_strtomem_values_v1','native_linux_strtomem_pad_values_v1','native_linux_memtostr_values_v1','native_linux_memtostr_pad_values_v1'],'four original macros on explicit copied arrays; not four new global original functions',['string-array-values-v1'],'No production data layout or ownership assumptions')
    add('ordinary constant label choices',['11 original bool label inlines','11 inversion macro forms','str_plural'],['native_linux_string_choices_literal_v1'],'23 fixed original forms, one scoped export, never 23 new algorithms',['string-choices-literal-v1'],'No actual state/log or permissions')
    # Original numeric presentation only, using existing approved receipts; no adjacent source reads.
    take('put-dec-reverse-v1',pin='c53cf0e4a34077a36e38fc22718dc4f104d566519407b8f9036c58853650ca9c')
    take('put-dec-full-v1',pin='073ebc6c7c0a147d15c7da19e9acad79e2c5eab02dd089ec816b98ee22243f25')
    take('put-dec-be-reference-v1',pin='b64e46f4e0c63197f5809bfd6307cd27cf2933d776d61b7475e0168a38c22c9b')
    add('lib/vsprintf.c anonymous numeric reverse scratch',['put_dec_trunc8','put_dec_full8','put_dec_full4','put_dec_helper4','put_dec'],['native_linux_put_dec_reverse_values_v1','native_linux_put_dec_full_values_v1','native_linux_put_dec_helper4_values_v1'],'five original function names, put_dec has two original width-specific definitions, not two distinct original names; three scoped exports. Original scratch physical pair tails and layout differences preserved, actual prior LE/BE target C', ['put-dec-reverse-v1','put-dec-full-v1','put-dec-be-reference-v1'],'No generic variadic formatting, pointer dispatch, real resource/log or production; target BE original C only')
    take('num-to-str-v1');take('num-to-str-scratch-v1',pin='8af0fe8395cf3c5fc1019adc544f6c49ea85c6aaebd2cc3a8ff4b360d6a7d4b7');take('num-to-str-scratch-stack-alt-v1',pin='226a5f989b0c55706a9b8e3be56311930277711e8ab5919caae7f286cd5d6dc5');take('num-to-str-scratch-be-v1')
    add('lib/vsprintf.c original numeric caller',['num_to_str'],['native_linux_num_to_str_v1','native_linux_num_to_str_at_v1','native_linux_num_to_str_scratch32_values_v1','native_linux_num_to_str_scratch64_values_v1'],'one original function, existing direct/offset adapters plus two fixed-width explicit scratch adapters (not new original function coverage). Typed scratch chain conservative HOLD, same-ABI alternate pass; original C scratch helper separately observed, not hidden local stack claim',['num-to-str-v1','num-to-str-scratch-v1','num-to-str-scratch-stack-alt-v1','num-to-str-scratch-be-v1'],'No original generic formatter dispatch/actual kernel call-site adoption; no BE target HIA')
    # NLS only existing exact candidate receipts and known profile names, not source discovery.
    nls=[];finite=[];single=[];ascii_default=[];utf=[]
    for r in inv['selected_modules']:
        m=r['module']
        if not m.startswith('linux_nls_') or not any('uni2char' in x for x in r['exports']):continue
        path='validation/native-'+m.replace('_','-')+'-20261224/report.json';d,receipt=bind(path)
        assert d['source_sha256']==r['source_sha256'] and d['status']=='PASS'
        assert any(x.get('module')==m and x.get('object_sha256')==r['object_sha256'] for x in d['graph']['modules'])
        row=dict(module=m,receipt=receipt,scope=d['scope'],original_C_value_comparisons=d.get('original_C_comparisons',d.get('original_c_comparisons')),actual_original_source_git_blob=d.get('original_git_blob'),production_symbols_replaced=0)
        if 'finite' in m:finite.append(row)
        elif 'utf8_callback' in m:utf.append(row)
        elif m in ('linux_nls_ascii_values_v1','linux_nls_default_values_v1'):ascii_default.append(row)
        else:single.append(row)
    assert (len(single),len(ascii_default),len(finite),len(utf))==(44,2,5,1)
    cp=take('nls-cp932-table2-values-v1',pin='6c3a12ddd5f98b05300e4da40df2dc2752341c8782c6f6fb2775cc4060d5b933');remote=take('nls-cp932-table2-remote-cold-v1',pin='faa2d71d2f379c847350b86d872be876cc02365e5d49ccd3aa5cf8c7557c828e');assert cp['native_actual_calls']==remote['actual_native_calls']==262144
    add('anonymous CP932 bound-two table-fed value projection',['existing CP932 uni2char','existing CP932 char2uni'],['native_linux_nls_cp932_table2_encode_v1','native_linux_nls_cp932_table2_decode_v1'],'two scoped fixed-bound-two hosts over original full 65536 input records in each direction; existing original callback names, not new original functions. Immutable table bytes are derived test fixtures, host verification necessary; zero original static OBJECT replacements',['nls-cp932-table2-values-v1','nls-cp932-table2-remote-cold-v1'],'No original standalone static table ABI, arbitrary table authentication, original other bounds, actual registration/loading/path/filesystem; other complex profiles finite only')
    take('ctype-v1');take('hex-v1','report-hex-pack.json')
    add('ordinary lookup value vs original data ABI',['_ctype original data object','hex_asc and hex_asc_upper original data objects'],['callable ctype scalar exports','callable hex nibble/byte scalar exports'],'fixed original value evidence via functions, not actual exported ELF OBJECT replacements',['ctype-v1','hex-v1'],'Original data ABI replacement HOLD')
    return dict(schema='heptakernel.ordinary-text-projection-delta.v1',status='SCOPE_LEDGER_ONLY_NO_NEW_EXECUTION',source_evidence=pins,scope='Only prior fixed ordinary receipts and metadata; no new source/body reads or execution, no new global static ledger. Original names, header aliases, candidate projections, actual original C qualification and integration HOLD separate. No addition of overlapping comparison counts as unique whole-kernel coverage.',existing_baseline=dict(generic_string=dict(original_C_definitions=35,original_global_bounded_candidates=34,unmapped_definitions=g['unmapped_generic_function_definitions'],production_C_symbols_replaced=0),string_helpers=dict(original_C_definitions=34,original_global_candidate_functions=10,original_global_unimplemented=13,explicit_header_inline_profiles=9,production_symbols_replaced=0),string_kunit=dict(registered=28,nonbenchmark_host_shape=24,benchmarks_original_runtime_HOLD=4,original_runtime_cases=0,host_cost_shapes=4),helpers_kunit=dict(host_shape=4,stock_runtime_cases=0),printf_kunit=dict(registered=28,counts=kp['counts'],runtime='NOT_RUN',full_generic_variadic_and_dispatch='HOLD'),selected_inventory=dict(static_objects=189,static_unique_exports=642,static_typed_relocations=347,mutually_exclusive_alternates=21,historical_actual186_objects=186,historical_actual186_unique_exports=636,historical_actual186_typed_relocations=341)),qualified_NLS_metadata=dict(fixed_named_singlebyte_profile_count=44,additional_ASCII_default_profiles=2,original_utf8_callback_profile_count=1,finite_complex_profiles=5,full_registered_NLS=0,static_original_data_ABI_replaced=0,original_multibyte_table_hits_fixed_bound_two_CP932=dict(encode_input_values=65536,decode_input_values=65536,original_actual_C_calls=cp['original_C_actual_calls'],fixed_native_calls=cp['native_actual_calls']),singlebyte=single,ascii_default=ascii_default,utf8=utf,complex_finite=finite),delta_mapping=mapping,evidence=evidence,production_symbols_replaced=0,full_linux='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    data=json.dumps(gen(),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
