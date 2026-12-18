function reviewFrozenAnd(packet,readyRaw,api){
 const {identity,must,replaceOnce}=api;
 const ready=JSON.parse(readyRaw);
 const get=sha=>{must(typeof packet[sha]==="string","missing full text");return packet[sha];};
 must(identity(readyRaw).git_blob==="8abaa4311123aa637c46df781703817c0ab00c57","frozen ready");
 const ids=ready.entries.map(row=>{
  const id=identity(get(row.sha));
  must(id.git_blob===row.sha&&id.bytes===row.bytes&&id.sha256===row.sha256,"complete entry identity "+row.path);
  return {path:row.path,...id};
 });
 const hia=get("e462609f2e8eadbbfe43dd5d2a59b08f13d60e8e"), fixture=get("7d36af9ddded8c01734eaa93e588a2fd46a12f9f");
 const header=get("1c4661062ebe2665adb441892088705335b69be5");
 const relation=JSON.parse(get("2e6c95bdb27d2552ceac203efcb5819b8491d09f"));
 const upstream=JSON.parse(get("9f0ce63d0821b178b4c56151823ee4d403d66806"));
 const plan=JSON.parse(get("4f1051fdc5d8e4abb3122b505fd932f0ef6e3274"));
 const abi=JSON.parse(get("aae6cda11f4ebbc6209f4f5fe15960f8865c7a60"));
 function roundtrip(a,b,patches){
  let x=a;for(const p of patches)x=replaceOnce(x,p.original_segment,p.proposed_segment);
  must(x===b,"whole forward");
  x=b;for(const p of patches.slice().reverse())x=replaceOnce(x,p.proposed_segment,p.original_segment);
  must(x===a,"whole inverse");
 }
 roundtrip(get(relation.hia.original.git_blob),hia,relation.hia.whole_context_patches);
 roundtrip(get(relation.C_fixture.original.git_blob),fixture,[relation.C_fixture.whole_context_patch]);
 for(const p of [relation.staged_authoring_draft,relation.reference_array_initialization])roundtrip(get(p.original.git_blob),get(p.candidate.git_blob),[p]);
 for(const f of relation.C_fixture.unchanged_complete_functions)
  must(get(relation.C_fixture.original.git_blob).split(f.raw).length===2&&fixture.split(f.raw).length===2,"whole preserved helper");
 const sources=Object.fromEntries(upstream.sources.map(s=>[s.path,get(s.git_blob)]));
 for(const r of upstream.complete_functions){
  must(sources[r.source].split(r.original).length===2,"complete original unique");
  const op=r.original_name.replace(/^(__)?bitmap_/,"");
  const target=r.kind==="generic"
   ?r.original.replace("bool __bitmap_"+op+"(","static bool reference_bitmap_"+op+"_generic(")
   :r.original.replace("static __always_inline","static inline").replace("bool bitmap_"+op+"(","bool reference_bitmap_"+op+"_public(").replace("__bitmap_"+op+"(","reference_bitmap_"+op+"_generic(");
  must(target===r.replacement&&header.split(target).length===2,"whole reference relation");
 }
 for(const [macro,path] of [["last_word","include/linux/bitmap.h"],["small_const","include/asm-generic/bitsperlong.h"]])
  must(sources[path].split(upstream.exact_macros[macro]).length===2&&header.split(upstream.exact_macros[macro]).length===2,"exact original macro");
 must(sources["include/asm-generic/bitsperlong.h"].includes(upstream.exact_macros.bits_per_long_context),"original CONFIG_64BIT context");
 must(upstream.exact_macros.small_const.includes("(nbits) > 0"),"zero wrapper no dereference");
 const fns=hia.match(/^fn .*?^end\n/gms);
 must(fns.length===2,"two complete functions");
 const normalized=fns[1].replaceAll("native_linux_bitmap_andnot_inplace_words","native_linux_bitmap_and_inplace_words")
  .replace('  all_byte_bits:u64 = const() {"value":255}\n  inverted_source:u64 = bit.xor(src_wide,all_byte_bits)\n  combined:u64 = bit.and(dst_wide,inverted_source)','  combined:u64 = bit.and(dst_wide,src_wide)');
 must(fns[0]===normalized,"only ANDNOT complement and export name differ");
 for(const fn of fns){
  must(fn.indexOf("branch is_empty empty() extent(dst,src,bits)")<fn.indexOf("wide_bits:u64"),"zero first");
  must(fn.indexOf("wide_bits:u64 = int.cast(e_bits)")<fn.indexOf("int.add.wrap(wide_bits,sixty_three)"),"widen first");
  must(fn.indexOf("branch dst_ok")<fn.indexOf("branch src_ok")&&fn.indexOf("branch src_ok")<fn.indexOf("buffer.load("),"both length gates first");
  must(fn.indexOf("loan.end(old_view)")<fn.indexOf("buffer.store("),"loan before store");
  must(fn.includes("accumulated:u64 = bit.or(v_any,v_value)"),"masked store value aggregation");
 }
 const masks=[];
 for(let r=0n;r<64n;r++){
  const effective=r===0n?64n:r, full=effective/8n, tail=effective%8n;
  let word=0n;const bytes=[];
  for(let j=0n;j<8n;j++){const m=j<full?255n:j===full?(1n<<tail)-1n:0n;bytes.push(Number(m));word|=m<<(8n*j);}
  const linux=((1n<<64n)-1n)>>((64n-r)&63n);
  must(word===linux,"all word residue masks");
  masks.push({residue:Number(r),byte_masks:bytes,word_mask:word.toString(16).padStart(16,"0")});
 }
 const bounds=[0n,1n,7n,8n,63n,64n,65n,127n,128n,129n,2147483648n,4294967232n,4294967294n,4294967295n].map(n=>{
  const numerator=n+63n,words=numerator/64n,required=words*8n;
  must(numerator<=4294967358n&&words<=67108864n&&required<=536870912n,"u32 extent bounds");
  return {bits:n.toString(),numerator:numerator.toString(),words:words.toString(),required:required.toString()};
 });
 const main=fixture.slice(fixture.indexOf("int main(void)"));
 const values=main.match(/const uint32_t values\[\]=\{([^}]+)\};/)[1].split(",").map(Number);
 const expected=[...Array(130).keys(),191,192,193,255,256,257,4095,4096,4097,65535,65536,65537];
 must(JSON.stringify(values)===JSON.stringify(expected)&&JSON.stringify(values)===JSON.stringify(plan.bit_counts),"all bit-count inputs");
 const per=2*3*3*4*3,ordinary=values.length*per,short=(values.length-1)*per/2;
 const exhaustive=256*256*2,paddingCounts=Array.from({length:129},(_,i)=>i+1).filter(n=>n%64),padding=paddingCounts.length*2;
 const ffi=2*(5*3+3),success=ordinary-short+exhaustive+padding,attempts=ordinary+exhaustive+padding+ffi;
 const linux=((values.length-1)*per/2+exhaustive+padding)*2;
 const oracle=values.filter(n=>n>0).reduce((a,n)=>a+Math.ceil(n/64)*64*per/2,0)+exhaustive*64+paddingCounts.reduce((a,n)=>a+Math.ceil(n/64)*64*2,0);
 const compared=values.reduce((a,n)=>a+Math.ceil((Math.ceil(n/64)*8+32)/4096)*4096*2*per,0)+exhaustive*128+padding*128;
 const counts={ordinary_attempts:ordinary,ordinary_successes:ordinary-short,valid_short_view_no_write:short,exhaustive_calls:exhaustive,padding_calls:padding,
  no_access_FFI_probes:ffi,probe_short:2*5*3,probe_zero:2*3,valid_successes:success,attempts,
  linux_reference_checks:linux,linux_constant_zero_checks:4,oracle_bits:oracle,compared_if_page_size_4096:compared};
 must(attempts===162034&&success===146770&&short===15228&&ffi===36&&linux===293108&&oracle===32494592&&compared===278691584,"independently derived totals");
 for(const [a,b] of [["ordinary_attempts","ordinary_attempts"],["ordinary_short","valid_short_view_no_write"],["exhaustive_calls","exhaustive_calls"],["padding_calls","padding_calls"],["ffi_probes","no_access_FFI_probes"],["valid_successes","valid_successes"],["attempts","attempts"],["linux_reference_checks","linux_reference_checks"],["oracle_bits","oracle_bits"]])must(plan.expected[a]===counts[b],"plan count equality");
 must(fixture.includes('require(want==0,"dirty padding must not count as nonempty")')&&fixture.includes('require(((dst[3+bit/8]>>(bit%8))&1u)==0,"rounded tail padding was not cleared")'),"two distinct padding obligations");
 must(fixture.includes("dst[word]=d;pub[word]=d;src[word]=s;"),"typed reference-array setup");
 must(fixture.includes('require(*(const unsigned char *)&endian==1,"little-endian target")'),"endian gate");
 must(abi.status==="SOURCE_ONLY_COMPILER_AND_NATIVE_NOT_EXECUTED"&&abi.actual.compiler===null&&abi.actual.native===null,"packet qualification");
 must(abi.harness.git_blob===identity(fixture).git_blob&&plan.harness.git_blob===identity(fixture).git_blob,"authoritative final C pin");
 return {schema:"heptakernel.bitmap-and-independent-frozen-static-check.v1",status:"FROZEN_SOURCE_REFERENCE_RELATIONS_AND_PLANNED_COUNTS_PASS",
  ready:identity(readyRaw),verified_entries:ids,source:identity(hia),fixture:identity(fixture),reference:identity(header),
  hia_forward_inverse_contexts:3,complete_C_forward_inverse:true,historical_C_delta_roundtrips:2,unchanged_C_functions:5,
  complete_Linux_body_relations:4,all_64_last_word_masks:masks,full_u32_arithmetic_bounds:bounds,planned_fixture_counts:counts,
  final_typed_array_setup_checked:true,historical_arithmetic_report_bound_to_prior_harness:true,
  environment:"functions controller JavaScript, own text/hash/integer relationships only",
  reviewer_shell_calls:0,reviewer_python_calls:0,reviewer_candidate_helpers:0,reviewer_subject_calls:0,
  actual_compiler_result:null,actual_native_result:null,
  limitations:"No candidate interpretation, compiled-object proof or native pass. Counts are planned static derivations; no kernel/stack/IRQ/SMP/guest qualification."};
}
