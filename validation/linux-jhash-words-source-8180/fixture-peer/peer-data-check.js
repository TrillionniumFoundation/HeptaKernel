function fixedWordPeerData(input) {
 function need(c,m){if(!c)throw Error(m);}
 const math=JSON.parse(input.math),controls=JSON.parse(input.controls),abi=JSON.parse(input.abi),plan=JSON.parse(input.plan);
 const fixed=[["native_linux_jhash_3words",[3,3,3,3],2],["native_linux_jhash_2words",[3,3,3],3],["native_linux_jhash_1word",[3,3],4]];
 const out=new Uint8Array(32+3*320);
 function q(offset,value){let n=BigInt(value);for(let k=0;k<8;k++){out[offset+k]=Number(n&255n);n>>=8n;}need(n===0n,"qword overflow");}
 function ascii(offset,value,max){need(value.length<=max,"ascii field");for(let k=0;k<value.length;k++){need(value.charCodeAt(k)<128,"ascii");out[offset+k]=value.charCodeAt(k);}}
 ascii(0,"HIALVW01",8);q(8,1);q(16,3);q(24,320);
 fixed.forEach(([name,args,symbol],i)=>{
  const b=32+i*320;
  q(b,2);q(b+8,name.length);q(b+16,args.length);q(b+24,3);q(b+32,8);
  args.forEach((type,j)=>q(b+40+j*8,type));
  ascii(b+168,name,128);q(b+296,symbol);q(b+304,0);q(b+312,1);
  const expected={name,parameters:args,result:3,effects:8,call_sites:0,contract:1,symbol_index:symbol};
  need(JSON.stringify(abi.exports[i])===JSON.stringify(expected),"ABI export "+i);
 });
 const hex=[...out].map(x=>x.toString(16).padStart(2,"0")).join("")+"\n";
 need(hex===input.metadata_hex,"all 992 expected metadata bytes");
 const start=input.linux.indexOf("/* __jhash_nwords - hash exactly 3, 2 or 1 word(s) */");
 const end=input.linux.indexOf("\n#endif",start);
 need(start>=0 && end>start,"four upstream functions");
 const original=input.linux.slice(start,end);
 need(input.reference.includes(original),"four complete reference functions");
 const expected={schema:"heptakernel.linux-jhash-words-native.v1",status:"NATIVE_REFERENCE_ORACLE_PASS",vectors:math.vectors,HIA_returns:math.returns,Linux_fixedword_reference_calls:math.returns,Linux_array_reference_calls:math.returns,bit_oracle_checks:math.returns,negative_controls:controls.controls.length,fingerprint:math.fingerprint};
 need(JSON.stringify(expected)+"\n"===input.expected_stdout,"all 286 expected stdout bytes");
 need(JSON.stringify(plan.expected)===JSON.stringify(expected),"plan summary");
 need(math.vectors===12**3*8+32*8*4+4096 && math.returns===3*math.vectors,"loop counts");
 need(math.folded_values===6*math.returns,"fold count");
 need(math.last_LCG_state===3321477621,"last rng state");
 need(math.groups.map(x=>x.fingerprint_after).join(",")==="90773da2400d4a0a,ea1f46869b207590,de309fa4c364322c","three checkpoints");
 need(controls.controls.length===8 && plan.negative_controls.length===8,"eight controls");
 controls.controls.forEach((r,i)=>{const p=plan.negative_controls[i];need(r.value===p.wrong && r.expected_good===p.wanted && r.value!==r.expected_good && r.rejected_by_full_u64_equality,"control "+i);});
 return {schema:"heptakernel.jhash-words-independent-source-fixture-data-review.v1",status:"STATIC_SOURCE_AND_SAVED_MATH_DATA_PASS",upstream_complete_four_function_fragment_bytes:original.length,metadata_bytes:out.length,metadata_hex_equal:true,metadata_export_parameters:fixed.map(x=>x[1]),metadata_symbol_indices:[2,3,4],all_expected_stdout_bytes_equal:true,expected_stdout_bytes:input.expected_stdout.length,expected,loop_counts:{boundary:12**3*8,bit:32*8*4,LCG:4096,returns:3*(12**3*8+32*8*4+4096),per_return_folds:6,folded_values:math.folded_values},eight_wrong_values:controls.controls.map(x=>x.value),whole_high_carrier_rejection:controls.controls[5].value>4294967295,independent_math_model:math.model,HIA_calls:0,C_reference_calls:0,compiler_calls:0,native_calls:0,guest_calls:0};
}
