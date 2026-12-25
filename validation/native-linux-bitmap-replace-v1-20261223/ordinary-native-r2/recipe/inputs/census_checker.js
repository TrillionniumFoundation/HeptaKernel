function reviewReplaceOrdinaryCensus(complete,agreement,I){
 const rows=complete.case_rows,checks=[];function ck(label,ok){if(!ok)throw Error(label);checks.push({check:label,pass:true});}
 ck("complete original ordered corpus",Array.isArray(rows)&&rows.length===3328);
 const total={cases:0,calls:0,successes:0,refusals:0,single_state_root_span:0},by={};
 for(const [ordinal,r]of rows.entries()){
  const W=r.entry==="native_linux_bitmap_replace32_v1"?32:r.entry==="native_linux_bitmap_replace64_v1"?64:0;
  ck("known entry "+ordinal,W!==0);
  ck("exact complete length "+ordinal,Number.isSafeInteger(r.length)&&r.length>=0);
  const raw=["packed_dst_old","packed_new_mask","raw_nbits"].map(k=>{const s=r[k];ck("exact u64 string "+ordinal+"/"+k,typeof s==="string"&&/^(0|[1-9][0-9]*)$/.test(s));const v=BigInt(s);ck("u64 domain "+ordinal+"/"+k,v>=0n&&v<(1n<<64n));return v;});
  const L=BigInt(r.length),n=raw[2]&0xffffffffn,offsets=[raw[0]&0xffffffffn,raw[0]>>32n,raw[1]&0xffffffffn,raw[1]>>32n];
  let reason=null,N=0n;
  if(L>16384n)reason="arena-cap";
  else if(n!==0n){if(n>32768n)reason="nbits-cap";else{N=((n+BigInt(W)-1n)/BigInt(W))*BigInt(W/8);
    for(const [j,label]of ["destination","old","new","mask"].entries()){if(offsets[j]>L){reason=label+"-offset";break;}if(N>L-offsets[j]){reason=label+"-prefix";break;}}
  }}
  ck("actual refusal order "+ordinal,reason===r.reason&&(reason===null)===r.admitted);
  ck("low32 original normalization "+ordinal,Number(n)===r.normalized_nbits);
  const b=by[r.entry]||(by[r.entry]={cases:0,calls:0,successes:0,refusals:0,single_state_root_span:0});
  for(const z of [total,b]){z.cases++;z.calls+=8;z.successes+=reason===null?8:0;z.refusals+=reason===null?0:8;z.single_state_root_span+=8*r.length+540;}
 }
 ck("original finite agreement",agreement.complete_ordered_3328_seven_field_rows_equal===true&&agreement.all_raw_u64_fields_compared_as_exact_decimal_strings===true);
 ck("full planned total",total.cases===3328&&total.calls===26624&&total.successes===23432&&total.refusals===3192&&total.single_state_root_span===4582880);
 ck("both complete states",2*total.single_state_root_span===agreement.complete_before_after_span&&agreement.complete_before_after_span===9165760);
 ck("two unchanged profiles",Object.values(by).length===2&&Object.values(by).every(x=>x.cases===1664&&x.calls===13312));
 return {schema:"heptakernel.bitmap-replace-ordinary-independent-census.v1",status:"STATIC_FINITE_ENUMERATION_NOT_NATIVE_EXECUTION",total,by_export:by,checks,project_calls:0,VM_calls:0,native_calls:0,H_calls:0};
}
