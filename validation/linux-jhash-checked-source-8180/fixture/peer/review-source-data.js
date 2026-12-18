function reviewByteFixtureSource(c,parent,relation,plan,rowsRaw,stdoutRaw,u){
 const need=(x,m)=>{if(!x)throw Error(m);},id=s=>u.identityData(u.utf8Data(s));
 let forward=parent,back=c;
 for(const x of relation.contexts){need(Number.isSafeInteger(x.occurrences)&&x.occurrences>0&&forward.split(x.before).length===x.occurrences+1,"declared forward occurrences");forward=forward.split(x.before).join(x.after);}
 for(const x of [...relation.contexts].reverse()){need(back.split(x.after).length===x.occurrences+1,"declared inverse occurrences");back=back.split(x.after).join(x.before);}
 need(relation.contexts.length===15&&forward===c&&back===parent,"complete fifteen-context source inverse");
 const functions=[];
 function body(s,name,bytes){
  const m=new RegExp("^static [^\\n]*\\b"+name+"\\(","m").exec(s);need(m,"complete function "+name);
  const begin=m.index,start=s.indexOf("{",begin);let depth=1,end=start+1;
  while(depth&&end<s.length){if(s[end]==="{")depth++;if(s[end]==="}")depth--;end++;}
  need(depth===0,"balanced function");
  const raw=s.slice(begin,end)+(s[end]==="\n"&&end-begin+1===bytes?"\n":"");need(raw.length===bytes,"function extent");return raw;
 }
 for(const item of relation.unchanged_complete_functions){
  const a=body(parent,item.name,item.bytes),b=body(c,item.name,item.bytes);need(a===b&&id(b).git_blob===item.git_blob,"complete retained function");
  functions.push({name:item.name,...id(b)});
 }
 need(functions.length===9,"nine retained helpers");
 const arrayNames={lengths:"lengths",seeds:"seeds",huge_lengths:"huge_lengths",huge_extents:"huge_extents",ffi_short_lengths:"ffi_short_lengths"};
 for(const [name,key] of Object.entries(arrayNames)){
  const m=c.match(new RegExp("static const (?:uint32_t|size_t) "+name+"\\[\\] = \\{([^}]+)\\};"));need(m,"array source");
  const plain=m[1].replace(/UINT32_C\(([^)]+)\)/g,"$1"),values=plain.split(",").map(s=>Number(BigInt(s.trim())));
  need(JSON.stringify(values)===JSON.stringify(plan[key]),"complete array values "+name);
 }
 need(c.includes("extern uint64_t native_linux_jhash_checked(const unsigned char *, size_t, uint32_t, uint32_t);"),"full u64 ABI");
 need(c.includes("uint64_t got = native_linux_jhash_checked(view, extent, n, seed);")&&c.includes("uint64_t got = native_linux_jhash_checked(guard, claimed, n, seed);"),"two full return paths");
 need(c.includes("uint32_t aligned_backing[(MAX_BYTES + 3) / 4];")&&c.includes("unsigned char *bytes = (unsigned char *)aligned_backing;"),"aligned reference backing");
 const CAP=8192,geometry=[];
 for(const n of plan.lengths){
  need(n<=4095,"reference array bound");
  const extents=[n,n+17,...(n?[0,n-1,Math.floor(n/2)]:[])];
  for(const extent of extents)for(let layout=0;layout<3;layout++){
   const offset=layout===0?0:layout===1?13:extent===0?0:CAP-extent;
   need(extent<=CAP-32&&offset>=0&&offset+extent<=CAP&&offset+Math.min(n,extent)<=CAP,"backed geometry");
   geometry.push({length:n,extent,layout,offset});
  }
 }
 for(const n of plan.huge_lengths)for(const extent of plan.huge_extents)need(extent<n&&extent<=128,"huge branch rejects before any required allocation");

 need(c.includes("const size_t zero_claimed[] = {0, 1, SIZE_MAX};")&&JSON.stringify(plan.ffi_zero_claimed_extents)===JSON.stringify(["0","1","18446744073709551615"]),"FFI zero extents");
 const tokens=raw=>{
  const parts=raw.match(/"(?:[^"\\]|\\.)*"|PRIu(?:32|64)|PRIx(?:32|64)/g);
  need(parts&&!raw.replace(/"(?:[^"\\]|\\.)*"|PRIu(?:32|64)|PRIx(?:32|64)/g,"").trim(),"C format only literal/macros");
  return parts.map(v=>v.startsWith("PRIu")?"u":v.startsWith("PRIx")?"x":JSON.parse(v)).join("");
 };
 const render=(format,values)=>{let at=0;const out=format.replace(/%(?:0(\d+))?([ux])/g,(_,w,t)=>{const v=values[at++],s=t==="x"?v.toString(16):String(v);return w?s.padStart(Number(w),"0"):s;});need(at===values.length,"all actual format arguments");return out;};
 const cm=c.match(/printf\(("CASE[\s\S]*?),\n                       (vector_id, n, seed, pattern, expected, input_fingerprint)\);/);
 need(cm,"whole CASE printf");
 const caseFormat=tokens(cm[1]),rows=JSON.parse(rowsRaw);
 let out="";
 for(const row of rows)out+=render(caseFormat,[row.id,row.length,row.seed,row.pattern,row.hash,BigInt("0x"+row.input_fingerprint)]);
 const sm=c.match(/\n    printf\(([\s\S]*?),\n           (vector_id,[\s\S]*?)\);\n    return 0;/);
 need(sm,"whole summary printf");
 const names=sm[2].replace(/\s+/g,"").split(","),want=["vector_id","ordinary_returns","short_returns","huge_short_returns","ffi_zero_returns","ffi_short_returns","hia_returns","linux_calls","oracle_calls","negative_checks","reference_bytes","compared_bytes","fingerprint"];
 need(JSON.stringify(names)===JSON.stringify(want),"all thirteen summary expressions");
 const s=plan.summary;
 out+=render(tokens(sm[1]),[s.vectors,s.ordinary_returns,s.short_returns,s.huge_short_returns,s.ffi_zero_returns,s.ffi_short_returns,s.HIA_returns,s.Linux_reference_calls,s.bit_oracle_checks,s.negative_controls,s.reference_bytes,s.source_bytes_compared,BigInt("0x"+s.fingerprint)]);
 need(out===stdoutRaw,"entire C-format-derived stdout");
 return {schema:"heptakernel.byte-jhash-independent-fixture-source-data.v1",status:"SOURCE_RELATION_GEOMETRY_AND_FORMAT_PASS_NOT_C_EXECUTION",source:id(c),parent:id(parent),whole_forward_equal:true,whole_inverse_equal:true,whole_contexts:15,complete_retained_functions:functions,complete_arrays:Object.keys(arrayNames),full_u64_machine_declaration:true,aligned_Linux_backing:true,unique_geometry_combinations:geometry.length,maximum_normal_length:4095,maximum_normal_extent:4112,offset13_last_extent_end:4125,source_capacity:8192,zero_extent_end_layout:"uses start of backed capacity, as the exact C ternary states",FFI_scope:"48 separately counted inaccessible-backing probes outside valid readbuf domain",CASE_printf_arguments:6,summary_printf_arguments:13,complete_C_formatted_stdout:id(out),compiler_calls:0,C_calls:0,native_calls:0,guest_calls:0};
}
