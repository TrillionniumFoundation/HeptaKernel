function reviewReadySelector(input,H){
 const id=s=>H.identityData(H.utf8Data(s)), U64=(1n<<64n)-1n;
 const need=(ok,why)=>{if(!ok)throw Error(why);};
 const identities={}; for(const [k,s] of Object.entries(input.sources)){
  identities[k]=id(s);need(identities[k].git_blob===input.git_blobs[k],"WHOLE_SOURCE_"+k);
 }
 const before='  maximum:u64 = const() {"value":18446744073709551615}\n  next:u64 = int.add.wrap(tcursor,one)\n  upper_mask:u64 = int.shl.checked(maximum,next)\n';
 const after='  tail_base:u64 = const() {"value":0}\n  next:u64 = int.add.wrap(tcursor,one)\n  boundary:u64 = int.shl.checked(one,next)\n  upper_mask:u64 = int.sub.wrap(tail_base,boundary)\n';
 need(input.sources.initial.split(before).length===2&&input.sources.final.split(after).length===2,"UNIQUE_REWRITE");
 need(input.sources.initial.replace(before,after)===input.sources.final&&input.sources.final.replace(after,before)===input.sources.initial,"WHOLE_REVERSIBLE_REWRITE");
 const decl=input.sources.final.split("\n").filter(x=>/^(?:exports|import |fn |block )/.test(x));
 need(decl[0]==="exports(native_x86_ready_choose_bit_scan)"&&decl[1]==="import native_linux_fls64(u64) -> (u32) effects(trap)"&&decl[2]==="fn native_x86_ready_choose_bit_scan(ready:u64,count:u64,current:u64) -> (u64) effects(trap) entry(start)","EXACT_TYPED_DECLARATIONS");
 need((input.sources.final.match(/= call\(/g)||[]).length===1&&!/\b(?:load|store|atomic|compare_exchange|cas)\b/.test(input.sources.final),"SINGLE_SCALAR_CALL");
 // Cyclic-distance integer specification; no Python oracle execution.
 function reference(m,n,c){
  if(n<1n||n>64n||c>=n||(m>>n)!==0n)return 65;
  for(let d=1n;d<=n;d++){const i=(c+d)%n;if(m&(1n<<i))return Number(i);}
  return 64;
 }
 // Algebraic projection, not HIA parsing or execution.
 function projected(m,n,c){
  if(n<1n||n>64n||c>=n)return 65;
  if(n!==64n&&(m>>n)!==0n)return 65;
  if(m===0n)return 64;
  let bits=m;
  if(c!==63n){
   const shift=c+1n;need(shift>=1n&&shift<=63n,"SHIFT_DOMAIN");
   const boundary=1n<<shift;need(boundary<=(1n<<63n),"NO_SHIFT_OVERFLOW");
   const tail=m&BigInt.asUintN(64,-boundary);if(tail!==0n)bits=tail;
  }
  const onehot=bits&BigInt.asUintN(64,-bits);
  need(onehot>0n&&(onehot&(onehot-1n))===0n,"NONZERO_ONEHOT");
  const p=onehot.toString(2).length;need(p>=1&&p<=64,"FLS_U32_RANGE");
  return p-1;
 }
 const counts={},trace=[];
 function check(m,n,c,g){
  need(m>=0n&&m<=U64&&n>=0n&&n<=U64&&c>=0n&&c<=U64,"U64_INPUT");
  const expected=reference(m,n,c),actual=projected(m,n,c);need(expected===actual,"MISMATCH");
  counts[g]=(counts[g]||0)+1;trace.push(g+","+m+","+n+","+c+","+actual+"\n");return actual;
 }
 for(let n=1n;n<=8n;n++)for(let m=0n;m<(1n<<n);m++)for(let c=0n;c<n;c++)check(m,n,c,"small_width_exhaustive");
 for(const n of [32n,63n,64n])for(let c=0n;c<n;c++){
  for(let b=0n;b<n;b++)check(1n<<b,n,c,"large_width_onehot");
  check(0n,n,c,"large_width_empty_full");check((1n<<n)-1n,n,c,"large_width_empty_full");
 }
 for(let n=1n;n<64n;n++){check(1n<<n,n,0n,"high_bit_rejection");check((1n<<n)|1n,n,n-1n,"high_bit_rejection");}
 for(const n of [0n,65n,U64])for(const m of [0n,1n,U64])for(const c of [0n,63n,U64])check(m,n,c,"invalid_count");
 for(const n of [1n,2n,32n,63n,64n])for(const c of [n,U64])for(const m of [0n,1n,U64])check(m,n,c,"invalid_cursor");
 let cycles=0;
 for(const n of [1n,2n,8n,32n,63n,64n]){
  const masks=new Set([1n,1n<<(n-1n),(1n<<n)-1n,(((1n<<n)-1n)&0xaaaaaaaaaaaaaaaan)||1n]);
  for(const m of masks)for(const start of [0n,n-1n]){
   const wanted=[];for(let i=0n;i<n;i++)if(m&(1n<<i))wanted.push(Number(i));
   let cur=start;const seen=new Set();
   for(let j=0;j<wanted.length;j++){const v=check(m,n,cur,"finite_cycle");need(v<64&&!seen.has(v),"CYCLE_REPEAT");seen.add(v);cur=BigInt(v);}
   need(JSON.stringify([...seen].sort((a,b)=>a-b))===JSON.stringify(wanted),"CYCLE_SET");cycles++;
  }
 }
 return {schema:"heptakernel.ready-selector-independent-math-review.v1",status:"SOURCE_RELATIONS_AND_INTEGER_PROJECTION_PASS",
 source_identities:identities,exact_reversible_tail_delta_bytes:identities.final.bytes-identities.initial.bytes,
 declarations:decl,vector_counts:counts,total_vectors:Object.values(counts).reduce((a,b)=>a+b,0),finite_cycles:cycles,
 generated_vector_trace_identity:id(trace.join("")),trace_is_synthetic_integer_data:true,
 checked_shift_overflow_assumption_required:false,
 actual_execution:{Python:0,HIA_parser:0,HIA_compiler:0,linked_object:0,native:0,guest:0},
 actual_caller_adoption:false,runtime_qualified:false,performance_benchmark:false};
}
