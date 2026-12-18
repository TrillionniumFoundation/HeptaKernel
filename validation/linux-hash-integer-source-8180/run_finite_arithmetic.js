function runHashIntegerCorpus(c) {
 const M32=(1n<<32n)-1n,M64=(1n<<64n)-1n,STATUS=1n<<32n;
 const need=(ok,message)=>{if(!ok)throw Error(message);};
 let fp=BigInt(c.fingerprint.initial),rng=BigInt(c.rng.seed),group=0;
 const counts={returns:0,raw32:0,checked32:0,checked64:0,valid_checked32:0,invalid_checked32:0,valid_checked64:0,invalid_checked64:0,defined_Linux_comparisons:0,adapter_status_comparisons:0};
 const groups=[0,0,0,0],groupFingerprints=[];let wide64=0,discarded64=0;
 function oracle(v,width,shift) {
  const n=width/16,a=[],p=[],b=width===32?[0x8647,0x61c8]:[0x83eb,0x80b5,0x8646,0x61c8];
  for(let i=0;i<n;i++)a.push(Number((v>>BigInt(16*i))&65535n));
  let carry=0;
  for(let k=0;k<n;k++){
   let total=carry;for(let i=0;i<=k;i++)total+=a[i]*b[k-i];
   need(Number.isSafeInteger(total)&&total<2**34,"limb accumulator");
   p.push(total%65536);carry=Math.floor(total/65536);
  }
  need(shift>=0&&shift<width,"window shift");
  let result=0;
  for(let j=0;j<32&&shift+j<width;j++){
   const at=shift+j;result+=((p[Math.floor(at/16)]>>>(at%16))&1)*2**j;
  }
  need(Number.isSafeInteger(result)&&result>=0&&result<=4294967295,"u32 output");return BigInt(result);
 }
 function visit(kind,v,bits) {
  const width=kind===3?64:32,mask=kind===3?M64:M32,coefficient=kind===3?0x61c8864680b583ebn:0x61c88647n;
  need(v>=0n&&v<=mask&&Number.isInteger(bits)&&bits>=0&&bits<=4294967295,"input domain");
  const valid=kind===1||(bits>=1&&bits<=width);let answer,independent;
  if(valid){
   const product=(v*coefficient)&mask,shift=kind===1?0:width-bits;
   answer=(product>>BigInt(shift))&M32;independent=oracle(v,width,shift);
   counts.defined_Linux_comparisons++;
   if(kind===2)counts.valid_checked32++;
   if(kind===3){counts.valid_checked64++;if(bits>32){wide64++;if((product>>BigInt(shift))>M32)discarded64++;}}
  } else {
   answer=STATUS;independent=STATUS;counts.adapter_status_comparisons++;
   if(kind===2)counts.invalid_checked32++;else counts.invalid_checked64++;
  }
  need(answer===independent,"oracle disagreement group="+group+" kind="+kind+" value="+v+" bits="+bits);
  counts.returns++;counts[kind===1?"raw32":kind===2?"checked32":"checked64"]++;groups[group]++;
  for(const w of [BigInt(kind),v,BigInt(bits),answer])fp=((fp^w)*BigInt(c.fingerprint.multiplier))&M64;
 }
 function nextGroup(){groupFingerprints.push(fp.toString(16).padStart(16,"0"));group++;}
 for(const text of c.edge32){const v=BigInt(text);visit(1,v,0);for(let b=1;b<=32;b++)visit(2,v,b);for(const b of c.invalid32)visit(2,v,b);}
 for(const text of c.edge64){const v=BigInt(text);for(let b=1;b<=64;b++)visit(3,v,b);for(const b of c.invalid64)visit(3,v,b);}
 nextGroup();
 for(let i=0;i<65536;i++){const v=BigInt(i);visit(1,v,0);visit(1,M32^v,0);visit(2,(v<<16n)|v,1+i%32);visit(3,(v<<48n)|(v<<32n)|(v<<16n)|v,1+i%64);}
 nextGroup();
 for(let bit=0;bit<32;bit++){const p=1n<<BigInt(bit);for(const v of [(p-1n)&M32,p,(p+1n)&M32]){visit(1,v,0);for(let b=1;b<=32;b++)visit(2,v,b);visit(2,v,bit%2?0:33);}}
 for(let bit=0;bit<64;bit++){const p=1n<<BigInt(bit);for(const v of [(p-1n)&M64,p,(p+1n)&M64]){for(let b=1;b<=64;b++)visit(3,v,b);visit(3,v,bit%2?0:65);}}
 nextGroup();
 for(let i=0;i<c.rng.iterations;i++){
  rng=(rng*BigInt(c.rng.multiplier)+BigInt(c.rng.increment))&M64;
  const low=rng&M32;visit(1,low,0);visit(2,low,1+Number((rng>>32n)&31n));visit(3,rng,1+Number((rng>>40n)&63n));
  if(i%64===0){const bad=Number(((rng>>32n)&M32)|0x80000000n);visit(2,low,bad);visit(3,rng,bad);}
 }
 nextGroup();
 need(JSON.stringify(counts)===JSON.stringify(c.planned_counts),"planned counts");
 need(groups.every((v,i)=>v===c.groups[i].planned_calls),"planned groups");
 const samples=[];
 for(const [kind,v,bits] of [[1,1n,0],[1,M32,0],[2,1n,1],[2,1n,32],[2,1n,0],[2,1n,33],[3,1n,32],[3,1n,33],[3,1n,63],[3,1n,64],[3,1n,0],[3,1n,65]]){
  const width=kind===3?64:32,valid=kind===1||(bits>=1&&bits<=width);
  const answer=valid?oracle(v,width,kind===1?0:width-bits):STATUS;
  samples.push({kind,value:v.toString(),bits,answer:answer.toString()});
 }
 return {schema:"heptakernel.linux-hash-integer-finite-source-arithmetic.v1",status:"FINITE_DATA_ARITHMETIC_PASS_NOT_HIA_OR_C_EXECUTION",counts,groups,group_fingerprints:groupFingerprints,fingerprint:fp.toString(16).padStart(16,"0"),rng_final:rng.toString(16).padStart(16,"0"),valid_hash64_bits_above32:wide64,nonzero_high_bits_discarded_by_u32_return:discarded64,samples,oracle:"Base-65536 convolution and output bit window, checked against direct BigInt multiplication/shift/narrow.",compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0};
}
