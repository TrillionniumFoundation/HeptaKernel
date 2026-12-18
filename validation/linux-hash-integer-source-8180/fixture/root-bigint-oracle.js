function integerHashCorpusBigInt(corpus){
const M32=(1n<<32n)-1n,M64=(1n<<64n)-1n,ERROR=1n<<32n;
let fingerprint=0xcbf29ce484222325n,lcg=BigInt(corpus.rng.seed);
const counts={returns:0,raw32:0,checked32:0,checked64:0,valid_checked32:0,invalid_checked32:0,valid_checked64:0,invalid_checked64:0,defined_Linux_comparisons:0,adapter_status_comparisons:0},groups=[];
function call(kind,value,bits=0){let answer;const input=BigInt(value),k=BigInt(kind),b=BigInt(bits);
if(kind===1){answer=(input*0x61c88647n)&M32;counts.raw32++;counts.defined_Linux_comparisons++}
else{const width=kind===2?32:64,name=kind===2?"checked32":"checked64";counts[name]++;if(bits===0||bits>width){answer=ERROR;counts["invalid_"+name]++;counts.adapter_status_comparisons++}else{const mask=kind===2?M32:M64,c=kind===2?0x61c88647n:0x61c8864680b583ebn;answer=(((input*c)&mask)>>BigInt(width-bits))&M32;counts["valid_"+name]++;counts.defined_Linux_comparisons++}}
counts.returns++;for(const word of[k,input,b,answer])fingerprint=((fingerprint^word)*1099511628211n)&M64;
}
function group(i,fn){const before=counts.returns;fn();const calls=counts.returns-before;if(calls!==corpus.groups[i].planned_calls)throw Error("Group count "+i);groups.push({id:i,calls,cumulative_calls:counts.returns,fingerprint:fingerprint.toString(16).padStart(16,"0")});}
group(0,()=>{for(const s of corpus.edge32){const x=BigInt(s);call(1,x);for(let b=1;b<=32;b++)call(2,x,b);for(const b of corpus.invalid32)call(2,x,b)}for(const s of corpus.edge64){const x=BigInt(s);for(let b=1;b<=64;b++)call(3,x,b);for(const b of corpus.invalid64)call(3,x,b)}});
group(1,()=>{for(let i=0;i<65536;i++){const v=BigInt(i);call(1,v);call(1,M32^v);call(2,(v<<16n)|v,1+i%32);call(3,(v<<48n)|(v<<32n)|(v<<16n)|v,1+i%64)}});
group(2,()=>{for(let bit=0;bit<32;bit++){const p=1n<<BigInt(bit);for(const x of[(p-1n)&M32,p,(p+1n)&M32]){call(1,x);for(let b=1;b<=32;b++)call(2,x,b);call(2,x,bit%2?0:33)}}for(let bit=0;bit<64;bit++){const p=1n<<BigInt(bit);for(const x of[(p-1n)&M64,p,(p+1n)&M64]){for(let b=1;b<=64;b++)call(3,x,b);call(3,x,bit%2?0:65)}}});
group(3,()=>{for(let i=0;i<65536;i++){lcg=(lcg*6364136223846793005n+1442695040888963407n)&M64;const low=lcg&M32;call(1,low);call(2,low,1+Number((lcg>>32n)&31n));call(3,lcg,1+Number((lcg>>40n)&63n));if(i%64===0){const bad=Number((lcg>>32n)|0x80000000n);call(2,low,bad);call(3,lcg,bad)}}});
for(const key of Object.keys(corpus.planned_counts))if(counts[key]!==corpus.planned_counts[key])throw Error("Final planned count "+key);
return{schema:"heptakernel.linux-hash-integer-root-bigint-corpus.v1",status:"INDEPENDENT_MATHEMATICAL_EXPECTATION_PASS",corpus_git_blob:"871bcddfb48a4541ef6830dd7961f30bc676c10b",counts,groups,fingerprint:fingerprint.toString(16).padStart(16,"0"),final_rng_state:"0x"+lcg.toString(16).padStart(16,"0"),approach:"Exact unbounded BigInt multiplication, modulo-2^W, right shift and final u32 reduction. This is independent from the author's planned 16-bit-limb convolution oracle.",HIA_compiler_calls:0,GCC_calls:0,native_calls:0,guest_calls:0};
}
