function fixedWordHashMath(n, a, b, c, seed) {
  const B = 4294967296n;
  if (![1,2,3].includes(n)) throw Error("exact positive word count");
  for (const x of [a,b,c,seed]) if (typeof x !== "bigint" || x < 0n || x >= B) throw Error("u32 mathematical input");
  const initial = (3735928559n + BigInt(4*n) + seed) % B;
  const lanes = [a,n>=2?b:0n,n===3?c:0n].map(x=>(x+initial)%B);
  const steps = [[2,1,14],[0,2,11],[1,0,25],[2,1,16],[0,2,4],[1,0,14],[2,1,24]];
  for (const [target,source,k] of steps) {
    const x=lanes[source], left=(x*(2n**BigInt(k)))%B, right=x/(2n**BigInt(32-k));
    const rotated=left+right;
    if(rotated<0n||rotated>=B)throw Error("rotation interval");
    lanes[target]=((lanes[target]^x)-rotated+B)%B;
  }
  return lanes[2];
}

function fixedWordFixtureMath() {
  const B=4294967296n,U64=18446744073709551616n,PRIME=1099511628211n;
  const words=[0n,1n,2n,3n,2147483647n,2147483648n,4294967294n,4294967295n,1431655765n,2863311530n,3735928559n,559038737n];
  const seeds=[0n,1n,4294967295n,3735928559n,559038737n,559038733n,559038729n,559038725n];
  let fp=14695981039346656037n,vectorCount=0,returns=0,folds=0,state=1831565813n;
  const groups=[],counts={"1":0,"2":0,"3":0},zeroInitial={"1":0,"2":0,"3":0},zeroHash={"1":0,"2":0,"3":0};
  const hex=x=>x.toString(16).padStart(16,"0");
  function fold(x){fp=((fp^x)*PRIME)%U64;folds++;}
  function group(name,generator,expected){
    const before=fp,start=vectorCount,samples=[];
    function vector(a,b,c,seed){
      const results=[];
      for(const n of [3,2,1]){
        const result=fixedWordHashMath(n,a,b,c,seed);
        for(const x of [BigInt(n),a,n>=2?b:0n,n===3?c:0n,seed,result])fold(x);
        counts[n]++;returns++;
        if((3735928559n+BigInt(4*n)+seed)%B===0n)zeroInitial[n]++;
        if(result===0n)zeroHash[n]++;
        results.push({N:n,result:Number(result)});
      }
      const row={vector_index:vectorCount,a:Number(a),b:Number(b),c:Number(c),seed:Number(seed),results};
      if(vectorCount-start<2)samples.push(row);
      group.last=row;
      vectorCount++;
    }
    generator(vector);
    if(vectorCount-start!==expected)throw Error("group vector count "+name);
    samples.push(group.last);
    groups.push({name,vectors:expected,returns:3*expected,folded_values:18*expected,fingerprint_before:hex(before),fingerprint_after:hex(fp),samples});
  }
  group("boundary-cartesian",visit=>{
    for(const a of words)for(const b of words)for(const c of words)for(const seed of seeds)visit(a,b,c,seed);
  },13824);
  group("single-bit-four-patterns",visit=>{
    for(let bit=0;bit<32;bit++){
      const x=2n**BigInt(bit);
      for(const seed of seeds)for(const [a,b,c] of [[x,0n,0n],[0n,x,0n],[0n,0n,x],[x,B-1n-x,x^1431655765n]])visit(a,b,c,seed);
    }
  },1024);
  group("LCG4096",visit=>{
    const draw=()=>{state=(state*1664525n+1013904223n)%B;return state;};
    for(let k=0;k<4096;k++){const a=draw(),b=draw(),c=draw(),seed=draw();visit(a,b,c,seed);}
  },4096);
  if(vectorCount!==18944||returns!==56832||folds!==340992||Object.values(counts).some(x=>x!==18944))throw Error("complete fixture counts");
  return {schema:"linux-jhash-fixed-words-independent-math-v1",status:"PASS_MATHEMATICAL_EXPECTATION",
    vectors:vectorCount,returns,per_N_returns:counts,folded_values:folds,fingerprint:hex(fp),
    vector_N_order:[3,2,1],boundary_words:words.map(Number),seeds:seeds.map(Number),
    initial_LCG_state:1831565813,last_LCG_state:Number(state),LCG_draws:16384,
    zero_initial_states_by_N:zeroInitial,zero_hash_results_by_N:zeroHash,groups,
    model:"Exact BigInt integers; circular rotation implemented by multiplication/modulo and quotient, lane updates represented as a seven-row transition table. Fingerprint folds complete scalar values, not bytes.",
    candidate_source_calls:0,C_reference_calls:0,compiler_calls:0,native_calls:0,guest_calls:0};
}
