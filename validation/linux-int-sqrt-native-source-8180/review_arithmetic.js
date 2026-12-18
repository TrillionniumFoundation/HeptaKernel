function reviewIntSqrtFixtureArithmetic(edgeDeclaration) {
  const MAX=(1n<<64n)-1n, ROOT_MAX=(1n<<32n)-1n;
  const edges=[...edgeDeclaration.matchAll(/0x([0-9a-f]+)UL/g)].map(m=>BigInt("0x"+m[1]));
  const need=(v,m)=>{if(!v)throw Error(m);};
  need(edges.length===190,"Complete retained edge vector");
  function root(n) {
    if(n<2n)return n;
    let x=1n<<BigInt(Math.ceil(n.toString(2).length/2));
    for(;;){const y=(x+n/x)>>1n;if(y>=x)break;x=y;}
    need(x*x<=n&&(x+1n)*(x+1n)>n,"Unbounded square interval");
    return x;
  }
  function binary(n) {
    let lo=0n,hi=ROOT_MAX,steps=0;
    while(lo<hi){const mid=lo+(hi-lo+1n)/2n;need(mid>0n,"Nonzero divisor");if(mid<=n/mid)lo=mid;else hi=mid-1n;++steps;}
    need(steps===32,"Exact finite binary-search depth");
    return lo;
  }
  const count={cases:0,attempts:0,returns:0,linux_checks:0,oracle_checks:0,interval_checks:0,small_checks:0,small_candidates:0,square_checks:0,max_binary_steps:32,groups:[0,0,0,0,0]};
  let fingerprint=0xcbf29ce484222325n, random=0x9e3779b97f4a7c15n;
  const mix=x=>{fingerprint=((fingerprint^x)*0x100000001b3n)&MAX;};
  function check(n,group,squareExpected=null) {
    need(n>=0n&&n<=MAX,"u64 input");
    const r=root(n);
    if(group===0){let brute=0n;for(let candidate=1n;;++candidate){++count.small_candidates;if(candidate*candidate>n)break;brute=candidate;}need(brute===r,"Independent small square enumeration");++count.small_checks;}
    if(squareExpected!==null){need(r===squareExpected,"Constructed square boundary");++count.square_checks;}
    if(group>=3)need(binary(n)===r,"Independent division-search result");
    ++count.cases;++count.attempts;++count.returns;++count.linux_checks;++count.oracle_checks;count.interval_checks+=2;++count.groups[group];
    mix(n);mix(r);mix(BigInt(group));
  }
  for(let n=0n;n<65536n;++n)check(n,0);
  for(let r=0n;r<65536n;++r){const q=r*r;check(q,1,r);if(r>0n)check(q-1n,1,r-1n);check(q+1n,1,r===0n?1n:r);}
  for(let r=0xffff0000n;r<=ROOT_MAX;++r){const q=r*r;check(q,2,r);check(q-1n,2,r-1n);check(q+1n,2,r);}
  for(const n of edges)check(n,3);
  for(let i=0;i<65536;++i){random^=(random<<13n)&MAX;random^=random>>7n;random^=(random<<17n)&MAX;random&=MAX;check(random,4);}
  need(JSON.stringify(count.groups)==="[65536,196607,196608,190,65536]","All cohort counts");
  need(count.cases===524477&&count.attempts===524477&&count.returns===524477&&count.small_candidates===11217536&&count.square_checks===393215,"Full finite counts");
  return {schema:"heptakernel.int-sqrt-native-fixture-source-arithmetic.v1",status:"PASS_SOURCE_ARITHMETIC_ONLY",planned_counters:count,fingerprint:fingerprint.toString(16).padStart(16,"0"),random_endpoint:random.toString(16).padStart(16,"0"),independent_Newton_and_square_interval_cases:count.cases,independent_division_search_cases:65726,HIA_compiler_calls:0,GCC_builds:0,native_calls:0,guest_calls:0,scope:"Unbounded Newton/square arithmetic, small square enumeration and independent division search over declared future inputs. This does not execute or interpret HIA, compile C or claim native results."};
}
