/* SPDX-License-Identifier: GPL-2.0-only */
/* Pure fixture arithmetic; no HIA parsing, compiler or native invocation. */
function reviewGCDFixtureArithmetic(edgeDeclaration) {
  const U64=(1n<<64n)-1n,edges=[...edgeDeclaration.matchAll(/0x([0-9a-f]{16})UL/g)].map(m=>BigInt("0x"+m[1]));
  const need=(ok,m)=>{if(!ok)throw Error(m);};need(edges.length===190,"edge array");
  const c={pairs:0,attempts:0,returns:0,linux_checks:0,oracle_checks:0,small_checks:0,
    small_candidates:0,zero_pairs:0,both_zero_pairs:0,coprime_pairs:0,max_euclid_steps:0,
    groups:[0,0,0,0,0,0]};
  let fingerprint=0x6a09e667f3bcc909n,random=0x9e3779b97f4a7c15n;
  const mix=x=>{fingerprint=((fingerprint^x)*0x100000001b3n)&U64;};
  function check(a,b,group) {
    let x=a,y=b,steps=0;
    while(y){const r=x%y;x=y;y=r;++steps;need(steps<=128,"Euclidean bound");}
    const g=x;c.max_euclid_steps=Math.max(c.max_euclid_steps,steps);
    if(!a||!b){++c.zero_pairs;if(!a&&!b)++c.both_zero_pairs;}
    if(g===1n)++c.coprime_pairs;
    if(group===0) {
      const aa=Number(a),bb=Number(b),bound=Math.max(aa,bb);let brute=0;
      for(let d=1;d<=bound;++d){++c.small_candidates;if(aa%d===0&&bb%d===0)brute=d;}
      need(BigInt(brute)===g,"complete small common-divisor enumeration");++c.small_checks;
    }
    if(g)need(a%g===0n&&b%g===0n,"divisor");
    else need(!a&&!b,"only double zero");
    mix(BigInt(group));mix(a);mix(b);mix(g);mix(g);
    ++c.pairs;c.attempts+=2;c.returns+=2;c.linux_checks+=2;c.oracle_checks+=2;++c.groups[group];
  }
  for(let a=0n;a<256n;++a)for(let b=0n;b<256n;++b)check(a,b,0);
  for(const a of edges)for(const b of edges)check(a,b,1);
  for(let shift=0n;shift<64n;++shift) {
    const bound=U64>>shift;
    for(let a=1n;a<=31n&&a<=bound;a+=2n)for(let b=1n;b<=31n&&b<=bound;b+=2n)
      check(a<<shift,b<<shift,2);
  }
  for(let delta=0n;delta<1024n;++delta)check(U64-delta,U64-delta-1n,3);
  function next(){random^=(random<<13n)&U64;random^=random>>7n;random^=(random<<17n)&U64;return random;}
  for(let i=0;i<4096;++i)check(next(),next(),4);
  let a=0n,b=1n;
  for(;;){check(a,b,5);if(a>U64-b)break;const next=a+b;a=b;b=next;}
  return {schema:"heptakernel.gcd-native-fixture-source-arithmetic.v1",status:"PASS_SOURCE_ARITHMETIC_ONLY",
    planned_counters:c,fingerprint:fingerprint.toString(16).padStart(16,"0"),
    random_endpoint:random.toString(16).padStart(16,"0"),last_fibonacci_pair:[a.toString(),b.toString()],
    HIA_compiler_calls:0,GCC_builds:0,native_calls:0,guest_calls:0,
    scope:"Independent Euclidean arithmetic and complete small divisor enumeration over the future C cohorts. Predicted native counters are not execution results."};
}
