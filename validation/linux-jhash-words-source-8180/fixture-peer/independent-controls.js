function fixedWordNegativeControls(fixedWordHashMath) {
  const B=4294967296n,a=0x01234567n,b=0x89abcdefn,c=0xfedcba98n,seed=0x13579bdfn;
  const initial=(0xdeadbeefn+12n+seed)%B,mod=x=>((x%B)+B)%B;
  function final(lanes,firstRotation=14) {
    const steps=[[2,1,firstRotation],[0,2,11],[1,0,25],[2,1,16],[0,2,4],[1,0,14],[2,1,24]];
    for(const [target,source,k] of steps){
      const x=lanes[source],rotation=(x*(2n**BigInt(k)))%B+x/(2n**BigInt(32-k));
      lanes[target]=mod((lanes[target]^x)-rotation);
    }
    return lanes[2];
  }
  const good3=fixedWordHashMath(3,a,b,c,seed),good1=fixedWordHashMath(1,a,b,c,seed);
  const rows=[
    ["wrong-length-plus-four",fixedWordHashMath(3,a,b,c,mod(seed+4n)),good3,892790810n],
    ["ignored-seed",fixedWordHashMath(3,a,b,c,0n),good3,875734988n],
    ["reversed-outer-lanes",fixedWordHashMath(3,c,b,a,seed),good3,298467615n],
    ["one-word-via-three-word-length",fixedWordHashMath(3,a,0n,0n,seed),good1,2116569952n],
    ["omitted-final",mod(c+initial),good3,4041348466n],
    ["wrong-high-return-carrier",good3+B,good3,4600228896n],
    ["missing-second-third-initial-adds",final([mod(a+initial),b,c]),good3,3413258879n],
    ["first-rotation-thirteen",final([mod(a+initial),mod(b+initial),mod(c+initial)],13),good3,889384276n]
  ];
  if(good3!==305261600n||good1!==2421638720n)throw Error("good baseline");
  for(const [name,actual,good,expected] of rows)if(actual!==expected||actual===good)throw Error("control "+name);
  return {schema:"linux-jhash-fixed-words-independent-controls-v1",status:"PASS_EIGHT_WRONG_VALUES_DISTINCT_FROM_GOOD",
    inputs:{a:Number(a),b:Number(b),c:Number(c),seed:Number(seed)},initial3:Number(initial),good3:Number(good3),good1:Number(good1),
    controls:rows.map(([name,value,good])=>({name,value:Number(value),expected_good:Number(good),rejected_by_full_u64_equality:true})),
    high_carrier_requires_full_u64_observation:true,candidate_calls:0,C_reference_calls:0,compiler_calls:0,native_calls:0};
}
