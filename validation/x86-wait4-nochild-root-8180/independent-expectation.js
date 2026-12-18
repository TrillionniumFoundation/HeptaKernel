function deriveNochildWaitFixtureExpectation() {
  const mask64=(1n<<64n)-1n, mask32=(1n<<32n)-1n;
  const legal=0xe000000bn, carriers=[0n,0x100000000n,0x89abcdef00000000n,0xffffffff00000000n];
  const pids=[0n,1n,2n,17n,1024n,0x7fffffffn,0x80000000n,0x80000001n,0xfffffffen,0xffffffffn];
  const bits=[1n,2n,8n,0x20000000n,0x40000000n,0x80000000n], options=[];
  for(let i=0;i<64;i++){let value=0n;for(let bit=0;bit<6;bit++)if(i&(1<<bit))value|=bits[bit];options.push(value);}
  for(let bit=0n;bit<32n;bit++){const one=1n<<bit;if((one&legal)!==0n)continue;for(const base of[0n,1n,legal])options.push(one|base);}
  if(options.length!==142)throw Error("option count");
  let state=0xa0761d6478bd642fn, fingerprint=0xcbf29ce484222325n;
  const counts={wait:0,echild:0,einval:0,esrch:0,scope_enosys:0,empty_wait_model:0};
  const groups=[];
  function append(number,pid,option){
    const lowPid=pid&mask32, lowOptions=option&mask32;
    let result;
    if((lowOptions&(mask32^legal))!==0n){result=-22n;counts.einval++;}
    else if(lowPid===0x80000000n){result=-3n;counts.esrch++;}
    else{
      counts.empty_wait_model++;
      if(lowOptions<=1n&&(lowPid===mask32||(lowPid>0n&&lowPid<0x80000000n))){result=-10n;counts.echild++;}
      else{result=-38n;counts.scope_enosys++;}
    }
    counts.wait++;
    for(const raw of[number,pid,option,result&mask64])for(let byte=0n;byte<8n;byte++){
      fingerprint^=(raw>>(byte*8n))&255n;
      fingerprint=(fingerprint*1099511628211n)&mask64;
    }
  }
  for(const pid of pids)for(const option of options)for(let h=0;h<4;h++)
    append(carriers[h]|61n,carriers[h]|pid,carriers[(h+1)&3]|option);
  groups.push({name:"pid-option-carriers",cases:counts.wait,fingerprint:fingerprint.toString(16).padStart(16,"0")});
  function next(){state=(state*6364136223846793005n+1442695040888963407n)&mask64;return state;}
  for(let i=0;i<256;i++){
    const pid=next();let option=next();
    if((i&3)===0)option=(option&(mask64^mask32))|(option&1n);
    if((i&3)===1)option=(option&(mask64^mask32))|(option&legal);
    if((i&3)===3)option|=4n;
    append(carriers[i&3]|61n,pid,option);
  }
  groups.push({name:"sequenced-rng",cases:256,fingerprint:fingerprint.toString(16).padStart(16,"0")});
  const reusePids=[mask32,1n,0x80000000n,0n,2n,0xfffffffen,0x7fffffffn,mask32],reuseOptions=[0n,1n,0n,1n,4n,2n,legal,0n];
  for(let i=0;i<64;i++)append(carriers[i&3]|61n,carriers[(i+2)&3]|reusePids[i&7],carriers[(i+3)&3]|reuseOptions[i&7]);
  groups.push({name:"same-context-reuse",cases:64,fingerprint:fingerprint.toString(16).padStart(16,"0")});
  if(counts.wait!==6000||counts.echild+counts.einval+counts.esrch+counts.scope_enosys!==6000)throw Error("partition");
  const entries=6000+28+6+12+10,rootChecks=entries*3,rootBytes=entries*((16+160+1+16)+(16+4096+1+16)+(16+13712+1+16));
  const rng=state.toString(16).padStart(16,"0"),fp=fingerprint.toString(16).padStart(16,"0");
  const stdout="PASS wait4 nochild bridge candidate\n"+
    "entries="+entries+" wait=6000 identity=28 shape=6 stopped=12 frame=10\n"+
    "reference=6000 full_rax="+entries+" root_checks="+rootChecks+" root_bytes="+rootBytes+" external_calls=0\n"+
    "echild="+counts.echild+" einval="+counts.einval+" esrch="+counts.esrch+" scope_enosys="+counts.scope_enosys+" empty_wait_model="+counts.empty_wait_model+" copyouts=0\n"+
    "rng="+rng+" fingerprint="+fp+"\n";
  return{schema:"heptakernel.wait4-nochild-independent-expectation.v1",status:"MATHEMATICAL_EXPECTATION_ONLY",counts,entries,rootChecks,rootBytes,groups,rng,fingerprint:fp,stdout,compiler_calls:0,C_reference_executions:0,native_calls:0,guest_calls:0};
}
