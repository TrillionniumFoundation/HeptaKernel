function deriveWait4FinitePlan(input, identityData, utf8Data) {
  function need(c,m){if(!c)throw Error(m);}
  need(input.c.includes("need(entries == 6056 && wait_entries == 6000 && identity_entries == 28"),"C final count anchor");
  need(input.c.includes("options[142]")&&input.c.includes("i != 256")&&input.c.includes("i != 64"),"C corpus bounds");
  need(input.reference===input.reference_parts.prefix+input.reference_parts.body+input.reference_parts.suffix,"complete reference relation");
  need(input.linux.includes(input.reference_parts.body),"whole original kernel_wait4 body");
  need(input.reference_parts.body.indexOf("options & ~")<input.reference_parts.body.indexOf("upid == INT_MIN"),"Linux errno precedence");
  const MASK=(1n<<64n)-1n, LOW=(1n<<32n)-1n;
  const legal=0xe000000bn, pids=[0n,1n,2n,17n,1024n,0x7fffffffn,0x80000000n,0x80000001n,0xfffffffen,0xffffffffn];
  const bits=[1n,2n,8n,1n<<29n,1n<<30n,1n<<31n];
  const carriers=[0n,0x0000000100000000n,0x89abcdef00000000n,0xffffffff00000000n];
  const options=[];
  for(let n=0;n<64;n++){let o=0n;for(let b=0;b<6;b++)if(n&(1<<b))o|=bits[b];options.push(o);}
  let illegal_single_bits=0;
  for(let bit=0n;bit<32n;bit++){const m=1n<<bit;if(m&legal)continue;illegal_single_bits++;for(const base of [0n,1n,legal])options.push(m|base);}
  need(options.length===142&&new Set(options.map(String)).size===142,"option variants");
  let fp=14695981039346656037n,rng=0xa0761d6478bd642fn;
  const counts={echild:0,einval:0,esrch:0,scope_enosys:0,empty_wait_model:0,total_wait:0};
  const groups=[];
  function word(v){for(let i=0n;i<8n;i++){fp^=(v>>(8n*i))&255n;fp=(fp*1099511628211n)&MASK;}}
  function add(nr,pid,option){
    const p=pid&LOW,o=option&LOW;
    let result;
    if(o&(LOW^legal)){counts.einval++;result=-22n;}
    else if(p===0x80000000n){counts.esrch++;result=-3n;}
    else {
      counts.empty_wait_model++;
      if(o<=1n&&(p===LOW||(p>0n&&p<0x80000000n))){counts.echild++;result=-10n;}
      else {counts.scope_enosys++;result=-38n;}
    }
    counts.total_wait++;word(nr);word(pid);word(option);word(result&MASK);
  }
  function save(group,before){groups.push({group,calls:counts.total_wait-before,counts_after:{...counts},fingerprint_after:fp.toString(16).padStart(16,"0")});}
  let before=0;
  for(const p of pids)for(const o of options)for(let h=0;h<4;h++)add(carriers[h]|61n,carriers[h]|p,carriers[(h+1)&3]|o);
  save("pid-option-carriers",before);before=counts.total_wait;
  function next(){rng=(rng*6364136223846793005n+1442695040888963407n)&MASK;return rng;}
  for(let i=0;i<256;i++){
    const p=next();let o=next();
    if((i&3)===0)o=(o&(MASK^LOW))|(o&1n);
    if((i&3)===1)o=(o&(MASK^LOW))|(o&legal);
    if((i&3)===3)o|=4n;
    add(carriers[i&3]|61n,p,o);
  }
  save("sequenced-rng",before);before=counts.total_wait;
  const reusePids=[LOW,1n,0x80000000n,0n,2n,0xfffffffen,0x7fffffffn,LOW];
  const reuseOptions=[0n,1n,0n,1n,4n,2n,legal,0n];
  for(let i=0;i<64;i++)add(carriers[i&3]|61n,carriers[(i+2)&3]|reusePids[i&7],carriers[(i+3)&3]|reuseOptions[i&7]);
  save("same-context-reuse",before);
  const additional={identity:7*4,shape:3*2,stopped:4*3,frame:10};
  const entries=counts.total_wait+Object.values(additional).reduce((a,b)=>a+b,0);
  const allocatedRootBytes=(16+160+1+16)+(16+4096+1+16)+(16+13712+1+16);
  const stdout="PASS wait4 nochild bridge candidate\n"+
    "entries="+entries+" wait="+counts.total_wait+" identity="+additional.identity+" shape="+additional.shape+" stopped="+additional.stopped+" frame="+additional.frame+"\n"+
    "reference="+counts.total_wait+" full_rax="+entries+" root_checks="+entries*3+" root_bytes="+entries*allocatedRootBytes+" external_calls=0\n"+
    "echild="+counts.echild+" einval="+counts.einval+" esrch="+counts.esrch+" scope_enosys="+counts.scope_enosys+" empty_wait_model="+counts.empty_wait_model+" copyouts=0\n"+
    "rng="+rng.toString(16).padStart(16,"0")+" fingerprint="+fp.toString(16).padStart(16,"0")+"\n";
  need(entries===6056&&counts.total_wait===6000,"derived entries");
  return {schema:"hia.wait4-nochild.finite-corpus-source-arithmetic.v1",status:"SOURCE_ARITHMETIC_PASS_ONLY",
    c:identityData(utf8Data(input.c)),reference:identityData(utf8Data(input.reference)),
    linux_original_body:identityData(utf8Data(input.reference_parts.body)),
    linux_whole_file:identityData(utf8Data(input.linux)),
    planned_entries:entries,planned_wait_entries:counts.total_wait,additional,
    option_variants:options.length,all_legal_combinations:64,illegal_single_bits,
    illegal_with_three_legal_bases:illegal_single_bits*3,
    pids:pids.map(x=>x.toString(16).padStart(8,"0")),carriers:carriers.map(x=>x.toString(16).padStart(16,"0")),
    counts,groups,root_comparisons:entries*3,compared_bytes_per_call:allocatedRootBytes,
    planned_complete_compared_bytes:entries*allocatedRootBytes,
    expected_stdout:stdout,expected_stdout_identity:identityData(utf8Data(stdout)),
    reference_model:"exact pinned kernel_wait4 C front-end body with explicitly empty-child do_wait stub; not Linux scheduler execution",
    C_HIA_native_or_guest_invocations:0};
}
