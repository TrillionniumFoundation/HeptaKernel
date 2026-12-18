/* Author-written, bounded ordinary-data checks for the owner-RWF source rewrite.
 * This is not an HIA interpreter and does not execute the candidate, compiler,
 * linked object, native syscall path, guest, or stack Analyzer.
 * It tests the exact admission predicate, eight-byte access algebra, and the
 * one reordered preparation boundary using independent byte arrays and ledgers.
 */
function runOwnerLoweringDataChecks() {
  const U = (1n << 64n) - 1n, S = (1n << 63n) - 1n;
  const wrap = x => x & U;
  const need = (v, m) => { if (!v) throw new Error(m); };
  const same = (a,b) => JSON.stringify(a) === JSON.stringify(b);
  const words = [0n,1n,2n,3n,4n,5n,6n,7n,8n,0xffffffffn,0x100000005n,S,U];
  const lengths = [0n,7n,8n,47n,48n,49n,8407n,8408n,8409n,U];
  const states = [0n,8991n,8992n,8993n,U];
  const replies = [0n,95n,96n,4215n,4216n,4231n,4232n,4233n,U];
  function originalAdmission(qn,sn,rn,phase,op) {
    const trace=["len:q","len:s"];
    if (!((qn===48n||qn===8408n)&&sn===8992n)) return {route:2,trace};
    trace.push("read:q:0:8","read:q:8:8");
    if (phase!==(qn===48n?0n:2n)||op<5n||op>6n) return {route:2,trace};
    if(qn===48n) {
      trace.push("len:r");
      if(rn!==4232n) return {route:2,trace};
      return {route:0,trace};
    }
    return {route:1,trace};
  }
  function movedAdmission(qn,sn,rn,phase,op) {
    const trace=["len:q","len:s"];
    const isPrep=qn===48n,isCommit=qn===8408n;
    const qShape=isPrep||isCommit,sShape=sn===8992n;
    if(!(qShape&&sShape))return {route:2,trace};
    trace.push("read:q:0:8","read:q:8:8");
    const expected=isPrep?0n:2n;
    if(!(phase===expected&&op>=5n&&op<=6n))return {route:2,trace};
    if(!isPrep)return {route:1,trace};
    trace.push("len:r");
    return {route:rn===4232n?0:2,trace};
  }
  let admission=0;
  for(const q of lengths)for(const s of states)for(const r of replies)
    for(const p of words)for(const o of words) {
      need(same(originalAdmission(q,s,r,p,o),movedAdmission(q,s,r,p,o)),"admission route/read-order mismatch");
      admission++;
    }
  function byteAt(a){ return Number((a ^ (a >> 7n) ^ 0x5an) & 255n); }
  function readLoop(at) {
    const trace=[]; let value=0n;
    for(let i=0n;i<8n;i++){const a=wrap(at+i),b=byteAt(a);trace.push([a.toString(),b]);value|=BigInt(b)<<(8n*i);}
    return {value:value.toString(),trace};
  }
  function oldField(base,field){const at=wrap(base+field);const offset=wrap(at);return readLoop(offset);}
  function newField(base,field){return readLoop(wrap(base+field));}
  function writes(at,value){const result=[];for(let i=0n;i<8n;i++)result.push([wrap(at+i).toString(),Number((value>>(8n*i))&255n)]);return result;}
  let reads=0,stores=0;
  const addresses=[0n,1n,7n,8n,31n,384n,768n,4880n,8984n,S,U-7n,U-1n,U];
  for(const b of addresses)for(const f of addresses){need(same(oldField(b,f),newField(b,f)),"field wrap/access algebra");reads++;}
  for(const a of addresses)for(const v of words){need(same(writes(wrap(a),v),writes(a,v)),"put cast/write algebra");stores++;}
  function get(b,at) {let x=0n;for(let i=0;i<8;i++)x|=BigInt(b[at+i])<<BigInt(8*i);return x;}
  function put(b,at,x,ledger) {for(let i=0;i<8;i++){const v=Number((wrap(x)>>BigInt(8*i))&255n);b[at+i]=v;if(ledger)ledger.push([at+i,v]);}}
  function clear(r,l){for(let i=0;i<96;i++){r[i]=0;l.push([i,0]);}}
  function fail(r,l,error,status){clear(r,l);put(r,0,BigInt(status),l);put(r,8,wrap(error),l);return status;}
  function ob(obj){return 384+48*(Number(obj)-1);}
  function ib(ino){return 768+4112*(Number(ino)-1);}
  function header(r,l,c) {
    const values=[0n,c.fd,c.fg,c.obj,c.og,c.ino,c.mode,c.flags,c.cursor,c.ig];
    for(let i=0;i<10;i++)put(r,16+8*i,values[i],l);
  }
  function work(r,l,s,op,obj,ino) {
    const o=ob(obj),i=ib(ino);
    const gen=get(s,o),igen=get(s,i),size=get(s,i+8),cursor=get(s,o+16),flags=get(s,o+32);
    const appending=op===4n&&flags!==0n,position=appending?size:cursor;
    put(r,96,op>4n?igen:gen,l);put(r,104,size,l);put(r,112,position<4096n?position:4096n,l);
    for(let n=0;n<4096;n++){r[120+n]=s[i+16+n];l.push([120+n,r[120+n]]);}
    return 0;
  }
  function position(r,l,s,op,offset,rwf,count) {
    if(get(r,8)!==0n||op<=4n)return 0;
    const ino=get(r,56),flags=get(r,72),cursor=get(r,80),og=get(r,48),size=get(s,ib(ino)+8);
    const current=offset===U,pos=current?cursor:offset;
    if(count>wrap(S-pos))return fail(r,l,-22n,0);
    if(!(og<U||count===0n||!current))return fail(r,l,-75n,0);
    const append=((rwf&16n)!==0n)||(((rwf&32n)===0n)&&flags!==0n);
    const effective=op===6n&&append?size:pos;
    put(r,16,effective,l);return 0;
  }
  function bind(r,l,q,mutant) {
    const flags=get(q,40),offset=get(q,32);
    if(mutant==="reverse_tail"){put(r,4224,offset,l);put(r,4216,flags,l);}
    else if(mutant==="swap_tail"){put(r,4216,offset,l);put(r,4224,flags,l);}
    else {put(r,4216,flags,l);put(r,4224,offset,l);}
  }
  function executeData(c,lifted,mutant) {
    const q=new Uint8Array(48),s=new Uint8Array(8992),r=new Uint8Array(4232),ledger=[];
    for(let i=0;i<s.length;i++)s[i]=(i*37+c.serial*19+11)&255;
    for(let i=0;i<r.length;i++)r[i]=(i*13+c.serial*7+151)&255;
    put(q,0,0n);put(q,8,c.op);put(q,16,c.fd);put(q,24,c.count);put(q,32,c.offset);put(q,40,c.rwf);
    const o=ob(c.obj),i=ib(c.ino);
    put(s,o,c.og);put(s,o+8,c.ino);put(s,o+16,c.cursor);put(s,o+24,c.mode);put(s,o+32,c.flags);
    put(s,i,c.ig);put(s,i+8,c.size);
    const qBefore=Array.from(q),sBefore=Array.from(s);
    clear(r,ledger);
    if(c.headerError!==0n) {
      fail(r,ledger,c.headerError,c.headerStatus);
      if(mutant==="fill_on_error")work(r,ledger,s,c.op,c.obj,c.ino);
      if(mutant==="bind_on_error")bind(r,ledger,q);
      return {r:Array.from(r),ledger,code:c.headerStatus,q_unchanged:same(Array.from(q),qBefore),s_unchanged:same(Array.from(s),sBefore)};
    }
    header(r,ledger,c);
    if(!lifted) {
      work(r,ledger,s,c.op,c.obj,c.ino);
      position(r,ledger,s,c.op,c.offset,c.rwf,c.count);
      if(get(r,8)===0n)bind(r,ledger,q);
    } else {
      const op=get(q,8),object=get(r,mutant==="object_32"?32:40),inode=get(r,mutant==="inode_48"?48:56);
      const willFail=(c.offset===U&&c.count>wrap(S-c.cursor))||
        (c.offset===U&&c.count!==0n&&c.og===U);
      if(!(mutant==="skip_work_on_position_error"&&willFail))work(r,ledger,s,op,object,inode);
      position(r,ledger,s,op,get(q,32),get(q,40),get(q,24));
      if(get(r,8)===0n)bind(r,ledger,q,mutant);
    }
    return {r:Array.from(r),ledger,code:0,q_unchanged:same(Array.from(q),qBefore),s_unchanged:same(Array.from(s),sBefore)};
  }
  const scenarios=[
    {offset:0n,cursor:0n,count:0n,og:1n,rwf:0n},
    {offset:1n,cursor:9n,count:1n,og:U,rwf:1n},
    {offset:4095n,cursor:4096n,count:4096n,og:1n,rwf:16n},
    {offset:4096n,cursor:99n,count:4096n,og:7n,rwf:32n},
    {offset:S,cursor:0n,count:0n,og:U,rwf:256n},
    {offset:U,cursor:5n,count:1n,og:1n,rwf:0n},
    {offset:U,cursor:S,count:1n,og:1n,rwf:16n},
    {offset:U,cursor:S-1n,count:1n,og:U,rwf:32n},
    {offset:U,cursor:S,count:0n,og:U,rwf:263n},
    {offset:U,cursor:4096n,count:4096n,og:123n,rwf:279n},
    {offset:U,cursor:17n,count:9n,og:U,rwf:295n},
    {offset:31n,cursor:42n,count:8n,og:3n,rwf:7n}
  ];
  let schedules=0,errors=0;const cases=[];
  for(const op of [5n,6n])for(let obj=1;obj<=8;obj++)for(let ino=1;ino<=2;ino++)for(const z of scenarios){
    const c={serial:cases.length,op,obj:BigInt(obj),ino:BigInt(ino),fd:BigInt(obj-1),fg:11n,ig:19n,mode:3n,
      flags:obj%2?0n:1024n,size:BigInt((obj*503+ino*37)%4097),headerError:0n,headerStatus:0,...z};
    const a=executeData(c,false),b=executeData(c,true);
    need(same(a,b),"lifted preparation full bytes/write-order mismatch");
    need(a.q_unchanged&&a.s_unchanged,"prepare input/state mutation");cases.push(c);schedules++;
  }
  const failed=[];
  for(const error of [-5n,-9n,-22n,-75n])for(const status of [0,2]){
    const c={...cases[17],serial:cases.length+failed.length,headerError:error,headerStatus:status};
    need(same(executeData(c,false),executeData(c,true)),"failed header schedule");failed.push(c);errors++;
  }
  const mutants=["object_32","inode_48","skip_work_on_position_error","bind_on_error","fill_on_error","reverse_tail","swap_tail"];
  const detected=[];
  for(const m of mutants){
    let witness=null;
    for(const c of [...cases,...failed]) {
      let different=false;
      try {different=!same(executeData(c,false),executeData(c,true,m));}catch(e){different=true;}
      if(different){witness={serial:c.serial,header_error:c.headerError.toString(),offset:c.offset.toString()};break;}
    }
    need(witness!==null,"undetected data control "+m);detected.push({mutation:m,witness});
  }
  return {schema:"heptakernel.vfs-open-owner-rwf-stack-lowering-authored-data-checks.v1",
    status:"PASS_AUTHORED_DATA_CHECKS_ONLY",admission_route_and_read_order_cases:admission,
    read_address_algebra_cases:reads,write_address_algebra_cases:stores,
    complete_prepare_schedule_cases:schedules,failed_header_schedule_cases:errors,negative_data_controls:detected,
    compared_prepare_bytes:4232,checked_stable_request_bytes:48,checked_stable_state_bytes:8992,
    all_candidate_hia_executions:0,all_compiler_executions:0,all_native_executions:0,all_analyzer_executions:0,
    limitation:"Finite author-written ordinary-data checks supplement the source proof; they do not interpret HIA or establish compiler/native/whole-stack qualification."};
}
