/* Bounded author-written ordinary-data checks for broad open_owner lowering.
 * No HIA parser/interpreter, compiler, object, native entry, guest or Analyzer is
 * executed. Models below check admission/routing composition and the single
 * moved fill boundary; retained algorithm bodies are separately text-bound. */
function runBroadOwnerDataChecks() {
  const U=(1n<<64n)-1n, S=(1n<<63n)-1n, wrap=x=>x&U;
  const need=(ok,m)=>{if(!ok)throw new Error(m);};
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  function oldAdmission(qn,rn,sn,p,op) {
    const trace=["len:q"];
    if(qn<8n)return {route:"error",code:4294967291,trace};
    trace.push("read:q0");
    if(p===2n) {
      trace.push("len:s");
      if(qn!==8392n||sn!==8992n)return {route:"error",code:4294967291,trace};
      trace.push("read:q8");
      return {route:op>4n?"positional":"sequential",trace};
    }
    if(p===3n)return {route:"seek",trace};
    if(p===4n)return {route:"truncate_commit",trace};
    if(p===5n)return {route:"replace_commit",trace};
    if(p===6n)return {route:"open_trunc_commit",trace};
    trace.push("len:r");
    if(rn<96n)return {route:"error",code:1,trace};
    trace.push("len:s");
    if(!(p<=1n&&qn===(p===1n?344n:48n)&&sn===8992n)) {
      trace.push("reply_error:-5:2");return {route:"error",code:2,trace};
    }
    trace.push("read:q8");
    if(!(op<=2n||p===0n)){trace.push("reply_error:-5:2");return {route:"error",code:2,trace};}
    return {route:p===1n?"meta_commit":"meta_prepare",trace};
  }
  function newAdmission(qn,rn,sn,p,op) {
    const trace=["len:q"];let mode;
    if(qn<8n)mode=9;
    else {
      trace.push("read:q0");
      if(p===2n) {
        trace.push("len:s");
        if(qn===8392n&&sn===8992n){trace.push("read:q8");mode=op>4n?3:2;}else mode=9;
      } else if(p===3n)mode=4;
      else if(p===4n)mode=5;
      else if(p===5n)mode=6;
      else if(p===6n)mode=7;
      else {
        trace.push("len:r");
        if(rn<96n)mode=8;
        else {
          trace.push("len:s");
          const committing=p===1n,right=qn===(committing?344n:48n);
          if(!(p<=1n&&right&&sn===8992n)){trace.push("reply_error:-5:2");mode=10;}
          else {trace.push("read:q8");if(op<=2n||!committing)mode=committing?1:0;else{trace.push("reply_error:-5:2");mode=10;}}
        }
      }
    }
    const routes=["meta_prepare","meta_commit","sequential","positional","seek","truncate_commit","replace_commit","open_trunc_commit"];
    return mode<8?{route:routes[mode],trace}:{route:"error",code:mode===8?1:mode===9?4294967291:2,trace};
  }
  const lengths=[0n,1n,7n,8n,47n,48n,49n,343n,344n,345n,8391n,8392n,8393n,8408n,U];
  const replies=[0n,95n,96n,97n,4215n,4216n,U],states=[0n,8991n,8992n,8993n,U];
  const phases=[0n,1n,2n,3n,4n,5n,6n,7n,0xffffffffn,U];
  const ops=[0n,1n,2n,3n,4n,5n,6n,7n,8n,9n,10n,11n,12n,13n,14n,0x100000005n,U];
  let admission=0;
  for(const q of lengths)for(const r of replies)for(const s of states)for(const p of phases)for(const op of ops){
    need(same(oldAdmission(q,r,s,p,op),newAdmission(q,r,s,p,op)),"public admission/error/read precedence");admission++;
  }
  const phaseNames=["sequential","positional","seek","truncate_commit","replace_commit","open_trunc_commit"];
  const known=[0n,1n,2n,3n,4n,5n,6n,8n,9n,10n,11n,12n,13n];
  const caseNames=["open","existing","truncate","replace","open_trunc","capacity","name_admission"];
  function selected(k){if(k===0n)return 0;if(k>=1n&&k<=6n)return 1;if(k===8n)return 2;if(k===9n||k===10n)return 3;if(k===11n)return 4;if(k===12n)return 5;if(k===13n)return 6;return -1;}
  function prefix(mode,kind) {
    const events=[];
    if(mode<=1){events.push("clear96","state_valid");if(kind===U-1n)events.push("reply_error:-5:2");else if(kind===U)events.push("reply_error:-38:0");}
    else if(mode===10)events.push("reply_error:-5:2");
    return events;
  }
  function finish(mode,status,error,stage,published,events) {
    if(mode>1||status!==0)return status;
    events.push("read:r8");
    if(mode===1&&error===0n){events.push("stage_valid");if(stage){events.push("publish_owner");return published;}events.push("reply_error:-5:2");return 2;}
    return 0;
  }
  function oldDispatch(mode,kind,result,error,stage,published) {
    const events=prefix(mode,kind);let status;
    if(mode>=2&&mode<=7){events.push("phase:"+phaseNames[mode-2]);status=result;}
    else if(mode===8)status=1;else if(mode===9)status=4294967291;else if(mode===10)status=2;
    else if(kind===U-1n)status=2;
    else if(kind===U){status=0;error=-38n;}
    else {events.push("plan:"+caseNames[selected(kind)]);status=result;}
    return {status:finish(mode,status,error,stage,published,events),events};
  }
  function pipeline(mode,kind,result,error,stage,published,mutant) {
    const events=prefix(mode,kind);
    let status=(mode===8?1:mode===9?4294967291:(mode===10||kind===U-1n)?2:0),active=0;
    if(kind===U)error=-38n;
    for(let i=0;i<6;i++){
      if(mode===i+2){active++;events.push("phase:"+phaseNames[i]);status=result;}
      else {if(mutant==="inactive_access")events.push("forbidden_buffer_access");if(mutant==="inactive_zero")status=0;}
    }
    const tag=mutant==="mode_as_kind"?BigInt(mode):kind;
    for(let i=0;i<7;i++){
      const match=selected(tag)===i||(mutant==="duplicate_case"&&tag===8n&&i===0);
      if(match){active++;events.push("plan:"+caseNames[i]);status=result;}
      else {if(mutant==="inactive_access")events.push("forbidden_buffer_access");if(mutant==="inactive_zero")status=0;}
    }
    if(mutant==="skip_meta_finish")return {status,events};
    return {status:finish(mode,status,error,stage,published,events),events};
  }
  const pairs=[...known.map(k=>[0,k]),[0,U],[0,U-1n],[1,0n],[1,1n],[1,2n],[1,U-1n],...Array.from({length:9},(_,i)=>[i+2,U])];
  let compositions=0;const tests=[];
  for(const [mode,kind]of pairs)for(const result of [0,1,2,4294967291])for(const error of [0n,-9n])
    for(const stage of [false,true])for(const published of [0,2]){
      const x=[mode,kind,result,error,stage,published];
      need(same(oldDispatch(...x),pipeline(...x)),"flat phase/kind/status composition");tests.push(x);compositions++;
    }
  const detected=[];
  for(const mutation of ["inactive_access","inactive_zero","mode_as_kind","duplicate_case","skip_meta_finish"]){
    const n=tests.findIndex(x=>!same(oldDispatch(...x),pipeline(...x,mutation)));
    need(n>=0,"undetected dispatch mutation");detected.push({mutation,witness:n,mode:tests[n][0],kind:tests[n][1].toString()});
  }
  function byteAt(a){return Number((a^(a>>7n)^0x5an)&255n);}
  function readLoop(at){let value=0n;const trace=[];for(let i=0n;i<8n;i++){const a=wrap(at+i),b=byteAt(a);value|=BigInt(b)<<(8n*i);trace.push([a.toString(),b]);}return{value:value.toString(),trace};}
  function writes(at,value){return Array.from({length:8},(_,i)=>[wrap(at+BigInt(i)).toString(),Number((value>>BigInt(8*i))&255n)]);}
  const addresses=[0n,1n,7n,8n,31n,384n,768n,4880n,8984n,S,U-7n,U-1n,U];
  let readAlgebra=0,writeAlgebra=0;
  for(const base of addresses)for(const field of addresses){need(same(readLoop(wrap(wrap(base+field))),readLoop(wrap(base+field))),"read wrapping composition");readAlgebra++;}
  for(const at of addresses)for(const value of ops){need(same(writes(wrap(at),value),writes(at,value)),"store wrapping composition");writeAlgebra++;}
  function get(b,at){need(at>=0&&at+8<=b.length,"word extent");let v=0n;for(let j=0;j<8;j++)v|=BigInt(b[at+j])<<BigInt(8*j);return v;}
  function put(b,at,value,l){need(at>=0&&at+8<=b.length,"word extent");for(let j=0;j<8;j++){const v=Number((wrap(value)>>BigInt(8*j))&255n);b[at+j]=v;if(l)l.push([at+j,v]);}}
  function clear(r,l){for(let j=0;j<96;j++){r[j]=0;l.push([j,0]);}}
  function fail(r,l,e,s){clear(r,l);put(r,0,BigInt(s),l);put(r,8,e,l);return s;}
  const ob=obj=>384+48*(Number(obj)-1),ib=ino=>768+4112*(Number(ino)-1);
  function header(r,l,c){const words=[c.op===1n?c.fd:0n,c.fd,c.fg,c.obj,c.og,c.ino,c.mode,c.flags,c.op>2n?c.cursor:0n,c.op>2n?c.ig:1n];words.forEach((v,i)=>put(r,16+8*i,v,l));}
  function work(r,l,s,op,obj,ino){
    const o=ob(obj),i=ib(ino),gen=get(s,o),igen=get(s,i),size=get(s,i+8),cursor=get(s,o+16),flags=get(s,o+32);
    const position=op===4n&&flags!==0n?size:cursor;
    put(r,96,op>4n?igen:gen,l);put(r,104,size,l);put(r,112,position<4096n?position:4096n,l);
    for(let j=0;j<4096;j++){need(i+16+j<s.length,"payload extent");r[120+j]=s[i+16+j];l.push([120+j,r[120+j]]);}
    return 0;
  }
  function position(r,l,s,op,offset){if(get(r,8)!==0n||op<=4n)return 0;const ino=get(r,56),flags=get(r,72),size=get(s,ib(ino)+8);put(r,16,op===6n&&flags!==0n?size:offset,l);return 0;}
  function schedule(c,lifted,mutant){
    const q=new Uint8Array(48),s=new Uint8Array(8992),r=new Uint8Array(4216),ledger=[];
    for(let j=0;j<s.length;j++)s[j]=(j*37+c.serial*19+11)&255;
    for(let j=0;j<r.length;j++)r[j]=(j*13+c.serial*7+151)&255;
    [0n,c.op,c.fd,c.count,c.offset,0n].forEach((v,i)=>put(q,i*8,v));
    const o=ob(c.obj),i=ib(c.ino);
    put(s,o,c.og);put(s,o+8,c.ino);put(s,o+16,c.cursor);put(s,o+24,c.mode);put(s,o+32,c.flags);put(s,i,c.ig);put(s,i+8,c.size);
    const qb=Array.from(q),sb=Array.from(s);clear(r,ledger);
    let status=c.headerError!==0n?fail(r,ledger,c.headerError,c.headerStatus):(header(r,ledger,c),0);
    if(!lifted){
      if(c.headerError===0n&&c.op>2n)work(r,ledger,s,c.op,c.obj,c.ino);
      if(status===0)position(r,ledger,s,c.op,c.offset);
    } else if(status===0){
      const okay=get(r,8)===0n,io=c.op>2n;
      if(mutant==="position_before_work")position(r,ledger,s,c.op,c.offset);
      if((okay&&io)||(mutant==="fill_on_error"&&!okay)||(mutant==="fill_lifecycle"&&okay&&!io)){
        const obj=get(r,mutant==="object_32"?32:40),ino=get(r,mutant==="inode_48"?48:56);
        work(r,ledger,s,c.op,obj,ino);
      }
      if(mutant!=="position_before_work"&&mutant!=="skip_position")position(r,ledger,s,c.op,c.offset);
    }
    return{status,r:Array.from(r),ledger,q_unchanged:same(qb,Array.from(q)),s_unchanged:same(sb,Array.from(s))};
  }
  const scenarios=[
    {offset:0n,cursor:0n,count:0n,og:1n},{offset:1n,cursor:9n,count:1n,og:U},
    {offset:4095n,cursor:4096n,count:1n,og:1n},{offset:4096n,cursor:99n,count:4096n,og:7n},
    {offset:S,cursor:0n,count:0n,og:U},{offset:31n,cursor:42n,count:8n,og:3n}
  ];
  const schedules=[];let successful=0,errors=0;
  for(const op of [1n,2n,3n,4n,5n,6n])for(let obj=1;obj<=8;obj++)for(let ino=1;ino<=2;ino++)for(const z of scenarios){
    const c={serial:schedules.length,op,obj:BigInt(obj),ino:BigInt(ino),fd:BigInt(obj-1),fg:11n,ig:19n,mode:3n,flags:obj%2?0n:1024n,size:BigInt((obj*503+ino*37)%4097),headerError:0n,headerStatus:0,...z};
    const x=schedule(c,false),y=schedule(c,true);need(same(x,y),"header/lifecycle/fill full byte and store order");need(x.q_unchanged&&x.s_unchanged,"stable source roots");schedules.push(c);successful++;
  }
  for(const op of [1n,2n,3n,4n,5n,6n])for(const error of [-5n,-9n,-22n,-75n])for(const status of [0,2]){
    const c={...schedules[17],serial:schedules.length,op,headerError:error,headerStatus:status};
    need(same(schedule(c,false),schedule(c,true)),"failed headers must not fill");schedules.push(c);errors++;
  }
  for(const mutation of ["object_32","inode_48","fill_on_error","fill_lifecycle","position_before_work","skip_position"]){
    let witness=-1;for(let i=0;i<schedules.length;i++){let different;try{different=!same(schedule(schedules[i],false),schedule(schedules[i],true,mutation));}catch(e){different=true;}if(different){witness=i;break;}}
    need(witness>=0,"undetected preparation mutation");detected.push({mutation,witness,op:schedules[witness].op.toString(),error:schedules[witness].headerError.toString()});
  }
  return{schema:"heptakernel.vfs-open-owner-stack-lowering-authored-data-checks.v1",status:"PASS_AUTHORED_DATA_CHECKS_ONLY",
    admission_route_read_order_cases:admission,status_case_composition_cases:compositions,admissible_mode_kind_pairs:pairs.length,
    read_address_algebra_cases:readAlgebra,write_address_algebra_cases:writeAlgebra,
    complete_prepare_or_lifecycle_schedules:successful,failed_header_schedules:errors,negative_data_controls:detected,
    compared_reply_bytes:4216,stable_request_bytes:48,stable_state_bytes:8992,
    candidate_HIA_executions:0,compiler_executions:0,native_executions:0,Analyzer_executions:0,
    limitation:"Finite independent control-flow and byte-schedule models plus full source witnesses; no HIA interpreter or native semantic/stack qualification."};
}
