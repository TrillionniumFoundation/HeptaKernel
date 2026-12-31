export default function runModel(files) {
const MAX=(1n<<64n)-1n,EINVAL=MAX-21n,EBUSY=MAX-15n;
const EXPORT="native_disk_init_shared_config_v2",PROVIDER="native_disk_init_anon_config";
function must(ok,message){if(!ok)throw Error(message);}
function equal(a,b){return a.length===b.length&&a.every((x,i)=>x===b[i]);}
function rootsEqual(a,b){return a.length===b.length&&a.every((x,i)=>equal(x,b[i]));}
function read(raw,at){let result=0n;for(let i=0;i<8;i++)result|=BigInt(raw[at+i])<<BigInt(i*8);return result;}
function put(raw,at,value){const result=raw.slice();for(let i=0;i<8;i++)result[at+i]=Number((value>>BigInt(i*8))&255n);return result;}
function pack(values){let result=new Uint8Array(values.length*8);values.forEach((v,i)=>{result=put(result,i*8,BigInt(v));});return result;}
function fn(source,name){const rows=source.match(new RegExp("^fn "+name+"\\([\\s\\S]*?^end\\n","mg"));must(rows?.length===1,"source function "+name);return rows[0];}
class Model {
 constructor(sources,provider){this.functions={};this.provider=provider;this.calls=0;this.steps=0;
  for(const source of sources)for(const m of source.matchAll(/^fn (\w+)\((.*?)\) -> \((\w+)\)[^\n]* entry\((\w+)\)\n([\s\S]*?)^end\n/gm)){
   const [,name,params,result,entry,body]=m;must(!(name in this.functions),"duplicate function");
   const blocks={};let block=null;
   for(const line of body.trimEnd().split("\n")){const b=line.match(/^block (\w+)\((.*?)\)$/);
    if(b){block={args:b[2]?b[2].split(",").map(p=>p.split(":")[0]):[],lines:[]};blocks[b[1]]=block;}
    else if(line.trim()){must(block,"instruction outside block");block.lines.push(line.trim());}}
   must(entry in blocks,"missing entry");this.functions[name]={entry,blocks};
  }
 }
 run(name,args){if(name===PROVIDER){this.calls++;const [status,after]=this.provider(args.map(a=>a.slice()));must(rootsEqual(after.slice(1),args.slice(1)),"provider changed read roots");args[0].set(after[0]);return status;}
  const f=this.functions[name];must(f,"undefined "+name);let label=f.entry,values=args;
  for(;;){const block=f.blocks[label];must(block.args.length===values.length,"arity");const env=Object.fromEntries(block.args.map((p,i)=>[p,values[i]]));let transfer=null;
   const argumentsOf=s=>s?s.split(",").map(v=>{must(v in env,"undefined value "+v);return env[v];}):[];
   for(const line of block.lines){must(++this.steps<=2000000,"step budget");
    let m=line.match(/^ret\((\w+)\)$/);if(m)return env[m[1]];
    m=line.match(/^jump (\w+)\((.*?)\)$/);if(m){transfer=[m[1],argumentsOf(m[2])];break;}
    m=line.match(/^branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)$/);if(m){transfer=env[m[1]]?[m[2],argumentsOf(m[3])]:[m[4],argumentsOf(m[5])];break;}
    m=line.match(/^(?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?$/);must(m,"unsupported "+line);
    const [,output,type,discard,op,argtext,attrs]=m;const attr=attrs?JSON.parse(attrs):{};
    if(op==="const"){const token=attrs.match(/"value":(true|false|\d+)/)[1];attr.value=token==="true"?true:token==="false"?false:BigInt(token);}
    const value=this.operation(op,argumentsOf(argtext),attr,type);if(output)env[output]=value;
   }must(transfer,"unterminated block");[label,values]=transfer;
  }
 }
 operation(op,args,attr,type){const bits={u8:8n,u32:32n,u64:64n,usize:64n}[type],mask=bits?(1n<<bits)-1n:null;
  if(op==="const")return attr.value;if(op==="call")return this.run(attr.function,args);
  if(op==="buffer.len")return BigInt(args[0].length);
  if(op==="buffer.load"){must(args[1]>=0n&&args[1]<BigInt(args[0].length),"read bounds");return BigInt(args[0][Number(args[1])]);}
  if(op==="buffer.store"){must(args[1]>=0n&&args[1]<BigInt(args[0].length)&&args[2]>=0n&&args[2]<=255n,"write bounds");args[0][Number(args[1])]=Number(args[2]);return null;}
  if(op==="int.cast"){must(attr.mode==="wrap","cast");return args[0]&mask;}
  const[a,b]=args;
  if(op.startsWith("compare."))return {eq:()=>a===b,ne:()=>a!==b,lt:()=>a<b,le:()=>a<=b,ge:()=>a>=b,gt:()=>a>b}[op.slice(8)]();
  if(op==="bool.and")return Boolean(a&&b);if(op==="bool.or")return Boolean(a||b);
  if(op==="bit.and")return a&b;if(op==="bit.or")return a|b;
  if(op==="int.shl.checked"||op==="int.shr.checked"){must(b>=0n&&b<bits,"shift bounds");return(op==="int.shl.checked"?a<<b:a>>b)&mask;}
  if(op==="int.add.wrap")return(a+b)&mask;if(op==="int.sub.wrap")return(a-b)&mask;if(op==="int.mul.wrap")return(a*b)&mask;
  throw Error("unsupported operation "+op);
 }
}

function geometry(base,root,end){return end>=0x100000n&&end<=0x5df000n&&[base,root,end].every(x=>x%4096n===0n)&&base>=0x100000n&&base+65600n<=end&&root>=0x100000n&&root+24576n<=end&&(base+65600n<=root||root+24576n<=base);}
function fixture({sizes=[65600,8,32],phase=8n,request=[0x200000n,0x180000n,0x400000n,1n],dirty=null}={}){
 const state=Uint8Array.from({length:sizes[0]},(_,i)=>(i*29+83)&255);state.fill(0,0,Math.min(4096,state.length));if(state.length>8192)state.fill(0,8192,Math.min(40960,state.length));if(dirty!==null)state[dirty]=0x81;
 return[state,sizes[1]===8?pack([phase]):new Uint8Array(sizes[1]),sizes[2]===32?pack(request):new Uint8Array(sizes[2])];
}
function original(before){const[state,phase,request]=before;
 if(state.length!==65600||phase.length!==8||request.length!==32)return[EINVAL,before];
 if(read(phase,0)!==8n)return[EBUSY,before];
 const[base,root,end,version]=[0,8,16,24].map(at=>read(request,at));
 if(version!==1n||!geometry(base,root,end))return[EINVAL,before];
 if(state.slice(0,4096).some(x=>x!==0)||state.slice(8192,40960).some(x=>x!==0))return[EBUSY,before];
 const header=pack([3544385972359023432n,1n,0x100000n,end,root,root+4096n,root+8192n,root+16384n,base,40960n,base+32768n,base+36864n,0x40200000n,64n,0xc01000n,0x4000000n,base+40960n,12288n,base+53312n,12288n,4096n,544n,4096n,0n,0n,0n,0n,0n,0n,0n,0n,0n]);
 const result=state.slice();result.set(header);return[0n,[result,phase,request]];
}
function wanted(before){const[status,after]=original(before);if(status!==0n)return[status,after];let state=after[0];
 for(const[at,value]of [[0,3616443566396951368n],[8,2n],[184,752n],[192,8736n],[200,16928n],[208,2048n],[216,24576n],[224,0x40008000n],[232,0x40048000n],[240,5184n],[248,0n]])state=put(state,at,value);
 return[0n,[state,after[1],after[2]]];
}
function cases(){const rows=[],accepted=[[0x200000n,0x180000n,0x400000n,1n],[0x100000n,0x111000n,0x117000n,1n],[0x106000n,0x100000n,0x117000n,1n],[0x5ce000n,0x100000n,0x5df000n,1n]];
 accepted.forEach((request,i)=>rows.push(["valid-"+i,fixture({request})]));
 [65600,8,32].forEach((size,role)=>{for(const length of [...new Set([0,1,size-1,size+1])].sort((a,b)=>a-b)){const sizes=[65600,8,32];sizes[role]=length;rows.push(["shape-"+role+"-"+length,fixture({sizes})]);}});
 for(const phase of [0n,1n,7n,9n,MAX])rows.push(["phase-"+phase,fixture({phase})]);
 for(let role=0;role<3;role++)for(const value of [0n,0xfffffn,0x100000n,0x100001n,0x5defffn,0x5df000n,0x5df001n,MAX]){const request=[0x200000n,0x180000n,0x400000n,1n];request[role]=value;rows.push(["geometry-"+role+"-"+value,fixture({request})]);}
 for(const version of [0n,2n,MAX])rows.push(["version-"+version,fixture({request:[0x200000n,0x180000n,0x400000n,version]})]);
 for(const at of [0,7,128,184,255,256,752,1168,1200,1216,1279,1280,1407,1408,1575,1584,1743,4095,8192,8736,9280,16928,32768,40959])rows.push(["dirty-"+at,fixture({dirty:at})]);
 for(const at of [4096,8191,40960,53248,53312,65599])rows.push(["preserved-nonzero-"+at,fixture({dirty:at})]);
 rows.push(["phase-precedes-dirty",fixture({phase:7n,dirty:1280})],["geometry-precedes-dirty",fixture({request:[0n,0x180000n,0x400000n,1n],dirty:1280})]);
 must(new Set(rows.map(r=>r[0])).size===rows.length,"duplicate cases");return rows;
}
const source=files["src/disk_init_shared_config_v2.hepta"];
const old=files["src/disk_init_shared_vm_coordinator.hepta"];
const helpers=fn(files["src/disk_init_anon_config_v1.hepta"],"config_geometry")+["ac_config","sc_config_extra","ac_numeric","ac_disjoint","ac_read"].map(n=>fn(old,n)).join("");
function observe(text,before){const model=new Model([text,helpers],original),roots=before.map(x=>x.slice()),status=model.run(EXPORT,roots);return[status,roots,model];}

const rows=[],counts={};let consumerCalls=0;
for(const[id,before]of cases()){
 const[status,after,model]=observe(source,before),[expectedStatus,expectedAfter]=wanted(before);
 must(status===expectedStatus&&rootsEqual(after,expectedAfter),"model mismatch "+id);must(model.calls===1,"provider count "+id);
 if(status!==0n)must(rootsEqual(before,after),"refusal mutation "+id);
 else{must(equal(after[0].slice(256),before[0].slice(256))&&rootsEqual(after.slice(1),before.slice(1)),"preservation "+id);must(model.run("ac_config",[after[0].slice()])===true,"consumer "+id);consumerCalls++;}
 if(before[0].length===65600&&before[1].length===8&&before[2].length===32){const args=[0,8,16].map(at=>read(before[2],at));must(model.run("config_geometry",args)===geometry(...args),"geometry "+id);}
 counts[String(status)]=(counts[String(status)]||0)+1;rows.push({id,status:String(status),source_steps:model.steps,provider_model_calls:model.calls});
}
const[status,after,model]=observe(source,fixture());must(status===0n,"retained first");const repeat=observe(source,after);must(repeat[0]===EBUSY&&rootsEqual(repeat[1],after),"retained second");
const withPolicy=after.map(x=>x.slice());withPolicy[0]=put(withPolicy[0],1280,0x0102030405060708n);
must(model.run("ac_config",[withPolicy[0].slice()])===true,"policy after configuration");const repeatedPolicy=observe(source,withPolicy);must(repeatedPolicy[0]===EBUSY&&rootsEqual(repeatedPolicy[1],withPolicy),"retained policy refusal");
must(wanted(fixture({dirty:1280}))[0]===EBUSY,"policy ordering");const corruption=[];
for(let index=0;index<32;index++){const corrupt=put(after[0],index*8,read(after[0],index*8)^1n);must(model.run("ac_config",[corrupt])===false,"undetected header corruption "+index);corruption.push(index*8);}
const controls=[],edits=[
 ["skip-original",'original_status:u64 = call(state,phase,request) {"function":"native_disk_init_anon_config"}','original_status:u64 = const() {"value":0}'],
 ["ignore-original-failure",'branch original_ok publish(state) refused(original_status)','jump publish(state)'],
 ["wrong-shared-book",'update_1_value:u64 = const() {"value":8736}','update_1_value:u64 = const() {"value":8192}'],
 ["truncate-private-status",'block refused(refusal:u64)\n  ret(refusal)','block refused(refusal:u64)\n  low:u32 = int.cast(refusal) {"mode":"wrap"}\n  wide:u64 = int.cast(low) {"mode":"wrap"}\n  ret(wide)']
];
for(const[name,a,b]of edits){must(source.split(a).length===2,"control anchor "+name);const changed=source.replace(a,b);let detected=null;
 for(const[id,before]of cases()){let failed=false;try{const[status,result,machine]=observe(changed,before),[expectedStatus,expectedAfter]=wanted(before);failed=status!==expectedStatus||!rootsEqual(result,expectedAfter)||machine.calls!==1;}catch(error){failed=true;}
  if(failed){detected=id;break;}}
 must(detected!==null,"undetected source control "+name);controls.push({name,detected_by:detected});
}
return{schema:"heptakernel.disk-init-shared-config-source-model.v2",status:"MODEL_PASS",execution_engine:"V8 isolated JavaScript; independent BigInt port of the bounded source evaluator",python_test_executed:false,cases:rows.length,statuses:counts,consumer_admission_cases:consumerCalls,header_corruption_controls:corruption,incorrect_source_controls:controls,retained_reinitialization_refusals:2,policy_bootstrap_order_checked:true,provider_execution:"Independent v1 contract model; no native provider invocation.",source_interpretation:"New adapter plus unchanged ac_config/sc_config_extra/numeric/read helpers and original config_geometry.",rows,native_compilations:0,native_target_calls:0,guest_executions:0,physical_brk_campaigns:0,boot_coupling:false,full_linux_acceptance:"HOLD"};
}

