function ordinary32DataReadbackControls(parse,H) {
  const canonical=value=>JSON.stringify((function sort(x){
    if(Array.isArray(x))return x.map(sort);
    if(x&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,sort(x[k])]));
    return x;
  })(value));
  const clone=value=>JSON.parse(JSON.stringify(value));
  const paths=["ci-report.json","restorer.stdout","restorer.stderr","recovery/restore-report.json",
    "recovery/restored/runtime-build/native/disk-exec/ordinary-admission/gate.o",
    "recovery/restored/runtime-build/native/disk-exec/ordinary-admission/gate.so"];
  const data=[H.utf8Data('{"synthetic":true}\n'),H.utf8Data("synthetic stdout\n"),[],
    H.utf8Data('{"synthetic_restore":true}\n'),
    Array.from({length:12289},(_,i)=>(i*37+11)&255),Array.from({length:257},(_,i)=>i&255)];
  const ids=data.map(x=>H.identityData(x));
  const context={repository:"TrillionniumFoundation/HeptaKernel",ref:"refs/heads/codex/hia-shared-vm-8180",
    event:"push",run_id:"1",run_attempt:1,head_sha:"0".repeat(40),
    scope:"GitHub env; ROOT joins original server run/job/head records."};
  const expected={context,request:H.identityData(H.utf8Data("synthetic request")),
    runner_source:H.identityData(H.utf8Data("synthetic runner")),
    gates:Object.fromEntries(paths.slice(4).map((p,i)=>[p,{bytes:ids[i+4].bytes,sha256:ids[i+4].sha256}]))};
  const descriptors=paths.map((path,i)=>({path,...ids[i],parts:Math.ceil(ids[i].bytes/12288),chunk_bytes:12288}));
  const total=ids.reduce((sum,id)=>sum+id.bytes,0);
  const rows=[["SESSION",{context,request:expected.request,runner_source:expected.runner_source,
    mode:"READ_EXISTING_SAVED_OUTPUTS_ONLY",restorer_invocations:0,prechecked_files:6,prechecked_raw_bytes:total}]];
  for(let i=0;i<paths.length;i++){
    rows.push(["BEGIN",descriptors[i]]);
    for(let at=0,ordinal=0;at<data[i].length;at+=12288,ordinal++){
      const part=Array.from(data[i]).slice(at,at+12288);
      rows.push(["PART",{path:paths[i],ordinal,offset:at,bytes:part.length,base64:H.encode64Data(part)}]);
    }
    rows.push(["END",descriptors[i]]);
  }
  rows.push(["SESSION-END",{context,files:descriptors,missing:[],complete:true,failure_markers:[],
    restorer_invocations:0,subject_calls:0,
    scope:"Whole saved bytes only; server run/job terminal and API log completeness must be joined separately."}]);
  const render=value=>"\uFEFFsynthetic ordinary32 transport fixture; no original artifact\n"+
    value.map(([tag,obj])=>"2000-01-01T00:00:00.1234567Z O32-DATA-"+tag+" "+canonical(obj)).join("\n")+"\n";
  const checks=[];
  const need=(condition,name)=>{if(!condition)throw Error(name);checks.push({name,pass:true});};
  const got=parse(render(rows),expected,H);
  need(got.status==="COMPLETE_SAVED_BYTES_ONLY"&&got.files.length===6&&got.raw_bytes===total,
    "six synthetic files including empty stderr and multipart gate data");
  need(got.files.every((file,i)=>canonical(file.data)===canonical(Array.from(data[i]))),
    "all reconstructed synthetic bytes equal original arrays");
  need(!got.server_terminal_qualification&&!got.archive_restoration_qualification&&!got.native_qualification,
    "saved-byte success carries no machine or archive qualification");
  const reject=(name,change,expect=expected,changeText=null)=>{
    let copy=clone(rows);copy=change(copy)||copy;
    let text=render(copy);if(changeText)text=changeText(text);
    let error=null;try{parse(text,expect,H);}catch(exc){error=String(exc);}
    need(error!==null,name);checks[checks.length-1].error=error;
  };
  reject("missing whole session terminal",r=>r.slice(0,-1));
  reject("missing complete file terminal",r=>r.filter((x,i)=>i!==3));
  reject("duplicate initial session",r=>[r[0],...r]);
  reject("protocol after terminal",r=>[...r,r[0]]);
  reject("duplicate data part",r=>{const i=r.findIndex(x=>x[0]==="PART");r.splice(i,0,clone(r[i]));});
  reject("part ordinal mismatch",r=>{r.find(x=>x[0]==="PART")[1].ordinal=1;});
  reject("part offset mismatch",r=>{r.find(x=>x[0]==="PART")[1].offset=1;});
  reject("whole part byte alteration",r=>{const p=r.find(x=>x[0]==="PART")[1];const b=Array.from(H.decode64Data(p.base64));b[0]^=1;p.base64=H.encode64Data(b);});
  reject("begin path out of order",r=>{r.find(x=>x[0]==="BEGIN")[1].path="restorer.stdout";});
  reject("end descriptor identity mismatch",r=>{r.find(x=>x[0]==="END")[1].sha256="0".repeat(64);});
  reject("wrong original request identity",r=>r,{...expected,request:H.identityData([1])});
  reject("wrong original head",r=>r,{...expected,context:{...context,head_sha:"1".repeat(40)}});
  reject("run attempt two rejected",r=>r,{...expected,context:{...context,run_attempt:2}});
  reject("missing saved file frame",r=>{r.splice(1,0,["MISSING",{path:paths[0],type:"Synthetic",message:"missing"}]);});
  reject("failure marker rejects handoff",r=>{r[r.length-1][1].failure_markers=["ci-failure.json"];});
  reject("prechecked raw total mismatch",r=>{r[0][1].prechecked_raw_bytes++;});
  reject("oversized declared file",r=>{r.find(x=>x[0]==="BEGIN")[1].bytes=4194305;});
  reject("duplicate JSON object key rejected",r=>r,expected,t=>t.replace('"prechecked_files":6','"prechecked_files":6,"prechecked_files":6'));
  reject("truncated protocol JSON rejected",r=>r,expected,t=>t.replace("O32-DATA-SESSION {","O32-DATA-SESSION "));
  const wrongGates=clone(expected);wrongGates.gates[paths[4]].sha256="0".repeat(64);
  reject("whole gate data source pin mismatch",r=>r,wrongGates);
  return {schema:"heptakernel.ordinary32-data-readback-controls.v1",status:"PURE_SYNTHETIC_TRANSPORT_CONTROLS_PASS",
    checks,total:checks.length,all_pass:true,synthetic_files:ids,synthetic_raw_bytes:total,
    original_files_read:0,archive_decompressions:0,Python_calls:0,compiler_calls:0,linker_calls:0,
    gate_calls:0,native_calls:0,guest_calls:0,limitation:"Synthetic saved-byte transport only; not an original recovery or native result."};
}
