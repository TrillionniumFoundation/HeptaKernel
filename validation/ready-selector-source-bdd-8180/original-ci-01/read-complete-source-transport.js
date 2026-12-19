function readReadyBddTransport(logText,binding,hashes){
 const check=(v,m)=>{if(!v)throw Error("BDD transport: "+m)};
 check(typeof logText==="string"&&logText.length<=12*1024*1024,"complete bounded log");
 const names=["model.py","request.json","workflow.yml","legacy.hepta","selector.hepta","provider.hepta","model.stdout","model.stderr","result.json"];
 const headers=new Map(),parts=new Map();let footer=null,markers=0;
 const positiveInt=n=>Number.isSafeInteger(n)&&n>=0;
 for(const original of logText.split("\n")){
  const line=original.replace(/\r$/,"").replace(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z /,"");
  if(!line.startsWith("HEPTA_READY_BDD_"))continue;
  check(footer===null,"unexpected data after complete footer");markers++;
  if(line.startsWith("HEPTA_READY_BDD_FILE ")){
   const row=JSON.parse(line.slice(21));check(positiveInt(row.number)&&row.number<names.length,"header number");
   check(!headers.has(row.number),"duplicate header");check(row.path===names[row.number],"ordered filename");
   check(positiveInt(row.bytes)&&row.bytes<=2*1024*1024,"file byte budget");
   check(/^[0-9a-f]{64}$/.test(row.sha256)&&/^[0-9a-f]{40}$/.test(row.git_blob),"complete digest fields");
   check(positiveInt(row.parts)&&row.parts===Math.ceil((4*Math.ceil(row.bytes/3))/3072),"exact part count");
   check(Object.keys(row).sort().join(",")==="bytes,git_blob,number,parts,path,sha256","exact header schema");
   headers.set(row.number,row);parts.set(row.number,[]);
  }else if(line.startsWith("HEPTA_READY_BDD_PART ")){
   const match=/^HEPTA_READY_BDD_PART ([0-9]+) ([0-9]+) ([A-Za-z0-9+/]+={0,2})$/.exec(line);check(match,"whole base64 line");
   const n=Number(match[1]),i=Number(match[2]),value=match[3],header=headers.get(n),seen=parts.get(n);
   check(header&&positiveInt(i)&&i<header.parts&&i===seen.length,"ordered nonduplicated part");
   const totalChars=4*Math.ceil(header.bytes/3),expected=Math.min(3072,totalChars-3072*i);
   check(value.length===expected&&value.length%4===0,"exact encoded part extent");
   if(i+1<header.parts)check(!value.includes("="),"only final part padded");
   seen.push(value);
  }else if(line.startsWith("HEPTA_READY_BDD_COMPLETE ")){
   footer=JSON.parse(line.slice(25));
  }else check(false,"unknown or incomplete marker");
 }
 check(footer&&markers>0,"complete footer present");
 check(footer.scope==="source_data_transport_only","transport scope");
 check(footer.commit===binding.commit&&footer.run_id===String(binding.run_id)&&footer.run_attempt===String(binding.run_attempt),"fixed claimed run binding");
 check(footer.file_count===names.length&&Array.isArray(footer.files)&&footer.files.length===names.length,"complete file list");
 check(positiveInt(footer.file_bytes)&&footer.file_bytes<=4*1024*1024,"aggregate budget");
 const out=[];let total=0,missing=0;
 for(let i=0;i<names.length;i++){
  const row=footer.files[i];check(row.number===i&&row.path===names[i],"footer ordered file");
  if(row.missing===true){check(Object.keys(row).sort().join(",")==="missing,number,path"&&!headers.has(i)&&!parts.has(i),"missing file record");out.push({number:i,path:names[i],missing:true});missing++;continue;}
  const header=headers.get(i),segments=parts.get(i);check(header&&segments.length===header.parts,"every original part present");
  check(Object.keys(row).sort().join(",")===Object.keys(header).sort().join(",")&&Object.keys(header).every(k=>row[k]===header[k]),"header/footer equality");
  const buffer=new Uint8Array(header.bytes);let offset=0;
  for(const s of segments){const chunk=hashes.decode64Data(s);check(offset+chunk.length<=buffer.length,"decoded extent");buffer.set(chunk,offset);offset+=chunk.length;}
  check(offset===buffer.length,"complete decoded bytes");const id=hashes.identityData(buffer);
  check(id.bytes===header.bytes&&id.sha256===header.sha256&&id.git_blob===header.git_blob,"whole file identity");
  let text="";for(let p=0;p<buffer.length;p+=16384){const chunk=buffer.subarray(p,p+16384);check(chunk.every(x=>x<128),"ASCII source or JSON record");text+=String.fromCharCode(...chunk);}
  out.push({number:i,path:names[i],...id,text});total+=id.bytes;
 }
 check(total===footer.file_bytes,"whole aggregate byte count");
 return {schema:"heptakernel.ready-bdd-log-data-readback.v1",status:missing?"COMPLETE_TRANSPORT_WITH_MISSING_FILES":"ALL_TRANSPORTED_FILE_BYTES_VERIFIED",files:out,missing_files:missing,file_bytes:total,claimed_run_binding:binding,server_run_and_job_confirmation_required:true,model_success_not_inferred:true};
}
