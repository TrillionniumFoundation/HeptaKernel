// SPDX-License-Identifier: MIT
// Data-only original log decoder. H is the frozen identity/base64 helper bundle 3298730f2e5fb844cbc9b0d877f0c02387c53bcc.
function decodeOriginalWait4FailureLog(log,H) {
 const need=(ok,m)=>{if(!ok)throw Error(m)},same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const id=H.identityData(H.utf8Data(log));
 need(id.bytes===64548&&id.sha256==="d96139e4273c891b9f078cfcdb36f8a4b2a5d904335f8eab075091600d7789d4"&&id.git_blob==="95c13bf2868ffe37ca6b152c76779766ff1de3bf","original whole log");
 const rows=[];
 for(const [i,line]of log.split("\n").entries()){
  const m=line.match(/^\uFEFF?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z) HEPTAKERNEL_READBACK_(BEGIN|PART|END|MISSING) (\{.*\})$/);
  if(m)rows.push({line:i+1,time:m[1],tag:m[2],data:JSON.parse(m[3])});
  else need(!line.match(/^\uFEFF?\d{4}-.*Z HEPTAKERNEL_READBACK_/),"malformed protocol");
 }
 need(rows.length===7&&same(rows.map(x=>x.tag),["BEGIN","PART","PART","PART","END","MISSING","MISSING"]),"exact original seven records");
 need(rows.every((r,i)=>i===0||r.line===rows[i-1].line+1),"contiguous records");
 const meta=rows[0].data;
 need(meta.name==="report.json"&&meta.component==="wait4"&&meta.chunks===3&&same(rows[4].data,meta),"report begin/end");
 need(meta.identity.bytes===25740&&meta.identity.sha256==="b2d76dd1cb9a1af099b9bffba3e173f8cf104c5b9dfa60adeccc72b8dca32dd2"&&meta.identity.git_blob==="b51aec5544437c9aefc789161b988696f59a305a","whole report pin");
 const raw=new Uint8Array(meta.identity.bytes);
 for(let i=0;i<3;i++){
  const p=rows[i+1].data,length=Math.min(12288,raw.length-i*12288);
  need(p.component==="wait4"&&p.name==="report.json"&&p.index===i&&p.offset===i*12288&&typeof p.base64==="string"&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(p.base64),"ordered part");
  const b=H.decode64Data(p.base64);
  need(b.length===length&&H.encode64Data(b)===p.base64&&H.identityData(b).sha256===p.sha256,"canonical part bytes/hash");
  raw.set(b,p.offset);
 }
 const identity=H.identityData(raw);for(const k of["bytes","sha256","git_blob"])need(identity[k]===meta.identity[k],"whole bytes");
 need(same(rows[5].data,{component:"wait4",name:"subject.o"})&&same(rows[6].data,{component:"wait4",name:"native"}),"missing original subject outputs");
 const text=decodeURIComponent(Array.from(raw,b=>"%"+b.toString(16).padStart(2,"0")).join(""));
 need(same(H.identityData(H.utf8Data(text)),identity),"strict UTF8 roundtrip");
 return {text,identity,records:7,parts:3,first_log_line:rows[0].line,last_log_line:rows[6].line,missing:["subject.o","native"],original_JSON_reserialized:false};
}
