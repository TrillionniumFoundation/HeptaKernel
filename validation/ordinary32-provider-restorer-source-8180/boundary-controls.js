function ordinary32RecoveryBoundaryControls(util, source, dependency, manifest) {
  "use strict";
  const rows=[], need=(v,m)=>{if(!v)throw Error(m);};
  function control(name,fn,expected){
    let observed,error=null;
    try{observed=fn();}catch(e){observed="REJECT";error=String(e.message||e);}
    const pass=JSON.stringify(observed)===JSON.stringify(expected);
    rows.push({name,expected,observed,error,pass});need(pass,name);
  }
  function name(raw,directory){
    need(typeof raw==="string"&&raw&&!raw.includes("\\")&&!raw.includes("\0"),"path bytes");
    need(!raw.startsWith("/"),"absolute");
    if(raw==="."||raw==="./"){need(directory,"root directory");return ".";}
    let value=raw.startsWith("./")?raw.slice(2):raw;
    if(directory&&value.endsWith("/"))value=value.slice(0,-1);
    need(value.length>0&&value.length<=512&&/^[A-Za-z0-9._/-]+$/.test(value),"alphabet");
    need(value.split("/").every(x=>x!==""&&x!=="."&&x!==".."),"components");
    return value;
  }
  function paxRecord(key,value){
    const body=key+"="+value+"\n";let n=body.length+2;
    while((String(n)+" "+body).length!==n)n=(String(n)+" "+body).length;
    return String(n)+" "+body;
  }
  function pax(data){
    need(data.length>0&&data.length<=65536&&Array.from(data,c=>c.charCodeAt(0)).every(x=>x<128),"ascii payload");
    let at=0;const result={};
    while(at<data.length){
      const space=data.indexOf(" ",at);
      need(space>at&&space<at+12,"length field");
      const digits=data.slice(at,space);
      need(/^[1-9][0-9]*$/.test(digits),"canonical length");
      const end=at+Number(digits);
      need(end<=data.length&&end>space+3&&data[end-1]==="\n","complete record");
      const body=data.slice(space+1,end-1),equal=body.indexOf("=");
      need(equal>0&&!body.includes("\0"),"key/value");
      const key=body.slice(0,equal),value=body.slice(equal+1);
      need(!Object.prototype.hasOwnProperty.call(result,key)&&["path","mtime","atime","ctime"].includes(key),"key allowlist");
      if(key==="path")need(value.length>0&&value.length<=512,"path length");
      else need(value.length<=64&&/^-?[0-9]+(?:\.[0-9]+)?$/.test(value),"decimal time");
      result[key]=value;at=end;
    }
    need(at===data.length,"complete payload");return result;
  }
  control("source complete identity",()=>util.identityData(util.utf8Data(source)),{
    bytes:29632,sha256:"952f3c2339a86ea7387f2e9d4705615bb6fcde51253f46e57161dd119592750e",git_blob:"84be73438bfecc6beceaf0faea29241d347450fc"});
  control("Python USTAR eight-byte literal",()=>source.includes('b"ustar\\x0000"'),true);
  control("no execution imports",()=>!/(?:^|\n)(?:import|from)\s+(?:ctypes|subprocess|multiprocessing|tarfile)\b/.test(source),true);
  control("full manifest count/sum",()=>[manifest.members.length,manifest.members.reduce((n,r)=>n+r.bytes,0)],[1583,52818184]);
  control("full manifest canonical names",()=>manifest.members.every(r=>name(r.path,false)===r.path),true);
  control("full manifest unique names",()=>new Set(manifest.members.map(r=>r.path)).size,1583);
  control("full manifest mode set",()=>Array.from(new Set(manifest.members.map(r=>r.mode))).sort(),["0644","0755"]);
  const selected=dependency.mandatory_selection.providers.concat(dependency.mandatory_selection.gates);
  const index=new Map(manifest.members.map(r=>[r.path,r]));
  control("complete selection index join",()=>selected.every(r=>{const v=index.get(r.archive_member);return v&&["bytes","mode","sha256"].every(k=>r[k]===v[k]);}),true);
  control("33selection byte sum",()=>[selected.length,selected.reduce((n,r)=>n+r.bytes,0)],[33,1437200]);
  control("provider order omits26",()=>dependency.mandatory_selection.providers.map(r=>r.index),Array.from({length:32},(_,i)=>i).filter(i=>i!==26));
  control("gate pair order",()=>dependency.mandatory_selection.gates.map(r=>r.role),["gate.o","gate.so"]);
  for(const [raw,directory,wanted] of [
    ["a/b.o",false,"a/b.o"],["./a/b.o",false,"a/b.o"],[".",true,"."],["./",true,"."],
    ["a/b/",true,"a/b"],["./a/b/",true,"a/b"],["/",true,"REJECT"],["/a/",true,"REJECT"],
    ["../a",false,"REJECT"],["./../a",false,"REJECT"],["a/../b",false,"REJECT"],
    ["a//b",false,"REJECT"],["a\\b",false,"REJECT"],["a\0b",false,"REJECT"],[".",false,"REJECT"],
    ["./",false,"REJECT"],["././",true,"REJECT"],["././a",false,"REJECT"],["a///",true,"REJECT"],
    ["a b",false,"REJECT"],["é",false,"REJECT"],["a/./b",false,"REJECT"]]){
    control("path "+JSON.stringify([raw,directory]),()=>name(raw,directory),wanted);
  }
  const longest=manifest.members.find(r=>r.path.length===166).path;
  control("166-byte local PAX path",()=>pax(paxRecord("path",longest)),{path:longest});
  control("local PAX decimal times",()=>pax(paxRecord("mtime","-1.25")+paxRecord("atime","0")),{mtime:"-1.25",atime:"0"});
  control("PAX duplicate key",()=>pax(paxRecord("path","a")+paxRecord("path","b")),"REJECT");
  control("PAX noncanonical length",()=>pax("0"+paxRecord("path","a")),"REJECT");
  control("PAX no newline",()=>pax(paxRecord("path","a").slice(0,-1)),"REJECT");
  control("PAX trailing byte",()=>pax(paxRecord("path","a")+"x"),"REJECT");
  control("PAX truncated record",()=>pax("999 path=a\n"),"REJECT");
  control("PAX sparse key",()=>pax(paxRecord("GNU.sparse.size","1")),"REJECT");
  control("PAX size override",()=>pax(paxRecord("size","0")),"REJECT");
  control("PAX link override",()=>pax(paxRecord("linkpath","a")),"REJECT");
  control("PAX nonfinite time",()=>pax(paxRecord("mtime","NaN")),"REJECT");
  control("PAX oversized time",()=>pax(paxRecord("mtime","1".repeat(65))),"REJECT");
  control("PAX empty path",()=>pax(paxRecord("path","")),"REJECT");
  control("PAX absolute effective path",()=>name(pax(paxRecord("path","/a")).path,false),"REJECT");
  control("PAX parent effective path",()=>name(pax(paxRecord("path","a/../b")).path,false),"REJECT");
  control("PAX nonASCII metadata",()=>pax(paxRecord("path","é")),"REJECT");
  return {schema:"heptakernel.ordinary32-recovery-synthetic-boundaries.v1",
    status:"PASS_SYNTHETIC_FORMAT_MODEL_ONLY",checks:rows.length,
    accepted:rows.filter(r=>r.expected!=="REJECT").length,rejected:rows.filter(r=>r.expected==="REJECT").length,
    rows,python_execution:0,actual_archive_decompression:0,restored_original_members:0,subject_calls:0,
    limitation:"Independent JavaScript path/PAX model and exact source/retained-metadata identity checks. No Python restorer, XZ library, actual TAR archive, filesystem recovery, ELF parser, prelink gate, compiler, native fixture or guest was executed."};
}
