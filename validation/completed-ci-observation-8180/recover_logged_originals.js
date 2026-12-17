function recoverLoggedFiles(log,prefix,H){
 const files=new Map(),need=(v,m)=>{if(!v)throw Error(m);};
 for(const line of log.split("\n")){
  const match=line.match(/^\uFEFF?\d{4}-\d\d-\d\dT[0-9:.]+Z (.*)$/);if(!match)continue;
  const text=match[1];
  if(text.startsWith(prefix+"_FILE_V1 ")){
   const m=JSON.parse(text.slice((prefix+"_FILE_V1 ").length));
   need(m.encoding==="base64"&&Number.isSafeInteger(m.parts)&&m.parts>=0&&m.parts<10000,"bounded file");
   need(m.part_chars===4096&&m.parts===Math.ceil(Math.ceil(m.bytes/3)*4/4096),"exact extent");
   need(!files.has(m.name),"unique file");files.set(m.name,{meta:m,parts:[]});
  }else if(text.startsWith(prefix+"_PART_V1 ")){
   const m=JSON.parse(text.slice((prefix+"_PART_V1 ").length)),f=files.get(m.name);
   need(f&&m.parts===f.meta.parts&&m.index===f.parts.length,"ordered unique parts");
   need(typeof m.base64==="string"&&m.base64.length<=4096,"bounded part");f.parts.push(m.base64);
  }
 }
 need(files.size>0,"files exist");const out=[];
 for(const f of files.values()){
  need(f.parts.length===f.meta.parts,"complete parts");const base64=f.parts.join("");
  need(base64.length===Math.ceil(f.meta.bytes/3)*4,"encoding extent");
  const raw=new Uint8Array(f.meta.bytes);let pos=0;
  for(let at=0;at<base64.length;at+=480000){const part=H.decode64Data(base64.slice(at,at+480000));raw.set(part,pos);pos+=part.length;}
  const identity=H.identityData(raw);
  need(pos===raw.length,"decoded extent");for(const k of ["bytes","sha256","git_blob"])need(identity[k]===f.meta[k],"exact identity");
  let text=null;if(!f.meta.name.endsWith(".gz")){let latin="";for(let i=0;i<raw.length;i+=16384)latin+=String.fromCharCode(...raw.subarray(i,i+16384));text=decodeURIComponent(escape(latin));}
  out.push({name:f.meta.name,identity,base64,text});
 }
 return out;
}