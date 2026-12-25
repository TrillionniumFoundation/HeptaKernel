(function restoreOntoGitReceiptCapsule(capsule,textByGit,I){
 function need(v,m){if(!v)throw Error(m);}
 function exact(value,id,label){need(typeof value==="string",label+" string");const got=I.identity(value);for(const k of ["bytes","sha256","git_blob"])need(got[k]===id[k],label+" "+k);return value;}
 function restore(x){need(x&&Array.isArray(x.parts),"factor parts");let s="";for(const p of x.parts){if(typeof p==="string"){s+=p;continue;}need(p&&Object.keys(p).sort().join(",")==="git_blob,json_escape_layers","factor schema");let t=textByGit[p.git_blob];need(typeof t==="string"&&I.identity(t).git_blob===p.git_blob,"actual factor Git");need(Number.isInteger(p.json_escape_layers)&&p.json_escape_layers>=0&&p.json_escape_layers<=3,"escape layers");for(let i=0;i<p.json_escape_layers;i++)t=JSON.stringify(t).slice(1,-1);s+=t;}return exact(s,x.identity,"restored original serialized");}
 need(capsule.schema==="heptakernel.bitmap-onto.original-git-receipts.factored.v1","capsule schema");
 return capsule.records.map(r=>({role:r.role,operation:r.operation,original_request_text:restore(r.original_request),original_response_text:restore(r.original_response)}));
})