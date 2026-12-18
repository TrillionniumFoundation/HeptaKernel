function byteJhashCorrectedPeerData(d,u){
 const need=(x,m)=>{if(!x)throw Error(m);},p="validation/linux-jhash-checked-source-8180/",id=s=>u.identityData(u.utf8Data(s));
 const sr=JSON.parse(d[p+"source-relation.json"]),rr=JSON.parse(d[p+"reference-relation.json"]),cr=JSON.parse(d[p+"review-corrections.json"]),abi=JSON.parse(d["compatibility/linux-jhash-checked-abi.json"]);
 const hia=d["src/linux_jhash_checked.hepta.in"],parent=d[p+"inputs/linux_jhash2_checked.hepta.in"];
 let forward=parent,back=hia;
 for(const x of sr.complete_contexts){need(forward.split(x.before).length===2,"source context");need(id(x.before).git_blob===x.before_identity.git_blob&&id(x.after).git_blob===x.after_identity.git_blob,"source context pins");forward=forward.replace(x.before,x.after);}
 for(const x of [...sr.complete_contexts].reverse()){need(back.split(x.after).length===2,"reverse source context");back=back.replace(x.after,x.before);}
 need(forward===hia&&back===parent,"whole source inverse");
 const fullByBlob=new Map(Object.values(d).map(raw=>[id(raw).git_blob,raw]));
 for(const r of cr.relations){const old=fullByBlob.get(r.original.git_blob),now=fullByBlob.get(r.corrected.git_blob);need(typeof old==="string"&&typeof now==="string","complete correction files");need(old.split(r.context.before).length===2&&now.split(r.context.after).length===2,"one correction context");need(old.replace(r.context.before,r.context.after)===now&&now.replace(r.context.after,r.context.before)===old,"whole correction inverse");need(id(now).git_blob===r.whole_forward.git_blob&&id(old).git_blob===r.whole_inverse.git_blob,"correction endpoints");need(d[r.path]===now,"complete current correction file");}
 need(cr.relations.length===8&&cr.changes.provenance_labels.length===14,"correction count");
 need(id(hia).git_blob==="53404e8993042bb9eaf05e4eaf5ba8e9aef03329"&&id(d["tests/linux_jhash_reference.h"]).git_blob==="631a782aadbb3d46c8e82dc7c46846d6086c04ab","unchanged HIA/C");
 const byBlob=new Map(Object.values(d).map(raw=>[id(raw).git_blob,raw])),pieces={};
 for(const f of rr.ordered_complete_fragments){const full=byBlob.get(f.source_identity.git_blob);need(typeof full==="string","full upstream");const raw=String.fromCharCode(...u.utf8Data(full).slice(f.offset,f.offset+f.bytes));need(raw===f.raw&&id(raw).git_blob===f.git_blob,"whole reference fragment");pieces[f.name]=raw;}
 need(rr.assembly_order.map(n=>Object.hasOwn(pieces,n)?pieces[n]:rr[n]).join("")===d["tests/linux_jhash_reference.h"],"entire reference");
 const upstream=abi.evidence.upstream_files;need(upstream.length===12,"full12 upstream inputs");
 for(const row of upstream){need(!row.path.startsWith("reference/linux/")&&id(d[p+"upstream/"+row.path]).git_blob===row.git_blob,"upstream repository path");}
 for(const row of [...rr.ordered_complete_fragments,...abi.reference_adapter.unchanged_fragments])need(!row.source_path.startsWith("reference/linux/"),"normalized fragment path");
 const b=new Uint8Array(352),q=(o,x)=>{let v=BigInt(x);for(let j=0;j<8;j++){b[o+j]=Number(v&255n);v>>=8n;}need(v===0n,"qword");},asc=(o,s)=>{for(let j=0;j<s.length;j++)b[o+j]=s.charCodeAt(j);};
 asc(0,"HIALVW01");q(8,1);q(16,1);q(24,320);const name="native_linux_jhash_checked";q(32,2);q(40,name.length);q(48,3);q(56,1);q(64,10);[6,3,3].forEach((t,i)=>q(72+i*8,t));asc(200,name);q(328,2);q(336,0);q(344,1);
 const hex=[...b].map(x=>x.toString(16).padStart(2,"0")).join("")+"\n";need(hex===d[p+"expected-metadata.hex"],"all352 corrected metadata");need(u.identityData(b).git_blob==="91dbf609bb9013768676a9c8de0f540c5da3b1ec"&&abi.export.expected_metadata.git_blob===u.identityData(b).git_blob,"correct metadata binding");
 const oldHex=d[p+"history/core-01/expected-metadata.hex"];need(/^[0-9a-f]{704}\n$/.test(oldHex),"whole old hex");const old=Uint8Array.from(oldHex.trim().match(/../g).map(x=>parseInt(x,16))),diff=[];for(let i=0;i<352;i++)if(old[i]!==b[i])diff.push(i);need(diff.length>0,"old prediction rejected");
 need(String.fromCharCode(...old.slice(192,218))===name&&String.fromCharCode(...b.slice(200,226))===name,"exact name displacement");
 need([...b.slice(96,200),...b.slice(226,328)].every(x=>x===0),"full unused parameter and name padding");
 const schedules=[];const cases=[...pieces.jhash_complete.matchAll(/case\s+(\d+):\s+([abc])\s*\+=\s*(?:\(u32\))?k\[(\d+)\](?:<<(\d+))?;/g)].map(x=>[+x[1],x[2],+x[3],+(x[4]||0)]);need(cases.length===12,"all original tail cases");
 for(let r=1;r<=12;r++){const list=[];for(let j=r-1;j>=0;j--)list.push([j+1,"abc"[Math.floor(j/4)],j,8*(j%4)]);need(JSON.stringify(list)===JSON.stringify(cases.filter(x=>x[0]<=r)),"tail schedule");schedules.push({tail:r,reads:list});}
 const max=4294967295n,g=(max-1n)/12n,tail=max-12n*g;need(g===357913941n&&tail===3n&&12n*g+tail-1n===4294967294n,"maximum u32 extent");
 const counts={functions:[...hia.matchAll(/^fn /gm)].length,blocks:[...hia.matchAll(/^block /gm)].length,typed_operations:[...hia.matchAll(/^  \w+:\w+ = /gm)].length,private_calls:[...hia.matchAll(/= call\(/g)].length};need(JSON.stringify(counts)===JSON.stringify({functions:4,blocks:20,typed_operations:137,private_calls:17}),"whole source counts");
 return{schema:"heptakernel.byte-jhash-corrected-independent-peer-data.v1",status:"CORRECTED_SOURCE_REFERENCE_METADATA_PASS",source:id(hia),reference:id(d["tests/linux_jhash_reference.h"]),abi:id(d["compatibility/linux-jhash-checked-abi.json"]),corrected_metadata:u.identityData(b),old_metadata:u.identityData(old),old_metadata_rejected:true,changed_metadata_byte_offsets:diff,original_name_offset:192,correct_name_offset:200,parameter_slots:16,whole_source_contexts:3,whole_correction_contexts:8,normalized_provenance_labels:14,complete_upstream_files:12,complete_reference_fragments:7,source_counts:counts,all12_tail_schedules:schedules,maximum_domain:{length:String(max),groups:String(g),tail:String(tail),largest_read:"4294967294"},new_subject_calls:0,candidate_source_interpreted:false,author_checker_executed:false};
}
