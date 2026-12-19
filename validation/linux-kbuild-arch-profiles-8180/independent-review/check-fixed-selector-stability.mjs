// SPDX-License-Identifier: MIT
// Independent lexical/read-write proof for pinned selector sources; no project Python or Make execution.
import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';
const need=(v,m)=>{if(!v)throw Error(m);};
const id=b=>({bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex'),git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+b.length+'\0')).update(b).digest('hex')});
const [repo,out]=process.argv.slice(2);need(repo&&out&&process.argv.length===4,'repo fresh-output');
const read=p=>{const s=fs.lstatSync(p);need(s.isFile()&&!s.isSymbolicLink()&&s.size<=1048576,'regular bounded input');const b=fs.readFileSync(p);need(b.length===s.size,'whole read');return b;};
const mp=path.join(repo,'validation/linux-kbuild-arch-profiles-8180/sources.json'),mb=read(mp),manifest=JSON.parse(mb);need(id(mb).git_blob==='049b5e423c849031cbc276469b6b35be718de054','manifest pin');
const files=new Map();for(const x of manifest.sources){const b=read(path.join(repo,x.repository_path)),h=id(b);for(const k of ['bytes','sha256','git_blob'])need(h[k]===x[k],'whole source '+x.key);files.set(x.key,b);}
need(files.size===34&&[...files.values()].reduce((n,b)=>n+b.length,0)===255646,'whole fixed set');
const focus=new Set(['ARCH','SUBARCH','SRCARCH','HEADER_ARCH','UTS_MACHINE','cross_compiling','KBUILD_DEFCONFIG','ARCH_DIR','HOST_DIR','uname']),archFocus=new Set([...focus].filter(x=>!['UTS_MACHINE','cross_compiling'].includes(x)));
function clean(s){for(let i=0;i<s.length;i++)if(s[i]==='#'){let c=0;for(let j=i-1;j>=0&&s[j]==='\\';j--)c++;if(c%2===0)return s.slice(0,i).trim();}return s.trim();}
function dependencies(s){const names=new Set([...s.matchAll(/\$\(([A-Za-z_][A-Za-z0-9_]*)\)/g)].map(m=>m[1]));const m=s.match(/^(?:ifdef|ifndef)\s+([A-Za-z_][A-Za-z0-9_]*)$/);if(m)names.add(m[1]);return [...names].sort();}
function scan(text,key,selected,offset=0){
 const lines=text.split('\n'),frames=[],rows=[];let defines=0;
 for(let i=0;i<lines.length;i++){const first=i;let raw=lines[i];while(raw.endsWith('\\')){need(++i<lines.length,'continuation');raw=raw.slice(0,-1)+' '+lines[i].trimStart();}const s=clean(raw),line=first+1+offset;if(!s)continue;
 if(/^(?:(?:override|export)\s+)?define(?:\s|$)/.test(s)){defines++;continue;}if(s==='endef'){need(defines>0,'endef');defines--;continue;}if(defines)continue;
 if(/^(ifeq|ifneq|ifdef|ifndef)(?:\s|\()/.test(s)){frames.push([{source:key,line,text:s,reads:dependencies(s),start:rows.length}]);continue;}
 if(s==='else'||s.startsWith('else ')){need(frames.length,'else');const tail=s.slice(4).trim();if(tail)frames.at(-1).push({source:key,line,text:tail,reads:dependencies(tail),start:rows.length});continue;}
 if(s==='endif'){need(frames.length,'endif');frames.pop();continue;}
 const a=s.match(/^(?:(export|override)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(:=|\?=|\+=|=)\s*(.*)$/);
 if(a&&selected.has(a[2]))rows.push({source:key,line,name:a[2],operator:a[3],expression:a[4],reads:dependencies(a[4]),guards:frames.flat().map(x=>({...x})),text:s});
 }
 need(!frames.length&&!defines,'closed structure '+key);
 const guardReads=[];for(let i=0;i<rows.length;i++)for(const g of rows[i].guards){const writes=rows.slice(g.start,i).filter(r=>g.reads.includes(r.name));guardReads.push({assignment:rows[i].source+':'+rows[i].line,condition:g.source+':'+g.line,reads:g.reads,intervening_writes:writes});}
 return {source:key,rows,guardReads};
}
const text=k=>files.get(k).toString('utf8'),rootLines=text('Makefile').split('\n');const first=rootLines.findIndex(l=>/^ARCH\s+\?=/.test(l)),last=rootLines.findIndex(l=>/^KCONFIG_CONFIG\s+\?=/.test(l));need(first===405&&last===437,'root selector span');
const sub=scan(text('scripts/subarch.include'),'scripts/subarch.include',new Set(['SUBARCH'])),root=scan(rootLines.slice(first,last).join('\n'),'Makefile',focus,first);
const arch=manifest.arch_directories.map(a=>scan(text('arch/'+a+'/Makefile'),'arch/'+a+'/Makefile',archFocus)),fallback=scan(text('scripts/kconfig/Makefile'),'scripts/kconfig/Makefile',new Set(['KBUILD_DEFCONFIG']));
const programs=[sub,root,...arch,fallback],assignments=programs.flatMap(p=>p.rows),guards=programs.flatMap(p=>p.guardReads),delayed=assignments.filter(r=>['=','?='].includes(r.operator));
need(programs.length===24&&assignments.length===40&&guards.length===24,'independent whole selected inventory');
need(delayed.length===2&&delayed[0].source==='Makefile'&&delayed[0].name==='ARCH'&&delayed[0].operator==='?='&&delayed[0].expression==='$(SUBARCH)'&&delayed[1].source==='arch/hexagon/Makefile'&&delayed[1].name==='KBUILD_DEFCONFIG'&&delayed[1].operator==='='&&delayed[1].expression==='comet_defconfig','exact delayed assignments');
need(![...root.rows.slice(1),...arch.flatMap(p=>p.rows),...fallback.rows].some(r=>r.name==='SUBARCH'),'no later selected dependency write');
need(guards.every(g=>g.intervening_writes.length===0),'fixed selected guard dependency stability');
const authorPath=path.join(repo,'validation/linux-kbuild-arch-profiles-8180/selector-stability-proof.json'),authorRaw=read(authorPath),author=JSON.parse(authorRaw);need(id(authorRaw).git_blob==='ee464f238706cb9f82d8ad16e85ea50347e86c52','author proof pin');
const normalized=guards.map(g=>({assignment:g.assignment,condition:g.condition,reads:g.reads})).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b))),reported=author.guard_reads.map(g=>({assignment:g.assignment_location.source+':'+g.assignment_location.line,condition:g.condition.location.source+':'+g.condition.location.line,reads:g.dependencies})).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
need(JSON.stringify(normalized)===JSON.stringify(reported),'independent guard relation inventory equals complete author proof');
for(const x of manifest.sources)need(read(path.join(repo,x.repository_path)).equals(files.get(x.key)),'whole source reread');
need(read(mp).equals(mb)&&read(authorPath).equals(authorRaw),'manifest/proof reread');
const result={schema:'heptakernel.arch-selector-fixed-stability-independent.v1',status:'PASS_FIXED_DIRECT_SOURCE_STABILITY_ONLY',source_manifest:id(mb),author_proof:id(authorRaw),programs:24,assignments:40,guard_reads:24,delayed_assignments:delayed,guard_relations:guards,all_selected_assignments:assignments,whole_sources:34,whole_source_bytes:255646,no_later_selected_SUBARCH_write:true,no_guard_dependency_changed_before_any_selected_body_assignment:true,independent_inventory_matches_author_proof:true,limits:{generic_recursive_Make_semantics_implemented:false,generic_condition_entry_snapshot_semantics_implemented:false,full_transitive_includes_resolved:false,full_Make_or_Kconfig_evaluated:false},execution:{candidate_Python:0,original_project_method:0,make:0,shell_macro:0,compiler:0,native:0}};
const raw=Buffer.from(JSON.stringify(result,null,2)+'\n');fs.writeFileSync(out,raw,{flag:'wx',mode:0o644});need(read(out).equals(raw),'result readback');console.log(JSON.stringify({status:result.status,result:id(raw),programs:24,assignments:40,guard_reads:24,candidate_executions:0}));
