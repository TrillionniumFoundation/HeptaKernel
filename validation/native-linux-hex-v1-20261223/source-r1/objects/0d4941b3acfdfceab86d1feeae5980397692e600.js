async function publishExactRows(key,rows,message,retained,globalPrefix){
 const I=eval(load("recovery-integrity-helpers").content),U=I.U,T=eval("("+load("root-git-tree-source")+")"),R=eval("("+load("root-git-resolve-source")+")"),repo="TrillionniumFoundation/HeptaKernel",head=load("current-published-head"),base=load("current-published-tree");
 if(new Set(rows.map(r=>r.path)).size!==rows.length)throw Error("duplicate publication paths");
 const before=await tools.mcp__codex_apps__github_fetch({url:"https://api.github.com/repos/"+repo+"/git/ref/heads/main"});store(key+"-main-before-original",before);if(before.isError||JSON.parse(U(before).content).object.sha!==head)throw Error("fresh main differs");
 for(const row of rows){const f=await R(base,row.path);if((f?.sha??null)!==row.expected_old_blob||(f&&f.mode!==row.mode))throw Error("preimage "+row.path);}
 const contents=load(key+"-exact-content-map"),limit=3000000,batches=[];let batch=[],encoded=2;
 if(!contents||typeof contents!=="object")throw Error("missing exact text map");
 for(const row of rows){
  const text=contents[row.sha];if(typeof text!=="string"||I.identity(text).git_blob!==row.sha)throw Error("exact tree content "+row.path);
  const entry={path:row.path,mode:row.mode,type:row.type,content:text},bytes=I.utf8(JSON.stringify(entry)).length;
  if(bytes+2>limit)throw Error("single text entry exceeds bounded tree payload "+row.path);
  if(batch.length&&encoded+1+bytes>limit){batches.push(batch);batch=[];encoded=2;}
  encoded+=(batch.length?1:0)+bytes;batch.push(entry);
 }
 if(batch.length)batches.push(batch);
 store(key+"-inline-tree-batch-plan",batches.map((b,index)=>({index,paths:b.map(x=>x.path),encoded_entry_array_bytes:I.utf8(JSON.stringify(b)).length})));
 let intermediate=base;
 for(let i=0;i<batches.length;i++){
  if(load(key+"-inline-tree-batch-"+i+"-dispatched"))throw Error("tree batch already dispatched; inspect original before resuming");
  const request={repository_full_name:repo,base_tree_sha:intermediate,tree_elements:batches[i]};
  store(key+"-inline-tree-batch-"+i+"-request",request);store(key+"-inline-tree-batch-"+i+"-dispatched",true);
  const tr=await tools.mcp__codex_apps__github_create_tree(request);store(key+"-inline-tree-batch-"+i+"-original",tr);
  if(tr.isError)throw Error("exact inline tree batch error "+i);
  intermediate=U(tr).sha;store(key+"-inline-tree-batch-"+i+"-tree",intermediate);
 }
 const tree=intermediate;store(key+"-created-tree",tree);
 const changes=[];
 async function walk(a,b,prefix){if(a===b)return;const rr=await Promise.allSettled([a?T(a):Promise.resolve({tree:[]}),b?T(b):Promise.resolve({tree:[]})]);if(rr.some(x=>x.status!=="fulfilled"))throw Error("full changed tree unavailable");const aa=new Map(rr[0].value.tree.map(x=>[x.path,x])),bb=new Map(rr[1].value.tree.map(x=>[x.path,x]));for(const n of [...new Set([...aa.keys(),...bb.keys()])].sort()){const x=aa.get(n),y=bb.get(n),p=prefix?prefix+"/"+n:n;if(x?.sha===y?.sha&&x?.mode===y?.mode&&x?.type===y?.type)continue;if((x?.type==="tree"||!x)&&(y?.type==="tree"||!y))await walk(x?.sha,y?.sha,p);else changes.push({path:p,before:x?{sha:x.sha,mode:x.mode,type:x.type}:null,after:y?{sha:y.sha,mode:y.mode,type:y.type}:null});}}
 await walk(base,tree,"");if(changes.length!==rows.length)throw Error("unexpected changed path count");
 for(const d of changes){const w=rows.find(r=>r.path===d.path);if(!w||(d.before?.sha??null)!==w.expected_old_blob||d.after?.sha!==w.sha||d.after.mode!==w.mode||d.after.type!==w.type)throw Error("unexpected tree change "+d.path);}
 const retainedChecks=[];for(const[path,pin]of Object.entries(retained||{})){const e=await R(tree,path);if(!e||e.sha!==pin.git_blob||(pin.bytes!==undefined&&e.size!==pin.bytes)||e.mode!=="100644")throw Error("final retained source "+path);retainedChecks.push({path,sha:e.sha});}
 store(key+"-full-tree-diff",changes);store(key+"-final-source-checks",retainedChecks);
 const cc=await tools.mcp__codex_apps__github_create_commit({repository_full_name:repo,parent_sha:head,tree_sha:tree,message});store(key+"-commit-create-original",cc);if(cc.isError)throw Error("commit create error");const commit=U(cc).sha;store(key+"-created-commit",commit);
 const cg=await tools.mcp__codex_apps__github_fetch({url:"https://api.github.com/repos/"+repo+"/git/commits/"+commit});store(key+"-commit-read-original",cg);if(cg.isError)throw Error("commit GET error");const c=JSON.parse(U(cg).content);if(c.sha!==commit||c.tree.sha!==tree||c.parents.length!==1||c.parents[0].sha!==head)throw Error("commit binding");
 const cas=await tools.mcp__codex_apps__github_update_ref({repository_full_name:repo,branch_name:"main",expected_sha:head,sha:commit,force:false});store(key+"-main-CAS-original",cas);
 const ref=await tools.mcp__codex_apps__github_fetch({url:"https://api.github.com/repos/"+repo+"/git/ref/heads/main"});store(key+"-main-after-original",ref);if(cas.isError||U(cas).success!==true||ref.isError||JSON.parse(U(ref).content).object.sha!==commit)throw Error("publication uncertain: inspect original CAS and fresh main before any retry");
 store("current-published-head",commit);store("current-published-tree",tree);
 if(globalPrefix)for(const k of ["coverage","readme","ledger"]){store("current-"+k+"-sha",load(globalPrefix+"-new-"+k+"-sha"));store("current-"+k+"-text",load(globalPrefix+"-new-"+k+"-text"));store("current-"+k+"-identity",load(globalPrefix+"-new-"+k+"-identity"));}
 const result={parent:head,commit,tree,paths:rows.length,finalSourcePathsVerified:retainedChecks.length,confirmed:true};store(key+"-publication-result",result);return result;
}