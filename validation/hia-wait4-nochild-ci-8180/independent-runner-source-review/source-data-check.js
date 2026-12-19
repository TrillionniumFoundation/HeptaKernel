function reviewWait4RunnerSource(input,util) {
 "use strict";
 let checks=0;
 const need=(x,m)=>{if(!x)throw Error(m);checks++;};
 const canon=x=>x&&typeof x==="object"?(Array.isArray(x)?x.map(canon):Object.fromEntries(Object.keys(x).sort().map(k=>[k,canon(x[k])]))):x;
 const same=(a,b)=>JSON.stringify(canon(a))===JSON.stringify(canon(b));
 const id=s=>util.identityData(util.utf8Data(s));
 const text=r=>{const v=input[r];need(typeof v?.raw==="string","full text/"+r);need(same(id(v.raw),v.id),"whole identity/"+r);return v.raw;};
 const json=r=>JSON.parse(text(r));
 const source=text("runner"),parent=text("parent"),relation=json("relation"),request=json("request");
 let forward=parent;need(relation.context_count===relation.edits.length,"context count");
 for(const [i,e] of relation.edits.entries()){need(e.before.length>0&&e.after.length>0&&forward.split(e.before).length===2,"forward unique/"+i);forward=forward.replace(e.before,e.after);}
 need(forward===source,"whole forward");let reverse=source;
 for(let i=relation.edits.length-1;i>=0;i--){const e=relation.edits[i];need(reverse.split(e.after).length===2,"reverse unique/"+i);reverse=reverse.replace(e.after,e.before);}
 need(reverse===parent,"whole reverse");
 const defs=s=>{const starts=[...s.matchAll(/^def ([A-Za-z_]\w*)\(/gm)],out={};for(let i=0;i<starts.length;i++){let body=s.slice(starts[i].index,i+1<starts.length?starts[i+1].index:s.length);const tail=body.indexOf("\nif __name__");if(tail>=0)body=body.slice(0,tail);need(!Object.hasOwn(out,starts[i][1]),"distinct function");out[starts[i][1]]=body.replace(/\n+$/,"\n");}return out;};
 const current=defs(source),old=defs(parent),owner=defs(text("owner")),frame=defs(text("frame"));
 const retained=["need","identity","canonical_object","owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal","exact_id","read_whole","json_data","relative","under","tree_rows","charge","put","put_json","functions_in","child_limits","invoke"];
 for(const n of retained)need(current[n]===old[n],"retained/"+n);
 for(const n of ["owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal"])need(current[n]===owner[n],"original owner/"+n);
 for(const n of ["need","identity","canonical_object"])need(current[n]===frame[n],"original frame/"+n);
 const literal=n=>{const m=source.match(new RegExp("^"+n+" = json\\.loads\\((\"(?:[^\"\\\\]|\\\\.)*\")\\)$","m"));need(!!m,"frozen literal/"+n);return JSON.parse(JSON.parse(m[1]));};
 const expected=literal("EXPECTED").wait4,limits=literal("LIMITS"),recovery=literal("RECOVERY_POLICY"),pins=literal("ARCHIVE_INPUTS");
 need(request.schema==="heptakernel.hia-wait4-nochild-ci-request.v1"&&!Object.hasOwn(request,"draft_status"),"final request");
 need(same(request.limits,limits)&&same(request.recovery_policy,recovery),"fixed limits and restoration");
 const choice=request.components.wait4;need(same(Object.keys(request.components),["wait4"]),"only wait4");
 need(same(choice.metadata,expected.metadata_shape)&&same(choice.profile,expected.profile)&&same(choice.expected_summary,expected.summary),"six exact ABI records/profile/summary");
 need(same({bytes:request.files.runner.bytes,sha256:request.files.runner.sha256,git_blob:request.files.runner.git_blob},id(source)),"request binds runner");
 need(Object.keys(request.files).length===16,"sixteen inputs");
 let selectedBytes=0;const paths=new Set();
 for(const [role,row] of Object.entries(request.files)){need(same(Object.keys(row).sort(),["path","mode","bytes","sha256","git_blob"].sort())&&row.mode===420&&Number.isSafeInteger(row.bytes),"complete source row/"+role);need(!paths.has(row.path),"distinct source path/"+role);paths.add(row.path);selectedBytes+=row.bytes;if(pins[role])need(same(pins[role],{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob}),"fixed provenance/"+role);if(input["role/"+role])need(same(id(text("role/"+role)),{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob}),"whole role/"+role);}
 const manifest=json("archive_manifest"),bootstrap=json("bootstrap_report"),qualification=json("qualification_report"),custody=json("custody_report"),lock=json("compiler_lock");
 need(manifest.schema==="heptakernel.native-hia-static-disjoint-raw-manifest.v1"&&manifest.archive==="native-hia-static-disjoint-raw.tar.xz","original manifest schema");
 const members=Object.entries(manifest.files);need(members.length===731&&manifest.file_count===731,"731 files");
 let total=0,selected=0,bytes=0;const modes={};
 for(const [name,row] of members){need(!name.startsWith("/")&&!name.includes("\\")&&name.split("/").every(x=>x&&x!=="."&&x!==".."),"original safe path/"+name);need(same(Object.keys(row).sort(),["bytes","mode","sha256"])&&Number.isSafeInteger(row.bytes)&&row.bytes>=0&&row.bytes<=67108864&&/^0o[0-7]{3,4}$/.test(row.mode)&&/^[0-9a-f]{64}$/.test(row.sha256),"original exact row/"+name);total+=row.bytes;if(name.startsWith("bootstrap/")){selected++;bytes+=row.bytes;modes[row.mode]=(modes[row.mode]||0)+1;}}
 need(total===54950668&&manifest.total_raw_bytes===total&&selected===42&&bytes===9063145,"complete original/selected sums");
 need(same(modes,{"0o644":38,"0o755":4})&&recovery.copied_mode===384&&recovery.new_execution_copy_mode===320,"old modes versus new copies");
 for(const [report,prefix,n] of [[bootstrap,"bootstrap/inputs/",22],[qualification,"qualification/inputs/",51]]){need(Object.keys(report.source_inputs).length===n,"historical input count");need(same(members.filter(([p])=>p.startsWith(prefix)).map(([p])=>p.slice(prefix.length)).sort(),Object.keys(report.source_inputs).sort()),"historical complete input set");for(const [path,sha] of Object.entries(report.source_inputs))need(manifest.files[prefix+path].sha256===sha,"historical source member/"+prefix+path);}

 for(const [member,role] of [["bootstrap/report.json","bootstrap_report"],["qualification/report.json","qualification_report"],["bootstrap/inputs/compatibility/hia-link-disjoint-toolchain-lock.json","compiler_lock"]]){const a=id(text(role)),b=manifest.files[member];need(a.bytes===b.bytes&&a.sha256===b.sha256,"complete report/lock manifest/"+member);}
 need([bootstrap.status,qualification.status,custody.status].every(x=>x==="PASS"),"historical report status");
 need(bootstrap.schema==="heptakernel.hia-link-disjoint-bootstrap.v1"&&qualification.schema==="heptakernel.native-hia-link-disjoint.v1"&&custody.schema==="heptakernel.native-hia-static-disjoint-evidence.v1","historical schemas");
 const digest="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";
 need([bootstrap.compiler_sha256,qualification.compiler_qualification.compiler_sha256,custody.compiler_sha256,lock.compiler_sha256].every(x=>x===digest),"disjoint compiler chain");
 need([bootstrap.compiler_source_sha256,qualification.compiler_qualification.compiler_source_sha256,custody.compiler_source_sha256].every(x=>x===lock.compiler_source_sha256),"self source chain");
 need(bootstrap.seed_source_sha256===custody.seed_source_sha256&&bootstrap.seed_source_sha256===lock.seed_source_sha256,"seed chain");
 need(bootstrap.upstream.commit===qualification.upstream.commit&&bootstrap.upstream.commit===lock.core_authoring_commit,"Core commit chain");
 need(qualification.compiler_qualification.report_sha256===id(text("bootstrap_report")).sha256,"qualification full report binding");
 const stageNames=["compiler-seed","compiler","compiler-rebuilt-1","compiler-rebuilt-2"];
 need(same(bootstrap.stages.map(x=>x.name),stageNames),"historical four stages");
 for(let i=0;i<4;i++){const name=stageNames[i],stage=bootstrap.stages[i],binary=manifest.files["bootstrap/"+name],out=manifest.files["bootstrap/"+name+".stdout"],err=manifest.files["bootstrap/"+name+".stderr"];
 need(stage.exit===0&&stage.bytes===853923&&stage.sha256===digest&&stage.empty_path===true,"historical terminal/"+name);
 need(binary.bytes===853923&&binary.sha256===digest&&binary.mode==="0o755"&&out.bytes===853923&&out.sha256===digest&&out.mode==="0o644"&&err.bytes===0&&err.sha256===id("").sha256,"historical binary and streams/"+name);
 need(stage.producer_sha256===(i===0?lock.native_producer_sha256:digest)&&stage.source_sha256===(i===0?lock.seed_source_sha256:lock.compiler_source_sha256),"historical producer/source/"+name);}
 need(manifest.files["bootstrap/candidate/candidate-seed.hepta"].sha256===lock.seed_source_sha256&&manifest.files["bootstrap/candidate/candidate-self.hepta"].sha256===lock.compiler_source_sha256,"historical seed/self manifest");
 need(bootstrap.all_four_native_executables_byte_identical===true&&bootstrap.native_successor_rebuilds===3&&bootstrap.source_and_producer_reread_unchanged===true&&bootstrap.guest_executions===0&&qualification.all_sources_and_compilers_reread_unchanged===true&&qualification.unchanged_HIALVW01_contract===true&&qualification.guest_executions===0,"historical gates retained");
 const stdout=text("expected_stdout"),lines=stdout.split("\n"),summary={status:"PASS"};
 need(id(stdout).bytes===318&&lines.length===6&&lines[5]===""&&lines[0]==="PASS wait4 nochild bridge candidate","318 bytes/five nonempty LF lines");
 const groups=[["entries","wait","identity","shape","stopped","frame"],["reference","full_rax","root_checks","root_bytes","external_calls"],["echild","einval","esrch","scope_enosys","empty_wait_model","copyouts"],["rng","fingerprint"]];
 for(let i=0;i<4;i++){const words=lines[i+1].split(" ");need(words.length===groups[i].length,"exact field count/"+i);for(let j=0;j<words.length;j++){const [k,v,...rest]=words[j].split("=");need(k===groups[i][j]&&rest.length===0,"field order/"+k);need(i===3?/^[0-9a-f]{16}$/.test(v):/^(0|[1-9][0-9]*)$/.test(v),"canonical value/"+k);summary[k]=i===3?v:Number(v);}}
 need(same(summary,choice.expected_summary),"all expected summary values");
 const encoded=Array(1952).fill(0),u64=(at,x)=>{let n=BigInt(x);for(let k=0;k<8;k++){encoded[at+k]=Number(n&255n);n>>=8n;}need(n===0n,"u64 field/"+at);};
 [..."HIALVW01"].forEach((c,i)=>encoded[i]=c.charCodeAt(0));u64(8,1);u64(16,6);u64(24,320);
 const ordered=[...choice.metadata.source_export_order,...choice.metadata.source_import_order];
 for(let i=0;i<6;i++){const name=ordered[i],r=(i<2?choice.metadata.exports:choice.metadata.imports)[name],at=32+320*i;[i<2?2:1,name.length,r.parameters.length,r.result,r.effects].forEach((x,j)=>u64(at+8*j,x));r.parameters.forEach((x,j)=>u64(at+40+8*j,x));[...name].forEach((c,j)=>encoded[at+168+j]=c.charCodeAt(0));u64(at+296,i+2);u64(at+304,r.call_sites);u64(at+312,r.contract);}
 need(encoded.map(x=>x.toString(16).padStart(2,"0")).join("")+"\n"===text("expected_metadata"),"all1952 metadata bytes");
 const restore=current.restore_original;
 need(restore.indexOf('ctx["restoration_progress"]["all731_verified"] = True')<restore.indexOf('for name in sorted(selected_bytes):'),"all731 before42 copy loop");
 for(const phrase of ['decoder.eof and not decoder.unused_data','member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None','member.mode == int(fixed["mode"], 8)','set(seen) == set(expected)','last_end + 1024 <= len(expanded)','expanded[last_end:] == bytes(len(expanded) - last_end)','max_length=MAX_FILE + 1','memlimit=128 * 1024 * 1024','count <= 4096'])need(restore.includes(phrase),"complete archive gate/"+phrase);
 need((source.match(/subprocess\.Popen\(/g)||[]).length===1&&(current.run_component.match(/invoke\(ctx,/g)||[]).length===4,"one Popen/four explicit subjects");
 need(!source.includes("tar.extractall(")&&!source.includes("tar.extract(")&&!source.includes("os.system(")&&!source.includes("shell=True"),"no broad extraction/shell subject");
 need(current.run_component.indexOf('stdout == ctx["expected_stdout"]')>=0&&current.run_component.indexOf('stdout == ctx["expected_stdout"]')<current.run_component.indexOf('summary = parse_fixture_stdout(stdout)'),"whole stdout first");
 return {schema:"heptakernel.wait4-runner-independent-source-data-review.v1",status:"SOURCE_DATA_RELATIONS_PASS_NOT_EXECUTED",checks,source:id(source),parent:id(parent),request:id(text("request")),contexts:relation.edits.length,whole_forward_inverse:true,retained_whole_functions:Object.fromEntries(retained.map(n=>[n,id(current[n])])),original_owner_functions:4,original_frame_functions:3,request_roles:16,selected_repository_bytes:selectedBytes,original_archive_files:731,original_archive_bytes:total,selected_bootstrap_files:selected,selected_bootstrap_bytes:bytes,original_bootstrap_modes:modes,new_custody_mode:384,new_compiler_mode:320,historical_source_inputs:73,historical_compiler_stages:4,expected_stdout:id(stdout),expected_summary:summary,metadata:util.identityData(encoded),scope:"Independent complete text and saved JSON/manifest relations only; no execution of candidate, restoration, Python parser or historical tools.",execution:{runner:0,restorer:0,archive_decompression:0,Python_AST:0,HIA_compiler:0,GCC:0,native:0,guest:0,refs:0}};
}
