function reviewBddV3IoDelta(v2,v3,H){
 const need=(ok,m)=>{if(!ok)throw Error(m);},id=s=>H.identityData(H.utf8Data(s));
 need(id(v2).git_blob==="b6d2fbed87a89ca7db6c27713502fef1aaac2da0"&&id(v2).bytes===27865,"v2 identity");
 need(id(v3).git_blob==="0fc11c87e8c935ad706f0104b82ca91d6ecdd161"&&id(v3).bytes===28608,"v3 identity");
 const p2=v2.indexOf("PINS = "),p3=v3.indexOf("PINS = ");
 const pre2=v2.slice(0,p2),pre3=v3.slice(0,p3);
 need(pre3===pre2.replace("import json\n","import json\nimport os\n").replace("import resource\n","import resource\nimport shutil\n"),"two standard-library imports");
 const beforeDir="    out = args.output.resolve()\n    out.mkdir(parents=True, exist_ok=False)\n";
 const afterDir="    out = args.output.resolve()\n    require(out.parent.is_dir(), \"output parent must already exist\")\n    require(shutil.disk_usage(out.parent).free >= 64 << 20, \"insufficient output space before proof\")\n    out.mkdir(parents=False, exist_ok=False)\n";
 const beforeWrite='        (out/"result.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\\n")\n';
 const afterWrite='        encoded = (json.dumps(result, indent=2, sort_keys=True)+"\\n").encode("utf-8")\n'+
 '        require(len(encoded) <= 8 << 20, "result size bound")\n'+
 '        require(shutil.disk_usage(out).free >= 2*len(encoded)+(4 << 20), "insufficient space for complete result")\n'+
 '        temporary = out/"result.json.tmp"\n'+
 '        with temporary.open("xb") as stream:\n'+
 '            require(stream.write(encoded) == len(encoded), "complete result write")\n'+
 '            stream.flush()\n'+
 '            os.fsync(stream.fileno())\n'+
 '        os.replace(temporary, out/"result.json")\n'+
 '        require((out/"result.json").read_bytes() == encoded, "complete result readback")\n';
 const patches=[{area:"Only os/shutil imports",before:pre2,after:pre3},{area:"Fresh output parent and 64MiB preflight space",before:beforeDir,after:afterDir},{area:"Bounded atomic full result write",before:beforeWrite,after:afterWrite}];
 let forward=v2;for(const p of patches){need(forward.split(p.before).length===2,"unique forward "+p.area);forward=forward.replace(p.before,p.after);}
 need(forward===v3,"complete forward");
 let inverse=v3;for(const p of [...patches].reverse()){need(inverse.split(p.after).length===2,"unique inverse "+p.area);inverse=inverse.replace(p.after,p.before);}
 need(inverse===v2,"complete inverse");
 const main2=v2.indexOf("def main():"),main3=v3.indexOf("def main():");
 const maths2=v2.slice(p2,main2),maths3=v3.slice(p3,main3);need(maths2===maths3,"all mathematical source unchanged");
 return{schema:"heptakernel.ready-bdd-v3-io-source-delta-peer.v1",status:"PASS_EXACT_IO_ONLY_SOURCE_DELTA",before:id(v2),after:id(v3),patches:patches.map(p=>({...p,before_identity:id(p.before),after_identity:id(p.after)})),all_mathematical_source:id(maths2),complete_forward_inverse_equal:true,math_parse_prove_unchanged:true,CPU_seconds_unchanged:180,address_space_bytes_unchanged:1536*1024*1024,file_size_bytes_unchanged:16*1024*1024,result_bytes_cap:8*1024*1024,preflight_free_bytes:64*1024*1024,review_execution:{runtime:"new functions.exec V8 source text comparison only",author_checker_invocations:0,Python_calls:0,BDD_proofs:0,compiler_calls:0,native_calls:0,guest_calls:0},qualification:{whole_source_delta_verified:true,actual_new_model_execution:false,filesystem_space_or_write_failure_injection_performed:false,directory_entry_fsync_performed_by_author:false,complete_successful_outer_terminal_still_required:true}};
}