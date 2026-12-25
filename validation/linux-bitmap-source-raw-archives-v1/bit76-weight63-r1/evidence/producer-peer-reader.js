function independentlyReviewSourceRawGzip(T,I,bindings){
 "use strict";
 const pins={
  "author": {
    "bytes": 15906,
    "git_blob": "1cf558d9d46db0c61b2894679cabebcb8decaf76",
    "mode": 420,
    "sha256": "9870c7970b40caf7f843bd916e3d1746124b03a8acef7d05fd75c9bca14273b5"
  },
  "bit76_assembler": {
    "bytes": 1986,
    "git_blob": "ca496ea92bd3de4bb48ddb45544c7e1d76f11a97",
    "mode": 420,
    "sha256": "2a895666e1a54cebc4b4cbaadbddb72a583f5e9c60b6cf2367f053087a5b5c3c"
  },
  "bit76_exact_projection": {
    "bytes": 10486,
    "git_blob": "03d886840a14c6c56634853d6ebff249da41881a",
    "mode": 420,
    "sha256": "ac893375435e8a950afb7b9f4eeaf7cce86e10e2ae3baded050cb49d46e74beb"
  },
  "bit76_pins": {
    "bytes": 1025,
    "git_blob": "21654277d9db3e554761874617ae9a19847c14a1",
    "mode": 420,
    "sha256": "c46739de05bf5d2e1917654cdcbb826b3ac2b2978fb4171e37824e46adec0706"
  },
  "bit76_program": {
    "bytes": 6407,
    "git_blob": "a6d091f1c0d7096becce5478ca6597e1f73fe70a",
    "mode": 420,
    "sha256": "9657e4acb267f506744b0d6031f02ae780cadac319c54a86a94ab2877a019501"
  },
  "bit76_spec": {
    "bytes": 8206,
    "git_blob": "b147ca31bed775d966c66c339012c14fa98ee2a9",
    "mode": 420,
    "sha256": "df667dbeb8559f645f4a4515ce803ee1ca2b32f3816522f86793784740a81463"
  },
  "bit_raw_domain": {
    "bytes": 4403,
    "git_blob": "f2dd82963b348f75392ce070904bb4e8b6d6fe3a",
    "mode": 420,
    "sha256": "f60ccb31f8e4619e76981d65a12d7577d7acb62fbb0858be93242660fadd71f0"
  },
  "bit_raw_goldens": {
    "bytes": 4411,
    "git_blob": "b263b0b15fbfd1aadd502596fe37bac39673cd2c",
    "mode": 420,
    "sha256": "dad628339fe17373353a988e5f8371b1417b9f756b5221a5ec5150f6fae77ac5"
  },
  "bit_raw_observations": {
    "bytes": 4452,
    "git_blob": "0665d6a211108b8ea15e2f83ad8233d8df1d5d8c",
    "mode": 420,
    "sha256": "ae0a9dff50eae1e883e7da4d73db6dc30ebfa00762f7eeab95f6548243737914"
  },
  "bit_raw_refusals": {
    "bytes": 4412,
    "git_blob": "18730f622e3c1fb27659aa668e244850c3e21baa",
    "mode": 420,
    "sha256": "9dbd8efacbebe5d7190886697f26cb20e240b451c586c8107028055746ca2b4b"
  },
  "bit_report": {
    "bytes": 759815,
    "git_blob": "499290864fe6d642b732b4ec0250f6982e460da7",
    "mode": 420,
    "sha256": "7fa126ec3123e9fd125721c703231fe6a581e5a611321dd2a107ac46aa903592"
  },
  "bit_root": {
    "bytes": 78257,
    "git_blob": "90f0f256244361747e7eb9897a29da37337a17ca",
    "mode": 420,
    "sha256": "fea726b4b545e2f6e1555c928f4f3c8308168bc923ce7561a11846627e9356d3"
  },
  "candidate_final": {
    "bytes": 14504,
    "git_blob": "bd04aa376426b176c0191b16793e59b814bb2b97",
    "mode": 420,
    "sha256": "f7e567e43eba298817cb0e6d53ad08e9460a489f33f9855f8fd7efaaffdb8982"
  },
  "candidate_static_summary": {
    "bytes": 49441,
    "git_blob": "4f1aaa93510ad91808cebb542c56b0aaffd9ba0d",
    "mode": 420,
    "sha256": "cbe96529b37c10a1afd2a4828577f21d50576efe9dbb38ce9e09b44c613058fc"
  },
  "expected_result_projection": {
    "bytes": 379506,
    "git_blob": "45bcedb2693437629b50c83cb33aeb5f0cf0fdb6",
    "mode": 420,
    "sha256": "b075439ab33c28e62b80d3952e516fcc2345a3b391695a7891bd4ff14cb9eefc"
  },
  "file_restorer": {
    "bytes": 1399,
    "git_blob": "93c2d3397e11f3e4bd0171a7c9186aa69f1f3f4c",
    "mode": 420,
    "sha256": "9291d4988ea1db14841dcbac93b508f49f0fc6fe81416010e31ab570e1b6fad2"
  },
  "input_index": {
    "bytes": 5535,
    "git_blob": "dba987b5557bd3dc033fd142151a7d61747e6561",
    "mode": 420,
    "sha256": "96e2ee5ea237079f522f4360bbf5187d64be8fc238ba3af29c86efa9bb458095"
  },
  "parent_assembler": {
    "bytes": 1985,
    "git_blob": "60b3f907f85aaae16f4c92ffc638550824c761f2",
    "mode": 420,
    "sha256": "171fbd3c49d98aee43894a52e769b73c6e6468a043cd5ee1d3231add4d287e0e"
  },
  "parent_driver": {
    "bytes": 6388,
    "git_blob": "d0ac379ea623f42bddd439ad9c3cde025869c510",
    "mode": 420,
    "sha256": "322425d6c75e4d4dec39c31e18b840dd7220a0307dd6f89a41c1e6be15bfd140"
  },
  "parent_issued": {
    "bytes": 22119,
    "git_blob": "0ad82948310ac51d03e59a1a1819707b8cf6c0df",
    "mode": 420,
    "sha256": "c61db19c173d99f25429a224b14016411cee8093e0b204cd785fa668d952cd87"
  },
  "parent_spec": {
    "bytes": 3604,
    "git_blob": "a08a16bbc996c1062894417cbe59de4d976f6992",
    "mode": 420,
    "sha256": "c5732861bcba2f048744b0b4e662ef5057f0fd348083fa684d2d3ea9e730ac28"
  },
  "projector": {
    "bytes": 1828,
    "git_blob": "f0cfdfd1a847e8675155e5630b46c32377364d97",
    "mode": 420,
    "sha256": "505fa632e4fa6966be8b875aa9ba999bbf3ca1847506caf24cd2c8b45d1e431c"
  },
  "report_reader": {
    "bytes": 3830,
    "git_blob": "9f2f5d156def3c5a59a7c7a61ec80ddd58f6fca5",
    "mode": 420,
    "sha256": "e2a2c621e6079b432db4a1df239ea4f8c1d27e504feec228866c3d77a56d0d54"
  },
  "weight63_assembler": {
    "bytes": 1985,
    "git_blob": "fc86b69fdc8d1d8b0fa5c7212299d6f4e5314b20",
    "mode": 420,
    "sha256": "890dfb40c3f6bbae136650291fa1ad21a3d0065d11d78c707a24187c000e9d8a"
  },
  "weight63_exact_projection": {
    "bytes": 11155,
    "git_blob": "d4d3edf9fa683799339917c5ff7bed1be3d3ec1b",
    "mode": 420,
    "sha256": "eed647b26908ec7d27fc310b74441986716b0f825c3697140c74e00258d690ab"
  },
  "weight63_pins": {
    "bytes": 1555,
    "git_blob": "0d33bd1c59d3aa9426d14024e01b29ce6884f265",
    "mode": 420,
    "sha256": "5b6407a25f835a5d165a7570d0c401c9f2aed5f2d2f888077a6e21e92cd9af11"
  },
  "weight63_program": {
    "bytes": 6418,
    "git_blob": "a5b76758f84aa3b5f0399f524126df68f47643c9",
    "mode": 420,
    "sha256": "a78f90b94c288a32d01428983533e089df855ece2d3036d0444dc2fdc4bb33cc"
  },
  "weight63_spec": {
    "bytes": 9599,
    "git_blob": "3a57c69cc596b6a41411ae86fbfac9f1048cddb3",
    "mode": 420,
    "sha256": "ae5be3ea10f67006f541d1d0b3abafc2c13267a103119f1e44638721356dfca5"
  },
  "weight_critical": {
    "bytes": 371513,
    "git_blob": "6fb2cd7d73fdb35aba0fb871dae578bcd62b3188",
    "mode": 420,
    "sha256": "a2ccdc53aa648c88b0774e8c0337f9a203b4e1d850f208aecf9a6cca754b3fd6"
  },
  "weight_final": {
    "bytes": 7711,
    "git_blob": "d399f741aa4c835d46a2210d543b3f0eab13d802",
    "mode": 420,
    "sha256": "9f1f4c94076e182c1bddffd451e2c6621675266df4d21ec47b6b5933d4fd55ee"
  },
  "weight_raw": {
    "bytes": 26523,
    "git_blob": "9c52151ebb30f64a63dfb8f520939747b3c81cca",
    "mode": 420,
    "sha256": "2bece83651675e0f4d4fef4b5aeb6ee38689c3ef68271cebcc6561fc77c127d1"
  }
},checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b);
 const ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({check:name,pass:true});};
 ck("complete independent peer input role set",eq(Object.keys(T).sort(),Object.keys(pins).sort()));
 for(const [role,p]of Object.entries(pins))ck("full independent input "+role,eq(I.identity(T[role],p.mode),p));
 const index=JSON.parse(T.input_index),final=JSON.parse(T.candidate_final),P=eval("("+T.projector.trim()+")"),RF=eval("("+T.file_restorer.trim()+")"),known=[...new Set(Object.values(bindings))];
 const slots=e=>Object.fromEntries(e.private_slots.map(s=>{const v=known.filter(x=>typeof x==="string"&&I.identity(x).bytes===s.bytes&&I.identity(x).sha256===s.sha256);ck("exact caller private binding "+s.marker,v.length===1);return[s.marker,v[0]];}));
 function plain(text){const e=JSON.parse(text),raw=P(e.projection,slots(e),"restore",I).text;ck("complete projected original "+e.original_identity.git_blob,eq(I.identity(raw),e.original_identity));return{raw,value:JSON.parse(raw)};}
 function factored(text){const e=JSON.parse(text),out=RF(e,slots(e),I,P);ck("complete factored original "+e.original_identity.git_blob,eq(I.identity(out.text),e.original_identity));return out;}
 const full=plain(T.expected_result_projection),result=full.value,parent=plain(T.parent_issued),parentText=parent.value.request_exact_text,pq=JSON.parse(parentText);
 ck("actual parent original job identity",I.U(parent.value.original_start).job.id==="1a2ad834b20-d253-26f36");
 ck("whole parent original request",eq(I.identity(parentText),parent.value.request_identity)&&parentText===I.canonical(pq)&&pq.args[4]===T.parent_driver);
 ck("complete author result identity",result.status==="PASS_STATIC_UNEXECUTED"&&result.check_count===355&&result.checks.every(x=>x.pass===true)&&eq(I.identity(full.raw),index.expected_author_result_computed));
 const bcap=factored(T.bit_report),wcap=factored(T.weight_critical),br=JSON.parse(T.bit_root),wr=JSON.parse(T.weight_final),bro=JSON.parse(bcap.value.files.report.body_text),wro=JSON.parse(wcap.value.files.report.body_text),wm=plain(T.weight_raw).value;
 ck("Bit actual report and qualification",eq(I.identity(bcap.value.files.report.body_text,bcap.value.files.report.identity.mode),br.actual_critical.report.identity)&&br.exit_code===0&&br.source_tests_executed===16&&br.source_files===76);
 ck("Weight actual report and collector qualification",eq(I.identity(wcap.value.files.report.body_text,wcap.value.files.report.identity.mode),wcap.value.files.report.identity)&&wr.exit_code===0&&wr.actual_source_tests===20&&wr.source_count===63);
 const metadata={bit76:[],weight63:[]};
 function words(text){const out=[];let q=false,esc=false;for(let n=0;n<text.length;){const c=text[n];if(q){n++;if(esc)esc=false;else if(c==="\\")esc=true;else if(c==='"')q=false;continue;}if(c==='"'){q=true;n++;continue;}if(c==="-"||/[0-9]/.test(c)){const m=text.slice(n).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);if(!m)throw Error("original numeric token");out.push(m[0]);n+=m[0].length;}else n++;}return out;}
 function infoPair(role,path,before,after,p,version){
  ck(role+" full before/after original strings",before.original_response_text===after.original_response_text);
  ck(role+" all numeric lexemes unchanged",eq(words(before.original_response_text),words(after.original_response_text)));
  const values=[before,after].map((r,n)=>{
   ck(role+" original response identity "+n,eq(I.identity(r.original_response_text),r.original_response_identity));
   ck(role+" exact original request "+n,r.kind==="info"&&r.request_text===JSON.stringify(r.request)&&eq(r.request,{host:"desktop",path}));
   const raw=JSON.parse(r.original_response_text),x=I.U(raw);
   ck(role+" complete source metadata "+n,raw.isError!==true&&x.path===path&&x.size===p.bytes&&x.sha256===p.sha256&&x.mode===p.mode&&x.metadata.link_count===1);
   ck(role+" exact five-field version string "+n,typeof x.version==="string"&&x.version.split(":").length===5&&x.version.split(":")[2]===String(x.size)&&(version===undefined||x.version===version));
   return x;
  });
  ck(role+" paired versions identical",values[0].version===values[1].version);
  return{name:path.slice(path.lastIndexOf("/")+1),path,bytes:values[0].size,mode:values[0].mode,rows:p.rows,sha256:values[0].sha256,version:values[0].version,reported_git_blob:p.git_blob,original_numeric_tokens:words(before.original_response_text).length};
 }
 for(const role of ["bit_raw_domain","bit_raw_goldens","bit_raw_observations","bit_raw_refusals"]){
  const v=plain(T[role]).value,p=v.original_report_identity;
  ck(role+" actual report identity and two originals",eq(p,bro.raw_observations[v.name])&&v.records.length===2&&v.complete_body_transferred===false&&v.full_body_archive==="PENDING");
  metadata.bit76.push(infoPair(role,p.path,v.records[0],v.records[1],p,v.version));
 }
 for(const[name,v]of Object.entries(wm.files)){
  const p=Object.values(wro.raw_observations).filter(x=>x.path===v.path);
  ck(name+" complete SOURCE identity",p.length===1&&["bytes","rows","sha256","git_blob"].every(k=>p[0][k]===v.producer_reported[k]));
  metadata.weight63.push(infoPair(name,v.path,v.before,v.after,p[0]));
 }
 ck("all ten original pairs",metadata.bit76.length===4&&metadata.weight63.length===6);
 function spanInverse(role,p,before,after,count){
  ck(role+" whole endpoints",p.edits.length===count&&p.parent_body===before&&p.child_body===after&&eq(p.parent_identity,I.identity(before))&&eq(p.child_identity,I.identity(after)));
  let s=before;
  for(const[n,e]of p.edits.entries()){
   ck(role+" full original span "+n,eq(I.identity(s),e.before_state)&&s.slice(e.character_offset,e.character_offset+e.old_text.length)===e.old_text&&I.utf8(s.slice(0,e.character_offset)).length===e.byte_offset);
   s=s.slice(0,e.character_offset)+e.new_text+s.slice(e.character_offset+e.old_text.length);
   ck(role+" full forward state "+n,eq(I.identity(s),e.after_state));
  }
  ck(role+" full child",s===after);
  for(const[n,e]of p.edits.slice().reverse().entries()){
   ck(role+" reverse span "+n,eq(I.identity(s),e.after_state)&&s.slice(e.character_offset,e.character_offset+e.new_text.length)===e.new_text);
   s=s.slice(0,e.character_offset)+e.old_text+s.slice(e.character_offset+e.new_text.length);
   ck(role+" complete parent state "+n,eq(I.identity(s),e.before_state));
  }
  ck(role+" whole parent recovered",s===before);
 }
 function fieldInverse(role,p,before,after,count){
  ck(role+" complete field endpoints",p.edits.length===count&&p.parent_body===before&&p.child_body===after&&eq(p.parent_identity,I.identity(before))&&eq(p.child_identity,I.identity(after)));
  let v=JSON.parse(before);
  for(const[n,e]of p.edits.entries()){
   ck(role+" exact original field "+n,eq(I.identity(I.canonical(v)),e.before_state)&&Object.hasOwn(v,e.key)===e.old_present&&(!e.old_present||eq(v[e.key],e.old_value)));
   if(e.new_present)v[e.key]=e.new_value;else delete v[e.key];
   ck(role+" entire forward field state "+n,eq(I.identity(I.canonical(v)),e.after_state));
  }
  ck(role+" whole child request or spec",I.canonical(v)===after);
  for(const[n,e]of p.edits.slice().reverse().entries()){
   ck(role+" original reverse field state "+n,eq(I.identity(I.canonical(v)),e.after_state));
   if(e.old_present)v[e.key]=e.old_value;else delete v[e.key];
   ck(role+" entire restored field state "+n,eq(I.identity(I.canonical(v)),e.before_state));
  }
  ck(role+" whole original request or spec",I.canonical(v)===before);
 }
 function unit(text,name){const start=text.indexOf("def "+name+"(");if(start<0)throw Error(name);const lines=text.slice(start).split("\n");let end=1;for(;end<lines.length;end++)if(lines[end].trim()!==""&&/^\S/.test(lines[end]))break;return lines.slice(0,end).join("\n");}
 const summaries=[],negative=[];
 for(const key of ["bit76","weight63"]){
  const o=result.outputs[key],program=T[key+"_program"],assembler=T[key+"_assembler"],spec=JSON.parse(T[key+"_spec"]),pinText=T[key+"_pins"],pset=JSON.parse(pinText),q=JSON.parse(o.request_text),published=plain(T[key+"_exact_projection"]);
  ck(key+" exact actual materialized programs",o.program_text===program&&o.assembler_text===assembler&&o.spec_text===T[key+"_spec"]&&o.pin_text===pinText);
  ck(key+" exact public request projection and summary",published.raw===o.request_text&&eq(I.identity(o.request_text),final.candidates[key].computed_exact_request)&&eq(I.identity(o.request_text),spec.computed_exact_request_identity));
  spanInverse(key+" program",o.program_inverse,T.parent_driver,program,7);
  spanInverse(key+" assembler",o.assembler_inverse,T.parent_assembler,assembler,1);
  fieldInverse(key+" request",o.request_inverse,parentText,o.request_text,4);
  fieldInverse(key+" spec",o.spec_inverse,T.parent_spec,T[key+"_spec"],39);
  const helperFacts={};
  for(const name of ["require","no_execution","info","digest_stream"]){const a=unit(T.parent_driver,name),b=unit(program,name);ck(key+" complete original helper "+name,a===b);helperFacts[name]=I.identity(a);}
  const rel=key==="bit76"?"source-controls-r1":"source-controls-r1/suite",suffix=key==="bit76"?"/linux-bitmap-bitremap-native-adapter-source-r1":"/linux-bitmap-weight-and-v1-source-r1";
  const count=key==="bit76"?4:6,bytes=key==="bit76"?169525696:60078924,rows=key==="bit76"?38150:5310,mode=key==="bit76"?420:384;
  ck(key+" full original input sum",metadata[key].length===count&&metadata[key].reduce((n,x)=>n+x.bytes,0)===bytes&&metadata[key].reduce((n,x)=>n+x.rows,0)===rows&&pset.length===count);
  ck(key+" exact base and source directories",q.cwd===o.private_base&&o.private_base.endsWith(suffix)&&spec.source_relative===rel&&metadata[key].every(x=>x.path===o.private_base+"/"+rel+"/"+x.name));
  ck(key+" unique safe input basenames",new Set(pset.map(x=>x.name)).size===count&&pset.every(x=>/^[a-z][a-z0-9-]*\.jsonl$/.test(x.name)));
  pset.forEach((pin,n)=>{
   const found=metadata[key].filter(x=>x.name===pin.name),f=spec.frozen_inputs[n];
   ck(key+" full exact stdin pin "+n,found.length===1&&eq(Object.keys(pin).sort(),["bytes","mode","name","rows","sha256","version"])&&["bytes","mode","rows","sha256","version"].every(k=>pin[k]===found[0][k])&&pin.mode===mode);
   ck(key+" original full version bound in spec "+n,["bytes","mode","name","rows","sha256"].every(k=>pin[k]===f[k])&&I.identity(pin.version).sha256===f.version_sha256);
  });
  ck(key+" all eleven original request fields",eq(Object.keys(q).sort(),["args","cpu_quota_percent","cwd","env","executable","host","idempotency_key","memory_max_bytes","nice","stdin","timeout_seconds"])&&Object.keys(pq).length===11);
  ck(key+" only four exact changed fields",eq(o.request_inverse.edits.map(e=>e.key),["args","cwd","idempotency_key","stdin"])&&["cpu_quota_percent","env","executable","host","memory_max_bytes","nice","timeout_seconds"].every(k=>eq(q[k],pq[k])));
  ck(key+" exact original resources",q.memory_max_bytes===1073741824&&q.timeout_seconds===900&&q.cpu_quota_percent===100&&q.nice===10&&q.executable==="/usr/bin/python3"&&q.host==="desktop"&&eq(q.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}));
  ck(key+" explicit frozen stdin and isolated flags",q.stdin===pinText&&I.utf8(pinText).length<=65536&&eq(q.args,["-I","-S","-B","-c",program,o.private_base])&&q.idempotency_key===spec.idempotency_key&&q.idempotency_key!==pq.idempotency_key);
  ck(key+" exact raw input path expression",program.includes('source = BASE / '+rel.split("/").map(x=>JSON.stringify(x)).join(" / ")+' / pin["name"]')&&!program.includes('source = BASE / "host-r1"'));
  ck(key+" fresh create-only output sibling",program.includes('OUT = BASE / "source-raw-gzip-archive-r1"')&&program.includes('require(not OUT.exists(), "fresh archive output required")')&&program.includes('OUT.mkdir(mode=0o700)')&&program.includes('target.open("xb")')&&program.includes('path.open("xb")')&&program.includes('os.fchmod(raw.fileno(), 0o600)')&&program.includes('os.fchmod(stream.fileno(), 0o600)'));
  const imports=program.split("\n").filter(l=>l.startsWith("import ")||l.startsWith("from "));
  ck(key+" only exact standard-library imports",eq(imports,["import gzip","import hashlib","import json","import os","from pathlib import Path","import stat","import sys","import time"]));
  ck(key+" readonly input and complete oneMiB stream",program.includes('source.open("rb")')&&program.includes('part = stream.read(1024 * 1024)')&&program.includes('if sink is not None:')&&program.includes('sink.write(part)')&&!program.includes('source.open("w')&&!program.includes("importlib")&&!program.includes("ctypes.CDLL")&&!program.includes("subprocess.run")&&!program.includes("exec(")&&!program.includes("eval("));
  ck(key+" execution prohibition active before output",program.indexOf("sys.addaudithook(no_execution)")<program.indexOf("OUT.mkdir(")&&program.includes('raise PermissionError("archive-only rejects " + event)')&&program.includes('path == OUT or OUT in path.parents'));
  ck(key+" full source bytes hash rows LF and metadata",program.includes('observed["bytes"] == pin["bytes"]')&&program.includes('observed["sha256"] == pin["sha256"]')&&program.includes('observed["ends_with_newline"]')&&program.includes('observed["newline_count"] == pin["rows"]')&&program.includes('require(info(source) == before, "original changed while archiving")')&&program.includes('require(info(source) == before, "original changed during saved archive verification")'));
  ck(key+" deterministic gzip and full EOF CRC decoder",program.includes('gzip.GzipFile(filename="", mode="wb", compresslevel=6,')&&program.includes('fileobj=raw, mtime=0)')&&program.includes('with gzip.open(target, "rb") as replay:')&&program.includes('recovered = digest_stream(replay)')&&program.includes('require(recovered == observed, "complete lossless decompression mismatch")'));
  ck(key+" same compressed identity before and after decompression",program.indexOf("compressed_before = digest_stream(inp)")<program.indexOf('with gzip.open(target, "rb")')&&program.indexOf('with gzip.open(target, "rb")')<program.indexOf("archived = digest_stream(inp)")&&program.includes("info(target) == archive_before and archived == compressed_before"));
  ck(key+" SOURCE digest explicitly provenance not extra read",program.includes('"original_source_report_sha256": "'+spec.original_source_report_identity.sha256+'"')&&spec.source_report_binding_scope.includes("does not reread report.json")&&!program.includes("source_report.open("));
  ck(key+" no inherited HOST/SAVED qualification",spec.status==="UNEXECUTED_ARCHIVE_ONLY"&&!Object.hasOwn(spec,"actual_HOST_root_final")&&!Object.hasOwn(spec,"actual_SAVED_root_final")&&spec.collection_contract.body_archive_before_actual_collection==="PENDING"&&final.kernel_execution_qualification_added===false);
  ck(key+" separate complete binary/process gates",spec.collection_contract.gzip_capture.includes("No UTF8")&&spec.collection_contract.independent_archive_check.includes("decompression")&&T.report_reader.includes('complete_original_gzip_capture_and_independent_decompression:"REQUIRED_SEPARATELY"')&&T.report_reader.includes('process_authority_and_durables:"REQUIRED_SEPARATELY"'));
  const make=eval("("+assembler.trim()+")"),assembled=make(spec,program,pinText,o.private_base,I);
  ck(key+" independent exact assembler result",assembled.request_text===o.request_text&&eq(assembled.request,q));
  for(const[label,run]of [
   ["different full program",()=>make(spec,program+"\n",pinText,o.private_base,I)],
   ["changed stdin bytes",()=>make(spec,program,pinText+" ",o.private_base,I)],
   ["different private base",()=>make(spec,program,pinText,o.private_base+"/other",I)],
   ["changed source row pin",()=>{const s=JSON.parse(T[key+"_spec"]);s.frozen_inputs[0].rows++;return make(s,program,pinText,o.private_base,I);}]
  ]){let error=null;try{run();}catch(e){error=String(e.message||e);}ck(key+" meaningful assembler refusal "+label,error!==null);negative.push({component:key,label,error});}
  summaries.push({component:key,program:I.identity(program),spec:I.identity(T[key+"_spec"]),exact_request:I.identity(o.request_text),source_relative:rel,output_relative:spec.output_relative,streams:count,original_bytes:bytes,reported_rows:rows,input_mode:mode,pin_bytes:I.utf8(pinText).length,original_helpers:helperFacts,files:metadata[key].map(({path,version,...v})=>({...v,version_sha256:I.identity(version).sha256})),archive_execution:false,raw_body_read_by_this_peer:false});
 }
 ck("two fresh operations and bases distinct",result.outputs.bit76.private_base!==result.outputs.weight63.private_base&&JSON.parse(result.outputs.bit76.request_text).idempotency_key!==JSON.parse(result.outputs.weight63.request_text).idempotency_key);
 ck("report reader provenance and stable exact paths",T.report_reader.includes("report.original_source_report_sha256===spec.original_source_report_identity.sha256")&&T.report_reader.includes('r.source===privateBase+"/"+spec.source_relative+"/"+p.name')&&T.report_reader.includes('same(r.source_before,meta)&&same(r.source_after,meta)')&&T.report_reader.includes("native_qualified:false"));
 return{schema:"heptakernel.source-raw-gzip-independent-static-peer.v1",status:"NO_CONCRETE_BLOCKER_IN_REVIEWED_SCOPE",checks,check_count:checks.length,complete_input_count:Object.keys(T).length,complete_input_bytes:Object.values(pins).reduce((n,p)=>n+p.bytes,0),candidate_summaries:summaries,negative_controls:negative,parent_actual_job:"1a2ad834b20-d253-26f36",scope:{original_metadata_and_private_request_restored:true,source_report_SHA_provenance_only:true,new_archive_report_observed:false,raw_body_enumeration:false,gzip_runtime_or_decompression_executed:false,author_replay_separate:true},execution:{H:0,producer:0,Python:0,project:0,native:0,guest:0,main:0}};
}
