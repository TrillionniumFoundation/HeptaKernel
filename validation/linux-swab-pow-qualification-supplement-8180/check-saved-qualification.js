function reviewHistoricalSwabPow(input, rowReader, identity, binaryIdentity) {
  "use strict";
  const need=(v,m)=>{if(!v)throw Error(m);}, parse=JSON.parse;
  const stable=x=>JSON.stringify(x&&typeof x==="object"?(Array.isArray(x)?x.map(v=>JSON.parse(stable(v))):Object.fromEntries(Object.keys(x).sort().map(k=>[k,JSON.parse(stable(x[k]))]))):x);
  const equal=(a,b,m)=>need(stable(a)===stable(b),m);
  const ident=(a,b,m)=>{for(const k of ["bytes","sha256","git_blob"])if(k in b)need(a[k]===b[k],m+" "+k);};
  const M=(1n<<64n)-1n,M32=(1n<<32n)-1n,P=1099511628211n;
  const hex=n=>n.toString(16).padStart(16,"0");
  function parseSMT(text){
    const tokens=text.match(/\(|\)|[^()\s]+/g)||[];let at=0;
    function expr(){const t=tokens[at++];need(t!==undefined&&t!==")","SMT expression");if(t!=="(")return t;const values=[];while(tokens[at]!==")"){need(at<tokens.length,"SMT balanced");values.push(expr());}at++;return values;}
    const forms=[];while(at<tokens.length)forms.push(expr());return forms;
  }
  function term(x){return Array.isArray(x)?"("+x.map(term).join(" ")+")":x;}
  function checkSMT(module,text,receipt){
    const forms=parseSMT(text);let at=0,unsat=0,sat=0,values=0;
    for(let index=0;index<receipt.queries.length;index++){
      const query=receipt.queries[index];need(query.ordinal===index+1,"SMT ordinal");
      if(module==="swab")need(forms[at++]===query.query,"original named SMT echo");
      need(forms[at++]===query.result,"original solver result order");
      if(query.result==="unsat"){unsat++;need(!query.values,"unsat has no value model");}
      else{
        need(query.result==="sat","no unknown SMT result");sat++;
        const pairs=forms[at++];need(Array.isArray(pairs)&&pairs.length===query.values.length,"full SMT value set");
        pairs.forEach((pair,k)=>{
          need(Array.isArray(pair)&&pair.length===2,"SMT pair");const record=query.values[k];
          need(term(pair[0])===record.term&&/^#x[0-9a-f]+$/.test(pair[1]),"SMT exact term and hex");
          const word=BigInt("0x"+pair[1].slice(2));need(pair[1].slice(2).length*4===record.width&&word===BigInt(record.value)&&word===BigInt(record.observed_unsigned),"SMT full-width value");values++;
        });
      }
    }
    need(at===forms.length&&receipt.query_count===unsat+sat&&receipt.unsat===unsat&&receipt.negative_controls_sat===sat,"complete SMT EOF/counts");
    need(unsat===(module==="swab"?7:10)&&sat===(module==="swab"?4:5),"fixed original SMT counts");
    ident(identity(text),receipt.stdout,"SMT whole output identity");
    return{queries:unsat+sat,UNSAT:unsat,SAT_negative_controls:sat,full_width_model_values:values,all_original_forms_consumed:true,solver_reruns:0,query_attribution:receipt.query_attribution};
  }
  function metadata(exports){
    const bytes=Array.from("HIALVW01",x=>x.charCodeAt(0));
    const q=value=>{let v=BigInt(value);for(let k=0;k<8;k++){bytes.push(Number(v&255n));v>>=8n;}};
    q(1);q(exports.length);q(320);
    exports.forEach((e,n)=>{q(2);q(e.name.length);q(e.params.length);q(e.result);q(8);for(let k=0;k<16;k++)q(e.params[k]||0);for(let k=0;k<128;k++)bytes.push(k<e.name.length?e.name.charCodeAt(k):0);q(n+2);q(0);q(1);});
    return binaryIdentity(bytes);
  }
  const root=parse(input.root),out=[];
  for(const module of ["swab","pow"]){
    const x=input[module],arch=parse(x.archive),run=parse(x.run),objects=parse(x.objects),ABI=parse(x.ABI),smt=parse(x.smt_receipt);
    const oldRoot=root.scalar_and_swab.find(v=>v.module===module);
    need(oldRoot&&arch.status==="ALL_ORIGINAL_ARCHIVE_BYTES_AND_MEMBERS_VERIFIED","original archive qualification");
    need(run.module===module&&run.status==="ORIGINAL_COMPILE_SMT_NATIVE_RESULTS_PREPARED"&&run.original58c_compiler_processes===2&&run.native_executable_processes===1&&run.GCC_build_driver_processes===1,"original process accounting");
    need(objects.status==="PASS"&&objects.actual_original_compiler_calls===2&&objects.commands.length===2,"two original compiler results");
    const profile=objects.profiles.ordinary;
    need(profile.complete_outputs_identical&&profile.ordinary_metadata_complete_readback&&profile.canonical_layout.complete_canonical_layout_checked&&profile.external_relocations===0,"original canonical report");
    const currentRows=[
      ["source",x.source,x.source_path,profile.source],
      ["ABI",x.ABI,x.ABI_path,profile.source_abi],
      ["fixture",x.fixture,x.fixture_path,run.native_C_build.C_source_inputs["src/harness.c"]]
    ].map(([role,text,path,old])=>{
      const actual=identity(text),archived=arch.logical_files.find(v=>v.path==="inputs/"+path);
      need(archived,"original archived "+role);ident(actual,old,"original report "+role);ident(actual,archived,"original archive "+role);
      return{role,path,current_ref:input.current_ref,...actual,original_archive_member:"inputs/"+path,entire_bytes_identical:true};
    });
    ident(identity(x.run),arch.logical_files.find(v=>v.path==="report.json"),"whole original report archived");
    ident(identity(x.objects),arch.logical_files.find(v=>v.path==="objects/report.json"),"whole original object report archived");
    ident(identity(x.stdout),arch.logical_files.find(v=>v.path==="streams/native-ABI.stdout"),"whole original native stdout archived");
    ident(identity(x.smt_receipt),arch.logical_files.find(v=>v.path==="observations/SMT-results.json"),"SMT receipt archived");
    for(const command of objects.commands){need(command.started===true&&command.exit_code===0&&command.stderr.bytes===0,"compiler genuine zero exit");ident(command.stdin,profile.source,"compiler input");ident(command.stdout,profile.object,"compiler output");}
    ident(profile.object,oldRoot.object,"root original object");ident(profile.object,run.original_compile.object,"parent original object");ident(profile.object,run.native_C_build.original_HIA_object,"native link input object");
    const native=run.invocations.filter(v=>v.command.label==="native-ABI"),solver=run.invocations.filter(v=>v.command.label==="SMT"),build=run.invocations.filter(v=>v.command.label==="native-build");
    need(native.length===1&&solver.length===1&&build.length===1,"one genuine original selected command each");
    for(const command of [native[0],solver[0],build[0]])need(command.exit_code===0&&command.process_starts===1&&command.spawn_attempts===1&&command.cleanup_errors.length===0,"original terminal and cleanup");
    need(native[0].stderr.bytes===0&&solver[0].stderr.bytes===0,"native/solver original stderr empty");
    ident(identity(x.stdout),native[0].stdout,"native original stream");ident(identity(x.smt_stdout),solver[0].stdout,"solver original stream");
    need(build[0].command.argv.includes("-Wl,-z,noexecstack")&&build[0].command.argv.some(v=>v.endsWith("/objects/ordinary/original.o")),"exact fixed object link");
    if(module==="pow")need(build[0].command.argv.includes("-DMATH_KIND=3"),"only pow C branch compiled");
    const priorMath=rowReader(module,x.stdout);
    equal(priorMath.raw_summary,run.native_C_ABI.original_receipt,"original run summary equals every checked row");
    equal(priorMath.raw_summary,oldRoot.native,"original root summary equals every checked row");
    const parsed=x.stdout.slice(0,-1).split("\n").map(parse),summary=parsed.pop();
    let sequence=0x58c8180c0ffee123n,index=0,checksum=0xcbf29ce484222325n;
    const next=()=>{sequence=(sequence*6364136223846793005n+1442695040888963407n)&M;return sequence;};
    function observe(a,b,fault=null,mutant=null){
      const row=parsed[index];need(row,"complete expected sequence");
      if(module==="swab")need(row.bits===a&&row.x===hex(b),"exact SWAB input sequence "+index);
      else need(row.a===hex(a)&&row.b===hex(b),"exact pow input sequence "+index);
      need(row.index===index+1&&row.fault===fault&&row.kind===(fault?"negative":"case")&&(fault?row.mutant===hex(mutant):row.mutant===null),"exact fault/index "+index);
      for(const word of module==="swab"?[BigInt(a),b,BigInt("0x"+row.hia)]:[a,b,BigInt("0x"+row.hia)])checksum=((checksum^word)*P)&M;
      index++;
    }
    if(module==="swab"){
      const edges=[0n,1n,2n,255n,256n,65535n,65536n,0x00ffffffn,0x01000000n,M,0x8000000000000000n,0x7fffffffffffffffn,0xaaaaaaaaaaaaaaaan,0x5555555555555555n,0x0123456789abcdefn,0xfedcba9876543210n];
      for(const bits of [32,64]){
        const mask=bits===32?M32:M;
        for(const edge of edges)observe(bits,edge&mask);
        for(let bit=0;bit<bits;bit++){const one=1n<<BigInt(bit);observe(bits,one);observe(bits,mask^one);}
        for(let pos=0;pos<bits/8;pos++)for(let byte=0;byte<256;byte++)observe(bits,BigInt(byte)<<(8n*BigInt(pos)));
        for(let k=0;k<128;k++)observe(bits,next()&mask);
        observe(bits,1n,"identity",1n);
        observe(bits,bits===32?0x01234567n:0x0123456789abcdefn,"half_rotation",bits===32?0x45670123n:0x89abcdef01234567n);
      }
    }else{
      const edges=[0n,1n,2n,3n,4n,5n,7n,8n,9n,15n,16n,17n,31n,32n,33n,0xffffffffn,0x100000000n,0x7fffffffffffffffn,0x8000000000000000n,0x8000000000000001n,0xfffffffffffffffen,M,0xaaaaaaaaaaaaaaaan,0x5555555555555555n];
      const exponents=[0n,1n,2n,3n,4n,5n,7n,8n,15n,16n,17n,31n,32n,33n,63n,64n,0x7fffffffn,0x80000000n,0xfffffffen,M32];
      const selected=[0n,1n,2n,3n,31n,32n,0x80000000n,M32];
      for(const a of edges)for(const b of exponents)observe(a,b);
      for(let bit=0;bit<64;bit++){const p=1n<<BigInt(bit);for(const b of selected){observe(p-1n,b);observe(p,b);observe(p+1n,b);}}
      for(let k=0;k<512;k++){const a=next(),b=next()&M32;observe(a,b);}
      observe(0n,0n,"zero_instead_of_empty_product",0n);observe(0x100000000n,1n,"truncate_base_to_u32",0n);observe(3n,2n,"double_instead_of_square",6n);
    }
    need(index===parsed.length&&hex(checksum)===summary.checksum_hex,"full source sequence and exact checksum");
    const exported=module==="swab"?[{name:"__swab32",params:[3],result:3},{name:"__swab64",params:[1],result:1}]:[{name:"int_pow",params:[1,3],result:1}];
    equal(ABI.exports.map(v=>v.name),exported.map(v=>v.name),"ABI order");
    for(const [n,e] of exported.entries()){
      const a=ABI.exports[n];
      equal(module==="swab"?a.parameter_codes:a.parameters.map(v=>v.type_code),e.params,"ABI parameter codes");
      need((module==="swab"?a.result_code:a.result_type_code)===e.result&&a.effect_mask===8&&(module==="swab"?a.metadata_symbol_index:a.symbol_index)===n+2&&a.contract===1,"ABI result/effect/symbol");
      equal(profile.expected_signatures.exports[e.name],[e.params,e.result,8,0],"original expected signature");
    }
    need(ABI.imports.length===0&&Object.keys(profile.expected_signatures.imports).length===0,"no import dependency");
    const reconstructedMeta=metadata(exported);
    ident(reconstructedMeta,profile.canonical_layout.metadata,"complete reconstructed metadata identity");
    ident(reconstructedMeta,module==="swab"?ABI.metadata.predicted_bytes:ABI.metadata.expected_raw_bytes,"ABI metadata identity");
    const smtReview=checkSMT(module,x.smt_stdout,smt);
    out.push({module,status:"ORIGINAL_NATIVE_NUMERICS_AND_CURRENT_SOURCE_BINDING_PASS",current_source_ABI_fixture:currentRows,
      object:profile.object,whole_text:profile.canonical_layout.text,metadata:reconstructedMeta,export_spans:profile.canonical_layout.export_spans,exports:exported,
      original_compiler_calls:2,original_GCC_build_driver_calls:1,original_native_calls:1,
      native_math:priorMath,complete_C_input_sequence_reconstructed:true,complete_checksum_reconstructed:true,checksum:hex(checksum),
      original_SMT_saved_stream:smtReview,original_native_executable:native[0].command.executable,
      original_terminal_summary:{compiler_exit_codes:objects.commands.map(v=>v.exit_code),GCC_exit_code:build[0].exit_code,native_exit_code:native[0].exit_code,SMT_exit_code:solver[0].exit_code,native_stderr_bytes:0,SMT_stderr_bytes:0,GCC_verbose_stderr_bytes:build[0].stderr.bytes},
      original_reports:{run:identity(x.run),objects:identity(x.objects),native_stdout:identity(x.stdout),SMT_receipt:identity(x.smt_receipt),SMT_stdout:identity(x.smt_stdout)},
      old_complete_archive_review:identity(x.archive),inherited_archive:arch.archive,inherited_archive_members:arch.logical_leaf_members,original_CI:arch.original_provenance,
      original_ABI_historical_status_preserved:ABI.status,
      object_and_native_binary_bytes_reread_in_this_pass:false,archive_redownloaded_in_this_pass:false,new_subject_calls:0});
  }
  return{schema:"heptakernel.swab-pow-historical-qualification-peer-data.v1",status:"BOTH_ORIGINAL_QUALIFICATIONS_RECONFIRMED_FROM_SAVED_DATA",modules:out,
    reused_whole_saved_row_reader:input.row_reader_identity,original_root_result:identity(input.root),
    whole_native_stdout_bytes:out.reduce((n,x)=>n+x.original_reports.native_stdout.bytes,0),
    numeric_HIA_returns_checked:out.reduce((n,x)=>n+x.native_math.HIA_calls,0),
    original_C_reference_values_checked:out.reduce((n,x)=>n+x.native_math.C_calls,0),
    inherited_binary_custody_limit:"Complete object/native/archive identity is bound to original reports and previously completed full archive reviews; this pass did not download the archives or execute/re-link any subject.",
    extra_optional_standalone_SWAB_native_receipt_blob:"05465d906c08ca2b155abcc499f142e247016a7b was not available via direct Git blob fetch. Its embedded original summary and complete stdout were read from the genuine original run report and separately saved stdout; no replacement original receipt is manufactured.",
    new_HIA_compiler_GCC_solver_native_guest_executions:0,product_files_changed:0,refs_moved:0};
}
