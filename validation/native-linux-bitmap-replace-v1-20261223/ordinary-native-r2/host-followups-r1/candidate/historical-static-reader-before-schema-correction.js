function replayReplaceHostFollowups(privateWorkspace, privateBindings, T, I) {
  const checks = [];
  const need = (ok, label) => {
    if (!ok) throw new Error(label);
    checks.push({name:label, pass:true});
  };
  const identityEqual = (text, expected, label) => {
    const got = I.identity(text, expected.mode === undefined ? 420 : expected.mode);
    for (const key of ["bytes","sha256","git_blob","mode"])
      need(got[key] === expected[key], label + ":" + key);
    return got;
  };
  need(typeof T.replay_manifest === "string" &&
    I.gitBlob(I.utf8(T.replay_manifest)) === "62f71961bd5ba58de5765563abd4eb7fa871d84e", "exact 39-role public manifest");
  const manifest = JSON.parse(T.replay_manifest);
  need(manifest.input_count === 39 && manifest.required_public_sources.length === 39, "39 complete actual source roles");
  for (const row of manifest.required_public_sources) {
    need(typeof T[row.role] === "string", "full public role " + row.role);
    identityEqual(T[row.role], row, "immutable role " + row.role);
  }
  need(Object.keys(T).sort().join("\n") === ["replay_manifest",...manifest.required_public_sources.map(x=>x.role)].sort().join("\n"), "exact complete input role set");
  need(privateBindings && privateBindings["<PRIVATE_WORKSPACE>"] === privateWorkspace, "explicit actual workspace binding");
  for(const value of Object.values(privateBindings)) {
    need(typeof value === "string" && value.length > 0, "nonempty caller private binding");
    for(const row of manifest.required_public_sources)
      need(!T[row.role].includes(value), "safe public role " + row.role + " private-literal exclusion");
  }
  const base = privateWorkspace + "/linux-bitmap-replace-ordinary-native-desktop-r2";
  const parentBase = privateWorkspace + "/linux-bitmap-binary-ordinary-native-desktop-r1";
  const lex = eval(T.projector);
  const restoreWhole = eval("(" + T.whole_restore + ")");
  const restoreEnvelope = (text,label) => {
    const e=JSON.parse(text), raw=lex(e.projection,privateBindings,"restore",I).text;
    identityEqual(raw,e.original_identity,label+" whole original");
    return {text:raw,value:JSON.parse(raw)};
  };
  const hostCapture=restoreWhole(JSON.parse(T.host_critical),privateBindings,I,lex);
  const buildCapture=restoreWhole(JSON.parse(T.build_critical),privateBindings,I,lex);
  const savedCapture=restoreEnvelope(T.saved_critical,"SAVED critical");
  const rawCapture=restoreEnvelope(T.saved_raw,"post-SAVED raw metadata");
  const originalFile = (file,label) => {
    identityEqual(file.body_text,file.identity,label+" full original file");
    need(file.before.kind==="info"&&file.after.kind==="info",label+" actual info pair");
    const a=record(file.before,label+" before"),b=record(file.after,label+" after");
    need(I.canonical(a)===I.canonical(b),label+" complete unchanged metadata");
    need(a.size===file.identity.bytes&&a.sha256===file.identity.sha256&&a.mode===file.identity.mode&&a.version===file.version,label+" body metadata binding");
    need(a.metadata.link_count===1&&a.mode===384,label+" original nlink and mode");
    need(Array.isArray(file.pages)&&file.pages.length>0,label+" real fixed-version pages");
    let offset=0,body="";
    for(const page of file.pages) {
      need(page.kind==="binary",label+" actual binary page kind");
      const p=record(page,label+" page "+offset);
      need(page.request.offset===offset&&page.request.expected_version===file.version&&p.version===file.version&&p.offset===offset,label+" exact page offset/version");
      const bytes=I.base64Decode(p.data_base64);
      need(I.sha256(bytes)===p.chunk_sha256&&p.next_offset===offset+bytes.length,label+" complete chunk hash/range");
      body+=I.utf8Decode(bytes);offset=p.next_offset;
      need(p.size===file.identity.bytes&&p.path===file.path,label+" whole file/page binding");
      need(p.eof===(offset===file.identity.bytes),label+" exact EOF");
    }
    need(body===file.body_text&&offset===file.identity.bytes,label+" all original page bytes");
    return JSON.parse(file.body_text);
  };
  function record(r,label) {
    identityEqual(r.original_response_text,r.original_response_identity,label+" original response string");
    need(I.canonical(JSON.parse(r.request_text))===I.canonical(r.request),label+" original request string");
    const response=JSON.parse(r.original_response_text);
    need(response.isError===false,label+" actual successful original response");
    return I.U(response);
  }
  const host=originalFile(hostCapture.value.files.report,"HOST report");
  const build=originalFile(buildCapture.value.files.report,"BUILD report");
  const saved=originalFile(savedCapture.value.files.report,"SAVED report");
  const hostMeta=record(hostCapture.value.files.report.before,"HOST pin metadata");
  const pins=rawCapture.value.saved_raw.logs.map((row,index)=>{
    const before=record(row.before_capture,"raw"+index+" first post-SAVED metadata");
    const after=record(row.after_SAVED,"raw"+index+" second post-SAVED metadata");
    const previous=rawCapture.value.host_raw.logs.find(x=>x.name===row.name);
    const old=record(previous.after,"raw"+index+" actual HOST donor metadata");
    need(I.canonical(before)===I.canonical(after)&&I.canonical(before)===I.canonical(old),"raw"+index+" complete HOST/SAVED metadata same");
    need(before.metadata.link_count===1&&before.mode===384,"raw"+index+" canonical private single-link original");
    need(before.path===base+"/host-r1/"+row.name&&before.version===row.original_version,"raw"+index+" exact original path and version");
    need(before.size===row.original_identity.bytes&&before.sha256===row.original_identity.sha256,"raw"+index+" full original identity");
    need(I.canonical(host.artifact_files[row.name])===I.canonical({path:before.path,bytes:before.size,mode:before.mode,sha256:before.sha256}),"raw"+index+" actual HOST reported file identity");
    return {name:row.name,bytes:before.size,sha256:before.sha256,mode:before.mode,version:before.version,rows:host.completed_calls*(row.name==="journal.jsonl"?2:1)};
  });
  need(pins.map(x=>x.name).join(",")==="journal.jsonl,observations.jsonl","two exact raw names and order");
  need(pins.reduce((n,p)=>n+p.bytes,0)===40192376,"two complete raw byte sizes");
  need(pins.reduce((n,p)=>n+p.rows,0)===79872,"reported rows remain planned full-line checks");
  need(host.status==="PASS"&&host.component==="bitmap_replace"&&host.case_count===3328&&host.completed_calls===26624,"actual HOST qualification");
  need(host.complete_root_and_guard_bytes_compared===4582880&&host.native_library_loads===1,"actual HOST complete root/guard span and one original load");
  need(I.canonical(host.calls_by_export)===I.canonical({native_linux_bitmap_replace32_v1:13312,native_linux_bitmap_replace64_v1:13312}),"actual two-export counts");
  need(saved.status==="SAVED_READBACK"&&saved.rechecked_calls===26624,"actual SAVED qualification");
  for(const key of ["new_compilers","new_decoders","new_library_loads","new_subject_calls"])need(saved[key]===0,"actual SAVED "+key);
  need(saved.original_report.bytes===hostCapture.value.files.report.identity.bytes&&saved.original_report.sha256===hostCapture.value.files.report.identity.sha256,"SAVED pins exact HOST report");
  const rootHost=JSON.parse(T.root_host_final),rootSaved=JSON.parse(T.root_saved_final);
  need(rootHost.status==="ACTUAL_HOST_PASS_ROOT_VERIFIED"&&rootSaved.status==="ACTUAL_SAVED_PASS_ROOT_VERIFIED","actual root phase finals");
  need(rootHost.full_raw_archive_complete===false&&rootSaved.full_raw_archive_complete===false&&rootHost.independent_raw_math_complete===false,"new followups retain actual prior pending boundaries");
  need(rootSaved.root_HOST_final===I.gitBlob(I.utf8(T.root_host_final)),"root SAVED-to-HOST chain");
  const reportPin={name:"report.json",bytes:hostMeta.size,mode:hostMeta.mode,sha256:hostMeta.sha256,version:hostMeta.version};
  const pinTexts={math:I.canonical({host_report:reportPin,streams:pins}),gzip:I.canonical(pins)};
  const project = eval("(" + T.exact_projection_program + ")");
  const restoreOperational = (envelope, map, label) => {
    let restored=envelope.projected_text;
    identityEqual(restored,envelope.projected_text_identity,label+" projection");
    for(const p of envelope.private_parameters) {
      const value=map[p.placeholder];
      need(typeof value==="string"&&I.utf8(value).length===p.utf8_bytes&&I.sha256(I.utf8(value))===p.sha256,label+" exact private slot "+p.placeholder);
      need(restored.includes(p.placeholder),label+" actual placeholder occurrence");
      restored=restored.split(p.placeholder).join(value);
    }
    identityEqual(restored,envelope.original_computed_identity,label+" full original");
    return restored;
  };
  const actualParentMath=JSON.parse(T.actual_math_report_parent);
  need(actualParentMath.status==="PASS"&&actualParentMath.checked_observations===37120&&actualParentMath.checked_journal_events===74240,"actual Binary math parent execution");
  const parentPinRows=[actualParentMath.original_HOST_report,...actualParentMath.original_streams];
  const parentMathSlots={"<PRIVATE_NATIVE_BASE>":parentBase};
  parentPinRows.forEach((p,i)=>parentMathSlots["<PRIVATE_PIN_VERSION_"+i+">"]=p.version);
  const parentMathText=restoreOperational(JSON.parse(T.math_exact_parent),parentMathSlots,"actual parent math frozen exact");
  const parentMathRequest=JSON.parse(parentMathText);
  const parentMathSpec=JSON.parse(T.math_spec_parent),parentGzipSpec=JSON.parse(T.gzip_spec_parent);
  const mathAssembler=eval("("+T.math_assembler_parent+")"),gzipAssembler=eval("("+T.gzip_assembler_parent+")");
  need(mathAssembler(parentMathSpec,T.math_parent,parentMathRequest.stdin,parentBase,I).request_text===parentMathText,"actual Binary math full parent assembly");
  const pe=JSON.parse(T.gzip_report_parent);
  need(I.sha256(I.utf8(parentBase))===pe.private_base_sha256,"actual Binary archive private base");
  const parentArchiveRaw=pe.projected_text.split(pe.placeholder).join(parentBase);
  identityEqual(parentArchiveRaw,pe.original_identity,"actual Binary archive report");
  const parentArchive=JSON.parse(parentArchiveRaw);
  need(parentArchive.status==="LOSSLESS_ARCHIVE_PASS"&&parentArchive.original_total_bytes===251441408,"actual Binary gzip parent qualification");
  const parentGzipPinRows=parentArchive.files.map(x=>x.original_identity);
  const parentGzipPinText=I.canonical(parentGzipPinRows);
  identityEqual(parentGzipPinText,parentGzipSpec.private_pin_text_identity,"actual original parent gzip metadata stdin");
  const parentGzip= gzipAssembler(parentGzipSpec,T.gzip_parent,parentGzipPinText,parentBase,I);
  const parentExact={math:parentMathText,gzip:parentGzip.request_text};
  const parentActualFinal=JSON.parse(T.parent_actual_final);
  need(parentActualFinal.status==="PASS"&&parentActualFinal.new_subject_calls===0,"successful data-only actual parent final");
  need(parentActualFinal.actual_counts.original_bytes===251441408&&parentActualFinal.actual_counts.compressed_bytes===3140223,"qualified original Binary archive scope");
  const author=eval("("+T.author+")");
  const generated=author(T.math_parent,T.gzip_parent,{math_pin_sha256:I.sha256(I.utf8(pinTexts.math)),gzip_pin_sha256:I.sha256(I.utf8(pinTexts.gzip)),base_sha256:I.sha256(I.utf8(base))},I);
  need(generated.math.text===T.math_driver&&generated.gzip.text===T.gzip_driver,"complete authored candidate programs reproducible");
  const verifyInverse = (proof, parent, candidate, label) => {
    identityEqual(parent,proof.parent_identity,label+" complete parent");
    identityEqual(candidate,proof.candidate_identity,label+" complete candidate");
    let forward=parent;
    for(const e of proof.edits){
      identityEqual(forward,e.state_before,label+" forward state before "+e.label);
      need(forward.slice(e.offset,e.offset+e.old.length)===e.old,label+" complete original span "+e.label);
      forward=forward.slice(0,e.offset)+e.new+forward.slice(e.offset+e.old.length);
      identityEqual(forward,e.state_after,label+" forward state after "+e.label);
    }
    need(forward===candidate,label+" whole forward equality");
    let reverse=candidate;
    for(const e of [...proof.edits].reverse()){
      identityEqual(reverse,e.state_after,label+" reverse state after "+e.label);
      need(reverse.slice(e.offset,e.offset+e.new.length)===e.new,label+" complete new span "+e.label);
      reverse=reverse.slice(0,e.offset)+e.old+reverse.slice(e.offset+e.new.length);
      identityEqual(reverse,e.state_before,label+" reverse state before "+e.label);
    }
    need(reverse===parent,label+" whole reverse equality");
  };
  const requests={},requestTexts={},computedRequests={};
  for(const kind of ["math","gzip"]){
    const proof=JSON.parse(T[kind+"_inverse"]);
    verifyInverse(proof,T[kind+"_parent"],T[kind+"_driver"],kind+" program");
    need(proof.edits.length===(kind==="math"?7:5),kind+" exact changed whole spans");
    need(I.canonical(proof.preserved_functions)===I.canonical(generated[kind].preserved_functions),kind+" all original helper identities");
    need(proof.preserved_functions.length===(kind==="math"?18:4),kind+" complete helper count");
    verifyInverse(JSON.parse(T[kind+"_spec_inverse"]),T[kind+"_spec_parent"],T[kind+"_spec"],kind+" full spec");
    const spec=JSON.parse(T[kind+"_spec"]);
    need(spec.actual_HOST_root_final===I.gitBlob(I.utf8(T.root_host_final))&&spec.actual_SAVED_root_final===I.gitBlob(I.utf8(T.root_saved_final)),kind+" actual qualification links");
    need(spec.status.startsWith("UNEXECUTED")&&spec.original_raw_body_transfer_completed===false&&spec.independent_raw_line_enumeration_completed===false,kind+" execution/archive boundaries explicit");
    const expectedPins=kind==="math"?[reportPin,...pins]:pins;
    for(let i=0;i<expectedPins.length;i++) {
      const p=expectedPins[i],s=spec.frozen_inputs[i];
      for(const k of ["name","bytes","sha256","mode"])need(s[k]===p[k],kind+" frozen pin "+i+":"+k);
      if(p.rows!==undefined)need(s.rows===p.rows,kind+" planned original rows "+i);
      need(s.version_sha256===I.sha256(I.utf8(p.version)),kind+" exact version hash "+i);
    }
    const assembly=(kind==="math"?mathAssembler:gzipAssembler)(spec,T[kind+"_driver"],pinTexts[kind],base,I);
    requests[kind]=assembly.request;requestTexts[kind]=assembly.request_text;computedRequests[kind]=assembly.computed_request_identity;
    const slots={"<PRIVATE_NATIVE_BASE>":base};
    expectedPins.forEach((p,i)=>slots["<PRIVATE_PIN_VERSION_"+i+">"]=p.version);
    need(restoreOperational(JSON.parse(T[kind+"_exact_projection"]),slots,kind+" new exact projection")===assembly.request_text,kind+" original exact/full assembly equality");
    const inverseSlots={"<PRIVATE_PARENT_NATIVE_BASE>":parentBase,"<PRIVATE_CANDIDATE_NATIVE_BASE>":base};
    (kind==="math"?parentPinRows:parentGzipPinRows).forEach((p,i)=>inverseSlots["<PRIVATE_PARENT_PIN_VERSION_"+i+">"]=p.version);
    expectedPins.forEach((p,i)=>inverseSlots["<PRIVATE_CANDIDATE_PIN_VERSION_"+i+">"]=p.version);
    const requestProof=JSON.parse(restoreOperational(JSON.parse(T[kind+"_request_inverse_projection"]),inverseSlots,kind+" whole request inverse"));
    identityEqual(parentExact[kind],requestProof.parent_identity,kind+" exact parent request");
    identityEqual(assembly.request_text,requestProof.candidate_identity,kind+" exact candidate request");
    need(I.canonical(requestProof.field_edits.map(x=>x.path))===I.canonical([["args",4],["args",5],["cwd"],["idempotency_key"],["stdin"]]),kind+" only five full request field changes");
    let forward=JSON.parse(parentExact[kind]),reverse=JSON.parse(assembly.request_text);
    for(const e of requestProof.field_edits){
      for(const [object,oldValue,newValue,dir]of [[forward,e.old,e.new,"forward"],[reverse,e.new,e.old,"reverse"]]){
        let at=object;for(const part of e.path.slice(0,-1))at=at[part];const key=e.path[e.path.length-1];
        need(I.canonical(at[key])===I.canonical(oldValue),kind+" request "+dir+" full field "+e.path.join("."));
        at[key]=newValue;
      }
    }
    need(I.canonical(forward)===assembly.request_text&&I.canonical(reverse)===parentExact[kind],kind+" complete request forward/reverse");
    const request=assembly.request;
    need(request.cwd===base&&request.args[5]===base&&request.args[4]===T[kind+"_driver"],kind+" exact current driver and base");
    need(I.canonical(request.args.slice(0,4))===I.canonical(["-I","-S","-B","-c"]),kind+" fixed isolated standard-library flags");
    need(request.host==="desktop"&&request.executable==="/usr/bin/python3",kind+" exact configured endpoint and interpreter");
    need(request.memory_max_bytes===1073741824&&request.timeout_seconds===900&&request.cpu_quota_percent===100&&request.nice===10,kind+" unchanged 1 GiB/900s/CPU100/nice10 bounds");
    need(I.canonical(request.env)===I.canonical({LC_ALL:"C.UTF-8",TZ:"UTC"}),kind+" exact environment");
    need(request.stdin===pinTexts[kind]&&I.utf8(request.stdin).length<=65536,kind+" complete bounded explicit metadata stdin");
    need(request.idempotency_key==="hepta-bitmap-replace-native-r2-host-"+(kind==="math"?"independent-math":"raw2-gzip")+"-r1-20261223",kind+" distinct frozen first-run key");
  }
  const abi=JSON.parse(T.abi);
  need(abi.export_count===2&&abi.expected_metadata_bytes===672,"actual bounded ABI export and metadata contract");
  need(I.canonical(abi.exports.map(e=>e.name))===I.canonical(["native_linux_bitmap_replace32_v1","native_linux_bitmap_replace64_v1"]),"exact actual 32/64 exports");
  for(const e of abi.exports){
    need(I.canonical(e.parameter_codes)===I.canonical([7,1,1,1])&&e.scalar_register_words===5&&e.effect_mask===14&&e.output_argument_index===0,"actual one-arena ABI "+e.name);
    need(e.unsigned_int_bits===32&&(e.unsigned_long_bits===32||e.unsigned_long_bits===64),"actual widths "+e.name);
  }
  need(abi.input_domain.arena_bytes_max===16384&&abi.input_domain.logical_prefix_bytes_max===4096&&abi.input_domain.nbits_low32_max===32768&&abi.input_domain.roots===1,"unchanged bounded domain");
  need(abi.linux_reference.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","exact locked Linux commit");
  const cstart=T.linux_c.indexOf("void __bitmap_replace("),cend=T.linux_c.indexOf("EXPORT_SYMBOL(__bitmap_replace);",cstart);
  need(cstart>=0&&cend>cstart,"complete primary C function retained");
  const cfunc=T.linux_c.slice(cstart,cend);
  need(cfunc.includes("unsigned int nr = BITS_TO_LONGS(nbits);")&&cfunc.includes("for (k = 0; k < nr; k++)")&&cfunc.includes("dst[k] = (old[k] & ~mask[k]) | (new[k] & mask[k]);"),"generic full-word ordered RHS semantics");
  const hstart=T.linux_h.indexOf("void bitmap_replace("),hend=T.linux_h.indexOf("\n}",hstart);
  need(hstart>=0&&hend>hstart,"complete primary inline function retained");
  const hfunc=T.linux_h.slice(hstart,hend+2);
  need(hfunc.includes("if (small_const_nbits(nbits))")&&hfunc.includes("*dst = (*old & ~(*mask)) | (*new & *mask);")&&hfunc.includes("__bitmap_replace(dst, old, new, mask, nbits);"),"inline full word and generic fallback");
  need(!cfunc.includes("LAST_WORD_MASK")&&!hfunc.includes("LAST_WORD_MASK"),"original replace never masks padded logical tail");
  const expectedOffsets={native_linux_bitmap_replace32_v1:22271,native_linux_bitmap_replace64_v1:22360};
  need(build.component==="bitmap_replace"&&build.status==="COMPILED"&&build.export_count===2,"actual previously compiled Replace object scope");
  need(build.text_binding.complete_text_unchanged===true&&build.text_binding.text_bytes===18353&&build.text_binding.text_sha256==="bda9fe2c62e0732fa8f4f5c26f9c1e84a23eeecef97bf38d522dc173c5208ca6","actual complete BUILD text binding");
  need(I.canonical(build.text_binding.export_offsets)===I.canonical(expectedOffsets),"actual ELF symbols, no ancestor offset inheritance");
  need(build.graph.linked.bindings.length===1&&build.graph.linked.bindings[0].text_base===4096,"actual linked text base");
  for(const name of Object.keys(expectedOffsets)){
    need(host.loaded.function_addresses[name]===host.loaded.load_base+expectedOffsets[name],"HOST recorded symbol address "+name);
  }
  need(host.loaded.text_address===host.loaded.load_base+4096&&host.loaded.text_bytes===18353&&host.loaded.text_sha256===build.text_binding.text_sha256&&host.loaded.sealed_input===true,"HOST sealed load matches original BUILD text");
  const nativeChecks=[
    'stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\\n")',
    'for alignment in alignments:',
    'for case in rows:',
    'append_json(journal, {**entry, "event": "started"})',
    'append_json(observations, observed)',
    'append_json(journal, {**entry, "event": "returned"})',
    'bytes((101 + index * 19 + side * 73 + offset * 31) & 255 for offset in range(length))',
    'assert set(observation) == {"id", "entry", "alignment", "result", "arguments", "roots"}',
    'assert set(row) == {"index", "allocation_address", "address", "before_hex", "after_hex"}',
    'return {"index": index, "allocation_address": self.base, "address": self.address,',
    '"before_hex": (self.prefix + self.payload + self.suffix).hex(),',
    '"after_hex": bytes(self.owner).hex()'
  ];
  for(const snippet of nativeChecks)need(T.native.includes(snippet),"actual producer record/journal/guard contract "+snippet);
  const m=T.math_driver,g=T.gzip_driver;
  const mathChecks=[
    "if len(arena) > 16384:", "count = raw_nbits & ((1 << 32) - 1)", "if count == 0:",
    "if count > 32768:", "packed_dst_old >> 32", "packed_new_mask >> 32",
    'zip(("destination", "old", "new", "mask"), offsets)', "if offset > len(arena):",
    "if required > len(arena) - offset:", 'state = int.from_bytes(arena, "little")',
    "for relative in range(0, required, width // 8):", "word_mask ^ mask_word",
    'expected = state.to_bytes(len(arena), "little")',
    'for index, key in ((0, "hex"), (1, "word"), (2, "word"), (3, "word")):',
    'type(roots) is list and len(roots) == 1', 'type(root["index"]) is int and root["index"] == 0',
    "before == prefix + arena + suffix", "after == prefix + expected + suffix",
    'allocation + len(before) < (1 << 64)', "alignment = ordinal // CASES",
    'validate_journal(first_event, observed, "started")', 'validate_journal(second_event, observed, "returned")',
    'require(raw == canonical, "exact original producer JSONL serialization")',
    'require(digest == pass_digests[0]', 'new_stream_state(expected_streams["journal.jsonl"])',
    'observations[0].read(1) == b"" and journal[0].read(1) == b""',
    'report["complete_before_plus_after_root_bytes_compared"] = 2 * EXPECTED_SPAN_BYTES'
  ];
  for(const snippet of mathChecks)need(m.includes(snippet),"frozen independent verifier contract "+snippet);
  need(m.indexOf("if len(arena) > 16384:")<m.indexOf("if count == 0:")&&m.indexOf("if count == 0:")<m.indexOf("offsets = ("),"cap-first and zero-before-offset contract");
  need(m.indexOf("if required > len(arena) - offset:")<m.indexOf('state = int.from_bytes(arena, "little")'),"all regions before any arena interpretation");
  need(m.indexOf("mask_word = (state >>")<m.indexOf("state = ((state &"),"whole RHS computed before word update");
  need(!m.includes("allocations[0][1]")&&!m.includes("initial_destination")&&!m.includes("raw_right_offset"),"single actual arena replaces inapplicable two-root Binary wiring");
  const archiveChecks=['target.open("xb")','os.fchmod(raw.fileno(), 0o600)','gzip.GzipFile(filename="", mode="wb", compresslevel=6,',
    'fileobj=raw, mtime=0)', 'observed["newline_count"] == pin["rows"]','require(recovered == observed, "complete lossless decompression mismatch")',
    'compressed_before = digest_stream(inp)','archive_before, "archive metadata unchanged after decompression"',
    'info(target) == archive_before and archived == compressed_before',
    'info(source) == before, "original changed during saved archive verification"','with path.open("xb") as stream:'];
  for(const snippet of archiveChecks)need(g.includes(snippet),"frozen archive contract "+snippet);
  need(g.indexOf("compressed_before = digest_stream(inp)")<g.indexOf('with gzip.open(target, "rb") as replay:')&&g.indexOf("archived == compressed_before")>g.indexOf("recovered = digest_stream(replay)"),"entire compressed identity brackets complete CRC-checked decompression");
  need(g.includes('OUT = BASE / "host-raw-gzip-archive-r1"')&&m.includes('OUT = BASE / "host-independent-math-r1"'),"distinct fresh output directories");
  const facts=eval("("+T.facts_program+")")(I);
  need(I.canonical(facts)===T.facts_result,"complete 144-vector independent arithmetic replay");
  need(facts.vector_count===144&&facts.check_count===442&&Object.keys(facts.mutant_witnesses).length===6,"full static fact and semantic mutant census");
  const audit=JSON.parse(T.input_binding);
  need(audit.raw_bytes===40192376&&audit.planned_math_input_bytes===40194302&&audit.reported_total_rows===79872,"public input binding exact totals");
  need(audit.actual_calls===26624&&audit.actual_cases===3328&&audit.actual_one_state_root_span===4582880,"public input binding actual campaign census");
  const publicReview={schema:"heptakernel.replace-followups-complete-static-replay.v1",status:"STATIC_PASS_NEW_PROGRAMS_UNEXECUTED",
    checks,check_count:checks.length,required_public_sources:manifest.required_public_sources,input_bytes:manifest.input_bytes,
    complete_program_inverse_edits:{math:7,gzip:5},complete_spec_inverses:2,complete_request_field_inverses:{math:5,gzip:5},
    preserved_whole_functions:{math:generated.math.preserved_functions,gzip:generated.gzip.preserved_functions},
    computed_exact_requests:computedRequests,metadata_stdin_identities:{math:I.identity(pinTexts.math),gzip:I.identity(pinTexts.gzip)},
    actual_inputs:{raw_bytes:40192376,HOST_report_bytes:1926,math_total_bytes:40194302,reported_observations:26624,reported_journal_events:53248,
      single_state_root_guard_bytes:4582880,both_state_root_guard_bytes:9165760,whole_raw_body_newly_read:false,independent_raw_line_counts_completed:false},
    actual_source_semantics:{linux_commit:abi.linux_reference.commit,c_function_identity:I.identity(cfunc),header_function_identity:I.identity(hfunc),
      generic:"ascending complete words; all RHS reads before each word store, later words observe earlier writes",
      bounded_extension:"one little-endian arena with explicit byte offsets, unaligned-safe numeric semantics; no arbitrary Linux C pointer or unbounded domain claim"},
    independent_static_facts:{program:I.identity(T.facts_program),full_result:I.identity(T.facts_result),vectors:144,checks:442,semantic_mutants:6},
    resources:{timeout_seconds:900,memory_max_bytes:1073741824,cpu_quota_percent:100,nice:10},
    original_HOST_SAVED_root_finals:{HOST:I.identity(T.root_host_final),SAVED:I.identity(T.root_saved_final)},
    no_new_H: true,producer_starts:0,project_or_VM_or_native_runs:0,main_writes:0,
    qualification:"Actual ordinary HOST/SAVED and successful Binary data-only parent scopes remain distinct. No new archive/math process has executed; historical collector gaps remain explicit. Root alone may issue the frozen exact requests."};
  for(const value of Object.values(privateBindings))need(!I.canonical(publicReview).includes(value),"public review excludes caller private literal");
  publicReview.check_count=checks.length;
  return {public_review:publicReview,private_exact_requests:requests,private_exact_request_texts:requestTexts};
}
