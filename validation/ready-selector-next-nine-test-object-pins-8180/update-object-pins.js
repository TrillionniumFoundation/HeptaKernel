// SPDX-License-Identifier: GPL-2.0-only
// Pure text maintenance. Test files and compiler output reports remain data.
// Caller supplies the complete frozen input manifest, original test texts,
// complete new helper result and complete independent pair-data report.
function utf8(text) {
  const out=[];
  for (const character of text) {
    const c=character.codePointAt(0);
    if(c>=0xd800&&c<=0xdfff) throw Error("unpaired surrogate");
    if(c<0x80) out.push(c);
    else if(c<0x800) out.push(0xc0|(c>>>6),0x80|(c&63));
    else if(c<0x10000) out.push(0xe0|(c>>>12),0x80|((c>>>6)&63),0x80|(c&63));
    else out.push(0xf0|(c>>>18),0x80|((c>>>12)&63),0x80|((c>>>6)&63),0x80|(c&63));
  }
  return Uint8Array.from(out);
}
function sha256Text(text) {
  const b=utf8(text);
  if(b.length>0x0fffffff) throw Error("bounded hash input");
  const data=new Uint8Array(Math.ceil((b.length+9)/64)*64);
  data.set(b);data[b.length]=128;
  const bitLength=b.length*8;
  for(let i=0;i<4;i++) data[data.length-1-i]=(bitLength>>>(8*i))&255;
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const r=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let offset=0;offset<data.length;offset+=64){
    const w=new Uint32Array(64);
    for(let i=0;i<16;i++){const j=offset+4*i;w[i]=((data[j]<<24)|(data[j+1]<<16)|(data[j+2]<<8)|data[j+3])>>>0;}
    for(let i=16;i<64;i++){const a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(r(a,7)^r(a,18)^(a>>>3))+w[i-7]+(r(b,17)^r(b,19)^(b>>>10)))>>>0;}
    let [a,b,c,d,e,f,g,k]=h;
    for(let i=0;i<64;i++){
      const t1=(k+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0;
      const t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))>>>0;
      k=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    [a,b,c,d,e,f,g,k].forEach((x,i)=>h[i]=(h[i]+x)>>>0);
  }
  return h.map(x=>x.toString(16).padStart(8,"0")).join("");
}

function updatePinLiterals(input) {
  function need(value, message) { if (!value) throw Error(message); }
  function whole(text, identity) {
    need(typeof text === "string" && utf8(text).length === identity.bytes &&
         sha256Text(text) === identity.sha256, "complete fixed input identity");
  }
  const m = input.manifest;
  need(m.schema === "heptakernel.ready-secondary-object-pin-maintenance-inputs.v1" &&
       m.source_snapshot === "1761dd96dd48ee26d458c50600ce304d2628f401", "fixed production source snapshot");
  need(m.original_test_files.length === 10 && m.fixed_locations.length === 23 &&
       Object.keys(m.targets).length === 3, "fixed source-change scope");
  whole(input.pair_report, m.independent_pair_data);
  whole(input.helper_report, m.helper_actual_data);
  const pairData = JSON.parse(input.pair_report), helperData = JSON.parse(input.helper_report);
  need(pairData.status === "THREE_COMPLETE_ORIGINAL_OBJECT_PAIRS_BOUND" &&
       pairData.pairs.length === 3 && pairData.reader_compiler_calls === 0 &&
       pairData.reader_object_executions === 0 && pairData.old_test_executions === 0 &&
       pairData.all_complete_inputs_postread_equal === true, "complete independent original pair review");
  need(helperData.status === "NEW_HELPER_AST_AND_PURE_SOURCE_DATA_PASS" &&
       helperData.execution_counts.helper_calls_started === 13 &&
       helperData.execution_counts.helper_calls_returned === 10 &&
       helperData.execution_counts.helper_calls_raised === 3 &&
       helperData.all_complete_inputs_postread_equal === true, "actual new helper data result");
  for (const [path, target] of Object.entries(m.targets)) {
    const name = path.slice("src/x86_native_".length, -".hepta".length);
    const row = pairData.pairs.find(x => x.name === name);
    need(row && row.complete_pair_bytes_equal === true &&
         ["bytes","sha256","git_blob"].every(k => row.source[k] === target.source[k] &&
                                                row.output[k] === target.object[k]),
         "full original source/object relation");
    need(/^[0-9a-f]{64}$/.test(target.prior_sha256) &&
         /^[0-9a-f]{64}$/.test(target.object.sha256) &&
         target.prior_sha256 !== target.object.sha256, "distinct complete digest literals");
  }
  const files = {}, relations = [], counts = {};
  const scopePaths = m.original_test_files.map(x => x.path);
  need(new Set(scopePaths).size === 10 && Object.keys(input.tests).length === 10 &&
       Object.keys(input.tests).every(x => scopePaths.includes(x)), "exact ten whole tests");
  for (const oldId of m.original_test_files) {
    const path = oldId.path, before = input.tests[path];
    whole(before, oldId);
    need(!before.includes("\0"), "plain source text");
    const rows = m.fixed_locations.filter(x => x.test.path === path);
    need(rows.length >= 1 && new Set(rows.map(x => x.old_sha256)).size === rows.length,
         "unique declared literal changes per file");
    const oldLines = before.split("\n"), changes = [];
    let after = before;
    for (const row of rows) {
      need(["bytes","sha256","git_blob"].every(k => row.test[k] === oldId[k]),
           "scope table binds whole original test");
      const target = m.targets[row.source];
      need(target && row.old_sha256 === target.prior_sha256 &&
           Number.isInteger(row.line) && row.line >= 1 &&
           oldLines[row.line - 1] === row.original_line, "exact original source location");
      const newDigest = target.object.sha256;
      need(row.original_line.includes(row.source.slice(4)) &&
           row.original_line.split(row.old_sha256).length === 2 &&
           before.split(row.old_sha256).length === 2 && !before.includes(newDigest),
           "unique old file-table digest and absent replacement");
      const literalAt = before.indexOf(row.old_sha256);
      need((before[literalAt-1] === '"' || before[literalAt-1] === "'") &&
           before[literalAt+64] === before[literalAt-1], "whole quoted digest token");
      const replacementLine = row.original_line.replace(row.old_sha256,newDigest);
      after = after.replace(row.old_sha256,newDigest);
      const name = row.source.slice("src/x86_native_".length, -".hepta".length);
      counts[name] = (counts[name] || 0) + 1;
      changes.push({source:row.source,line:row.line,byte_offset:utf8(before.slice(0,literalAt)).length,
                    original_line:row.original_line,replacement_line:replacementLine,
                    old_sha256:row.old_sha256,new_sha256:newDigest,
                    actual_source:target.source,actual_object:target.object});
    }
    let inverse = after, maskedBefore = before, maskedAfter = after;
    for (const row of changes) {
      need(after.split(row.new_sha256).length === 2 && !after.includes(row.old_sha256),
           "one new literal and no old literal left");
      inverse = inverse.replace(row.new_sha256,row.old_sha256);
      maskedBefore = maskedBefore.replace(row.old_sha256,"\0".repeat(64));
      maskedAfter = maskedAfter.replace(row.new_sha256,"\0".repeat(64));
    }
    need(inverse === before && maskedBefore === maskedAfter &&
         utf8(after).length === oldId.bytes, "all non-literal complete bytes unchanged");
    files[path] = after;
    relations.push({path,before:oldId,after:{bytes:utf8(after).length,sha256:sha256Text(after)},
                    changes,full_inverse_equal:true,all_bytes_outside_declared_literals_unchanged:true});
  }
  need(relations.length === 10 && relations.reduce((n,x)=>n+x.changes.length,0) === 23 &&
       counts.idle_compensation === 10 && counts.reserved_compensation === 7 &&
       counts.rollback_compose === 6, "exact final ten-test/23-literal scope");
  return {files,report:{schema:"heptakernel.ready-secondary-object-pin-maintenance-result.v1",
          status:"COMPLETE_THREE_ACTUAL_OBJECTS_BOUND_TO_23_TEST_DIGESTS",
          source_snapshot:m.source_snapshot,original_campaign:m.original_campaign,
          independent_pair_data:m.independent_pair_data,helper_actual_data:m.helper_actual_data,
          files:relations,changed_test_count:10,changed_digest_count:23,per_source_counts:counts,
          total_test_source_bytes:relations.reduce((n,x)=>n+x.after.bytes,0),
          compiler_ABI_guards_and_runtime_code_unchanged:true,
          existing_composer_assertions_unchanged:true,old_test_executions:0,
          compiler_or_native_or_guest_executions:0,
          qualification:"Source expectation maintenance using complete actual objects only. No old test or runtime qualification is inherited."}};
}
