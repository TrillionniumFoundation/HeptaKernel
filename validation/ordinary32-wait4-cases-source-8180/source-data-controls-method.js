function wait4CaseSourceDataControls(input) {
  const checks = [];
  function need(ok, label) { checks.push({label, passed:!!ok}); if (!ok) throw new Error(label); }
  const source = input.source, c = input.fixture, reference = input.reference, staging = input.staging;
  const pins = input.pins;
  for (const [role,pin] of Object.entries(pins)) {
    const id=input.identity(input.originals[role]);
    need(["bytes","sha256","git_blob"].every(k=>id[k]===pin[k]), "complete fixed input "+role);
  }
  function pythonTuple(name) {
    const m=source.match(new RegExp("^"+name+" = \\(([^\\n]*)\\)","m"));
    need(!!m,"literal Python tuple "+name);
    return m[1].split(",").map(x=>x.trim()).filter(Boolean).map(x=>{
      if(!/^(0x[0-9a-f]+|[0-9]+)$/i.test(x))throw Error("ordinary numeric tuple literal");
      return BigInt(x);
    });
  }
  function cArray(name) {
    const m=c.match(new RegExp("static const (?:uint32_t|uint64_t|unsigned) "+name+"\\[\\d+\\] = \\{([^}]+)\\}"));
    need(!!m,"complete C array "+name);
    return m[1].replace(/UINT(?:32|64)_C\(([^()]+)\)/g,"$1")
      .replace(/UINT32_MAX/g,"4294967295").split(",").map(x=>x.trim()).filter(Boolean).map(x=>{
        if(!/^(0x[0-9a-f]+|[0-9]+)$/i.test(x))throw Error("ordinary C numeric literal");
        return BigInt(x);
      });
  }
  const names=[["PIDS","pids"],["LEGAL_BITS","legal_bits"],["CARRIERS","carriers"],
    ["REUSE_PIDS","reuse_pid"],["REUSE_OPTIONS","reuse_options"],["CAPTURE_OFFSETS","offsets"],
    ["IDENTITIES","numbers"]];
  const values={};
  for(const [py,cn] of names){const p=pythonTuple(py),q=cArray(cn);need(p.map(String).join(",")===q.map(String).join(","),"whole unchanged descriptor array "+py);values[py]=p;}
  need(values.CARRIERS.map(String).join(",")===cArray("high").map(String).join(","),"identity high carriers equal wait carriers");
  const legal=values.LEGAL_BITS.reduce((a,b)=>a|b,0n);
  need(legal===0xe000000bn&&source.includes("ALLOWED_OPTIONS = 0xe000000b"),"all six original legal option bits");
  need(source.includes("ROOT_BYTES = (160, 4096, 13712)")&&source.includes("WORK_AT, WORK_BYTES = 320, 544")&&
       source.includes("SAVED_AT, ADAPTER_AT, PROCESS_AT = 13536, 13664, 13680"),"exact complete root and scratch offsets");
  need(source.includes("FLAGS_ALLOWED, FLAGS_REQUIRED = 2428887, 0x202"),"original capture flag masks");
  need(source.includes("state * 6364136223846793005 + 1442695040888963407")&&source.includes("state = 0xa0761d6478bd642f"),
       "original explicit unsigned64 LCG constants");
  need(source.includes("14695981039346656037")&&source.includes("fingerprint * 1099511628211"),
       "original explicit unsigned64 FNV constants");
  const options=[];
  for(let bits=0;bits<64;bits++){let v=0n;for(let b=0;b<6;b++)if((bits>>b)&1)v|=values.LEGAL_BITS[b];options.push(v);}
  const invalidBits=[];
  for(let b=0;b<32;b++){const bit=1n<<BigInt(b);if(bit&legal)continue;invalidBits.push(b);for(const base of[0n,1n,legal])options.push(bit|base);}
  need(options.length===142&&new Set(options.map(String)).size===142&&invalidBits.length===26,
       "64 legal combinations plus every26 illegal bit with three original bases");
  const mask=(1n<<64n)-1n,low=(1n<<32n)-1n,min=-(1n<<31n);
  let rng=0xa0761d6478bd642fn,fingerprint=14695981039346656037n,seed=1,count=0;
  const partitions={"-10":0,"-22":0,"-3":0,"-38":0},groups={matrix:0,rng:0,reuse:0};
  let referenceEmpty=0,invalidBeforeIntMin=0;const pairCoverage=new Set(),statusOffsets=new Set(),usageOffsets=new Set();
  function emit(group,nr,pid,option,frameSeed){
    const p=BigInt.asIntN(32,pid),o=option&low;
    const linux=(o&(low^legal))!==0n?-22n:p===min?-3n:-10n;
    const result=linux!==-10n?linux:(o<=1n&&(p===-1n||p>0n)?-10n:-38n);
    if(linux===-10n)referenceEmpty++;
    if(p===min&&(o&(low^legal))!==0n)invalidBeforeIntMin++;
    for(const v of[nr,pid,option,result&mask])for(let shift=0n;shift<64n;shift+=8n){fingerprint^=(v>>shift)&255n;fingerprint=(fingerprint*1099511628211n)&mask;}
    partitions[result.toString()]++;groups[group]++;count++;
    statusOffsets.add(frameSeed&1?(frameSeed&2?4092:32):null);
    usageOffsets.add(frameSeed&2?(frameSeed&1?3952:256):null);
    need((nr&low)===61n,"descriptor syscall low32 remains61 at "+(count-1));
    if(group==="matrix")pairCoverage.add((pid&low).toString()+"/"+o.toString()+"/"+(nr>>32n).toString());
  }
  for(const pid of values.PIDS)for(const option of options)for(let h=0;h<4;h++){
    emit("matrix",values.CARRIERS[h]|61n,values.CARRIERS[h]|pid,values.CARRIERS[(h+1)&3]|option,seed++);
  }
  function next(){rng=(rng*6364136223846793005n+1442695040888963407n)&mask;return rng;}
  for(let i=0;i<256;i++){const pid=next();let option=next();
    if(i%4===0)option=(option&(mask^low))|(option&1n);
    if(i%4===1)option=(option&(mask^low))|(option&legal);
    if(i%4===3)option|=4n;
    emit("rng",values.CARRIERS[i&3]|61n,pid,option,seed++);
  }
  for(let i=0;i<64;i++)emit("reuse",values.CARRIERS[i&3]|61n,
    values.CARRIERS[(i+2)&3]|values.REUSE_PIDS[i&7],values.CARRIERS[(i+3)&3]|values.REUSE_OPTIONS[i&7],seed++);
  need(count===6000&&seed===6001&&groups.matrix===5680&&groups.rng===256&&groups.reuse===64&&pairCoverage.size===5680,
       "whole original ordered6000-descriptor shape");
  need(JSON.stringify(partitions)===JSON.stringify({"-10":107,"-22":3256,"-3":264,"-38":2373}),"frozen expected errno partition");
  need(rng===0xf30e6e4d07fa262fn&&fingerprint===0x2765538c4cecdad3n&&referenceEmpty===2480,
       "frozen expected descriptor RNG/FNV/empty-reference counts");
  need(invalidBeforeIntMin>=312,"illegal options precede INT_MIN in every original invalid-bit matrix cell");
  need([...statusOffsets].sort().join(",")===[null,32,4092].sort().join(",")&&
       [...usageOffsets].sort().join(",")===[null,256,3952].sort().join(","),
       "original null/live-interior/end-fitting pointer offsets");
  need(source.includes('case["expected"] == case["before"]')&&
       source.includes('context[:ADAPTER_AT] + bytes(16) + context[PROCESS_AT:]'),
       "whole shape/stopped roots and adapter-only capture refusal retained");
  need(source.includes("wanted = (1, 1, 1, 17, 3, 4, 5, 6)")&&source.includes('PRECEDENCE_CASES, MAX_ANCHORS = 6056, 8, 64'),
       "eight added outer-priority controls and finite anchor bound");
  need(staging.includes('copy_zero:usize = const() {"value":0}')&&
       staging.includes('copy_size:usize = const() {"value":4096}')&&
       staging.includes('buffer.copy_range(destination,source,copy_zero,copy_zero,copy_size)')&&544<=4096,
       "fixed stage-in copy covers all wait scratch but leaves the arena tail");
  need(source.includes('"expected_status": 0, "expected": anchor["expected"]')&&
       source.includes('middle_before = (anchor["before"][0], pre_expected[1], pre_expected[2])'),
       "ordinary transition retains original complete expected roots after wait scratch");
  need(source.includes('"C_fixture_equivalence_claimed": False')&&source.includes('"runtime_policy_witness_verified_here": False')&&
       source.includes('"real_32_provider_calls_observed_here": False'),"source projection does not claim C equivalence or real32 qualification");
  const imports=source.split("\n").filter(x=>/^import |^from /.test(x));
  need(JSON.stringify(imports)===JSON.stringify(["from __future__ import annotations","import hashlib","import os","from pathlib import Path","import stat","import struct"]),
       "no old project/model/loader/FFI/process imports");
  need(!/\b(?:exec|eval|compile|CDLL|Popen|system|fork)\s*\(/.test(source),
       "no source/runtime/compiler/native execution call site");
  const repeated=checks.filter(x=>x.label.startsWith("descriptor syscall low32"));
  const compact=checks.filter(x=>!x.label.startsWith("descriptor syscall low32"));
  return {schema:"heptakernel.ordinary32-wait4-case-source-data-controls.v1",
    status:"SOURCE_AND_DESCRIPTOR_DATA_PASS",source:input.identity(source),
    source_and_aggregate_checks:compact,source_and_aggregate_check_count:compact.length,
    descriptor_low32_checks:repeated.length,
    descriptors:{count,groups,errno_partition:partitions,expected_empty_reference_results:referenceEmpty,
      invalid_options_before_INT_MIN:invalidBeforeIntMin,RNG:rng.toString(16),FNV:fingerprint.toString(16)},
    actual_actions:{python_execution:0,full_case_data_generation:0,C_compile:0,C_reference_calls:0,
      old_fixture_runs:0,native_calls:0,guest_boots:0},
    limits:["Only source bytes, numeric arrays and argument/result descriptors were evaluated in JavaScript.",
      "The original C reference/fixture and new Python generator were not executed.",
      "No actual root allocation, user pointer, image, graph or native comparison was observed."]};
}
