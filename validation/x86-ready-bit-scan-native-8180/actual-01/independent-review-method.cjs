// SPDX-License-Identifier: GPL-2.0-only
"use strict";
/* Independent DATA-ONLY audit of a completed ready selector ordinary unit.
 * No saved method, compiler, executable, provider campaign or guest is invoked.
 */
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
const original = process.argv[2], publication = process.argv[3];
assert.equal(process.argv.length, 4);
assert.equal(original, "/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-01");
assert.equal(publication, "/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-publication-k-01");
assert.equal(fs.realpathSync(original), original);
assert.equal(fs.realpathSync(publication), publication);
const names = [
  "actual-result.json", "candidate.o", "compile.stderr", "compile.stdout",
  "expected-recipe.json", "fixture.c", "linked-byte-review-method.py",
  "linked-byte-review.json", "postcheck-method.py", "postcheck-terminal.json",
  "preparation-method.py", "preparation.json", "provider-canonical-report.json",
  "provider-compile-report.json", "provider-original.o.b64", "provider-source.hepta.in",
  "provider.o", "ready-bit-scan-unit", "source.hepta.in", "terminal-records.json",
  "unit.stderr", "unit.stdout"
].sort();
const binaries = new Set(["candidate.o", "provider.o", "ready-bit-scan-unit"]);
assert.deepEqual(fs.readdirSync(original).sort(), names);


function identity(bytes) {
  return {
    bytes: bytes.length,
    sha256: crypto.createHash("sha256").update(bytes).digest("hex"),
    git_blob: crypto.createHash("sha1")
      .update(Buffer.from("blob " + bytes.length + "\0", "ascii"))
      .update(bytes).digest("hex")
  };
}
function pickedIdentity(value) {
  return {bytes: value.bytes, sha256: value.sha256, git_blob: value.git_blob};
}
function statIdentity(value) {
  return {
    dev: value.dev.toString(), ino: value.ino.toString(),
    size: value.size.toString(), mode: value.mode.toString(),
    mtime_ns: value.mtimeNs.toString(), ctime_ns: value.ctimeNs.toString()
  };
}
function readStable(filename, maximum) {
  const beforePath = fs.lstatSync(filename, {bigint: true});
  assert(beforePath.isFile(), "not a regular file: " + filename);
  assert(beforePath.size >= 0n && beforePath.size <= BigInt(maximum));
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const before = fs.fstatSync(fd, {bigint: true});
    assert.deepEqual(statIdentity(before), statIdentity(beforePath));
    const raw = fs.readFileSync(fd);
    const after = fs.fstatSync(fd, {bigint: true});
    assert.equal(BigInt(raw.length), before.size);
    assert.deepEqual(statIdentity(after), statIdentity(before));
    assert.deepEqual(statIdentity(fs.lstatSync(filename, {bigint: true})),
                     statIdentity(before));
    return {raw, stat: statIdentity(before),
            mode: Number(before.mode & 0o7777n)};
  } finally {
    fs.closeSync(fd);
  }
}
function json(raw) {
  const text = raw.toString("utf8");
  assert(Buffer.from(text, "utf8").equals(raw), "noncanonical UTF-8 input");
  return JSON.parse(text);
}
function sameIdentity(raw, expected) {
  assert.deepEqual(identity(raw), pickedIdentity(expected));
}

const inputs = new Map(), manifestRows = [];
let totalBytes = 0;
for (const name of names) {
  const item = readStable(path.join(original, name), 262144);
  inputs.set(name, item);
  totalBytes += item.raw.length;
  manifestRows.push({
    path: name, ...identity(item.raw),
    original_mode_octal: item.mode.toString(8).padStart(4, "0"),
    original_stat: item.stat,
    kind: binaries.has(name) ? "binary-data" : "utf8-text"
  });
}
assert(totalBytes < 1048576);
const bytes = name => {assert(inputs.has(name));return inputs.get(name).raw;};
const prep = json(bytes("preparation.json"));
const terminals = json(bytes("terminal-records.json"));
const linked = json(bytes("linked-byte-review.json"));
const actual = json(bytes("actual-result.json"));
const postcheckTerminal = json(bytes("postcheck-terminal.json"));
const recipe = json(bytes("expected-recipe.json"));
const providerCompile = json(bytes("provider-compile-report.json"));
const providerCanonical = json(bytes("provider-canonical-report.json"));
sameIdentity(bytes("actual-result.json"), {
  bytes:3847,sha256:"7ed9b8e16c7e5f17c4f6a60a3612d3ef25f61c7d42ead5d5b95e68d67532ff34",
  git_blob:"409f05dc39ce35463841c4d230a73db87f267ac5"
});
const fixedInputPins = {
  "fixture.c":"abb995870b5e89eac8d2bd6033cd601e2129c0b8",
  "candidate.o":"00bfb86a8087279d831e8b56691a7f3e401625ca",
  "source.hepta.in":"e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c",
  "provider-source.hepta.in":"e14280f013433cae97b001e80c2accbfbb2a4f32",
  "provider-original.o.b64":"37e4758df5f85130aa6261b39fd243eddc9b86e5",
  "provider-compile-report.json":"37607b80afbd329b285c3cc08bac469acdca075d",
  "provider-canonical-report.json":"1505b2fa15c4ac8a04a59702fbc8e5481b2e22c4",
  "expected-recipe.json":"282f5cf9de8fe28c0cc4ad20b3a9ef988b9236ef",
  "provider.o":"79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055"
};
assert.equal(prep.schema,"heptakernel.ready-bit-scan-ordinary-unit-preparation.v1");
assert.equal(prep.status,"INPUTS_STAGED_NO_C_OR_UNIT_LAUNCH");
assert.equal(prep.source_commit,"b15e136c48072ada713e0e29d861db68cd7fbc2d");
assert.deepEqual(prep.inputs.map(x=>x.path),Object.keys(fixedInputPins));
for (const pin of prep.inputs) {
  assert.equal(pin.git_blob,fixedInputPins[pin.path]);sameIdentity(bytes(pin.path),pin);
}
sameIdentity(bytes("fixture.c"),recipe.fixture);
sameIdentity(bytes("source.hepta.in"),recipe.target.source);
sameIdentity(bytes("candidate.o"),recipe.target.object);
sameIdentity(bytes("provider-source.hepta.in"),recipe.provider.source);
sameIdentity(bytes("provider.o"),recipe.provider.object);
sameIdentity(bytes("provider-original.o.b64"),recipe.provider.original_canonical_base64);
assert.equal(recipe.target.compile_report,"98d7c36bbcd135f8a339372a6b811928a63204f2");
assert.equal(recipe.status,"SOURCE_PREPARED_UNIT_NOT_RUN");
assert.equal(recipe.observed_unit_calls,0);
assert.equal(recipe.actual_scheduler_or_preemption,false);
assert.equal(recipe.old_native_path_resumed,false);
assert.equal(recipe.provider.new_provider_compiler_or_native_campaign,false);
const encodedProvider=bytes("provider-original.o.b64").toString("ascii");
const restoredProvider=Buffer.from(encodedProvider.trim(),"base64");
assert.equal(restoredProvider.toString("base64")+"\n",encodedProvider);
assert(restoredProvider.equals(bytes("provider.o")));
assert.equal(providerCompile.schema,"heptakernel.bit-scan-double-compile.v1");
assert.equal(providerCompile.status,"DOUBLE_COMPILE_IDENTICAL");
sameIdentity(bytes("provider-source.hepta.in"),providerCompile.source);
sameIdentity(bytes("provider.o"),providerCompile.object);
assert.equal(providerCompile.commands.length,2);
for(const command of providerCompile.commands){
  assert.equal(command.exit_code,0);sameIdentity(bytes("provider.o"),command.stdout);
  assert.deepEqual(command.stderr,identity(Buffer.alloc(0)));
}
for(const field of ["new_bootstrap_runs","new_native_entries","new_guest_entries"])
  assert.equal(providerCompile[field],0);
assert.equal(providerCompile.full_source_and_compiler_unchanged,true);
assert.equal(providerCanonical.schema,"heptakernel.linux-bit-scan-original-object-data-review.v1");
assert.equal(providerCanonical.status,"COMPLETE_CANONICAL_OBJECT_AND_PREDICTED_METADATA_PASS");
sameIdentity(bytes("provider.o"),providerCanonical.original_object);
sameIdentity(bytes("provider-compile-report.json"),providerCanonical.original_report);
assert.equal(providerCanonical.whole_original_stdout_equal,true);
for(const field of ["native_calls","guest_calls","new_compiler_calls_in_this_reader"])
  assert.equal(providerCanonical[field],0);
assert.equal(prep.provider_original_recovered_from_full_base64,true);
assert.equal(prep.provider_compiler_campaign_replayed,false);
for(const field of ["HIA_compiler_calls","C_build_calls","unit_processes"])
  assert.equal(prep[field],0);
assert.equal(prep.old_native_path_resumed,false);


assert.equal(prep.compiler.path,"/usr/bin/x86_64-linux-gnu-gcc-14");
const currentCompiler=readStable(prep.compiler.path,2097152);
sameIdentity(currentCompiler.raw,prep.compiler);
assert.deepEqual(actual.compiler,prep.compiler);
const buildFlags=[
 "-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic-errors",
 "-fno-lto","-fno-pie","-no-pie","-Wl,--build-id=none","-Wl,-z,noexecstack"
];
assert.deepEqual(recipe.future_execution.build_flags,buildFlags);
const expectedCompileArguments=[
 prep.compiler.path,...buildFlags,path.join(original,"fixture.c"),
 path.join(original,"candidate.o"),path.join(original,"provider.o"),
 "-o",path.join(original,"ready-bit-scan-unit")
];
assert.deepEqual(prep.compiler_argv,expectedCompileArguments);
assert.deepEqual(prep.compiler_environment,{
 PATH:"/usr/bin:/bin",LANG:"C",LC_ALL:"C",TMPDIR:original
});
assert.equal(prep.compile_timeout_seconds,30);
assert.equal(prep.unit_timeout_seconds,30);
assert.deepEqual(prep.unit_argv,[path.join(original,"ready-bit-scan-unit")]);
const compilePrefix=[
 "/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C","LC_ALL=C",
 "TMPDIR="+original,"/usr/bin/timeout","--signal=KILL","30s"
];
const unitPrefix=[
 "/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C","LC_ALL=C",
 "/usr/bin/timeout","--signal=KILL","30s"
];
const quote=text=>"'"+text.replace(/'/g,"'\\''")+"'";
function checkLaunch(stage,prefix,command,outName,errName,chunk){
 assert.equal(stage.launch.cwd,original);
 assert.deepEqual(stage.launch.argv,prefix.concat(command));
 const exact=stage.launch.argv.map(quote).join(" ")+" > "+
  quote(path.join(original,outName))+" 2> "+quote(path.join(original,errName));
 assert.equal(stage.launch.cmd,exact);
 assert.equal(stage.terminal.chunk_id,chunk);
 assert.equal(stage.terminal.exit_code,0);
 assert.equal(stage.terminal.output,"");
 assert.equal(stage.terminal.original_token_count,0);
 assert.equal(Object.hasOwn(stage.terminal,"session_id"),false);
}
checkLaunch(terminals.compile,compilePrefix,expectedCompileArguments,
 "compile.stdout","compile.stderr","38fb25");
checkLaunch(terminals.unit,unitPrefix,prep.unit_argv,"unit.stdout","unit.stderr","03b2bc");
assert.equal(terminals.schema,"heptakernel.ready-bit-scan-ordinary-unit-original-terminals.v1");
assert.equal(terminals.preparation.exit_code,0);
const initialTerminal=JSON.parse(terminals.preparation.output);
sameIdentity(bytes("preparation.json"),initialTerminal.preparation);
sameIdentity(bytes("provider.o"),initialTerminal.provider_object);
assert.equal(initialTerminal.inputs,9);
assert.equal(initialTerminal.C_build_calls,0);
assert.equal(initialTerminal.unit_processes,0);
assert.equal(terminals.linked_byte_review.exit_code,0);
assert.deepEqual(JSON.parse(terminals.linked_byte_review.output),linked);
assert.equal(postcheckTerminal.chunk_id,"01cbcb");
assert.equal(postcheckTerminal.exit_code,0);
assert.equal(Object.hasOwn(postcheckTerminal,"session_id"),false);
const postcheck=JSON.parse(postcheckTerminal.output);
sameIdentity(bytes("actual-result.json"),postcheck.report);
assert.equal(postcheck.input_rechecks,true);


/*
 * Independent count arithmetic only: no C/HIA case is executed.
 * Group sums and 4096 fixed unsigned-word classifications predict the totals
 * without invoking or interpreting a selector.
 */
const sum=(first,last,fn)=>{
 let value=0;for(let n=first;n<=last;++n)value+=fn(n);return value;
};
const groups=[
 sum(1,12,n=>n*2**n),2*sum(1,12,n=>2**n),7*sum(1,64,n=>n),
 sum(1,63,n=>n),5*4*5,64*4*2,2*sum(1,64,n=>n*n),4096*4,
 sum(1,8,n=>n*n*2**n)
];
const cycles=2*sum(1,8,n=>n*(2**n-1));
const mask64=(1n<<64n)-1n;
let randomState=0x8180e20079ee83ean;
function nextWord(){
 randomState=(randomState+0x9e3779b97f4a7c15n)&mask64;
 let value=randomState;
 value=((value^(value>>30n))*0xbf58476d1ce4e5b9n)&mask64;
 value=((value^(value>>27n))*0x94d049bb133111ebn)&mask64;
 return value^(value>>31n);
}
const randomClassifications={selected:0,idle:0,invalid:0};
for(let sample=0;sample<4096;++sample){
 const n=(nextWord()&63n)+1n;
 const raw=nextWord();
 nextWord(); // The fixture consumes a third word for a valid cursor.
 const width=n===64n?mask64:(1n<<n)-1n;
 const bounded=raw&width;
 if(bounded===0n)++randomClassifications.idle;
 else ++randomClassifications.selected;
 if(n<64n&&(raw>>n)!==0n)++randomClassifications.invalid;
 else if(raw===0n)++randomClassifications.idle;
 else ++randomClassifications.selected;
 randomClassifications.invalid+=2;
}
const smallIdle=sum(1,12,n=>n);
const capacityInvalid=sum(1,63,n=>n);
const capacityIdle=sum(1,64,n=>n)+2;
const selected=groups[0]-smallIdle+groups[2]-capacityInvalid-capacityIdle+
 groups[6]-1+groups[8]+randomClassifications.selected;
const idle=smallIdle+capacityIdle+1+randomClassifications.idle;
const invalid=groups[1]+capacityInvalid+groups[3]+groups[4]+groups[5]+
 randomClassifications.invalid;
const expectedSummary={
 status:"PASS_FINITE_READY_CHOOSE_BIT_SCAN",calls:groups.reduce((a,b)=>a+b,0),
 selected,idle,invalid,complete_cycles:cycles,groups,whole_scheduler_qualified:false
};
assert.deepEqual(groups,[90114,16380,14560,2016,100,512,178880,16384,26106]);
assert.deepEqual(randomClassifications,{selected:4180,idle:51,invalid:12153});
assert.equal(cycles,7100);
assert.equal(expectedSummary.calls,345052);
assert.equal(selected,309663);
assert.equal(idle,2212);
assert.equal(invalid,33177);
assert.equal(selected+idle+invalid,expectedSummary.calls);
assert.equal(recipe.expected_calls,expectedSummary.calls);
assert.equal(recipe.expected_complete_cycles,cycles);
assert.deepEqual(recipe.expected_group_counts,groups);
assert.deepEqual(recipe.groups.map(x=>x.calls),groups);
assert.equal(prep.expected_calls,expectedSummary.calls);
assert.equal(prep.expected_complete_cycles,cycles);
assert.deepEqual(prep.expected_group_counts,groups);
assert(bytes("unit.stdout").equals(Buffer.from(JSON.stringify(expectedSummary)+"\n")));
assert.deepEqual(json(bytes("unit.stdout")),expectedSummary);
assert.deepEqual(actual.unit_summary,expectedSummary);
assert.deepEqual(postcheck.summary,expectedSummary);
for(const name of ["compile.stdout","compile.stderr","unit.stderr"])
 assert.equal(bytes(name).length,0);
for(const name of ["compile.stdout","compile.stderr","unit.stdout","unit.stderr"])
 sameIdentity(bytes(name),actual.streams[name]);
assert.equal(actual.schema,"heptakernel.ready-bit-scan-ordinary-unit-actual.v1");
assert.equal(actual.status,"PASS_FINITE_SCALAR_COMPOSITION_AND_COMPLETE_LINKED_BYTES");
assert.equal(postcheck.status,actual.status);
assert.equal(actual.source_commit,prep.source_commit);
sameIdentity(bytes("preparation.json"),actual.preparation);
sameIdentity(bytes("terminal-records.json"),actual.terminal_records);
sameIdentity(bytes("linked-byte-review.json"),actual.linked_byte_review);
sameIdentity(bytes("fixture.c"),actual.fixture);
sameIdentity(bytes("candidate.o"),actual.candidate_object);
sameIdentity(bytes("provider.o"),actual.provider_object);
sameIdentity(bytes("ready-bit-scan-unit"),actual.executable);
sameIdentity(bytes("ready-bit-scan-unit"),postcheck.executable);
assert.deepEqual(actual.actual_execution,{
 new_HIA_compiler_invocations:0,C_compile_and_link_driver_invocations:1,
 compile_returncode:0,unit_process_invocations:1,unit_returncode:0,
 unit_timeout_seconds:30,target_calls:345052,new_guest_calls:0,
 provider_original_campaign_replayed:false,old_native_path_resumed:false
});
assert.equal(actual.all_inputs_compiler_and_executable_unchanged_after_run,true);
assert.deepEqual(actual.qualification,{
 finite_ready_selector_composition:true,
 complete_static_linked_text_metadata_and_relocation:true,
 runtime_memory_snapshot:false,actual_kernel_caller_adoption:false,
 scheduler_preemption:false,performance_claim:false,whole_system_gate_closed:false,
 full_linux:false
});


function parseElf(raw, expectedType) {
  assert(raw.length >= 64 && raw.length < 1048576);
  assert(raw.subarray(0, 7).equals(Buffer.from([127,69,76,70,2,1,1])));
  const u16 = at => raw.readUInt16LE(at);
  const u32 = at => raw.readUInt32LE(at);
  const u64 = at => {
    const value = raw.readBigUInt64LE(at);
    assert(value <= BigInt(Number.MAX_SAFE_INTEGER));
    return Number(value);
  };
  assert.equal(u16(16), expectedType);
  assert.equal(u16(18), 62);
  assert.equal(u32(20), 1);
  assert.equal(u16(52), 64);
  assert.equal(u16(58), 64);
  const sectionOffset = u64(40), sectionCount = u16(60), namesIndex = u16(62);
  assert(sectionCount > 0 && sectionCount <= 128 && namesIndex < sectionCount);
  assert(sectionOffset + sectionCount * 64 <= raw.length);
  const sections = [];
  for (let index = 0; index < sectionCount; ++index) {
    const at = sectionOffset + index * 64;
    const row = {
      index, nameIndex: u32(at), type: u32(at+4), flags: u64(at+8),
      address: u64(at+16), offset: u64(at+24), size: u64(at+32),
      link: u32(at+40), info: u32(at+44), alignment: u64(at+48),
      entrySize: u64(at+56)
    };
    if (row.type !== 8)
      assert(row.offset + row.size <= raw.length);
    sections.push(row);
  }
  function data(row) {
    assert.notEqual(row.type, 8);
    return raw.subarray(row.offset, row.offset + row.size);
  }
  function string(table, at) {
    assert(at >= 0 && at < table.length);
    const end = table.indexOf(0, at);
    assert(end >= at);
    const result = table.subarray(at, end).toString("ascii");
    assert(Buffer.from(result, "ascii").equals(table.subarray(at, end)));
    assert(/^[\x20-\x7e]*$/.test(result));
    return result;
  }
  assert.equal(sections[namesIndex].type, 3);
  const namesBytes = data(sections[namesIndex]);
  const byName = new Map();
  for (const row of sections) {
    row.name = string(namesBytes, row.nameIndex);
    assert.equal(byName.has(row.name), false);
    byName.set(row.name, row);
  }
  const symtab = byName.get(".symtab");
  assert(symtab && symtab.type === 2 && symtab.entrySize === 24);
  assert.equal(symtab.size % 24, 0);
  assert(symtab.link < sectionCount);
  assert.equal(sections[symtab.link].type, 3);
  const symbolBytes = data(symtab), stringBytes = data(sections[symtab.link]);
  const symbols = [];
  for (let at = 0; at < symbolBytes.length; at += 24) {
    const value = symbolBytes.readBigUInt64LE(at + 8);
    const size = symbolBytes.readBigUInt64LE(at + 16);
    assert(value <= BigInt(Number.MAX_SAFE_INTEGER));
    assert(size <= BigInt(Number.MAX_SAFE_INTEGER));
    symbols.push({
      name: string(stringBytes, symbolBytes.readUInt32LE(at)),
      info: symbolBytes[at+4], other: symbolBytes[at+5],
      section: symbolBytes.readUInt16LE(at+6),
      value: Number(value), size: Number(size)
    });
  }
  const phOffset = u64(32), phSize = u16(54), phCount = u16(56);
  const programs = [];
  if (phCount > 0) {
    assert.equal(phSize, 56);
    assert(phCount <= 64 && phOffset + phSize * phCount <= raw.length);
    for (let i = 0; i < phCount; ++i) {
      const at = phOffset + i * phSize;
      const row = {
        type: u32(at), flags: u32(at+4), offset: u64(at+8),
        address: u64(at+16), fileBytes: u64(at+32),
        memoryBytes: u64(at+40), alignment: u64(at+48)
      };
      assert(row.offset + row.fileBytes <= raw.length);
      if (row.type === 1) assert(row.fileBytes <= row.memoryBytes);
      programs.push(row);
    }
  } else {
    assert.equal(phOffset, 0);
  }
  return {sections, byName, data, symbols, programs};
}


const candidate=parseElf(bytes("candidate.o"),1);
const provider=parseElf(bytes("provider.o"),1);
const image=parseElf(bytes("ready-bit-scan-unit"),2);
const cTextRow=candidate.byName.get(".text"), cMetaRow=candidate.byName.get(".hia.abi");
const pTextRow=provider.byName.get(".text"), pMetaRow=provider.byName.get(".hia.abi");
const imageTextRow=image.byName.get(".text"), imageMetaRow=image.byName.get(".hia.abi");
for(const row of [cTextRow,cMetaRow,pTextRow,pMetaRow,imageTextRow,imageMetaRow])
 assert(row&&row.type===1);
for(const row of [cTextRow,pTextRow,imageTextRow])assert.equal(row.flags&7,6);
const cText=candidate.data(cTextRow),cMeta=candidate.data(cMetaRow);
const pText=provider.data(pTextRow),pMeta=provider.data(pMetaRow);
const imageText=image.data(imageTextRow),imageMeta=image.data(imageMetaRow);
const expectedCandidateText={
 bytes:1597,sha256:"5c44bb260f3d05fe1f322633fe82ba29bcd3e516697a19ca9f15c6d522f7b8df",
 git_blob:"45764398884841dfd500eb82836a62f6fb523357"
};
const expectedProviderText={
 bytes:1607,sha256:"298abda64d533b9138f27e0a37c67ec9e36ac86615c2a8214e0d991b50216988",
 git_blob:"701654d50a3b451fdf9355c7485b7ebbca84da9e"
};
sameIdentity(cText,expectedCandidateText);
sameIdentity(pText,expectedProviderText);
sameIdentity(cMeta,{
 bytes:672,sha256:"cae4205ef6bae36f17cc3faa68b19bb7af3a5153cbf14cdbfbae11233243648c",
 git_blob:"6592a24477500955da70f19a47492abe1dae0c4d"
});
sameIdentity(pMeta,{
 bytes:992,sha256:"5ff6ae282cc7e4ec0b0cd1ea99a26ffbbccaf208cd70e960ecae5c9a1adf1bce",
 git_blob:"07de068b40fa6ae477efb805a9fc3ca6f0c0488c"
});
sameIdentity(pText,providerCanonical.canonical.text);
sameIdentity(pMeta,providerCanonical.canonical.metadata);
assert.deepEqual(providerCanonical.metadata.exports.native_linux_fls64,
 {call_sites:0,effects:8,parameters:[1],result:3});
assert.deepEqual(providerCanonical.metadata.imports,{});
assert.equal(providerCanonical.profile.contract,1);
assert.equal(providerCanonical.profile.records,3);
const combinedMeta=Buffer.concat([cMeta,pMeta]);
assert(imageMeta.equals(combinedMeta));
const relocationSections=candidate.sections.filter(x=>x.type===4||x.type===9);
assert.equal(relocationSections.filter(x=>x.size>0).length,1);
const relocationRow=candidate.byName.get(".rela.text");
assert(relocationRow&&relocationRow.type===4&&relocationRow.size===24);
assert.equal(relocationRow.entrySize,24);
assert.equal(relocationRow.link,candidate.byName.get(".symtab").index);
assert.equal(relocationRow.info,cTextRow.index);
for(const row of provider.sections.filter(x=>x.type===4||x.type===9))
 assert.equal(row.size,0);
const relocationBytes=candidate.data(relocationRow);
const relocationOffset=Number(relocationBytes.readBigUInt64LE(0));
const relocationInfo=relocationBytes.readBigUInt64LE(8);
const relocationSymbol=Number(relocationInfo>>32n);
const relocationType=Number(relocationInfo&0xffffffffn);
const relocationAddend=relocationBytes.readBigInt64LE(16);
assert.equal(relocationOffset,1374);
assert.equal(relocationSymbol,3);
assert.equal(relocationType,4);
assert.equal(relocationAddend,-4n);
const importSymbol=candidate.symbols[relocationSymbol];
assert.deepEqual(importSymbol,{
 name:"native_linux_fls64",info:18,other:0,section:0,value:0,size:0
});
assert.deepEqual(candidate.symbols.filter(x=>(x.info>>4)!==0&&x.section===0),
 [importSymbol]);
assert.deepEqual(provider.symbols.filter(x=>(x.info>>4)!==0&&x.section===0),[]);
assert(cText.subarray(relocationOffset-1,relocationOffset+4)
 .equals(Buffer.from([0xe8,0,0,0,0])));
function oneFunction(elf,name,sectionIndex,value,size){
 const list=elf.symbols.filter(x=>x.name===name);assert.equal(list.length,1);
 const row=list[0];
 assert.equal(row.info,18);assert.equal(row.other,0);
 assert.equal(row.section,sectionIndex);assert.equal(row.size,size);
 if(value!==null)assert.equal(row.value,value);
 return row;
}
const candidateExport=oneFunction(candidate,
 "native_x86_ready_choose_bit_scan",cTextRow.index,1528,69);
const readyExport=oneFunction(image,candidateExport.name,imageTextRow.index,null,69);
const candidateStart=readyExport.value-imageTextRow.address-candidateExport.value;
const providerStart=imageText.indexOf(pText);
assert(candidateStart>=0&&candidateStart+cText.length<=providerStart);
assert(providerStart>=0&&providerStart+pText.length<=imageText.length);
assert.equal(imageText.indexOf(pText,providerStart+1),-1);
const anchors=[readyExport];
const providerSpans=[
 ["native_linux_ffs",1450,53],
 ["native_linux_fls",1503,53],
 ["native_linux_fls64",1556,51]
];
assert.deepEqual(providerCanonical.canonical.export_spans,
 providerSpans.map(([name,offset,bytes])=>({bytes,name,offset})));
for(const [name,offset,size] of providerSpans){
 oneFunction(provider,name,pTextRow.index,offset,size);
 anchors.push(oneFunction(image,name,imageTextRow.index,
  imageTextRow.address+providerStart+offset,size));
}


const target=anchors[3].value;
const place=imageTextRow.address+candidateStart+relocationOffset;
const displacementBig=BigInt(target)+relocationAddend-BigInt(place);
assert(displacementBig>=-(1n<<31n)&&displacementBig<(1n<<31n));
const displacement=Number(displacementBig);
const expectedPatched=Buffer.from(cText);
expectedPatched.writeInt32LE(displacement,relocationOffset);
const observedReady=imageText.subarray(candidateStart,candidateStart+cText.length);
assert(observedReady.equals(expectedPatched));
assert.equal(imageText.indexOf(expectedPatched),candidateStart);
assert.equal(imageText.indexOf(expectedPatched,candidateStart+1),-1);
assert.equal(place+4+observedReady.readInt32LE(relocationOffset),target);
assert(imageText.subarray(providerStart,providerStart+pText.length).equals(pText));
const changedOffsets=[];
for(let i=0;i<cText.length;++i){
 if(cText[i]!==observedReady[i]){
  assert(i>=relocationOffset&&i<relocationOffset+4);changedOffsets.push(i);
 }
}
const gap=imageText.subarray(candidateStart+cText.length,providerStart);
assert(gap.length<=15);
const resolvedRelocation={
 offset:relocationOffset,type:relocationType,symbol_index:relocationSymbol,
 addend:Number(relocationAddend),target:importSymbol.name,
 target_address:target,signed_displacement:displacement,bytes:4
};
const targetModules=[
 {name:"candidate",start:candidateStart,text:observedReady},
 {name:"provider",start:providerStart,text:pText}
];
for(const module of targetModules){
 const fileOffset=imageTextRow.offset+module.start;
 const address=imageTextRow.address+module.start;
 const loads=image.programs.filter(row=>row.type===1&&(row.flags&7)===5&&
  fileOffset>=row.offset&&fileOffset+module.text.length<=row.offset+row.fileBytes&&
  row.address+fileOffset-row.offset===address);
 assert.equal(loads.length,1);
 module.file_offset=fileOffset;module.address=address;
}
const stackPrograms=image.programs.filter(row=>row.type===0x6474e551);
assert.equal(stackPrograms.length,1);assert.equal(stackPrograms[0].flags&1,0);
assert.equal(linked.schema,"heptakernel.ready-bit-scan-linked-byte-review.v1");
assert.equal(linked.status,"PASS_COMPLETE_TWO_OBJECT_TEXT_AND_METADATA_WITH_ONE_RESOLVED_CALL");
sameIdentity(bytes("candidate.o"),linked.candidate);
sameIdentity(bytes("provider.o"),linked.provider);
sameIdentity(bytes("ready-bit-scan-unit"),linked.executable);
sameIdentity(cText,linked.original_ready_text);
sameIdentity(observedReady,linked.linked_ready_text);
sameIdentity(pText,linked.complete_provider_text);
sameIdentity(combinedMeta,linked.complete_concatenated_metadata);
assert.equal(linked.module_text_bytes,cText.length+pText.length);
assert.equal(linked.metadata_bytes,combinedMeta.length);
assert.equal(linked.ready_text_section_offset,candidateStart);
assert.equal(linked.provider_text_section_offset,providerStart);
assert.deepEqual(linked.resolved_relocation,resolvedRelocation);
assert.deepEqual(linked.exports,anchors);
for(const field of ["all_other_ready_text_bytes_equal","all_provider_text_bytes_equal",
 "all_metadata_bytes_equal","all_nine_staged_inputs_and_gcc_driver_unchanged"])
 assert.equal(linked[field],true);
for(const field of ["compiler_stdout_bytes","compiler_stderr_bytes","unit_runs_at_this_review"])
 assert.equal(linked[field],0);
assert.equal(linked.runtime_memory_inspection,false);
assert.equal(linked.old_native_path_resumed,false);
assert.equal(actual.complete_HIA_module_text_bytes_checked,cText.length+pText.length);
assert.equal(actual.complete_HIA_metadata_bytes_checked,combinedMeta.length);
assert.equal(actual.resolved_call_relocations,1);
assert.equal(postcheck.linked_module_text_bytes,cText.length+pText.length);
assert.equal(postcheck.linked_metadata_bytes,combinedMeta.length);
assert.deepEqual(fs.readdirSync(original).sort(),names);
for(const name of names){
 const now=readStable(path.join(original,name),262144);
 assert.deepEqual(now.stat,inputs.get(name).stat);assert(now.raw.equals(bytes(name)));
}
const manifest={
 schema:"heptakernel.ready-unit-original-files-manifest.v1",
 status:"ALL_22_ORIGINAL_FILES_READ_AS_DATA",
 file_count:names.length,total_file_bytes:totalBytes,
 binary_file_count:binaries.size,standalone_utf8_text_file_count:names.length-binaries.size,
 files:manifestRows,filesystem_stat_integers_preserved_as_decimal_strings:true,
 original_files_unchanged_across_review:true
};
function writeNew(name,raw){
 const filename=path.join(publication,name);
 fs.writeFileSync(filename,raw,{flag:"wx",mode:0o600});
 assert(fs.readFileSync(filename).equals(raw));return identity(raw);
}
for(const name of names){
 if(!binaries.has(name)){
  const raw=bytes(name);assert(Buffer.from(raw.toString("utf8"),"utf8").equals(raw));
  writeNew(name,raw);
 }
}
const manifestRaw=Buffer.from(JSON.stringify(manifest,null,2)+"\n");
const manifestId=writeNew("original-files-manifest.json",manifestRaw);
const review={
 schema:"heptakernel.ready-unit-independent-readonly-review.v1",
 status:"PASS_SAVED_ORIGINAL_RESULT_TWO_MODULES_AND_ONE_EXACT_RELOCATION",
 original_actual_result:identity(bytes("actual-result.json")),
 original_files_manifest:manifestId,
 original_file_count:names.length,original_total_file_bytes:totalBytes,
 original_terminal_chunks:{compile:"38fb25",unit:"03b2bc",postcheck:"01cbcb"},
 original_terminal_exit_codes:{compile:0,unit:0,postcheck:0},
 terminal_argv_and_redirects_exactly_match_preparation:true,
 nine_staged_inputs_match_their_reviewed_pins:true,
 canonical_provider_base64_decodes_to_complete_provider_object:true,
 saved_provider_compile_and_canonical_reports_join_exact_bytes:true,
 saved_unit_summary:expectedSummary,
 independent_summary_arithmetic:{
  closed_form_group_counts:groups,complete_cycles:cycles,
  deterministic_word_classification_samples:4096,random_group:randomClassifications,
  selected,idle,invalid,target_or_fixture_invocations:0
 },
 complete_linked_byte_recalculation:{
  candidate:identity(bytes("candidate.o")),provider:identity(bytes("provider.o")),
  executable:identity(bytes("ready-bit-scan-unit")),
  candidate_original_text:identity(cText),candidate_linked_text:identity(observedReady),
  whole_provider_text:identity(pText),whole_concatenated_metadata:identity(combinedMeta),
  combined_module_text_bytes:cText.length+pText.length,
  metadata_bytes:combinedMeta.length,metadata_section_flags:imageMetaRow.flags,
  modules:targetModules.map(module=>({
   name:module.name,text_executable_section_offset:module.start,
   text_executable_file_offset:module.file_offset,text_virtual_address:module.address,
   bytes:module.text.length
  })),
  candidate_external_relocations:1,provider_external_relocations:0,
  relocation_symbol_table_entry:importSymbol,resolved_relocation:resolvedRelocation,
  changed_candidate_text_offsets:changedOffsets,
  original_call_slot_hex:cText.subarray(relocationOffset,relocationOffset+4).toString("hex"),
  linked_call_slot_hex:observedReady.subarray(relocationOffset,relocationOffset+4).toString("hex"),
  inter_module_gap_bytes:gap.length,inter_module_gap_hex:gap.toString("hex"),
  all_other_candidate_bytes_equal:true,all_provider_bytes_equal:true,
  all_metadata_bytes_equal:true,target_modules_in_read_execute_file_segments:true,
  nonexecutable_stack_program_header:true,exports:anchors
 },
 source_review_reference:{
  fixture_git_blob:"abb995870b5e89eac8d2bd6033cd601e2129c0b8",
  source_peer_READY_git_blob:"8e9cb9977e8b310ac935745187beb53457f4e9e5",
  source_peer_git_blob:"fce0007b2baaaf76f2b18b932c384815a7c6df20",
  qualification:"Prior source-only peer; no new metadata co-review is claimed here."
 },
 current_compiler_data_identity_matches_saved_identity:true,
 original_files_unchanged_across_review:true,
 nineteen_standalone_text_copies_complete_readback_equal:true,
 qualification_limits:{
  reviewed_persisted_original_terminal_evidence:true,
  independently_reexecuted_compile_or_unit:false,runtime_memory_snapshot:false,
  all_64_bit_masks_exhaustive:false,actual_kernel_caller_adoption:false,
  scheduler_preemption:false,performance_claim:false,whole_system_gate_closed:false,
  full_linux:false
 },
 reviewer_execution:{
  data_only_node_method:true,original_python_methods_executed:0,
  compiler_invocations:0,fixture_invocations:0,target_calls:0,
  provider_original_campaign_replays:0,old_loader_or_owner_invocations:0,guest_boots:0
 }
};
const reviewRaw=Buffer.from(JSON.stringify(review,null,2)+"\n");
const reviewId=writeNew("independent-review.json",reviewRaw);
console.log(JSON.stringify({
 status:review.status,original_files:names.length,original_bytes:totalBytes,
 manifest:manifestId,review:reviewId,summary:expectedSummary,
 module_text_bytes:cText.length+pText.length,metadata_bytes:combinedMeta.length,
 resolved_relocation:resolvedRelocation,changed_offsets:changedOffsets,
 inter_module_gap_hex:gap.toString("hex"),subject_reexecuted:false
}));
