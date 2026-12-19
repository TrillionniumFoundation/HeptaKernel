// SPDX-License-Identifier: GPL-2.0-only
// Source bytes and declaration relationships only; never interprets HIA.
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import {createHash} from "node:crypto";

const PREFIX="validation/x86-ready-claim-bit-scan-adoption-8180";
const PINNED={
  "src/x86_native_ready_claim.hepta": [7333,"dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e","e84c5d490e0d556a386af425a5f10414087d9bba"],
  "src/x86_ready_choose_bit_scan.hepta.in": [2291,"ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa","e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"],
  "src/linux_bit_scan.hepta.in": [2118,"f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e","e14280f013433cae97b001e80c2accbfbb2a4f32"],
  "tests/test_x86_native_ready_claim.py": [6213,"8258d041750d66899370f67ede4e1b146090de73a99dce9936befa8427a3ddff","3e231bdaef32116d817863a4e8c4f14ac3830dd2"],
  "tests/x86_ready_choose_bit_scan_fixture.c": [9217,"506def97c78727f597750cd7cc60013536a7d09ba1d513ab5152d45c715384ab","abb995870b5e89eac8d2bd6033cd601e2129c0b8"],
  [PREFIX+"/frozen-original-ready-claim.hepta.txt"]: [4615,"aa249de5505e6220faf58b2311a1d7d7ebae36cb1ef0274a5274532f8ab9f794","a8da731837ffe765cb75ff761d7f756e1e74231a"],
  [PREFIX+"/preparation/ready-claim-selector-slice.hepta.in"]: [2786,"320462de9ccc1aac4f467b2ea937f0a5b9d28fdabc3916a1864b41a9cb0ade11","860020714f716fa1fdda65674bca75c8bb7e157c"]
};
function identity(raw) {
  return {bytes:raw.length,sha256:createHash("sha256").update(raw).digest("hex"),
    git_blob:createHash("sha1").update(Buffer.from("blob "+raw.length+"\0")).update(raw).digest("hex")};
}
function once(text,before,after) {
  assert.equal(text.split(before).length,2,"unique exact source replacement");
  return text.replace(before,after);
}
function body(text,name) {
  assert.match(name,/^[a-zA-Z_][a-zA-Z_0-9]*$/);
  const rows=[...text.matchAll(new RegExp("^fn "+name+"\\([^\\n]*\\n[\\s\\S]*?^end\\n","gm"))];
  assert.equal(rows.length,1,"one complete function "+name);
  return rows[0][0];
}
function declarationGraph(text) {
  const names=[...text.matchAll(/^fn ([a-zA-Z_][a-zA-Z_0-9]*)\(/gm)].map(x=>x[1]);
  assert.equal(new Set(names).size,names.length);
  return names.map(name=>{
    const bytes=body(text,name);
    const targets=[...bytes.matchAll(/\{\s*"function"\s*:\s*"([^"]+)"\s*\}/g)].map(x=>x[1]);
    for(const target of targets) assert(names.includes(target),"all local calls resolve");
    return {name,declaration:bytes.split("\n")[0],body:identity(Buffer.from(bytes)),calls:targets};
  });
}
function stableRead(file) {
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try {
    const before=fs.fstatSync(fd,{bigint:true});
    assert(before.isFile()&&before.nlink===1n&&before.size>0n&&before.size<=65536n);
    const raw=fs.readFileSync(fd);
    const after=fs.fstatSync(fd,{bigint:true});
    assert.equal(raw.length,Number(before.size));
    for(const key of ["dev","ino","size","mtimeNs","ctimeNs","mode","nlink"])
      assert.equal(before[key],after[key],"stable file "+key);
    assert(!raw.includes(0),"source excludes NUL");
    assert([...raw].every(x=>x<128),"frozen source is ASCII");
    return raw;
  } finally { fs.closeSync(fd); }
}
function main() {
  assert.equal(process.argv.length,6);
  assert.equal(process.argv[2],"--repo");
  assert.equal(process.argv[4],"--output");
  const repo=path.resolve(process.argv[3]),out=path.resolve(process.argv[5]);
  assert(!fs.existsSync(out),"fresh output");
  const frozen={},rows=[];
  for(const [relative,expected] of Object.entries(PINNED)) {
    const raw=stableRead(path.join(repo,relative)),got=identity(raw);
    assert.deepEqual([got.bytes,got.sha256,got.git_blob],expected,relative);
    frozen[relative]=raw;
    rows.push({path:relative,...got});
  }
  const original=frozen[PREFIX+"/frozen-original-ready-claim.hepta.txt"].toString("ascii");
  const adopted=frozen["src/x86_native_ready_claim.hepta"].toString("ascii");
  const selector=frozen["src/x86_ready_choose_bit_scan.hepta.in"].toString("ascii");
  const provider=frozen["src/linux_bit_scan.hepta.in"].toString("ascii");
  const slice=frozen[PREFIX+"/preparation/ready-claim-selector-slice.hepta.in"].toString("ascii");
  const before='  pick:u64 = call(mask,num,cursor) {"function":"f1"}\n';
  const after='  pick:u64 = call(mask,num,cursor) {"function":"f2"}\n';
  const f2=once(once(body(selector,"native_x86_ready_choose_bit_scan"),
    "fn native_x86_ready_choose_bit_scan(","fn f2("),
    '"function":"native_linux_fls64"','"function":"f3"');
  const f3=once(body(provider,"native_linux_fls64"),"fn native_linux_fls64(","fn f3(");
  const suffix=f2+f3;
  assert.equal(adopted,once(original,before,after)+suffix,"whole forward composition");
  assert(adopted.endsWith(suffix));
  assert.equal(once(adopted.slice(0,-suffix.length),after,before),original,"whole reverse composition");
  assert.equal(body(adopted,"f0"),once(body(original,"f0"),before,after),"caller only target changes");
  assert.equal(body(adopted,"f1"),body(original,"f1"),"public legacy selector remains byte-identical");
  assert.equal(body(adopted,"f2"),f2);
  assert.equal(body(adopted,"f3"),f3);
  assert.equal(adopted.split("\n").slice(0,2).join("\n"),original.split("\n").slice(0,2).join("\n"));
  assert.equal(slice,"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(f2)\n"+suffix);
  assert.equal(body(slice,"f2"),body(adopted,"f2"));
  assert.equal(body(slice,"f3"),body(adopted,"f3"));
  assert(!/^import /m.test(adopted)&&!/^import /m.test(slice));
  assert(!/x86\.|effects\([^)]*(privilege|atomic|read|write)|:(mutbuf|readbuf|ptr)/.test(suffix));
  const graph=declarationGraph(adopted),pureGraph=declarationGraph(slice);
  assert.deepEqual(graph.map(x=>[x.name,x.calls]),[["f1",[]],["f0",["f2"]],["f2",["f3"]],["f3",[]]]);
  assert.deepEqual(pureGraph.map(x=>[x.name,x.calls]),[["f2",["f3"]],["f3",[]]]);
  const callerTest=frozen["tests/test_x86_native_ready_claim.py"].toString("ascii");
  assert(callerTest.includes('"src/x86_native_ready_claim.hepta").read_bytes()'));
  assert(callerTest.includes('obj,lib=build("claim",source)'));
  assert(callerTest.includes('assert not subprocess.check_output(["nm","-u",str(obj)]).strip()'));
  assert(callerTest.includes('COMPILER_SHA = "970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4"'));
  const c=frozen["tests/x86_ready_choose_bit_scan_fixture.c"].toString("ascii");
  assert(c.includes("extern uint64_t native_x86_ready_choose_bit_scan("));
  assert(c.includes("EXPECTED_CALLS=345052, EXPECTED_CYCLES=7100"));
  assert.equal((c.match(/native_x86_ready_choose_bit_scan\(/g)||[]).length,2);
  for(const [relative,raw] of Object.entries(frozen))
    assert(stableRead(path.join(repo,relative)).equals(raw),"postcheck "+relative);
  const report={
    schema:"heptakernel.x86-ready-claim-bit-scan-source-relation.v1",
    status:"EXACT_SOURCE_ADOPTION_RELATIONS_PASS",
    inputs:rows,
    relation:{
      whole_forward_equal:true,whole_reverse_equal:true,
      changed_existing_caller_lines:1,changed_call:{from:"f0/select",old:"f1",new:"f2",arguments:["mask","num","cursor"],result:"u64"},
      appended_functions:[{name:"f2",canonical:"native_x86_ready_choose_bit_scan",renames:[["native_x86_ready_choose_bit_scan","f2"],["native_linux_fls64","f3"]]},{name:"f3",canonical:"native_linux_fls64",renames:[["native_linux_fls64","f3"]]}],
      f0_other_bytes_unchanged:true,f1_all_bytes_unchanged:true,profile_and_exports_unchanged:true,
      pure_slice_bodies_equal_adopted_source:true,source_imports:0,source_call_graph:graph,pure_slice_call_graph:pureGraph
    },
    build_graph:{existing_consumer:"tests/test_x86_native_ready_claim.py",
      reads_modified_source_directly:true,preserves_old_zero_undefined_symbol_requirement:true,
      old_compiler_sha256:"970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4",
      old_build_or_test_invoked:false,
      candidate_source_profile:"hepta.hia.program.kernel-tlb.v1",
      kernel_profile_compilation_of_changed_source:"NOT_OBSERVED",
      future_pure_slice_profile:"hepta.hia.program.link-views.v1",
      future_c_fixture_binding:"-Dnative_x86_ready_choose_bit_scan=f2"},
    execution:{new_hia_compilations:0,new_c_compilations:0,new_native_unit_invocations:0,
      original_project_methods_invoked:0,old_native_paths_resumed:0,guest_boots:0,refs_changed:0},
    scope:{source_adoption_only:true,pure_slice_not_compiled_or_run_here:true,
      atomic_claim_behavior_qualified:false,concurrent_behavior_qualified:false,
      other_copied_selectors_changed:false,default_boot_call_path_changed:false,
      running_kernel_qualified:false,full_linux_acceptance:"HOLD"},
    source_inputs_reread_unchanged:true
  };
  const raw=Buffer.from(JSON.stringify(report,null,2)+"\n");
  const fd=fs.openSync(out,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
  try { fs.writeFileSync(fd,raw);fs.fsyncSync(fd); } finally {fs.closeSync(fd);}
  assert(fs.readFileSync(out).equals(raw));
  process.stdout.write(JSON.stringify({status:report.status,report:identity(raw),original_sources_executed:false})+"\n");
}
main();
