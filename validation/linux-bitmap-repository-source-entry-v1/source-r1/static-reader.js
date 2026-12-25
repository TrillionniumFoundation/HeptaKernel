function reviewBitmapRepositoryEntrypoints(T,I) {
 const checks=[];
 const ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({check:name,pass:true});};
 const eq=(a,b)=>I.canonical(a)===I.canonical(b);
 const id=s=>I.identity(s);
 ck("actual executed auditor parent",id(T.parent).git_blob==="044a6bae8535ed248657a41bf51b0aeaccde4b3b");
 const proof=JSON.parse(T.inverse),bundle=JSON.parse(T.bundle);
 ck("single full tail inverse",proof.edits.length===1&&proof.edits[0].count===1);
 const e=proof.edits[0];
 ck("complete exact original span",T.parent.slice(e.position,e.position+e.old.length)===e.old);
 ck("whole forward unchanged outside span",T.parent.slice(0,e.position)+e.new+T.parent.slice(e.position+e.old.length)===T.launcher);
 ck("whole reverse original bytes",T.launcher.slice(0,e.position)+e.old+T.launcher.slice(e.position+e.new.length)===T.parent);
 ck("complete identities",eq(id(T.parent),proof.parent_identity)&&eq(id(T.launcher),proof.current_identity));
 ck("only prior terminal replaced",e.old==='if __name__ == "__main__":\n    raise SystemExit(main())\n'&&e.position+e.old.length===T.parent.length);
 ck("all original code including functional main is retained",T.launcher.slice(0,e.position)===T.parent.slice(0,e.position));
 const units=[...T.parent.matchAll(/^(?:def|class) ([A-Za-z0-9_]+)/gm)].map(m=>m[1]);
 ck("ten complete actual units",units.length===10&&eq(units,proof.unchanged_complete_units));
 for(const u of ["Audit","RecordingResult","streamed_jsonl_identity","main"])
  ck("complete parent unit retained "+u,units.includes(u));
 const rows=bundle.files;
 ck("exact complete76 bundle identity",id(T.bundle).git_blob==="c77e9fdfd51cf209339493bc702c4230729c0985"&&Array.isArray(rows)&&rows.length===76);
 const byPath=Object.fromEntries(rows.map(row=>[row.path,row]));
 ck("76 unique original paths",Object.keys(byPath).length===76);
 for(const row of rows) ck("whole original source "+row.path,eq(I.identity(row.text,row.mode),Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,row[k]]))));
 const cp="tests/test_linux_bitmap_bitremap_native_cases.py",controls=byPath[cp].text;
 ck("published controls exact",T.controls===controls&&id(controls).git_blob==="82192552b5d716f336d480e0cba419919e32ce5e");
 const pins=JSON.parse(controls.match(/FROZEN_INPUTS = tuple\(json\.loads\(r'''([\s\S]*?)'''\)\)/)[1]);
 const extras=JSON.parse(T.launcher.match(/ENTRY_EXTRA_PINS = json\.loads\(r'''([\s\S]*?)'''\)/)[1]);
 const all=[...pins,...extras];
 ck("literal73 plus original3",pins.length===73&&extras.length===3&&all.length===76);
 ck("all input identities exactly preserved",all.every(x=>byPath[x.path]&&eq(Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,x[k]])),Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,byPath[x.path][k]])))));
 ck("no dropped or duplicate input",new Set(all.map(x=>x.path)).size===76&&eq(all.map(x=>x.path).sort(),Object.keys(byPath).sort()));
 const methods=[...controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm)].map(m=>m[1]).sort();
 const declared=JSON.parse(T.launcher.match(/^ENTRY_METHODS = (\[[^\n]*\])$/m)[1]);
 ck("sixteen original method names",methods.length===16&&eq(methods,declared));
 const entry=T.launcher.slice(e.position);
 ck("new terminal calls repository entry only",T.launcher.endsWith('if __name__ == "__main__":\n    raise SystemExit(repository_entry())\n'));
 ck("repository entry calls original main once",(entry.match(/return main\(\)/g)||[]).length===1);
 ck("no new import declaration",(entry.match(/^(?:import |from )/gm)||[]).length===0);
 ck("no new process/library/guest execution",!/\b(?:subprocess|ctypes|socket|os\.system|os\.exec|os\.spawn|Popen)\b/.test(entry));
 ck("no cleanup of old files",!/\.(?:unlink|remove|rmdir|rmtree)\s*\(/.test(entry));

 ck("exact source-only four-module routes",T.launcher.includes('"linux_bitmap_bitremap_native_cases": "tests/linux_bitmap_bitremap_native_cases.py"')&&T.launcher.includes('"test_linux_bitmap_bitremap_native_cases": "tests/test_linux_bitmap_bitremap_native_cases.py"'));
 for(const [name,needle] of [
  ["canonical separate output",'not inside(output, root) and not inside(root, output)'],
  ["fresh output",'not output.exists() and not output.is_symlink()'],
  ["all input bytes before output",'require(found == pin, "canonical source differs: " + relative)'],
  ["source snapshot distinct from run",'stage = output / "source"'],
  ["separate audited run output",'run = output / "run"'],
  ["exact76 copied source tree",'inventory(stage) == expected'],
  ["unchanged functional closure",'"functional_source_paths": list(expected)'],
  ["temporary path confined before audit",'os.environ["TMPDIR"] = str(run / "temporary")'],
  ["required interpreter flags",'required -I -S -B process with assertions'],
  ["runtime stdlib measured separately",'"stdlib_files": stdlib_files'],
  ["initial entry state is not result",'"state": "PREPARED_NOT_YET_RUN"']
 ]) ck(name,entry.includes(needle));
 ck("all input checks precede creating output",entry.indexOf('require(found == pin, "canonical source differs: "')<entry.indexOf("output.mkdir("));
 ck("strict AST literal, not execution of controls",entry.includes('ast.parse(raw.decode("utf-8")')&&entry.includes('json.loads(inner.args[0].value)')&&!entry.includes("eval(")&&!entry.includes("exec("));
 ck("output preflight before copying",entry.indexOf("not output.exists()")<entry.indexOf("target.write_bytes(raw)"));
 const targetNames=["test-linux-bitmap-bitremap-adapter-source","test-linux-bitmap-weight-and-source"];
 const targetLines=T.makefile.split("\n").filter(x=>/^[^\t #][^=]*:$/.test(x));
 ck("only help and two explicit targets",eq(targetLines.map(x=>x.slice(0,-1)),["bitmap-source-help",...targetNames]));
 ck("standalone harmless default",T.makefile.includes(".DEFAULT_GOAL := bitmap-source-help"));
 ck("no include or recursive/native dependency",!/^(?:include|-include|all:|test:|native:)/m.test(T.makefile)&&!/\$\(MAKE\)|check-compiler|\|\s*build/.test(T.makefile));
 ck("two isolated interpreter commands",(T.makefile.match(/"\$\(BITMAP_SOURCE_PYTHON\)" -I -S -B/g)||[]).length===2);
 ck("Bit76 command only canonical new launcher",T.makefile.includes('tools/run_linux_bitmap_adapter_source_checks.py" --root "$(BITMAP_SOURCE_ROOT)" --output "$(BITMAP_SOURCE_OUTPUT)"'));
 ck("WeightAnd command only original source CLI",T.makefile.includes('tests/test_linux_bitmap_weight_and_v1.py" --output "$(BITMAP_SOURCE_OUTPUT)"'));
 ck("WeightAnd canonical source identity",id(T.weight_controls).git_blob==="685a56cb085ac1b330e193c4175213d6c185077d");
 ck("WeightAnd original20 and CLI preserved",(T.weight_controls.match(/^    def test_/gm)||[]).length===20&&T.weight_controls.includes('parser.add_argument("--output", required=True)')&&T.weight_controls.includes('sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]'));
 ck("shared native runner remains actual",id(T.shared_runner).git_blob==="348b2af856d8b2ffce363210f069b6835e601a89");
 ck("shared native Makefile remains actual",id(T.shared_makefile).git_blob==="c2c9cb739d1a00104f08fed862fc2f103747266c");
 for(const phrase of ["not dependencies","does not run","fresh absolute","does not establish","external","unchanged"]) {
  ck("documented boundary "+phrase,T.documentation.replace(/\s+/g," ").includes(phrase));
 }
 return {schema:"heptakernel.bitmap-repository-source-entrypoints-static-review.v1",status:"STATIC_TEXT_PASS",checks,check_count:checks.length,
  original_units:units,source_inputs:76,original_source_body_changes:0,new_paths:3,
  input_identities:Object.fromEntries(Object.entries(T).map(([k,v])=>[k,id(v)])),
  execution:{Python_AST_or_project_execution:0,H:0,staging:0,producer_starts:0,main_writes:0},
  limit:"Whole text and pure JavaScript/JSON verification only; not an execution or Python AST parse of this new launcher."};
}