// SPDX-License-Identifier: GPL-2.0-only
// Pure whole-string inventory; no project imports or execution.
function auditCurrentObjectPins(tests, tableText, identity) {
  const expectedTests=[
  {
    "path": "tests/test_x86_native_dispatch_compose.py",
    "bytes": 46410,
    "sha256": "95ce4b7da0a02fd9fcbc14b5967f579e75b0357650d0f6a3b5d78c4dc0732173",
    "git_blob": "220db6961a3eef35ddd04a5ee5a34062a5f0702e"
  },
  {
    "path": "tests/test_x86_native_dispatch_failstop.py",
    "bytes": 51219,
    "sha256": "4ad584a4cd1d3b2a924d89904dd82b1ddc20382ecb1fdd991dd342f62def5c12",
    "git_blob": "30bdeffda9436624e36f787ee50c118731e691d3"
  },
  {
    "path": "tests/test_x86_native_dispatch_policy.py",
    "bytes": 31183,
    "sha256": "ec3dc0d282f6818c1ba6d7ae7f6a54cca42651a3d979657c10db26e4d2bf2090",
    "git_blob": "822cefa68c8b92a46fd088f7b741271f96b67836"
  },
  {
    "path": "tests/test_x86_native_frame_content.py",
    "bytes": 55741,
    "sha256": "a78409362692779425d5ffb3b823842937cfa4f45aa4135b0bc148c54b631795",
    "git_blob": "013ba49f917575f822e717efc4860f5416a4b8c1"
  },
  {
    "path": "tests/test_x86_native_idle_exit_rollback.py",
    "bytes": 26751,
    "sha256": "f6cbfc4faecbab5bc549e38e59d4c3382d243a774c2872563b22294fc83d1da4",
    "git_blob": "cca0a9da99e61152a1320577238bf698bfbb1ae2"
  },
  {
    "path": "tests/test_x86_native_idle_rollback.py",
    "bytes": 26169,
    "sha256": "ade960253f1d7a7adc09d586e76ec7708c3be0f5887bb876eeb23f8c36cd9168",
    "git_blob": "6753938cd5b758cba191d265c20499c29ae0df86"
  },
  {
    "path": "tests/test_x86_native_idle_select.py",
    "bytes": 22333,
    "sha256": "20c56db8f0b742afb5253c94bb3c19a0cd81348603e5193553a4b68144b481d8",
    "git_blob": "c6d1e295819f3ecd2ee50a982e9fc48052f6ea12"
  },
  {
    "path": "tests/test_x86_native_idle_stay.py",
    "bytes": 23067,
    "sha256": "21d3f2be1262e37997f40bd5382cf0175d1b82755b673dc20da59320c904495a",
    "git_blob": "6ea58ebfb94c9b22088e08285a5d118ab230abf4"
  },
  {
    "path": "tests/test_x86_native_ready_bitmap.py",
    "bytes": 4829,
    "sha256": "bc8cb8587046416ece4b49fa8e272cd8792373be9138d24b9da3971a4acb1b59",
    "git_blob": "9ae40fb1359d7ce1f65410d0496989e0781e038c"
  },
  {
    "path": "tests/test_x86_native_ready_claim.py",
    "bytes": 6213,
    "sha256": "8258d041750d66899370f67ede4e1b146090de73a99dce9936befa8427a3ddff",
    "git_blob": "3e231bdaef32116d817863a4e8c4f14ac3830dd2"
  },
  {
    "path": "tests/test_x86_native_ready_compensation.py",
    "bytes": 16386,
    "sha256": "e36aa6449afde1174b720791932936f0d93e92f06a2cc5a17f78c94506c59060",
    "git_blob": "a3f015ef73454e02f7721aa8907480d13780b418"
  },
  {
    "path": "tests/test_x86_native_ready_exchange.py",
    "bytes": 6949,
    "sha256": "8a70313c110a8344faaa1c87d97b024e64a9fc3064ebb4a42648aa9542e415dc",
    "git_blob": "c7293c5f1214e1f8e427bfa6cfa537c33b528a38"
  },
  {
    "path": "tests/test_x86_native_reserved_compensation.py",
    "bytes": 37533,
    "sha256": "810e6321fd72a46244fb07c4690ad9096c227480f2f238a4052040bb05389cfd",
    "git_blob": "79528db6cecd766f47c2de2c04e333e81b337334"
  },
  {
    "path": "tests/test_x86_native_reserved_policy.py",
    "bytes": 34049,
    "sha256": "45b07f29029fad9c059f1b170962278bf2d2c0532bce77b82034174c10aef8ef",
    "git_blob": "303a3855fcdcb5c50ada0031b94524ad207e0001"
  },
  {
    "path": "tests/test_x86_native_restore_select.py",
    "bytes": 52862,
    "sha256": "125646feb02eb56562ab2366978f1fe85770101eb403db5260ab5320bb2f5439",
    "git_blob": "d1baf3bed34f1a2dcc303c812dd1a03395446ec3"
  },
  {
    "path": "tests/test_x86_native_rollback_compose.py",
    "bytes": 42303,
    "sha256": "5315e1be90627042b12dbc3ad7d1b38011d8db8643d309bcbbc4a98b25fc983a",
    "git_blob": "7c33d056f6393e9656247ae91cc2e5e5b9f173ae"
  },
  {
    "path": "tests/test_x86_native_running_block.py",
    "bytes": 19869,
    "sha256": "aff808698b6c59b295e79fc35907e5c24fd0e01437626b21440e14f0ee2015f6",
    "git_blob": "9fd46897a7cdc5428a8ce398fae722f1ad913141"
  },
  {
    "path": "tests/test_x86_native_stack_bounded_dispatch.py",
    "bytes": 12605,
    "sha256": "50e7567093f1641f068fbe32446f559c58fc0720b7167b562476e23ccc0a786a",
    "git_blob": "e36dd669ace3086fc3b94f18baa584815c316e72"
  },
  {
    "path": "tests/test_x86_native_terminal_dispatch.py",
    "bytes": 48379,
    "sha256": "19f6da7dc78eeef2a4cf4e3e54fddcb942f3bb1147b0ae0e7419361716c48c10",
    "git_blob": "9370a47f5840c00869aa72fb7d23a7d311ad88e9"
  }
];
  const expectedTable={bytes:15760,sha256:"56cb90c547dfbc2f7fe6ac73f1cafd5981a75617fcca193fca6bbc26f804ba64",git_blob:"2c6df044eeff121e9a2d17b6a998067d3d6f737c"};
  const check=(ok,message)=>{if(!ok)throw new Error(message);};
  const pin=(text,want)=>{const got=identity(text);for(const k of ["bytes","sha256","git_blob"])check(got[k]===want[k],"whole identity "+k);};
  check(tests.length===19&&new Set(tests.map(t=>t.path)).size===19,"19 unique whole tests");
  for(const e of expectedTests){const t=tests.find(t=>t.path===e.path);check(!!t,"test path");pin(t.text,e);}
  pin(tableText,expectedTable);
  const table=JSON.parse(tableText);
  check(table.modules.length===11&&table.module_count===11,"11 module table");
  const rows=table.modules.map(m=>({
    module:m.module_path,object:m.output,
    literal_occurrences:tests.flatMap(t=>{const out=[];let at=0;while((at=t.text.indexOf(m.output.sha256,at))!==-1){
      out.push({test:t.path,test_git_blob:t.git_blob,line:t.text.slice(0,at).split("\n").length});at+=64;}return out;}),
    whole_source_filename_references:tests.flatMap(t=>t.text.split("\n").map((line,i)=>
      ({test:t.path,test_git_blob:t.git_blob,line:i+1,text:line})).filter(r=>r.text.includes(m.module_path.slice(4))))
  }));
  const wanted=[15,13,11,9,8,0,0,0,0,0,0];
  check(rows.every((r,i)=>r.literal_occurrences.length===wanted[i]),"complete actual table digest occurrence counts");
  const downstream=rows.slice(5);
  for(const r of downstream)check(r.literal_occurrences.length===0,"downstream fixed actual object digest");
  const refs=downstream.flatMap(r=>r.whole_source_filename_references);
  const none=refs.filter(r=>/^\s+files\["[^"]+"\]=\("x86_native_[^"]+\.hepta",\{"f0":"[^"]+"\},None\)$/.test(r.text));
  const reads=refs.filter(r=>/^\s+(source|old)=\(ROOT\/'src\/x86_native_(stack_bounded_dispatch|frame_content)\.hepta'\)\.read_bytes\(\)$/.test(r.text));
  check(refs.length===17&&none.length===15&&reads.length===2,"all six downstream filename references classified");
  const stack=tests.find(t=>t.path==="tests/test_x86_native_stack_bounded_dispatch.py");
  const dynamicLines=stack.text.split("\n").map((text,i)=>({line:i+1,text})).filter(r=>
    /parent_output|parent\/'report.json'|report\['objects'\]|parent\/'frame_content.o'|source=|old=/.test(r.text));
  check(stack.text.includes("assert sha(orig.read_bytes())==report['objects']['frame_content']['object_sha256']"),"dynamic complete parent object pin");
  check(stack.text.includes("assert sha(raw.read_bytes())==report['objects'][k]['object_sha256']"),"dynamic secondary object pins");
  return {schema:"heptakernel.ready-selector-next-object-pin-scope.v1",status:"READ_ONLY_FULL_TEST_STRING_AUDIT_PASS",
    inputs:{tests:expectedTests,actual_current_output_table:expectedTable},rows,
    complete_current_table_digest_literals:56,six_downstream_fixed_current_digest_literals:0,
    six_downstream_filename_references:17,unchanged_none_expectations:15,direct_source_reads:2,
    dynamic_stack_parent_evidence:dynamicLines,
    meaning:"No fixed digest from the six current downstream objects is embedded in these 19 whole test sources. Their 15 file-table entries use None. The stack test uses full parent report/object identities dynamically; that requirement is retained, not waived.",
    no_new_replacement_digest_supplied:true,old_tests_executed:0,compiler_calls:0,target_calls:0,guest_calls:0,
    limitation:"Bound to these exact 19 whole test inputs and the complete current 11-object output table. This is a literal/file-table audit, not general Python evaluation or a new runtime result."};
}
