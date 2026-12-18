/* SOURCE ONLY: independent saved-byte comparison of the VM-account 99-object image.
 * Literal adaptation of original d7a2c84ae5a45653faef69c33591f15be3a6f866.
 * Original a9c1 ELF/ABI/RELA methods and 8cdd byte identities are unchanged.
 * No filesystem, process, project parser/model, instruction execution or linker.
 * A future exact raw-report/image binding is required before any byte parsing.
 * Official run/transport custody remains a separate immutable observation.
 */
const LINKED99_ACTUAL_BINDING = {
  "schema": "heptakernel.vm-stat-account-linked-image-actual-binding.v1",
  "original_report": {
    "bytes": 493941,
    "sha256": "82c583c79741c2196fb92310921d5d94df767eef17fe3f02d05d570407f30566",
    "git_blob": "c21a504dafc0774eb87059221eea8138f732f3ba"
  },
  "image": {
    "bytes": 2613680,
    "sha256": "6042c1608fcd28adf42540fe6beea867c477bf0b4206d549d66ec54b0fdc9b35",
    "git_blob": "b8540fb25aa8c9e55f21b937f87ad071447a2e28"
  }
};
const LINKED99_FIXED = {
  "frozen": {
    "baseline_graph": {
      "path": "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in",
      "bytes": 36143,
      "sha256": "1d90cdefbee3ae45cf4aaaaf153c3175da691fdd972c29c49da2ba5cbd952e8a",
      "git_blob": "65cfba0e87f35a9198b6e823ee21bfa3f291d99e"
    },
    "graph_reader": {
      "path": "tools/check_disk_init_shared_frame_graph.py",
      "bytes": 19611,
      "sha256": "20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f",
      "git_blob": "fdaff1b60ff138feb264bcb0cbd68e3f3998836c"
    },
    "scalar_reader": {
      "path": "tests/hia_link_scalar_support.py",
      "bytes": 10416,
      "sha256": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
      "git_blob": "def4050e08d9a2b64489d4c39e3739a8f0f7853e"
    },
    "compiler_collector": {
      "path": "tools/compile_vm_account_original.py",
      "bytes": 10717,
      "sha256": "c8bf556173210a670b96ae4248929eb1b55be8ee98df1eeb1df882fe2618ddef",
      "git_blob": "8d87f28fbfbb47070ceb108ad30d2d27c5e61e05"
    },
    "compiler_functions": {
      "path": "tools/check_disk_init_shared_frame_objects.py",
      "bytes": 24027,
      "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
      "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
    },
    "compiler_observer": {
      "path": "tools/vm_views_contract.py",
      "bytes": 7283,
      "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
      "git_blob": "30323355710870075cb8793e573262cd9f5afaf1"
    },
    "vm_source": {
      "path": "src/disk_init_brk_mlock_account_vm_frame.hepta.in",
      "bytes": 325640,
      "sha256": "50f2cc9468d25762f7d2a23a17a8a05536ecf496bb00318f82adb5e3b8ce01e9",
      "git_blob": "b10942238a89053b0f0e9d1beb08f600d7f0525f"
    },
    "account_source": {
      "path": "src/disk_init_vm_account_transaction.hepta.in",
      "bytes": 30449,
      "sha256": "fb3266914da0726a6e15d088b4db87bb0a3fc898f16b29f4ab3be3d3e02aa402",
      "git_blob": "e6850b0382555fde44ed9669895bf5b385f4fdbf"
    },
    "source_abi": {
      "path": "compatibility/disk-init-vm-stat-account-linked-abi.json",
      "bytes": 8848,
      "sha256": "37f6774ac2b239fda905b958c7fe04e9965c84f3f1894316b4395495e5beff7e",
      "git_blob": "8da618c70ba4188165e294c01ec38bb0fdc914b5"
    },
    "source_contract": {
      "path": "compatibility/disk-init-vm-stat-account-transaction-contract.json",
      "bytes": 12739,
      "sha256": "f260eefae6911c4ee1b9d372bb68c1ed625bbdc946b311b486688f02baca5c3c",
      "git_blob": "a5ba417b5fa6262b8fa71fe841dc5f3510fb6746"
    },
    "vm_metadata": {
      "path": "validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex",
      "bytes": 12865,
      "sha256": "155b89903da6fc9191f1138afc2ec180e4c01a46e5bf7b242a34e492c287822c",
      "git_blob": "3969de7fbacd0437114896ea4dd7dba9a02f15fe"
    },
    "account_metadata": {
      "path": "validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex",
      "bytes": 1985,
      "sha256": "3c682f6439283755a9910d2964945d7951ea71cbb16b9fc25b488d23f2a50005",
      "git_blob": "9c5cce33f15122c6ccdc3eba14b9d5b700ff81fc"
    },
    "compiler": {
      "path": "validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler",
      "bytes": 885855,
      "sha256": "e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b",
      "git_blob": "74995db792aa44c4d28b3780cd851481afd206f2"
    }
  },
  "modules": {
    "vm": {
      "label": "brk-mlock-account-vm-frame",
      "module": "vm_frame",
      "source_role": "vm_source",
      "metadata_role": "vm_metadata",
      "expected_metadata": {
        "bytes": 6432,
        "sha256": "145eef5beec1c8a7ddf2851d63deec2fad431f6b2678665cb76f64e33c0e0671",
        "git_blob": "8c89a268759e52ad25cfacea438be842127046be"
      },
      "exports": {
        "native_disk_init_shared_anon_init": [
          [
            6,
            6,
            7
          ],
          1,
          30,
          0
        ],
        "native_disk_init_shared_anon_syscall": [
          [
            6,
            6,
            7
          ],
          1,
          30,
          0
        ],
        "native_disk_init_brk_syscall": [
          [
            6,
            6,
            7
          ],
          1,
          30,
          0
        ],
        "native_disk_init_vm_frame": [
          [
            7,
            7,
            7
          ],
          3,
          30,
          0
        ],
        "native_disk_init_anon_init": [
          [
            6,
            6,
            7
          ],
          1,
          30,
          0
        ],
        "native_disk_init_brk_data_syscall": [
          [
            6,
            7
          ],
          1,
          30,
          0
        ],
        "native_disk_init_brk_mlock_syscall": [
          [
            6,
            7,
            1
          ],
          1,
          30,
          0
        ]
      },
      "imports": {
        "native_disk_init_combined_ownership": [
          [
            6,
            6,
            6
          ],
          1,
          10,
          2
        ],
        "native_disk_init_pmm_pages": [
          [
            6,
            7,
            7
          ],
          3,
          14,
          1
        ],
        "native_disk_init_anon_map": [
          [
            6,
            7,
            7
          ],
          3,
          14,
          2
        ],
        "native_disk_init_anon_shadow": [
          [
            6,
            7,
            7
          ],
          3,
          14,
          2
        ],
        "native_disk_init_brk_init": [
          [
            6,
            7,
            1
          ],
          1,
          14,
          1
        ],
        "native_disk_init_brk_plan": [
          [
            6,
            7,
            1
          ],
          1,
          14,
          1
        ],
        "native_disk_init_brk_finish": [
          [
            7,
            6,
            1
          ],
          1,
          14,
          2
        ],
        "native_disk_init_brk_shadow": [
          [
            6,
            7,
            7
          ],
          1,
          14,
          2
        ],
        "native_disk_init_anon_publish": [
          [
            6,
            7,
            6
          ],
          1,
          30,
          4
        ],
        "native_disk_init_anon_zero": [
          [
            6,
            6,
            6
          ],
          1,
          30,
          1
        ],
        "native_vfs_frame_bridge": [
          [
            7,
            7,
            7
          ],
          3,
          14,
          1
        ],
        "native_disk_init_vm_account_stage": [
          [
            7,
            1
          ],
          3,
          14,
          2
        ],
        "native_disk_init_vm_account_commit": [
          [
            7
          ],
          3,
          14,
          3
        ]
      }
    },
    "account_transaction": {
      "label": "vm-account-transaction",
      "module": "account_transaction",
      "source_role": "account_source",
      "metadata_role": "account_metadata",
      "expected_metadata": {
        "bytes": 992,
        "sha256": "6e114dbdd528734bd6924df3b8a68470ab649a2a2740a811da2b4de5368531a5",
        "git_blob": "d41046826c6be9b664567597677d72439b6839bc"
      },
      "exports": {
        "native_disk_init_vm_account_stage": [
          [
            7,
            1
          ],
          3,
          14,
          0
        ],
        "native_disk_init_vm_account_commit": [
          [
            7
          ],
          3,
          14,
          0
        ]
      },
      "imports": {
        "native_linux_vm_stat_account_shadow_disabled": [
          [
            6,
            7
          ],
          3,
          14,
          1
        ]
      }
    }
  },
  "compilation": {
    "vm": {
      "report": {
        "bytes": 17492,
        "sha256": "362b90e11233671b45e300abf435c6ba4b6c596b9374c2c2a7086e4237cde047",
        "git_blob": "927a501a3e0ed25406a04ca9d02b85992e3f27f1"
      },
      "review": {
        "bytes": 20335,
        "sha256": "43d3de1fac81c526b2f3ffce117a6de8ca18db9945111b1180be0a24b6b1a897",
        "git_blob": "83e0d85b2b82106d9d5344f5d7e70005d50cad65"
      },
      "object": {
        "bytes": 205896,
        "sha256": "07b797385ebf012b21af3bfb247e96d2f3bd98b930b6f1651ffe6648be209c29",
        "git_blob": "211b0850ea552cc978fabf3ab05f35843bbd2c43"
      },
      "configuration": {
        "bytes": 5453,
        "git_blob": "83f7021b8ce3762d92adf4c878af6a78d252986c",
        "sha256": "282fe58849846aa607d417a5105b0922f29db6d01edb1caf94a1952aea46ea0f"
      },
      "workflow": {
        "bytes": 3172,
        "sha256": "1181c9e504f59a4730459d56fd81285364527db86d43a7459de0d5380597ad67",
        "git_blob": "cbced8a59f9a3a38f587399945264d892fabc379"
      },
      "source_commit": "b79351fb03c5886886689889b018c47a600f3539",
      "run_id": "50177498803",
      "run_attempt": "1"
    },
    "account_transaction": {
      "report": {
        "bytes": 9939,
        "sha256": "d748053f74a90f5255fbdf34890dfd730fbe18397eab1207ca872419b999f2c1",
        "git_blob": "6526e46452b579c1656579afb547390c389ace11"
      },
      "review": {
        "bytes": 9792,
        "sha256": "7490a55f74b00a200f223ef3119b3d8526960b1aeac60e89138305d53e5c938f",
        "git_blob": "083034480aed685bbe53d68226c13b50d7dccf7d"
      },
      "object": {
        "bytes": 24776,
        "sha256": "e3b752b21fc5d4b82c8ea3d373ecef7c8128df517bda87985b283d4667136d59",
        "git_blob": "2a3d565173de591a93e8810b51d200b9df6bf6c1"
      },
      "configuration": {
        "bytes": 5453,
        "git_blob": "e192bfda56c2d98bcc202a02f524cf40884083cd",
        "sha256": "2110df8bdd19a8351ac7b17d201654cffeddb739ef849f886e17d8a4eaf5753c"
      },
      "workflow": {
        "bytes": 3183,
        "sha256": "142d418558c218efb78cb996872e09a6359b6673b72ca066e7ad6d7f96e5a430",
        "git_blob": "cd3c010deac74aa6a39c19c695ebf7ec9ea9bced"
      },
      "source_commit": "1bd6f96d45b8b0555068a8206e4c89d55f6a8dd9",
      "run_id": "50179084529",
      "run_attempt": "1"
    }
  },
  "parent_graph": {
    "bytes": 399799,
    "sha256": "799380622ade03e3d472840292cea28df097a4ccb37d63d2317cf30c8826502e",
    "git_blob": "1ddd2018e10e2f8509c95115ab4b9b9d8dcbc467"
  },
  "parent_review": {
    "bytes": 269489,
    "sha256": "43cfad2f453c0fd59ee4bdc9721912497de8c7c97c5410b73112a048d612db78",
    "git_blob": "b5dcc9da3a54a48729c11dedd2f9b0c16a2c70ef"
  },
  "linker": {
    "bytes": 1861256,
    "sha256": "d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b",
    "git_blob": "6d18c4bf72892c9c4b92ffa368da1353b696878a"
  },
  "graph_adapter": {
    "bytes": 52063,
    "sha256": "3f0e2197eb2d45e9b145c241414d43e4c68c10080a031346e176e39c8487d4e8",
    "git_blob": "55ffeb0fc22c93f8db3c9a276e0494d5f7379ded"
  },
  "retired_vm": {
    "bytes": 199848,
    "sha256": "59a0c7e20e2a3b847c53027f52473b5fb312a5232041bc2eea0185778759da1b",
    "git_blob": "4791c7bc528da12fed170151207728d41cbafb51"
  },
  "roots": [
    "native_disk_init_brk_mlock_admission",
    "native_disk_init_brk_mlock_syscall",
    "native_linux_may_expand_vm",
    "native_linux_vm_stat_account_shadow_disabled",
    "native_linux_vm_stat_account_shadow_enabled",
    "native_disk_init_shared_anon_init",
    "native_disk_init_shared_anon_syscall",
    "native_disk_init_brk_syscall",
    "native_disk_init_vm_frame",
    "native_disk_init_anon_init",
    "native_disk_init_brk_data_syscall",
    "native_disk_init_vm_account_stage",
    "native_disk_init_vm_account_commit"
  ]
};
function compareVmAccountLinked99GraphData(graphFiles, readers, hashBytes) {
  const need=(ok,why)=>{if(!ok)throw Error("linked99 saved data: "+why);};
  const equal=(a,b)=>{
    if(typeof a!==typeof b)return false;
    if(a===null||b===null||typeof a!=="object")return a===b;
    if(Array.isArray(a)!==Array.isArray(b))return false;
    const ak=Object.keys(a).sort(),bk=Object.keys(b).sort();
    return ak.length===bk.length&&ak.every((k,i)=>k===bk[i]&&equal(a[k],b[k]));
  };
  const identical=(a,b,why)=>need(equal(a,b),why);
  const ascii=bytes=>{
    let s="";
    for(let i=0;i<bytes.length;i++){need(bytes[i]<128&&bytes[i]!==0,"ASCII JSON");s+=String.fromCharCode(bytes[i]);}
    return s;
  };
  const hex=bytes=>Array.from(bytes,x=>x.toString(16).padStart(2,"0")).join("");
  const identityOnly=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const byteEqual=(a,b,why)=>readers.bytesEqual(a,b,why);
  const inputCopies=[];
  function read(name,expected,expectedMode=384) {
    const row=graphFiles.get(name);
    need(row&&row.bytes instanceof Uint8Array,"complete raw graph member "+name);
    need(row.mode===expectedMode,"original member mode "+name);
    const identity=hashBytes(row.bytes);
    if(expected)identical(identity,identityOnly(expected),"whole original graph file "+name);
    inputCopies.push({path:name,...identity,mode:row.mode});
    return row.bytes;
  }
  need(LINKED99_ACTUAL_BINDING && typeof LINKED99_ACTUAL_BINDING==="object" &&
    !Array.isArray(LINKED99_ACTUAL_BINDING),"PENDING: exact original99 report and image identities");
  identical(Object.keys(LINKED99_ACTUAL_BINDING).sort(),["image","original_report","schema"],
    "exact future binding fields");
  need(LINKED99_ACTUAL_BINDING.schema==="heptakernel.vm-stat-account-linked-image-actual-binding.v1",
    "future binding schema");
  for(const key of ["original_report","image"]) {
    const id=LINKED99_ACTUAL_BINDING[key];
    need(id && Number.isSafeInteger(id.bytes) && id.bytes>0 && id.bytes<=67108864 &&
      typeof id.sha256==="string" && /^[0-9a-f]{64}$/.test(id.sha256) && id.sha256!=="0".repeat(64) &&
      typeof id.git_blob==="string" && /^[0-9a-f]{40}$/.test(id.git_blob) && id.git_blob!=="0".repeat(40),
      "complete actual identity "+key);
    identical(Object.keys(id).sort(),["bytes","git_blob","sha256"],"actual identity keys "+key);
  }
  need(graphFiles instanceof Map && graphFiles.size===159,"complete original159 graph files");
  let totalBytes=0;
  const executableSnapshots=new Set(["compile-evidence/vm/compiler","compile-evidence/account_transaction/compiler"]);
  for(const [name,file] of graphFiles) {
    need(typeof name==="string" && name.length>0 && !name.startsWith("/") &&
      !name.includes("\\") && !name.includes("\0") &&
      name.split("/").every(part=>part!=="" && part!=="." && part!==".."),"safe original relative path");
    need(file && file.bytes instanceof Uint8Array && file.bytes.length<=67108864,
      "bounded complete original file "+name);
    need(file.mode===(executableSnapshots.has(name)?320:384),"exact original mode "+name);
    totalBytes+=file.bytes.length;
    need(totalBytes<=134217728,"complete graph-file payload within original128MiB bound");
  }
  const rawReport=read("report.json",LINKED99_ACTUAL_BINDING.original_report);
  const report=JSON.parse(ascii(rawReport));
  need(report.schema==="heptakernel.vm-stat-account-linked-analysis-graph.v1" && report.status==="PASS",
    "original99 schema/status");
  need(report.candidate_object_count===99 && report.unique_exports===111 && report.import_record_count===96 &&
    report.actual_external_CALL_relocations===136 && report.actual_static_linker_calls===1,
    "actual reported99 counts");
  identical(report.image,LINKED99_ACTUAL_BINDING.image,"future bound whole image identity");
  need(report.retained_prior_objects===97 && report.replaced_prior_objects===1 && report.appended_objects===1 &&
    report.retained_accounting_objects===2,"exact97+1+1 original role composition");
  need(Object.keys(report.original_inputs).length===153 && Object.keys(report.original_input_modes).length===135 &&
    Object.keys(report.original_snapshots).length===56 && Object.keys(report.original_snapshot_modes).length===56 &&
    Object.keys(report.artifacts).length===158,"complete original input/snapshot/output ledgers");
  identical([...graphFiles.keys()].sort(),[...Object.keys(report.artifacts),"report.json"].sort(),
    "complete159 original files");
  for(const [name,expected] of Object.entries(report.artifacts)) {
    identical(Object.keys(expected).sort(),["bytes","git_blob","mode","sha256"],"artifact identity fields");
    const expectedMode=executableSnapshots.has(name)?320:384;
    need(expected.mode===expectedMode,"original artifact mode");
    read(name,expected,expectedMode);
  }
  need(report.all_inputs_reread===true && report.all_snapshots_final_whole_byte_reread===true,
    "original whole input/copy readback flags");
  const pinRaw=(name,expected)=>{
    const row=graphFiles.get(name);
    need(row && row.bytes instanceof Uint8Array,"fixed original snapshot "+name);
    identical(hashBytes(row.bytes),identityOnly(expected),"fixed complete snapshot identity "+name);
    return row.bytes;
  };
  const getJSON=name=>JSON.parse(ascii(graphFiles.get(name).bytes));
  const rawParent=pinRaw("inputs/parent-98-report.json",LINKED99_FIXED.parent_graph);
  const rawParentReview=pinRaw("inputs/parent-98-independent-review.json",LINKED99_FIXED.parent_review);
  const original98=JSON.parse(ascii(rawParent)),parentReview=JSON.parse(ascii(rawParentReview));
  need(original98.schema==="heptakernel.combined-outline-vm-account-analysis-graph.v1" &&
    original98.status==="PASS" && original98.candidate_object_count===98 &&
    original98.unique_exports===109 && original98.import_record_count===93 &&
    original98.actual_external_CALL_relocations===130 && original98.actual_static_linker_calls===1 &&
    original98.runtime_activation===false && original98.full_integrated_stack_proved===false,
    "fixed original98 parent");
  need(parentReview.schema==="heptakernel.combined-outline-vm-account-original-image-independent-review.v1" &&
    parentReview.status==="PASS" && equal(parentReview.blocking_findings,[]) &&
    parentReview.candidate_objects===98 && parentReview.unique_exports===109 &&
    parentReview.typed_import_records===93 && parentReview.external_CALL_relocations===130 &&
    parentReview.both_symbol_tables_complete_exports_bound===true &&
    parentReview.runtime_activation===false && parentReview.full_integrated_stack_proved===false,
    "fixed independent original98 byte review");
  identical(parentReview.original_report,hashBytes(rawParent),"parent original report identity");
  identical(parentReview.image,original98.image,"parent image identity");
  identical(parentReview.whole_text,original98.text,"parent complete text identity");
  identical(parentReview.whole_metadata,original98.bound_metadata_sections,"parent complete metadata identities");
  identical(report.graph_parent,hashBytes(rawParent),"current parent linkage");
  identical(report.graph_parent_review,hashBytes(rawParentReview),"current parent review linkage");
  pinRaw("inputs/adapter.py",LINKED99_FIXED.graph_adapter);
  pinRaw("inputs/linker",LINKED99_FIXED.linker);
  const frozenRaw=Object.create(null);
  for(const [role,item] of Object.entries(LINKED99_FIXED.frozen))
    frozenRaw[role]=pinRaw("inputs/frozen/"+item.path,item);
  identical(report.parent_graph_adapter,hashBytes(frozenRaw.baseline_graph),"original graph adapter lineage");
  identical(report.authored_source_abi,hashBytes(frozenRaw.source_abi),"authored ABI identity");
  identical(report.authored_transaction_contract,hashBytes(frozenRaw.source_contract),"transaction contract identity");
  const sourceABI=JSON.parse(ascii(frozenRaw.source_abi)),sourceContract=JSON.parse(ascii(frozenRaw.source_contract));
  need(sourceABI.schema==="heptakernel.vm-stat-account-linked-source-abi.v1" &&
    sourceABI.status==="SOURCE_ONLY_EXPECTATIONS" &&
    sourceContract.schema==="heptakernel.vm-stat-account-transaction-contract.v1","fixed source contracts");

  const objects=new Map(),parsed=new Map(),rows=report.candidate_objects;
  need(Array.isArray(rows) && rows.length===99 && new Set(rows.map(x=>x.label)).size===99,
    "99 unique original objects");
  for(const row of rows) {
    need(typeof row.label==="string" && /^[A-Za-z0-9_-]+$/.test(row.label),"safe exact object label");
    const file=graphFiles.get("objects/"+row.label+".o");
    need(file && file.mode===384,"complete original object/mode");
    const checked=readers.objectRecord(file.bytes);
    for(const key of ["identity","text","exports","metadata"])
      identical(checked.record[key],row[key],"whole actual object record "+row.label+" "+key);
    objects.set(row.label,checked.record);parsed.set(row.label,checked.parsed);
  }

  const compilationReceipts=Object.create(null),independentReviews=Object.create(null);
  const compilationEvidence=Object.create(null),compilationMetadata=Object.create(null);
  const expectedSnapshots=new Set(["inputs/adapter.py","inputs/linker","inputs/parent-98-report.json",
    "inputs/parent-98-independent-review.json","inputs/retired/brk-mlock-stack-vm-frame.o"]);
  for(const item of Object.values(LINKED99_FIXED.frozen))expectedSnapshots.add("inputs/frozen/"+item.path);
  for(const [role,spec] of Object.entries(LINKED99_FIXED.modules)) {
    const binding=LINKED99_FIXED.compilation[role],snapshotName=role==="vm"?"vm":"account-transaction";
    const reportName="inputs/"+snapshotName+"-compile-report.json";
    const reviewName="inputs/"+snapshotName+"-compile-independent-review.json";
    const rawCompile=pinRaw(reportName,binding.report),rawReview=pinRaw(reviewName,binding.review);
    expectedSnapshots.add(reportName);expectedSnapshots.add(reviewName);
    const compilation=JSON.parse(ascii(rawCompile)),reviewed=JSON.parse(ascii(rawReview));
    const sourcePin=identityOnly(LINKED99_FIXED.frozen[spec.source_role]);
    const compilerPin=identityOnly(LINKED99_FIXED.frozen.compiler);
    need(compilation.schema==="heptakernel.vm-account-original-e8f-compile.v1" &&
      compilation.status==="ORIGINAL_E8F_DOUBLE_COMPILE_AND_METADATA_PASS" &&
      compilation.module===spec.module && compilation.head===binding.source_commit &&
      compilation.run_id===binding.run_id && compilation.run_attempt===binding.run_attempt &&
      compilation.problem===null && compilation.original_compiler_calls===2 &&
      compilation.runtime_qualified===false && compilation.stack_qualified===false &&
      ["native_subject_calls","provider_calls","linker_calls","solver_calls"].every(key=>compilation[key]===0),
      "exact original two-compiler receipt "+role);
    identical(compilation.object,binding.object,"actual compiler object "+role);
    identical(compilation.configuration,binding.configuration,"actual configuration "+role);
    need(reviewed.schema==="heptakernel.vm-account-original-e8f-object-independent-review.v1" &&
      reviewed.status==="PASS" && equal(reviewed.blocking_findings,[]) &&
      reviewed.confirmed_original_compiler_invocations===2 && reviewed.entire_original_object_bytes_checked===true &&
      reviewed.runtime_qualified===false && reviewed.stack_qualified===false,"independent actual-object review "+role);
    for(const [key,expected] of Object.entries({original_report:hashBytes(rawCompile),source:sourcePin,
      object:binding.object,original_compiler:compilerPin}))
      identical(reviewed[key],expected,"actual-object review identity "+role+"/"+key);
    const root="compile-evidence/"+role+"/";
    const configurationRaw=pinRaw(root+"inputs/configuration.json",binding.configuration);
    const configuration=JSON.parse(ascii(configurationRaw));
    const selected=[LINKED99_FIXED.frozen.compiler,LINKED99_FIXED.frozen.compiler_functions,
      LINKED99_FIXED.frozen.compiler_observer,LINKED99_FIXED.frozen.scalar_reader,LINKED99_FIXED.frozen[spec.source_role]];
    identical(configuration.compiler,LINKED99_FIXED.frozen.compiler,"fixed original compiler configuration");
    identical(configuration.helpers,selected.slice(1,4),"fixed three original helper configuration");
    identical(configuration.sources[spec.module],{...LINKED99_FIXED.frozen[spec.source_role],
      imports:spec.imports,exports:spec.exports},"complete source signature configuration "+role);
    identical(compilation.original_inputs,Object.fromEntries(selected.map(item=>[item.path,identityOnly(item)])),
      "five complete original compile inputs "+role);
    const expectedNames=new Set(["inputs/configuration.json","inputs/tools/compile_vm_account_original.py",
      "inputs/.github/workflows/vm-account-original-compile.yml","compiler",
      "observer/inputs/tests/hia_link_scalar_support.py","observer/inputs/tools/vm_views_contract.py",
      "compile-1.stdout","compile-1.stderr","compile-2.stdout","compile-2.stderr","candidate.o","object-observation.json",
      ...selected.map(item=>"inputs/repository/"+item.path)]);
    need(expectedNames.size===17,"seventeen original compile files");
    identical(Object.keys(compilation.original_files_before_report).sort(),[...expectedNames].sort(),
      "complete original compile-file inventory "+role);
    const saved=Object.create(null);
    for(const relative of [...expectedNames].sort()) {
      const expected=compilation.original_files_before_report[relative],mode=relative==="compiler"?320:384;
      identical(Object.keys(expected).sort(),["bytes","git_blob","mode","sha256"],"original compile identity fields");
      need(expected.mode===mode && graphFiles.get(root+relative).mode===mode,"original compile snapshot mode");
      saved[relative]=pinRaw(root+relative,expected);expectedSnapshots.add(root+relative);
    }
    byteEqual(saved["inputs/configuration.json"],configurationRaw,"original configuration raw bytes");
    byteEqual(saved["inputs/tools/compile_vm_account_original.py"],frozenRaw.compiler_collector,
      "original collector bytes");
    identical(hashBytes(saved["inputs/.github/workflows/vm-account-original-compile.yml"]),binding.workflow,
      "original workflow bytes");
    byteEqual(saved.compiler,frozenRaw.compiler,"original compiler bytes");
    byteEqual(saved["observer/inputs/tests/hia_link_scalar_support.py"],frozenRaw.scalar_reader,"original scalar-reader bytes");
    byteEqual(saved["observer/inputs/tools/vm_views_contract.py"],frozenRaw.compiler_observer,"original object-observer bytes");
    for(const item of selected) {
      const key=Object.keys(LINKED99_FIXED.frozen).find(k=>LINKED99_FIXED.frozen[k].path===item.path);
      need(key,"fixed source/tool role");
      byteEqual(saved["inputs/repository/"+item.path],frozenRaw[key],"complete source/tool copy "+item.path);
    }
    const originalObject=saved["candidate.o"],currentFile=graphFiles.get("objects/"+spec.label+".o");
    need(currentFile,"compiled object role");
    byteEqual(originalObject,currentFile.bytes,"actual original compiler object included in graph");
    identical(hashBytes(originalObject),binding.object,"complete actual compiled object identity");
    for(const label of ["compile-1","compile-2"]) {
      byteEqual(saved[label+".stdout"],originalObject,"whole original compiler stdout "+role+"/"+label);
      need(saved[label+".stderr"].length===0,"original compiler stderr empty");
    }
    const commands=compilation.commands;
    need(Array.isArray(commands) && commands.length===2,"two original commands");
    identical(commands.map(command=>command.label),["compile-1","compile-2"],"ordered original commands");
    for(const command of commands) {
      need(command.started===true && command.exit_code===0 && command.timeout_seconds===120 &&
        typeof command.cwd==="string" && command.cwd.startsWith("/") &&
        command.cwd===commands[0].cwd && typeof command.seconds==="number" &&
        Number.isFinite(command.seconds) && command.seconds>=0,"original compiler command bounds");
      identical(command.argv,[command.cwd+"/compiler"],"original compiler command argv");
      identical(command.environment,{PATH:"",LC_ALL:"C"},"original compiler environment");
      identical(command.stdin,sourcePin,"complete original stdin");
      identical(command.stdout,binding.object,"complete original stdout");
      identical(command.stderr,hashBytes(new Uint8Array()),"complete original empty stderr");
    }
    const current=objects.get(spec.label),originalELF=parsed.get(spec.label),metadataHex=ascii(frozenRaw[spec.metadata_role]);
    need(metadataHex.length===spec.expected_metadata.bytes*2+1 && /^[0-9a-f]+\n$/.test(metadataHex),
      "canonical complete authored metadata hex");
    const metadataBytes=Uint8Array.from(metadataHex.slice(0,-1).match(/../g),part=>Number.parseInt(part,16));
    identical(hashBytes(metadataBytes),spec.expected_metadata,"exact authored metadata bytes");
    need(current.metadata.section===".hia.vabi" && originalELF.sections[".hia.vabi"],"unchanged profile9 object");
    byteEqual(originalELF.sections[".hia.vabi"].data,metadataBytes,"whole original metadata");
    const abiRole=role==="vm"?"vm":"adapter",abiSpec=sourceABI.sources[abiRole];
    identical(identityOnly(abiSpec),sourcePin,"complete authored ABI source");
    identical(abiSpec.expected_metadata,spec.expected_metadata,"whole authored ABI metadata");
    for(const kind of ["imports","exports"]) {
      identical(Object.keys(current.metadata[kind]).sort(),Object.keys(spec[kind]).sort(),"exact typed names");
      for(const [name,item] of Object.entries(current.metadata[kind])) {
        identical([item.parameters,item.result,item.effects,item.calls],spec[kind][name],"exact profile9 signature "+name);
        need(item.contract===3,"profile9 contract");
      }
    }
    const records=[];
    for(const [kind,kindNumber] of [["imports",1],["exports",2]])
      for(const [name,item] of Object.entries(current.metadata[kind]))
        records.push({name,kind:kindNumber,...item,register_words:item.parameters.reduce((n,p)=>n+([6,7].includes(p)?2:1),0)});
    records.sort((a,b)=>a.symbol-b.symbol);
    const observed={object_sha256:binding.object.sha256,text_sha256:current.text.sha256,text_bytes:current.text.bytes,
      metadata_section:".hia.vabi",metadata_magic:"HIAVMW01",contract:3,records,
      relocations:current.metadata.relocations.map(item=>({offset:item.offset,target:item.name,addend:item.addend})),
      exact_privileged_imports_only:true,ordinary_abi_present:false,native_prelink_gate:false,physical_ownership_proved:false};
    identical(observed,compilation.metadata,"complete original metadata observation recomputed from bytes");
    identical(observed,JSON.parse(ascii(saved["object-observation.json"])),"whole saved object observation");
    compilationReceipts[role]=hashBytes(rawCompile);independentReviews[role]=hashBytes(rawReview);
    compilationMetadata[role]=observed;
    compilationEvidence[role]={source:sourcePin,original_compiler:compilerPin,
      configuration:hashBytes(configurationRaw),workflow:hashBytes(saved["inputs/.github/workflows/vm-account-original-compile.yml"]),
      source_commit:compilation.head,run_id:compilation.run_id,run_attempt:compilation.run_attempt,commands,
      original_files_before_report:compilation.original_files_before_report,
      all_seventeen_original_files_reread_with_original_modes:true,original_reports_reserialized:false};
  }
  identical(report.original_e8f_compiler_receipts,compilationReceipts,"complete compiler receipt linkage");
  identical(report.independent_object_reviews,independentReviews,"complete independent-object review linkage");
  identical(report.original_e8f_compiler_evidence,compilationEvidence,"all original compiler evidence fields");
  identical(report.original_e8f_object_observations,compilationMetadata,"all actual object observations");
  identical(report.expected_metadata_inputs,Object.fromEntries(Object.entries(LINKED99_FIXED.modules)
    .map(([role,spec])=>[role,hashBytes(frozenRaw[spec.metadata_role])])),"authored metadata input linkage");

  need(original98.candidate_objects.length===98,"complete original98 role list");
  const oldVM=original98.candidate_objects.find(row=>row.label==="brk-mlock-stack-vm-frame");
  need(oldVM,"exact original retired VM");
  const retiredRaw=pinRaw("inputs/retired/brk-mlock-stack-vm-frame.o",LINKED99_FIXED.retired_vm);
  const retired=readers.objectRecord(retiredRaw).record,recordKeys=["identity","text","exports","metadata"];
  need(report.retired_objects.length===1 && report.retired_objects[0].label===oldVM.label,"one retired original role");
  for(const key of recordKeys) {
    identical(retired[key],oldVM[key],"retired original98 actual bytes "+key);
    identical(retired[key],report.retired_objects[0][key],"retired current report "+key);
  }
  let retained=0;const changed=[];
  for(let i=0;i<98;i++) {
    const old=original98.candidate_objects[i],current=rows[i];
    if(old.label==="brk-mlock-stack-vm-frame") {
      need(current.label===LINKED99_FIXED.modules.vm.label,"replacement position preserved");
      changed.push({ordinal:i,retired_label:old.label,retired_identity:old.identity,
        replacement_label:current.label,replacement_identity:current.identity});
    } else {
      need(current.label===old.label,"retained original role order");
      for(const key of recordKeys)identical(current[key],old[key],"complete retained original row "+old.label+"/"+key);
      retained++;
    }
  }
  need(retained===97 && changed.length===1 && rows[98].label===LINKED99_FIXED.modules.account_transaction.label,
    "97 retained/one VM replacement/one appended transaction");
  const newVM=objects.get(LINKED99_FIXED.modules.vm.label),account=objects.get(LINKED99_FIXED.modules.account_transaction.label);
  const addedImports=["native_disk_init_vm_account_stage","native_disk_init_vm_account_commit"];
  identical(Object.keys(newVM.exports).sort(),Object.keys(retired.exports).sort(),"seven public VM names preserved");
  identical(Object.keys(newVM.metadata.exports).sort(),Object.keys(retired.metadata.exports).sort(),"typed public VM roles preserved");
  identical(Object.keys(newVM.metadata.imports).sort(),[...Object.keys(retired.metadata.imports),...addedImports].sort(),
    "only two added VM typed imports");
  need(Object.keys(retired.metadata.imports).length===11 && retired.metadata.relocations.length===19 &&
    Object.keys(newVM.metadata.imports).length===13 && newVM.metadata.relocations.length===24 &&
    retired.metadata.section===".hia.vabi" && newVM.metadata.section===".hia.vabi","unchanged VM metadata profile");
  for(const kind of ["imports","exports"])for(const [name,old] of Object.entries(retired.metadata[kind]))
    for(const field of ["parameters","result","effects","calls","contract"])
      identical(newVM.metadata[kind][name][field],old[field],"old VM signature/call role "+name+"/"+field);
  const originalCalls=list=>list.map(item=>[item.name,item.addend]).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  identical(originalCalls(newVM.metadata.relocations.filter(item=>!addedImports.includes(item.name))),
    originalCalls(retired.metadata.relocations),"all nineteen original VM CALL target/addend roles");
  identical(Object.keys(account.exports).sort(),addedImports.slice().sort(),"exact account provider exports");
  identical(Object.keys(account.metadata.imports),["native_linux_vm_stat_account_shadow_disabled"],"only disabled accounting import");
  need(account.metadata.relocations.length===1,"one new disabled-provider CALL");
  identical(report.explicit_replacements,[{
    retired_label:oldVM.label,retired_identity:oldVM.identity,replacement_label:LINKED99_FIXED.modules.vm.label,
    replacement_identity:newVM.identity,source:hashBytes(frozenRaw.vm_source),source_abi:hashBytes(frozenRaw.source_abi),
    seven_original_public_signatures_preserved:true,eleven_original_import_signatures_and_CALL_counts_preserved:true,
    added_stage_CALLs:2,added_commit_CALLs:3}],"complete explicit replacement declaration");
  identical(report.explicit_additions,[{label:LINKED99_FIXED.modules.account_transaction.label,identity:account.identity,
    source:hashBytes(frozenRaw.account_source),source_abi:hashBytes(frozenRaw.source_abi),disabled_provider_CALLs:1}],
    "complete explicit addition declaration");
  need(report.exact_prior_role_order_preserved_except_one_replacement_label===true &&
    report.transaction_object_appended_after_original_roles===true,"exact role-order statements");
  identical(report.terminal_byte_bindings,original98.terminal_byte_bindings,"unchanged original three terminals");
  need(equal(report.undefined_imports,[]) && equal(report.duplicate_exports,[]),"no missing or duplicate typed roles");

  need(report.commands.length===1,"one historical linker command");
  const command=report.commands[0],prefix=["/usr/bin/x86_64-linux-gnu-ld.bfd","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-e","0","-o"];
  need(typeof command.cwd==="string" && command.cwd.startsWith("/") &&
    !command.cwd.includes("\0") && !command.cwd.split("/").some(part=>part==="."||part===".."),
    "original absolute graph directory");
  identical(command.argv.slice(0,9),prefix,"fixed original linker arguments");
  need(command.argv.length===109 && command.argv[9]===command.cwd+"/analysis.elf" &&
    command.started===true && command.exit_code===0 && command.timeout_seconds===60 &&
    typeof command.seconds==="number" && Number.isFinite(command.seconds) && command.seconds>=0,
    "exact original linker invocation");
  identical(command.environment,{PATH:"",LC_ALL:"C"},"fixed original linker environment");
  for(let i=0;i<99;i++)need(command.argv[10+i]===command.cwd+"/objects/"+rows[i].label+".o",
    "whole ordered original linker objects");
  for(const stream of ["stdout","stderr"]) {
    const bytes=graphFiles.get("link."+stream).bytes;
    need(bytes.length===0,"original empty linker streams");
    identical(hashBytes(bytes),command[stream],"whole original linker stream identity");
  }

  need(expectedSnapshots.size===56,"complete56 original snapshots");
  identical(Object.keys(report.original_snapshots).sort(),
    [...expectedSnapshots].map(name=>command.cwd+"/"+name).sort(),"exact nested original snapshot paths");
  identical(Object.keys(report.original_snapshot_modes).sort(),Object.keys(report.original_snapshots).sort(),
    "complete original snapshot mode map");
  for(const name of expectedSnapshots) {
    const path=command.cwd+"/"+name,row=graphFiles.get(name);
    identical(hashBytes(row.bytes),report.original_snapshots[path],"complete nested snapshot bytes");
    need(row.mode===report.original_snapshot_modes[path],"complete nested snapshot original mode");
  }
  const expectedArtifacts=[...rows.map(row=>"objects/"+row.label+".o"),...expectedSnapshots,"analysis.elf","link.stdout","link.stderr"];
  need(new Set(expectedArtifacts).size===158,"unique complete output path recipe");
  identical(Object.keys(report.artifacts).sort(),expectedArtifacts.sort(),"all158 original pre-report paths");
  const knownCopies=new Map();
  for(const [name,file] of graphFiles) {
    const blob=hashBytes(file.bytes).git_blob,previous=knownCopies.get(blob)||[];
    previous.push({name,bytes:file.bytes,mode:file.mode});knownCopies.set(blob,previous);
  }
  const originalInputBindings=[];
  need(Object.keys(report.original_input_modes).every(path=>Object.hasOwn(report.original_inputs,path)),
    "input modes are a strict original input subset");
  for(const [path,expected] of Object.entries(report.original_inputs)) {
    const copies=knownCopies.get(expected.git_blob)||[],required=report.original_input_modes[path];
    const copy=copies.find(file=>required===undefined||file.mode===required);
    need(copy,"complete original input raw copy/mode "+path);
    identical(hashBytes(copy.bytes),expected,"complete original input identity "+path);
    originalInputBindings.push({original_path:path,verified_original_copy:copy.name,...expected,copy_mode:copy.mode,
      original_mode_checked:required!==undefined,original_mode:required===undefined?null:required});
  }
  const imageBytes=graphFiles.get("analysis.elf").bytes;
  identical(hashBytes(imageBytes),report.image,"complete original image identity");
  const image=readers.linkedImage(imageBytes),elf=image.parsed,section=elf.sections[".text"];
  need(section,"original text");
  identical(Object.keys(elf.symbolTables).sort(),[".dynsym",".symtab"],"only both original symbol tables");
  for(const [tag] of image.dynamic)need(![1,12,13,25,26,32].includes(tag),"original63f no dependency/entry-hook tag");
  const definitions=Object.create(null),publicTables=Object.create(null),allNames=new Set();
  for(const obj of objects.values())for(const name of Object.keys(obj.exports)){need(!allNames.has(name),"unique object exports");allNames.add(name);}
  for(const [name,records] of Object.entries(elf.symbolTables)) {
    const visible=Object.create(null);
    for(let index=0;index<records.length;index++) {
      const symbol=records[index];
      need(index===0||symbol.section!==0,"no undefined linked symbol");
      if(symbol.info>>4) {
        need(symbol.info===18&&symbol.other===0&&symbol.section===section.index&&
          !Object.hasOwn(visible,symbol.name),"unique defined global function");
        visible[symbol.name]=symbol;
      }
    }
    identical(Object.keys(visible).sort(),[...allNames].sort(),"complete public symbols "+name);
    publicTables[name]=visible;
  }
  identical(publicTables[".dynsym"],publicTables[".symtab"],"both complete public symbol tables");
  Object.assign(definitions,publicTables[".symtab"]);
  need(Object.keys(definitions).length===111,"111 actual exports");
  identical(hashBytes(section.data),report.text,"whole linked text identity");
  need(section.address===report.text_virtual_address,"actual text virtual address");
  const spans=[],rewrites=[],metadataParts=Object.fromEntries(Object.keys(readers.profiles).map(name=>[name,[]]));
  for(const row of rows) {
    const object=objects.get(row.label),original=parsed.get(row.label),text=original.sections[".text"].data;
    const bases=new Set(Object.entries(object.exports).map(([name,symbol])=>definitions[name].value-symbol.value));
    need(bases.size===1,"all original exports agree on actual object base");
    const base=[...bases][0],patched=text.slice(),view=new DataView(patched.buffer,patched.byteOffset,patched.byteLength),occupied=new Set();
    for(const relocation of object.metadata.relocations) {
      need(Object.hasOwn(definitions,relocation.name),"complete relocated target");
      const offset=relocation.offset,target=definitions[relocation.name].value;
      for(let i=0;i<4;i++){need(!occupied.has(offset+i),"disjoint original relocation operands");occupied.add(offset+i);}
      const displacement=target+relocation.addend-(base+offset);
      need(Number.isSafeInteger(displacement)&&displacement>=-2147483648&&displacement<2147483648,"signed rel32");
      view.setInt32(offset,displacement,true);
      rewrites.push({caller:row.label,name:relocation.name,operand_address:base+offset,target,
        before_hex:hex(text.slice(offset,offset+4)),after_hex:hex(patched.slice(offset,offset+4))});
    }
    const at=base-section.address;
    need(Number.isSafeInteger(at)&&at>=0&&at<=section.data.length&&patched.length<=section.data.length-at,"linked object extent");
    byteEqual(patched,section.data.slice(at,at+patched.length),"complete original linked text "+row.label);
    for(const [name,symbol] of Object.entries(object.exports)) {
      const actual=definitions[name];
      need(actual.value===base+symbol.value&&actual.size===symbol.size&&actual.section===section.index&&actual.other===0,
        "complete original export extent "+name);
    }
    for(const [name,content] of Object.entries(original.sections))if(name.startsWith(".hia.")) {
      need(Object.hasOwn(metadataParts,name),"only original metadata profile");
      metadataParts[name].push(content.data);
    }
    spans.push({label:row.label,base,end:base+text.length,original_text:hashBytes(text),linked_text:hashBytes(patched)});
  }
  spans.sort((a,b)=>a.base-b.base);
  need(spans[0].base===section.address&&spans.at(-1).end===section.address+section.data.length,"whole text extent");
  const gaps=[];
  for(let i=1;i<spans.length;i++) {
    const a=spans[i-1],b=spans[i];
    need(a.end<=b.base&&b.base-a.end<16,"disjoint text with original alignment gaps");
    if(a.end!==b.base)gaps.push({start:a.end,end:b.base,hex:hex(section.data.slice(a.end-section.address,b.base-section.address))});
  }
  identical(spans,report.bound_object_texts,"all original bound object texts");
  identical(rewrites,report.bound_CALL_relocations,"all actual external CALL rewrites");
  need(rewrites.length===136,"136 actual declared external CALL operands");
  identical(gaps,report.linker_alignment_gaps,"every original linker gap byte");
  const metadata=Object.create(null);
  for(const [name,parts] of Object.entries(metadataParts)) {
    const data=new Uint8Array(parts.reduce((n,a)=>n+a.length,0));let at=0;
    for(const part of parts){data.set(part,at);at+=part.length;}
    need(elf.sections[name],"all four linked metadata sections");
    byteEqual(data,elf.sections[name].data,"complete ordered metadata concatenation "+name);
    metadata[name]=hashBytes(data);
  }
  identical(Object.keys(elf.sections).filter(name=>name.startsWith(".hia.")).sort(),Object.keys(metadata).sort(),"only exact metadata sections");
  identical(metadata,report.bound_metadata_sections,"all metadata identities");
  const providerByName=Object.create(null);
  for(const [label,object] of objects)for(const name of Object.keys(object.exports))providerByName[name]=label;
  const signature=record=>[record.parameters,record.result,record.effects];
  const terminals={
    native_disk_init_anon_publish:[[6,7,6],1,30],
    native_disk_init_anon_zero:[[6,6,6],1,30],
    native_disk_init_usercopy:[[6,6,7],1,30]
  };
  const imports=[];
  for(const row of rows)for(const [name,im] of Object.entries(objects.get(row.label).metadata.imports)) {
    need(Object.hasOwn(providerByName,name),"all imported names have providers");
    const providerLabel=providerByName[name],provider=objects.get(providerLabel);let binding;
    if(Object.hasOwn(terminals,name)) {
      const fixed=report.terminal_byte_bindings[name];
      identical(signature(im),terminals[name],"original terminal signature");
      identical(provider.identity,fixed.identity,"whole original terminal object");
      identical(provider.text,fixed.text,"whole original terminal text");
      need(provider.exports[name].value===fixed.entry_offset,"original terminal entry");
      binding="fixed-original-terminal-bytes";
    } else {
      need(provider.metadata.exports[name],"typed original provider");
      identical(signature(im),signature(provider.metadata.exports[name]),"complete typed import signature");
      binding="exact-typed-metadata";
    }
    const rels=objects.get(row.label).metadata.relocations.filter(x=>x.name===name);
    need(rels.length===im.calls,"all original import call counts");
    imports.push({caller:row.label,name,provider:providerLabel,signature:im,binding,CALL_relocations:rels});
  }
  identical(imports,report.import_bindings,"all original typed import bindings");
  need(imports.length===96,"96 actual typed import records");
  for(const key of ["compiler_calls","subject_entries","provider_entries","native_prelink_entries","native_libraries_loaded","guest_executions","source_model_entries"])
    need(report[key]===0,"original link-only scope "+key);
  for(const key of ["runtime_activation","assembly_object_included","whole_assembly_callsite_binding","current_task_authority_qualified",
    "physical_transactions_qualified","full_integrated_stack_proved","original_profile_gates_changed",
    "candidate_native_stack_bound_measured","mapping_scalar_objects_included","actual_runtime_shadow_stack_config_selected",
    "live_MM_counter_capture_or_publication_qualified","old_98_image_linked_again"])
    need(report[key]===false,"conditional original scope "+key);
  need(report.full_linux_acceptance==="HOLD" && report.accounting_profiles_alternative_not_joint_updates===true &&
    report.linked_accounting_profile==="disabled","original component-only qualification");
  need(addedImports.every(name=>providerByName[name]===LINKED99_FIXED.modules.account_transaction.label) &&
    providerByName.native_linux_vm_stat_account_shadow_disabled==="linux-vm-stat-account-shadow-disabled" &&
    providerByName.native_linux_vm_stat_account_shadow_enabled==="linux-vm-stat-account-shadow-enabled",
    "exact disabled runtime-accounting provider selection and retained unused alternative");
  const roots=LINKED99_FIXED.roots;
  need(roots.length===13 && roots.every(name=>Object.hasOwn(definitions,name)),"thirteen future stack roots present");
  return {
    schema:"heptakernel.vm-stat-account-linked-image-independent-review.v1",
    status:"PASS",blocking_findings:[],original_report:hashBytes(rawReport),
    original_adapter:hashBytes(graphFiles.get("inputs/adapter.py").bytes),image:hashBytes(imageBytes),
    candidate_objects:99,unique_exports:111,typed_import_records:96,external_CALL_relocations:136,
    retained_original_objects:97,replaced_original_objects:changed,appended_objects:1,accounting_alternative_objects:2,
    graph_parent:hashBytes(rawParent),graph_parent_review:hashBytes(rawParentReview),
    original_e8f_compiler_receipts:compilationReceipts,independent_object_reviews:independentReviews,
    original_e8f_compiler_evidence:compilationEvidence,original_e8f_object_observations:compilationMetadata,
    original_input_count:153,original_input_modes_checked:135,original_output_files_including_report:159,original_snapshots:56,
    whole_text:hashBytes(section.data),whole_metadata:metadata,complete_text_spans:spans,
    complete_CALL_bindings:rewrites,complete_import_bindings:imports,alignment_gaps:gaps,
    alignment_gap_bytes:gaps.reduce((n,x)=>n+x.end-x.start,0),alignment_padding_instruction_semantics_checked:false,
    both_symbol_tables_complete_exports_bound:true,complete_public_symbol_tables:publicTables,
    program_headers:image.programs,dynamic_tags:image.dynamic,section_names:Object.keys(elf.sections),
    undefined_symbols:[],weak_symbols:[],unresolved_relocations:[],dynamic_entry_hooks:[],needed_libraries:[],
    image_type:elf.header[1],image_entry:elf.header[4],nonexecutable_GNU_stack:true,
    graph_object_and_image_modes:384,
    original_executable_data_snapshots:[...executableSnapshots].sort().map(path=>({path,mode:320})),
    executable_data_snapshots_executed:false,
    complete_original_input_copy_bindings:originalInputBindings,original_graph_member_identities:inputCopies,
    original_graph_file_payload_bytes:totalBytes,
    exact_original_linker_command:command,actual_original_linker_calls:1,linker_streams_full_bytes_verified:true,
    root_entry_addresses:Object.fromEntries(roots.map(name=>[name,definitions[name].value])),
    original_reports_reserialized:false,old_image_positions_or_stack_predictions_used:false,
    reviewer_new_compiler_linker_objdump_Analyzer_model_subject_provider_library_guest_calls:0,
    full_integrated_stack_proved:false,runtime_activation:false,full_linux_acceptance:"HOLD",
    method:"Original frozen ELF/ABI/RELA data reader and original98 complete text/metadata/CALL comparison, with exact99 provenance and typed-role adaptation.",
    limitations:["This is an inert linked component image, not a running kernel or executed subject.",
      "No instruction semantics, physical provider transaction, live authority, interrupt nesting or stack bound is qualified here.",
      "The two accounting alternatives do not select a runtime shadow-stack configuration.",
      "Official API, artifact transport and filesystem custody are separate observations; this reader binds the supplied complete raw files and recorded modes."]
  };
}
return compareVmAccountLinked99GraphData;
