function verifyWeightAndNotCollectionContract(T,I,forbiddenLiterals){
 "use strict";
 const pins={
  "auditor": {
    "bytes": 30767,
    "git_blob": "efc44cfe127b2934757722594e1d61d18e05574f",
    "mode": 420,
    "sha256": "8ea37a18e6f6d6d393fe5a0f388c71a7a5cb46f44f4e351347f0352757e829a1"
  },
  "batch_reader": {
    "bytes": 3917,
    "git_blob": "440a50acbb9c2f788c6d9bb0455cf451c4dd77e4",
    "mode": 420,
    "sha256": "c85ce8d071c914d7893c78d961cd6d6075d6ddd0358b0fb6d1979d326a124f09"
  },
  "bootstrap": {
    "bytes": 9250,
    "git_blob": "c2c4d6ff9cb19f24b404f71ecc8826999c6ebfc1",
    "mode": 420,
    "sha256": "08e841ef2d24cc347d292d5276cff27a10082d052ff644036c456ba3e682b804"
  },
  "contract": {
    "bytes": 14850,
    "git_blob": "20fdeac5d6e9018560337ee3657c87dc3c703f73",
    "mode": 420,
    "sha256": "04facae947cd976e6615e770761c02e36c91ad000374ed3ab426091723bfc5b9"
  },
  "kind_reader": {
    "bytes": 2093,
    "git_blob": "d885924390a9c113663666eed16589e8be232788",
    "mode": 420,
    "sha256": "8516e504d5ab1151a69befed0abf8d77b87482f1e0a2189ccd1ac728778cb68f"
  },
  "prep_reader": {
    "bytes": 8237,
    "git_blob": "05c3275babd4182513b324794bbb71a94cb7531f",
    "mode": 420,
    "sha256": "56718c0bbb8abd872238bce490c7ca3d87f47be542d5a5c9c87fcc64d95402e2"
  },
  "preparer": {
    "bytes": 34716,
    "git_blob": "e9c3e2355a02a3dd15d71d548faee0748c1a2a5c",
    "mode": 420,
    "sha256": "a507a455188e768e69019ee0ba620d58c54397710472659c53ef37d171a6477e"
  },
  "source_reader": {
    "bytes": 7126,
    "git_blob": "26d0bb67cd50ba10b1d361f0a96f3b64eb596038",
    "mode": 420,
    "sha256": "dc32b8e6052d0f8c40e2339b30dff4ab7f11826605e334df987ecbfc673b804f"
  },
  "spec": {
    "bytes": 4645,
    "git_blob": "d49132f6a802661aa318153e9c4ad62e42afba14",
    "mode": 420,
    "sha256": "7438f986a50e7ee8a741592e73c02822db0f420d2a5b82afe1e675275df5b96a"
  }
},checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b);
 const ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});};
 ck("complete collection input roles",eq(Object.keys(T).sort(),Object.keys(pins).sort()));
 ck("explicit private literal checks",Array.isArray(forbiddenLiterals)&&forbiddenLiterals.length>=3&&forbiddenLiterals.every(s=>typeof s==="string"&&s.length>0));
 for(const[role,pin]of Object.entries(pins)){ck("whole collection input "+role,eq(I.identity(T[role],pin.mode),pin));for(const[n,value]of forbiddenLiterals.entries())ck("public collection privacy "+role+"/"+n,!T[role].includes(value));}
 const c=JSON.parse(T.contract),s=JSON.parse(T.spec),p=c.phases.PREP,a=c.phases.SOURCE;
 ck("collection is prospective only",c.status==="UNEXECUTED_FUTURE_COLLECTION_CONTRACT"&&c.collector_no_authority_to_start_or_rerun===true);
 ck("corrected exact original program bindings",["preparer","auditor","bootstrap"].every(role=>eq(c.immutable_programs[role],pins[role]))&&eq(c.immutable_programs.spec,pins.spec));
 ck("PREP five critical roles",p.critical_count===5&&eq(Object.keys(p.critical_paths_relative_to_base).sort(),["bootstrap","future","inputs","report","selection"]));
 ck("SOURCE six critical roles",a.critical_count===6&&eq(Object.keys(a.critical_paths_relative_to_base).sort(),["inner_report","inner_stderr","inner_stdout","inputs","report","selection"]));
 ck("actual PREP output writer names",T.preparer.includes('dump(output / "report.json", report)')&&T.preparer.includes('dump(output / "inputs.json", inputs)')&&T.preparer.includes('dump(output / "future-source-request.json", source_request)')&&T.bootstrap.includes('path = BASE / "bootstrap-receipt.json"'));
 ck("PREP physical relative path topology",eq(p.critical_paths_relative_to_base,{report:"preparation-r1/report.json",inputs:"preparation-r1/inputs.json",selection:"review-r1/selection.json",future:"preparation-r1/future-source-request.json",bootstrap:"bootstrap-receipt.json"}));
 ck("actual SOURCE report and original stream writers",T.auditor.includes('write_json(output / "report.json", report)')&&T.auditor.includes('write_json(suite_output / "report.json", inner_report)')&&T.auditor.includes('output / "stdout.txt", output / "stderr.txt"'));
 ck("SOURCE physical relative path topology",eq(a.critical_paths_relative_to_base,{report:"source-controls-r1/report.json",inner_report:"source-controls-r1/suite/report.json",inner_stdout:"source-controls-r1/stdout.txt",inner_stderr:"source-controls-r1/stderr.txt",inputs:"preparation-r1/inputs.json",selection:"review-r1/selection.json"}));
 ck("exact thirteen/twelve original durable distinction",p.durable_count===13&&a.durable_count===12&&p.durable_basenames.length===13&&a.durable_basenames.length===12&&eq(a.durable_basenames,p.durable_basenames.filter(n=>n!=="stdin.bin"))&&new Set(p.durable_basenames).size===13);
 const declaration=T.batch_reader.match(/const allNames=(\[[^\n;]+\]);/);
 ck("actual capture reader full durable names",!!declaration&&eq(JSON.parse(declaration[1]),p.durable_basenames));
 ck("SOURCE omitted stdin and CPU retained",a.CPU==="OMITTED"&&p.CPU==="OMITTED"&&a.stdin.startsWith("OMITTED")&&s.phases.SOURCE.stdin==="OMITTED"&&s.phases.SOURCE.cpu_quota==="OMITTED");
 ck("full frozen resource topology",s.phases.PREP.memory_max_bytes===1073741824&&s.phases.PREP.timeout_seconds===300&&s.phases.SOURCE.memory_max_bytes===1073741824&&s.phases.SOURCE.timeout_seconds===1200&&s.phases.PREP.nice===10&&s.phases.SOURCE.nice===10);
 ck("large PREP stdin is fixed-page eligible",c.computed_requests.stdin.bytes===104301&&p.stdin.includes("104301")&&c.computed_requests.stdin.bytes>c.complete_file_capture.batch.max_file_bytes);
 ck("original binary reader exact identity",eq(c.complete_file_capture.binary.reader,pins.kind_reader)&&T.kind_reader.includes('expected_version:version')&&T.kind_reader.includes("original_response_text")&&T.kind_reader.includes("r.request_text"));
 ck("batch remains independent complete original UTF8",eq(c.complete_file_capture.batch.reader,pins.batch_reader)&&c.complete_file_capture.batch.pages===null&&c.complete_file_capture.batch.max_file_bytes===65536&&c.complete_file_capture.batch.max_response_bytes===262144&&c.complete_file_capture.batch.max_files===16&&T.batch_reader.includes('snapshot_scope==="independent_file"')&&T.batch_reader.includes('f.pages===null'));
 ck("original serialization is not reconstructed",c.original_record_schema.serialized_strings.includes("JSON.stringify(actual request/response)")&&c.original_record_schema.serialized_strings.includes("Do not reconstruct original strings")&&c.original_record_schema.failure_rule.includes("separately identified new response"));
 ck("directory listing is actual raw text",T.batch_reader.includes('original(listing,"view"')&&T.batch_reader.includes('directoryText.trimEnd().split("\\n")')&&c.complete_file_capture.actual_directory_listing.request_fields.full===true);
 ck("PREP functional interface exact",c.frozen_functional_readers.PREP.signature==="verifyWeightAndNotPreparation(I, r, t, assembly, spec, bundle)"&&T.prep_reader.replaceAll(" ","").startsWith("functionverifyWeightAndNotPreparation(I,r,t,assembly,spec,bundle){"));
 ck("SOURCE functional interface exact",c.frozen_functional_readers.SOURCE.signature==="verifyWeightAndNotSource20(I, r, t, s, manifest, prepReview)"&&T.source_reader.replaceAll(" ","").startsWith("functionverifyWeightAndNotSource20(I,r,t,s,manifest,prepReview){"));
 ck("SOURCE manifest means actual PREP input map",c.frozen_functional_readers.SOURCE.arguments.manifest.includes("actual independently verified PREP inputs.json")&&c.frozen_functional_readers.SOURCE.arguments.manifest.includes("NEVER pass core manifest")&&T.source_reader.includes("eq(manifest.files,selected)")&&T.source_reader.includes("prepReview.complete_original_outputs.inputs"));
 const counts={corpus:2042,goldens:220,boundaries:172,"fuel-and-shift":6,"parser-refusals":9,"domain-refusals":22};
 ck("six exact planned raw identities and paths",c.raw_streams.length===6&&eq(Object.fromEntries(c.raw_streams.map(x=>[x.stem,x.planned_rows])),counts)&&c.raw_streams.every(x=>x.path_relative_to_base==="source-controls-r1/suite/"+x.stem+".jsonl"&&x.full_body_archive==="PENDING_UNTIL_SEPARATELY_READ_AND_ARCHIVED"));
 ck("raw body pending remains explicit",T.source_reader.includes('full_body_archive:"PENDING"')&&T.source_reader.includes("native_qualification:false"));
 return{schema:"heptakernel.weight-andnot-source68.collection-contract-static-review.v1",status:"PASS_STATIC_ONLY",checks,check_count:checks.length,inputs:Object.keys(pins).length,PREP:{critical:5,durables:13},SOURCE:{critical:6,durables:12,stdin:"OMITTED",CPU:"OMITTED",raw_body_archive:"PENDING"},execution:{H:0,producer:0,project:0,compiler:0,native:0,main:0}};
}
