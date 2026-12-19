function bindSavedCompilerHistory(logText, payloadText, claimText, readbackText, H) {
  const id = text => H.identityData(H.utf8Data(text));
  const need = (v,m) => { if(!v) throw Error(m); };
  need(id(logText).git_blob === "ff93f309824dc7a30ec8d8a73cda437020f72396", "whole historical log");
  need(id(payloadText).git_blob === "017521a9be134636f802d16b3b74c3f651c1c22a", "whole payload");
  need(id(claimText).git_blob === "e3c26dedf9b3b4ddfe933b1d3c122e032a65b840", "whole historical claim");
  need(id(readbackText).git_blob === "f378793245296dd72d81a0b38a91d98660f581ff", "new complete readback");
  const line=logText.split("\n")[688], body=payloadText.replace(/\n$/,"");
  need(line.endsWith(body), "exact payload on whole log line 689");
  const prefix=line.slice(0,line.length-body.length);
  need(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z $/.test(prefix), "original timestamp prefix");
  const old=JSON.parse(payloadText), claim=JSON.parse(claimText), fresh=JSON.parse(readbackText);
  need(old.compiler_sha256===fresh.whole_output.sha256, "new whole compiler hash equals historical reported compiler hash");
  need(old.source_sha256===fresh.historical_candidate.sha256, "whole reconstructed source hash equals historical reported source");
  need(claim.compiler_sha256===old.compiler_sha256 &&
       claim.compiler_source_sha256===old.source_sha256, "separate old claim binds same reported compiler/source");
  return {
    schema:"heptakernel.new-compiler-historical-report-binding.v1",
    status:"MATCH_NEW_COMPLETE_BYTES_TO_OLD_REPORTED_IDENTITIES",
    historical_whole_log:id(logText), historical_payload:id(payloadText),
    historical_payload_line:689, original_timestamp_prefix:prefix,
    historical_claim:id(claimText), new_complete_readback:id(readbackText),
    new_complete_compiler:fresh.whole_output,
    reconstructed_complete_source:fresh.historical_candidate,
    historical_shape:old.shape,
    equality_scope:"Full SHA-256 of the two newly retained identical compiler outputs equals the compiler SHA-256 reported in an exact saved historical log payload.",
    original_historical_binary_payload_retrieved:false,
    direct_byte_comparison_with_historical_binary_payload:false,
    old_native_test_results_promoted_to_new_run:false,
    new_produced_image_execution_by_method:0,
    compiler_or_old_project_calls:0
  };
}
