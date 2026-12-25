/* Exact reconstruction of factored original Git MCP replies.
 * All body bytes come from the already actual-created/full-GET immutable text blobs.
 * This does not fetch anything, perform a project run, or create a new original response.
 */
function restoreCutGitReceipts(receipts, bodyByGit, H) {
  const checks=[];
  for(const row of receipts.records) {
    const body=bodyByGit[row.body_identity.git_blob];
    if(typeof body!=="string")throw Error("missing actual Git body "+row.key);
    const id=H.identity(body,row.body_identity.mode);
    for(const k of ["bytes","sha256","git_blob","mode"])
      if(id[k]!==row.body_identity[k])throw Error("body identity "+row.key+" "+k);
    if(row.original_create_response!==null){
      const raw=JSON.stringify(row.original_create_response);
      if(H.identity(raw).git_blob!==row.original_create_response_identity.git_blob)
        throw Error("original create serialization "+row.key);
      const ack=H.U(row.original_create_response);
      if(row.original_create_response.isError||ack.sha!==id.git_blob)
        throw Error("actual create ACK "+row.key);
    }
    const restored=JSON.parse(JSON.stringify(row.factored_original_get_response));
    let target=restored;
    const path=row.exact_body_substitution_path;
    for(let i=0;i<path.length-1;i++)target=target[path[i]];
    if(target[path[path.length-1]]!==row.body_placeholder)throw Error("placeholder "+row.key);
    target[path[path.length-1]]=body;
    const serialized=JSON.stringify(restored);
    const original=H.identity(serialized);
    for(const k of ["bytes","sha256","git_blob"])
      if(original[k]!==row.original_get_response_identity[k])throw Error("complete original response "+row.key+" "+k);
    if(restored.isError||H.U(restored).content!==body)throw Error("actual full GET "+row.key);
    checks.push({key:row.key,original_create_ack_preserved:row.original_create_response!==null,original_full_get_reconstructed:true,exact_serialization_identity:original});
  }
  return {schema:"heptakernel.factored-git-receipts-restored.v1",checks,records:checks.length,project_executions:0};
}
restoreCutGitReceipts
