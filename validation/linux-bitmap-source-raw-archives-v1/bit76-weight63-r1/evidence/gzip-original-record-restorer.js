function restoreWeightAndNotOriginalGitRecord(record,bodyByGit,I){
 let raw=record.original_response_text;
 if(record.original_response_template!==undefined){
  const id=record.actual_full_body,body=bodyByGit[id.git_blob];
  if(typeof body!=="string"||I.canonical(I.identity(body))!==I.canonical(id))throw Error("exact full body required");
  const marker=record.placeholder,template=record.original_response_template,at=template.indexOf(marker);
  if(at<0||template.indexOf(marker,at+marker.length)>=0)throw Error("unique literal original body marker");
  raw=template.slice(0,at)+JSON.stringify(body).slice(1,-1)+template.slice(at+marker.length);
 }
 if(typeof raw!=="string"||I.canonical(I.identity(raw))!==I.canonical(record.original_response_identity))throw Error("complete original response identity");
 return {request:record.request||record.request_metadata,original_response_text:raw,original_response:JSON.parse(raw)};
}