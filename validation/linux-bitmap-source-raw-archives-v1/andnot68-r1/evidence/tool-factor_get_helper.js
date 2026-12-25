function factorArchiveRead(record,body){
 const I=eval(load("standard_integrity_util_v2")),full=record.original_response_text,escaped=JSON.stringify(body.text).slice(1,-1),marker="__ORIGINAL_ARCHIVE_GIT_BODY_"+body.identity.git_blob+"__";
 if(full.split(escaped).length!==2||full.includes(marker))throw Error("one original GET body");
 const template=full.replace(escaped,marker);if(template.replace(marker,escaped)!==full)throw Error("original GET restore");
 return {...record,original_response_text:undefined,original_response_template:template,placeholder:marker,actual_full_body:body.identity};
}