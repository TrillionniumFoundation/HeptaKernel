function protectPos61StagingCapsule(originalPayload, privateBindings, I){
 const originalText=JSON.stringify(originalPayload), originalIdentity=I.identity(originalText);
 let projection=originalText;const private_slots=[];
 const roles=[["workspace","PRIVATE_WORKSPACE"],["account_home","ACCOUNT_HOME"],["ssh_endpoint","CONFIGURED_SSH_ENDPOINT"]];
 for(const [name,alias] of roles){
  const value=privateBindings[name];if(typeof value!=="string"||value.length===0)throw Error("explicit private binding "+name);
  const token="<PRIVATE_POS61_STAGING_"+name.toUpperCase()+">";
  if(originalText.includes(token))throw Error("preexisting projection token");
  const count=projection.split(value).length-1;
  projection=projection.split(value).join(token);
  private_slots.push({token,binding_alias:alias,utf8_bytes:I.utf8(value).length,sha256:I.sha256(value),replacements:count});
 }
 let back=projection;for(const [name] of roles)back=back.split("<PRIVATE_POS61_STAGING_"+name.toUpperCase()+">").join(privateBindings[name]);
 if(back!==originalText||I.identity(back).git_blob!==originalIdentity.git_blob)throw Error("complete lexical reversal");
 for(const [name] of roles)if(projection.includes(privateBindings[name]))throw Error("unprojected private value");
 return {schema:"heptakernel.pos61-staging-original-capsule-reversible-projection.v1",original_identity:originalIdentity,private_slots,projection,encoding:"Reverse only the explicit string slots after verifying their exact UTF8 length and SHA256; then JSON.parse. Original MCP request/response strings remain byte-for-byte strings. Base64 factors use exact immutable bundle byte ranges, not regenerated JSON.",projection_is_original:false};
}
function factorPos61ExactBase64(originalString, originalBase64, marker, sourceByteRange, I){
 if(typeof originalString!=="string"||typeof originalBase64!=="string"||!originalBase64.length||originalString.includes(marker))throw Error("exact original factor input");
 const count=originalString.split(originalBase64).length-1;if(count<1)throw Error("original base64 span absent");
 const template=originalString.split(originalBase64).join(marker);
 if(template.split(marker).join(originalBase64)!==originalString)throw Error("full factor roundtrip");
 return {original_identity:I.identity(originalString),original_string_template:template,placeholder:marker,occurrences:count,base64_from_original_byte_range:sourceByteRange,restoration:"Fetch the actual source bundle Git body, UTF8 encode, take exactly byte_offset/bytes, check the raw identity, base64 encode without wrapping, replace every placeholder and check original_identity."};
}
