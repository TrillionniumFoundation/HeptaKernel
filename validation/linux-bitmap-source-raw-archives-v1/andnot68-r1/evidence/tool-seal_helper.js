async function sealOriginalArchiveCapsule(prefix,role,value){
 const I=eval(load("standard_integrity_util_v2")),F=eval(load("archive_after_reset:projector-text")),B=load("source_raw_gzip_peer:capture_bindings"),C=eval("("+load("root-create-verified-source")+")");
 const key=prefix+role;if(load(key+"-identity"))throw Error("already sealed capsule");
 const original=I.canonical(value),projected=F(original,B,"project",I).text;
 if(F(projected,B,"restore",I).text!==original)throw Error("capsule full inverse");
 for(const v of Object.values(B))if(projected.includes(v))throw Error("private literal");
 const envelope={schema:"heptakernel.original-archive-capsule-reversible.v1",original_identity:I.identity(original),lexical_projector:"f0cfdfd1a847e8675155e5630b46c32377364d97",private_slots:Object.entries(B).map(([marker,v])=>({marker,bytes:I.identity(v).bytes,sha256:I.identity(v).sha256})),projection:projected};
 const text=I.canonical(envelope),identity=await C(key,text);
 store(key,{identity,text});store(key+":private_original",original);
 for(const [kind,suffix]of [["CREATE","-create-raw"],["READBACK","-read-raw"]]){
  const raw=load(key+suffix),rs=JSON.stringify(raw);
  store(key+":"+kind,{kind:kind.toLowerCase(),request:kind==="CREATE"?{repository_full_name:"TrillionniumFoundation/HeptaKernel",encoding:"utf-8",content_identity:identity}:{repository_full_name:"TrillionniumFoundation/HeptaKernel",blob_sha:identity.git_blob},state:"RETURNED",is_error:!!raw.isError,original_response_text:rs,original_response_identity:I.identity(rs)});
 }
 return identity;
}