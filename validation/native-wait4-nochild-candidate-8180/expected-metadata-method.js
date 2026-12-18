function buildWait4ExpectedMetadata(source, base, identityData, utf8Data) {
  const rows=[
    {kind:2,name:"native_vfs_resident_bridge",params:[6,7,7],result:1,effects:14,symbol:2,calls:0},
    {kind:2,name:"native_vfs_frame_bridge",params:[7,7,7],result:3,effects:14,symbol:3,calls:0},
    {kind:1,name:"native_vfs_open_packet",params:[6,6,7],result:3,effects:14,symbol:4,calls:2},
    {kind:1,name:"native_vfs_user_stage_in",params:[6,7],result:3,effects:14,symbol:5,calls:1},
    {kind:1,name:"native_linux_vfs_dispatch",params:[7,7,7],result:1,effects:14,symbol:6,calls:2},
    {kind:1,name:"native_vfs_user_stage_out",params:[6,7],result:3,effects:14,symbol:7,calls:1}
  ];
  const head=x=>x.slice(0,x.indexOf("\nfn ")+1);
  if(head(source)!==head(base))throw Error("public header differs");
  const codes={u64:1,usize:2,u32:3,u8:4,bool:5,readbuf:6,mutbuf:7};
  for(const r of rows) {
    const rex=r.kind===2 ? new RegExp("^fn "+r.name+"\\(([^\\n)]*)\\) -> \\(([^\\n)]*)\\) effects\\(([^\\n)]*)\\)","m")
      :new RegExp("^import "+r.name+"\\(([^\\n)]*)\\) -> \\(([^\\n)]*)\\) effects\\(([^\\n)]*)\\)","m");
    const m=rex.exec(source);if(!m)throw Error("missing signature "+r.name);
    const p=m[1].split(",").map(x=>codes[r.kind===2?x.split(":")[1]:x]);
    if(JSON.stringify(p)!==JSON.stringify(r.params)||codes[m[2]]!==r.result||m[3]!=="read,write,trap")throw Error("signature");
    const calls=[...source.matchAll(new RegExp('\\{"function":"'+r.name+'"\\}',"g"))].length;
    if(r.kind===1&&calls!==r.calls)throw Error("import count");
  }
  const out=new Uint8Array(32+rows.length*320);
  function q(at,n){let v=BigInt(n);for(let i=0;i<8;i++){out[at+i]=Number(v&255n);v>>=8n;}}
  out.set(utf8Data("HIALVW01"));q(8,1);q(16,rows.length);q(24,320);
  rows.forEach((r,i)=>{
    const at=32+i*320, names=utf8Data(r.name);
    [r.kind,names.length,r.params.length,r.result,r.effects].forEach((x,j)=>q(at+j*8,x));
    r.params.forEach((x,j)=>q(at+40+j*8,x));
    out.set(names,at+168);
    q(at+296,r.symbol);q(at+304,r.calls);q(at+312,1);
  });
  return {schema:"hia.wait4-nochild.expected-metadata.v1",status:"PREDICTED_FROM_SOURCE_NOT_OBJECT",
    source:identityData(utf8Data(source)),base:identityData(utf8Data(base)),
    header_magic:"HIALVW01",version:1,record_bytes:320,records:rows.map((r,i)=>({...r,contract:1,record_offset:32+i*320,name_offset:200+i*320})),
    metadata:identityData(out),hex:[...out].map(b=>b.toString(16).padStart(2,"0")).join("")+"\n",
    expected_external_relocations:6,expected_imports:4,expected_exports:2,
    actual_object_observed:false};
}
