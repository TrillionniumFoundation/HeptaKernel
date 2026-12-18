function encodeHashIntegerMetadata(rows) {
  if(rows.length!==3)throw Error("three records");
  const bytes=new Uint8Array(32+320*rows.length),view=new DataView(bytes.buffer);
  const put=(offset,value)=>view.setBigUint64(offset,BigInt(value),true);
  bytes.set([72,73,65,76,86,87,48,49],0);put(8,1);put(16,3);put(24,320);
  rows.forEach((row,index)=>{
    if(!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(row.name)||row.parameters.length>16||row.call_sites!==0)throw Error("row");
    const at=32+320*index;put(at,2);put(at+8,row.name.length);put(at+16,row.parameters.length);
    put(at+24,row.result);put(at+32,row.effects);
    row.parameters.forEach((code,i)=>put(at+40+8*i,code));
    bytes.set(Array.from(row.name,c=>c.charCodeAt(0)),at+168);
    put(at+296,index+2);put(at+304,0);put(at+312,1);
  });
  return bytes;
}
