function decodeCanonicalLargeBase64(text,H) {
  if(text.length%4!==0||text.length>192*1024*1024)throw Error("bounded base64 length");
  const padding=text.endsWith("==")?2:text.endsWith("=")?1:0;
  const output=new Uint8Array(text.length/4*3-padding);
  let offset=0;
  for(let at=0;at<text.length;at+=65536){
    const part=text.slice(at,at+65536);
    if(at+part.length<text.length&&part.includes("="))throw Error("nonfinal padding");
    const bytes=H.decode64Data(part);
    if(offset+bytes.length>output.length)throw Error("decoded length overflow");
    output.set(bytes,offset);offset+=bytes.length;
  }
  if(offset!==output.length)throw Error("complete decoded length");
  return output;
}