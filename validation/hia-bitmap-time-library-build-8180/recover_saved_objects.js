function recoverOrdinaryLibraryObjects(base64Text, archivePin, wantedObjects, H) {
  const need = (value, message) => { if (!value) throw Error(message); };
  const same = (a,b) => a.length === b.length && a.every((v,i) => v === b[i]);
  const identity = (bytes, expected, label) => {
    const got = H.identityData(bytes);
    if (expected) for (const key of ["bytes","sha256","git_blob"]) need(got[key] === expected[key], label + ":" + key);
    return got;
  };
  identity(H.utf8Data(base64Text), archivePin, "immutable archive text");
  need(base64Text.endsWith("\n") && !base64Text.slice(0,-1).includes("\n"), "canonical Base64 framing");
  const gzip = H.decode64Data(base64Text.slice(0,-1));
  need(gzip.length <= 8*1024*1024 && H.encode64Data(gzip)+"\n" === base64Text, "bounded canonical gzip");
  const tar = H.gunzipData(gzip).data;
  need(tar.length <= 64*1024*1024 && tar.length%512 === 0, "bounded tar");
  const ascii = bytes => { need(bytes.every(x=>x<128),"ASCII field"); return String.fromCharCode(...bytes); };
  const zero = bytes => bytes.every(x=>x===0);
  const field = (h,a,b) => {
    const bytes=h.slice(a,b),z=bytes.indexOf(0);
    if(z<0) return ascii(bytes);
    need(zero(bytes.slice(z)),"string field padding");
    return ascii(bytes.slice(0,z));
  };
  const octal = (h,a,b) => {
    const s=ascii(h.slice(a,b)).replace(/^[\0 ]+|[\0 ]+$/g,"");
    need(/^[0-7]+$/.test(s),"octal header");
    const n=parseInt(s,8);need(Number.isSafeInteger(n)&&n>=0,"octal bound");return n;
  };
  const wanted=new Map(wantedObjects.map(x=>[x.object.git_blob,x])),found=new Map(),names=new Set();
  need(wanted.size===wantedObjects.length,"unique wanted objects");
  let offset=0,members=0,regular=0,directories=0,symlinks=0,ended=false;
  while(offset+512<=tar.length){
    const h=tar.slice(offset,offset+512);
    if(zero(h)){need(offset+1024<=tar.length&&zero(tar.slice(offset)),"whole zero trailer");ended=true;break;}
    need(++members<=2000,"member count bound");
    let sum=0;for(let i=0;i<512;i++)sum+=(i>=148&&i<156)?32:h[i];
    need(sum===octal(h,148,156),"header checksum");
    need(ascii(h.slice(257,262))==="ustar","USTAR header");
    const prefix=field(h,345,500),raw=(prefix?prefix+"/":"")+field(h,0,100);
    const name=raw.endsWith("/")?raw.slice(0,-1):raw;
    need(name&&!name.startsWith("/")&&!name.split("/").some(x=>x===".."||x===""||x===".")&&!names.has(name),"bounded unique member");
    names.add(name);
    const type=h[156],size=octal(h,124,136),mode=octal(h,100,108),end=offset+512+size,padded=offset+512+Math.ceil(size/512)*512;
    need(end<=tar.length&&padded<=tar.length&&zero(tar.slice(end,padded)),"member bounds and padding");
    if(type===0||type===48){
      regular++;
      const bytes=tar.slice(offset+512,end),pin=identity(bytes);
      const wantedRow=wanted.get(pin.git_blob);
      if(wantedRow){
        identity(bytes,wantedRow.object,wantedRow.id);
        const previous=found.get(wantedRow.id);
        if(previous){need(same(H.decode64Data(previous.base64.slice(0,-1)),bytes),"whole duplicate object bytes");previous.members.push({name,mode});}
        else found.set(wantedRow.id,{id:wantedRow.id,object:pin,base64:H.encode64Data(bytes)+"\n",members:[{name,mode}]});
      }
    }else if(type===53){need(size===0,"directory payload");directories++;}
    else if(type===50){need(size===0&&field(h,157,257)!=="","symbolic link record");symlinks++;}
    else throw Error("unsupported archive type "+type);
    offset=padded;
  }
  need(ended&&found.size===wantedObjects.length,"all requested saved objects found");
  return {schema:"hia-ordinary-library-saved-object-recovery-v1",status:"PASS",archive_text:archivePin,
    gzip:identity(gzip),tar:identity(tar),members,regular_files:regular,directories,symlinks,
    objects:wantedObjects.map(x=>found.get(x.id)),candidate_calls:0,filesystem_extraction:false,
    scope:"Only saved archive bytes and fixed qualified object identities; no compiler, C fixture, native or guest runs."};
}
