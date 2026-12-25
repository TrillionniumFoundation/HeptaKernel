function parseOriginalELF64(bytes) {
 const size=bytes.length;
 const need=(offset,n)=>{if(!Number.isSafeInteger(offset)||!Number.isSafeInteger(n)||offset<0||n<0||offset+n>size)throw Error("ELF original byte bounds");};
 const u=(offset,n)=>{need(offset,n);let value=0;for(let k=n-1;k>=0;k--)value=value*256+bytes[offset+k];if(!Number.isSafeInteger(value))throw Error("ELF unsafe integer");return value;};
 need(0,64);
 if(bytes.slice(0,7).join(",")!=="127,69,76,70,2,1,1"||u(18,2)!==62||u(20,4)!==1||u(52,2)!==64)throw Error("ELF64 little-endian x86-64");
 const type=u(16,2),shoff=u(40,8),shsize=u(58,2),shnum=u(60,2),shstr=u(62,2);
 if(shsize!==64||shnum<1||shstr>=shnum)throw Error("ELF original section table");
 need(shoff,shsize*shnum);
 const sections=[];
 for(let index=0;index<shnum;index++){
  const at=shoff+index*shsize;
  const s={index,name_offset:u(at,4),type:u(at+4,4),flags:u(at+8,8),address:u(at+16,8),offset:u(at+24,8),size:u(at+32,8),link:u(at+40,4),info:u(at+44,4),alignment:u(at+48,8),entry_size:u(at+56,8)};
  if(s.type!==8)need(s.offset,s.size);
  sections.push(s);
 }
 const string=(section,offset)=>{if(!section||section.type!==3||offset<0||offset>=section.size)throw Error("ELF original string table");let result="";for(let i=offset;i<section.size;i++){const b=bytes[section.offset+i];if(b===0)return result;if(b>127)throw Error("ELF non-ASCII symbol");result+=String.fromCharCode(b);}throw Error("ELF unterminated string");};
 for(const s of sections)s.name=string(sections[shstr],s.name_offset);
 const symbols=[];
 for(const s of sections)if(s.type===2||s.type===11){
  if(s.entry_size!==24||s.size%24!==0||s.link>=sections.length)throw Error("ELF original symbol records");
  const strings=sections[s.link];
  for(let index=0;index<s.size/24;index++){
   const at=s.offset+24*index,info=u(at+4,1);
   symbols.push({table:s.name,index,name:string(strings,u(at,4)),binding:Math.floor(info/16),type:info%16,visibility:u(at+5,1),section:u(at+6,2),value:u(at+8,8),size:u(at+16,8)});
  }
 }
 return {type,machine:62,bits:64,endian:"little",sections,symbols};
}