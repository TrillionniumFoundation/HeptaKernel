{
  "schema": "heptakernel.int-sqrt.public-evidence-projection.v1",
  "status": "PUBLIC_PROJECTION_NOT_ORIGINAL",
  "not_executable": true,
  "original_identity": {
    "bytes": 3858,
    "sha256": "f2015088a9d6bd89afb477dc32caffcdde2faca2fc296aaba2ca187fcc73bc63",
    "git_blob": "c9d34dc4a57176211a432f0affd5e41fbcc21907",
    "mode": 420,
    "git_mode": "100644"
  },
  "private_retention": {
    "retention_set": "int-sqrt-ordinary-private-originals-r1",
    "record_id": "c9d34dc4a57176211a432f0affd5e41fbcc21907",
    "container_sha256": "e6b96f49ee955b09f33734cbe5e4c73983ea28816c2a749b705005f6b45271ca",
    "offset": 2373160,
    "length": 3858,
    "private_index_sha256": "8b4eebc9f3e01e908bcbe7ef53e3c08d232cb3f97c2fa11a9b42cd813a220782",
    "storage_mode": 384,
    "server_complete_sha256_verified": true
  },
  "notice": "The complete original bytes are retained privately. This public projection is not the original report, request, authority, or read receipt. Historical statements in the projected document do not assert that the current public tree contains those original operational payloads.",
  "projection_kind": "TEXT_STRING_PROJECTION_NOT_EXECUTABLE",
  "original_format": "JavaScript source reference",
  "projected_original_text": "function inspectELF64LE(bytes) {\n const I=eval(load(\"standard_integrity_util_v2\"));\n const data=new Uint8Array(bytes),view=new DataView(data.buffer,data.byteOffset,data.byteLength);\n function bound(offset,size){if(!Number.isSafeInteger(offset)||!Number.isSafeInteger(size)||offset<0||size<0||offset+size>data.length)throw Error(\"ELF read outside original bytes\");}\n function u16(o){bound(o,2);return view.getUint16(o,true);}\n function u32(o){bound(o,4);return view.getUint32(o,true);}\n function u64(o){bound(o,8);return view.getBigUint64(o,true);}\n function small(v,label){if(v>BigInt(Number.MAX_SAFE_INTEGER))throw Error(\"ELF \"+label+\" not exact JS offset\");return Number(v);}\n function chunk(o,n){bound(o,n);return data.slice(o,o+n);}\n function string(table,o){if(!Number.isSafeInteger(o)||o<0||o>=table.length)throw Error(\"ELF string offset\");let e=o;while(e<table.length&&table[e]!==0)e++;if(e===table.length)throw Error(\"ELF unterminated string\");return I.utf8Decode(table.slice(o,e));}\n if(data.length<64||data[0]!==127||data[1]!==69||data[2]!==76||data[3]!==70||data[4]!==2||data[5]!==1||data[6]!==1)throw Error(\"not ELF64 little endian\");\n const header={type:u16(16),machine:u16(18),version:u32(20),entry:String(u64(24)),program_offset:small(u64(32),\"phoff\"),section_offset:small(u64(40),\"shoff\"),flags:u32(48),header_bytes:u16(52),program_entry_bytes:u16(54),program_count:u16(56),section_entry_bytes:u16(58),section_count:u16(60),names_index:u16(62)};\n if(header.header_bytes!==64||header.section_entry_bytes!==64||header.names_index>=header.section_count||header.machine!==62||header.version!==1)throw Error(\"ELF table shape\");\n bound(header.section_offset,header.section_count*64);\n const sections=[];\n for(let i=0;i<header.section_count;i++){\n  const o=header.section_offset+i*64,type=u32(o+4),offset=small(u64(o+24),\"section offset\"),size=small(u64(o+32),\"section bytes\");\n  const payload=type===8?new Uint8Array():chunk(offset,size);\n  sections.push({index:i,name_offset:u32(o),type,flags:String(u64(o+8)),address:String(u64(o+16)),offset,bytes:size,link:u32(o+40),info:u32(o+44),alignment:String(u64(o+48)),entry_bytes:small(u64(o+56),\"entry bytes\"),file_payload_identity:{bytes:payload.length,sha256:I.sha256(payload),git_blob:I.gitBlob(payload)},data_base64:I.base64Encode(payload)});\n }\n const names=I.base64Decode(sections[header.names_index].data_base64);\n for(const s of sections)s.name=string(names,s.name_offset);\n const programs=[];\n if(header.program_count){if(header.program_entry_bytes!==56)throw Error(\"ELF program header width\");bound(header.program_offset,header.program_count*56);\n for(let i=0;i<header.program_count;i++){const o=header.program_offset+i*56;programs.push({index:i,type:u32(o),flags:u32(o+4),offset:String(u64(o+8)),virtual_address:String(u64(o+16)),physical_address:String(u64(o+24)),file_bytes:String(u64(o+32)),memory_bytes:String(u64(o+40)),alignment:String(u64(o+48))});}}\n const symbol_tables=[];\n for(const s of sections.filter(x=>x.type===2||x.type===11)){\n  if(s.entry_bytes!==24||s.bytes%24!==0||s.link>=sections.length)throw Error(\"ELF symbols shape\");\n  const strings=I.base64Decode(sections[s.link].data_base64),rows=[];\n  for(let n=0;n<s.bytes/24;n++){const o=s.offset+n*24,name=string(strings,u32(o));rows.push({index:n,name,info:data[o+4],binding:data[o+4]>>4,type:data[o+4]&15,visibility:data[o+5],section:u16(o+6),value:String(u64(o+8)),bytes:String(u64(o+16))});}\n  symbol_tables.push({section:s.name,rows});\n }\n const dynamic=[];\n for(const s of sections.filter(x=>x.type===6)){if(s.entry_bytes!==16||s.bytes%16)throw Error(\"ELF dynamic shape\");for(let n=0;n<s.bytes/16;n++){const o=s.offset+n*16,tag=u64(o),value=u64(o+8);dynamic.push({tag:String(tag),value:String(value)});if(tag===0n)break;}}\n return{header,sections,programs,symbol_tables,dynamic,complete_original_bytes: data.length};\n}"
}
