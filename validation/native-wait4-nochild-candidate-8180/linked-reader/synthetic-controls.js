function makeWait4SyntheticBytes(metadataHex) {
  const ascii=s=>Uint8Array.from(Array.from(s,c=>c.charCodeAt(0)));
  const names=["native_vfs_resident_bridge","native_vfs_frame_bridge","native_vfs_open_packet",
    "native_vfs_user_stage_in","native_linux_vfs_dispatch","native_vfs_user_stage_out"];
  const strings=ascii("\0"+names.join("\0")+"\0"),nameOffsets=[];
  let at=1; for(const name of names){nameOffsets.push(at);at+=name.length+1;}
  const meta=Uint8Array.from(metadataHex.trim().match(/../g).map(x=>parseInt(x,16)));
  const ot=new Uint8Array(128).fill(0x90),callOffsets=[1,9,17,25,33,41],callSymbols=[4,4,5,6,6,7];
  for(const off of callOffsets){ot[off-1]=0xe8;ot.fill(0,off,off+4);}
  function writer(bytes) {
    const d=new DataView(bytes.buffer);
    return {w:(p,v)=>d.setUint16(p,v,true),l:(p,v)=>d.setUint32(p,v,true),
      q:(p,v)=>d.setBigUint64(p,BigInt(v),true),i:(p,v)=>d.setBigInt64(p,BigInt(v),true),
      row(p,r){this.l(p,r[0]);this.l(p+4,r[1]);this.q(p+8,r[2]);this.q(p+16,r[3]);
        this.q(p+24,r[4]);this.q(p+32,r[5]);this.l(p+40,r[6]);this.l(p+44,r[7]);this.q(p+48,r[8]);this.q(p+56,r[9]);}};
  }
  const objectSectionNames=ascii("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0");
  const sym=192,str=sym+192,shstr=str+strings.length,rela=Math.ceil((shstr+objectSectionNames.length)/8)*8,
    md=rela+144,sh=md+meta.length;
  const object=new Uint8Array(sh+512),o=writer(object);
  object.set([127,69,76,70,2,1,1]);o.w(16,1);o.w(18,62);o.l(20,1);o.q(40,sh);o.w(52,64);o.w(58,64);o.w(60,8);o.w(62,4);
  object.set(ot,64);object[sym+28]=3;o.w(sym+30,1);
  for(let i=0;i<6;++i){const p=sym+(i+2)*24;o.l(p,nameOffsets[i]);object[p+4]=18;o.w(p+6,i<2?1:0);
    o.q(p+8,i<2?80+16*i:0);o.q(p+16,i<2?16:0);}
  object.set(strings,str);object.set(objectSectionNames,shstr);object.set(meta,md);
  for(let i=0;i<6;++i){const p=rela+24*i;o.q(p,callOffsets[i]);o.q(p+8,callSymbols[i]*4294967296+4);o.i(p+16,-4);}
  const orows=[[0,0,0,0,0,0,0,0,0,0],[1,1,6,0,64,128,0,0,16,0],[7,2,0,0,sym,192,3,2,8,24],
    [15,3,0,0,str,strings.length,0,0,1,0],[23,3,0,0,shstr,objectSectionNames.length,0,0,1,0],
    [33,1,0,0,shstr+objectSectionNames.length,0,0,0,1,0],[49,4,0,0,rela,144,2,1,8,24],[60,1,0,0,md,1952,0,0,8,0]];
  orows.forEach((r,i)=>o.row(sh+64*i,r));
  const native=new Uint8Array(0x1b00),n=writer(native),textAddress=0x401000,base=textAddress+128,rw=0x403000;
  native.set([127,69,76,70,2,1,1]);n.w(16,2);n.w(18,62);n.l(20,1);n.q(24,textAddress);
  n.q(32,64);n.q(40,0x1800);n.w(52,64);n.w(54,56);n.w(56,4);n.w(58,64);n.w(60,12);n.w(62,4);
  function ph(i,type,flags,offset,address,filesz,memsz){const p=64+i*56;n.l(p,type);n.l(p+4,flags);n.q(p+8,offset);
    n.q(p+16,address);n.q(p+24,address);n.q(p+32,filesz);n.q(p+40,memsz);n.q(p+48,type===1?4096:8);}
  ph(0,1,5,0x400,textAddress,256,256);ph(1,1,6,0x800,rw,0x500,0x600);
  ph(2,2,6,0xa00,rw+0x200,256,256);ph(3,0x6474e551,6,0,0,0,0);
  native.fill(0x90,0x400,0x500);native.set(ot,0x480);
  const nv=new DataView(native.buffer);
  callOffsets.forEach((off,i)=>nv.setInt32(0x480+off,textAddress+16*(callSymbols[i]-4)-4-base-off,true));
  native[0x600+28]=3;n.w(0x600+30,1);
  for(let i=0;i<6;++i){const p=0x600+(i+2)*24;n.l(p,nameOffsets[i]);native[p+4]=18;n.w(p+6,1);
    n.q(p+8,i<2?base+80+16*i:textAddress+16*(i-2));n.q(p+16,i<2?16:8);}
  native.set(strings,0x6c0);native.set(meta,0x1000);
  const dynstr=ascii("\0external_data\0");native.set(dynstr,0x800);
  n.l(0x820+24,1);native[0x820+28]=17;n.w(0x820+30,10);n.q(0x820+32,rw+0x400);n.q(0x820+40,8);
  n.q(0x860,rw+0x400);n.q(0x868,8);n.i(0x870,0);
  n.q(0x880,rw+0x408);n.q(0x888,4294967296+7);n.i(0x890,0);
  const tags=[[6,rw+0x20],[11,24],[5,rw],[10,dynstr.length],[7,rw+0x60],[8,24],[9,24],
    [0x6ffffff9,1],[23,rw+0x80],[2,24],[20,7],[0,0]],tagOffsets={};
  tags.forEach(([tag,value],i)=>{const p=0xa00+16*i;n.q(p,tag);n.q(p+8,value);tagOffsets[tag]=p;});
  const sn=["",".text",".symtab",".strtab",".shstrtab",".hia.abi",".dynstr",".dynsym",".rela.dyn",".dynamic",".data",".rela.plt"];
  const snbytes=ascii(sn.join("\0")+"\0"),sno=[];let no=0;for(const name of sn){sno.push(no);no+=name.length+1;}native.set(snbytes,0xd00);
  const nr=[
    [0,0,0,0,0,0,0,0,0,0],[sno[1],1,6,textAddress,0x400,256,0,0,16,0],[sno[2],2,0,0,0x600,192,3,2,8,24],
    [sno[3],3,0,0,0x6c0,strings.length,0,0,1,0],[sno[4],3,0,0,0xd00,snbytes.length,0,0,1,0],
    [sno[5],1,0,0,0x1000,1952,0,0,8,0],[sno[6],3,2,rw,0x800,dynstr.length,0,0,1,0],
    [sno[7],11,2,rw+0x20,0x820,48,6,1,8,24],[sno[8],4,2,rw+0x60,0x860,24,7,0,8,24],
    [sno[9],6,3,rw+0x200,0xa00,256,6,0,8,16],[sno[10],1,3,rw+0x400,0xc00,256,0,0,8,0],
    [sno[11],4,2,rw+0x80,0x880,24,7,0,8,24]];
  nr.forEach((r,i)=>n.row(0x1800+64*i,r));
  return {object,native,locations:{sym,str,shstr,rela,md,sh,base,textAddress,rw,tagOffsets}};
}
function runWait4SyntheticControls(verify,make,identityData,metadataHex) {
  const outcomes=[];
  function check(name,change,wantError,options={}) {
    const f=make(metadataHex),initialObject=identityData(f.object);
    const q=(b,p,v)=>new DataView(b.buffer).setBigUint64(p,BigInt(v),true);
    const l=(b,p,v)=>new DataView(b.buffer).setUint32(p,v,true);
    const w=(b,p,v)=>new DataView(b.buffer).setUint16(p,v,true);
    if(change)change(f,q,l,w);
    const expected={object:options.originalIdentity?initialObject:identityData(f.object),
      native:identityData(f.native),metadata_hex:metadataHex};
    let result,error;
    try{result=verify(f.object,options.objectOnly?null:f.native,identityData,expected);}
    catch(e){error=String(e.message||e);}
    if(wantError) {
      if(!error||!error.includes(wantError))throw Error(name+": wanted "+wantError+", got "+error);
      outcomes.push({name,result:"REJECT",error});
    } else {
      if(error)throw Error(name+": unexpected "+error);
      outcomes.push({name,result:"ACCEPT",status:result.status,object:result.object,
        native:result.native||null,mutable_text_bytes:result.mutable_text_bytes,dynamic_writes:result.dynamic_write_extent_count||0});
    }
  }
  check("canonical_object_without_native",null,null,{objectOnly:true});
  check("complete_dynamic_native",null,null);
  for(const type of [0,1,2,4,5,6,7,8,10,11,37])check("supported_dynamic_width_"+type,(f,q)=>{
    q(f.native,0x868,(type===0||type===8||type===37?0:4294967296)+type);
    q(f.native,f.locations.tagOffsets[0x6ffffff9]+8,0);
  },null);
  check("REL_main_table",(f,q,l)=>{
    const s=0x1800+8*64;l(f.native,s+4,9);q(f.native,s+32,16);q(f.native,s+56,16);
    q(f.native,f.locations.tagOffsets[7],17);q(f.native,f.locations.tagOffsets[8],18);
    q(f.native,f.locations.tagOffsets[8]+8,16);q(f.native,f.locations.tagOffsets[9],19);
    q(f.native,f.locations.tagOffsets[9]+8,16);q(f.native,f.locations.tagOffsets[0x6ffffff9],0x6ffffffa);
  },null);
  check("object_whole_identity",(f)=>{f.object[64+70]^=1;},"actual original object whole identity",{originalIdentity:true});
  check("object_metadata",(f)=>{f.object[f.locations.md+200]^=1;},"original entire metadata");
  check("object_header_padding",(f)=>{f.object[15]=1;},"entire original canonical ELF");
  check("object_section_padding",(f,q)=>{q(f.object,f.locations.sh+64+56,1);},"entire original canonical ELF");
  check("object_wrong_relocation_type",(f,q)=>{q(f.object,f.locations.rela+8,4*4294967296+2);},"original E8 PLT32");
  check("object_wrong_addend",(f,q)=>{q(f.object,f.locations.rela+16,0);},"original E8 PLT32");
  check("object_wrong_opcode",(f)=>{f.object[64]=0x90;},"original E8 PLT32");
  check("object_nonzero_operand",(f)=>{f.object[65]=1;},"unique zero four-byte");
  check("object_duplicate_patch",(f,q)=>{q(f.object,f.locations.rela+24,1);},"unique zero four-byte");
  check("object_call_tally",(f,q)=>{q(f.object,f.locations.rela+24+8,5*4294967296+4);},"fixed 2/1/2/1");
  check("object_weak_export",(f)=>{f.object[f.locations.sym+48+4]=34;},"fixed ordered typed symbol");
  check("object_export_overlap",(f,q)=>{q(f.object,f.locations.sym+72+8,80);},"original export spans disjoint");
  check("object_extra_eof",(f)=>{const x=new Uint8Array(f.object.length+1);x.set(f.object);f.object=x;},"canonical exact EOF");
  check("native_wrong_displacement",(f)=>{f.native[0x481]^=1;},"whole HIA text exact");
  check("native_unpatched_text_change",(f)=>{f.native[0x480+70]^=1;},"whole HIA text exact");
  check("native_different_export_bases",(f,q)=>{q(f.native,0x600+72+8,f.locations.base+97);},"both export anchors");
  check("native_sentinel_inside_HIA",(f,q)=>{q(f.native,0x600+96+8,f.locations.base);},"whole sentinel span outside HIA");
  check("native_sentinel_undefined",(f,q,l,w)=>{w(f.native,0x600+96+6,0);},"exact global defined C sentinel");
  check("native_sentinel_not_function",(f)=>{f.native[0x600+96+4]=17;},"exact global defined C sentinel");
  check("native_sentinel_overlap",(f,q)=>{q(f.native,0x600+120+8,f.locations.textAddress);},"four distinct nonoverlapping");
  check("native_metadata_change",(f)=>{f.native[0x1000+1951]^=1;},"whole linked metadata exact");
  check("native_executable_stack",(f,q,l)=>{l(f.native,64+3*56+4,7);},"nonexecutable GNU stack");
  check("native_HIA_writable",(f,q,l)=>{l(f.native,64+4,7);},"HIA full text LOAD");
  check("native_HIA_file_mapping",(f,q)=>{q(f.native,64+8,0x401);},"HIA text unique complete");
  check("dynamic_program_section_mismatch",(f,q)=>{q(f.native,64+2*56+8,0xa01);},"PT_DYNAMIC and SHT_DYNAMIC");
  check("dynamic_descriptor_size",(f,q)=>{q(f.native,f.locations.tagOffsets[8]+8,48);},"DT_RELA unique section");
  check("dynamic_symbol_binding",(f,q)=>{q(f.native,f.locations.tagOffsets[6]+8,f.locations.rw+0x21);},"DT_SYMTAB SYMENT");
  check("dynamic_missing_terminator",(f,q)=>{for(let p=0xab0;p<0xb00;p+=16){q(f.native,p,1);q(f.native,p+8,1);}},"complete dynamic DT_NULL");
  check("dynamic_unknown_tag",(f,q)=>{q(f.native,0xab0,0x12345678);},"unsupported native dynamic tag");
  check("dynamic_nonzero_after_null",(f,q)=>{q(f.native,0xac0,1);},"only zero padding after DT_NULL");
  check("dynamic_RELR_tag",(f,q)=>{q(f.native,0xab0,36);},"unsupported native dynamic tag");
  check("dynamic_RELR_section",(f,q,l)=>{l(f.native,0x1800+10*64+4,19);},"RELR and Android");
  check("dynamic_nonallocated_relocation",(f,q)=>{q(f.native,0x1800+8*64+8,0);},"unexpected nonallocated");
  check("dynamic_unknown_width",(f,q)=>{q(f.native,0x868,36);q(f.native,f.locations.tagOffsets[0x6ffffff9]+8,0);},"unsupported native relocation write width");
  check("dynamic_relative_prefix_wrong_type",(f,q)=>{q(f.native,0x868,4);},"optimized relative prefix");
  check("dynamic_relative_prefix_nonzero_symbol",(f,q)=>{q(f.native,0x868,4294967296+8);},"optimized relative prefix");
  check("dynamic_relative_prefix_too_long",(f,q)=>{q(f.native,f.locations.tagOffsets[0x6ffffff9]+8,2);},"relative prefix count");
  check("dynamic_symbol_outside_table",(f,q)=>{q(f.native,0x888,2*4294967296+7);},"dynamic relocation symbol index");
  check("dynamic_write_starts_before_HIA",(f,q)=>{q(f.native,0x860,f.locations.base-4);},"entire dynamic write disjoint from HIA");
  check("dynamic_COPY_full_st_size",(f,q)=>{
    q(f.native,0x860,f.locations.base-16);q(f.native,0x868,4294967296+5);q(f.native,0x820+40,32);
    q(f.native,f.locations.tagOffsets[0x6ffffff9]+8,0);
  },"entire dynamic write disjoint from HIA");
  check("dynamic_COPY_zero_size",(f,q)=>{
    q(f.native,0x868,4294967296+5);q(f.native,0x820+40,0);q(f.native,f.locations.tagOffsets[0x6ffffff9]+8,0);
  },"COPY full nonempty st_size");
  check("dynamic_metadata_file_mapping_crossing",(f,q)=>{
    q(f.native,64+56+32,0x1200);q(f.native,64+56+40,0x1200);
    q(f.native,0x860,f.locations.rw+0x800-4);
  },"entire mapped dynamic write disjoint from metadata");
  check("dynamic_write_outside_writable_segment",(f,q,l)=>{l(f.native,64+56+4,4);},"entire dynamic write inside one writable LOAD");
  check("dynamic_duplicate_loader_table",(f,q)=>{q(f.native,f.locations.tagOffsets[23]+8,f.locations.rw+0x60);},"DT_JMPREL unique section");
  return {schema:"heptakernel.wait4-linked-reader-synthetic-controls.v1",status:"PASS",
    accepts:outcomes.filter(r=>r.result==="ACCEPT").length,rejects:outcomes.filter(r=>r.result==="REJECT").length,
    total:outcomes.length,scope:"new pure JS checker on synthetic byte arrays only",
    compiler_calls:0,GCC_calls:0,native_calls:0,old_reader_calls:0,actual_candidate_bytes_available:false,outcomes};
}
