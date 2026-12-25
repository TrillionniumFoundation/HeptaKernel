function buildBitmapPosToOrdHia(parent,I) {
  if(I.identity(parent).git_blob!=="a6865a7734443644124991d39e1cc297070de9eb")throw Error("actual qualified predicate HIA donor");
  const match=parent.match(/^fn native_linux_bitmap_weight32_v1\([\s\S]*?^end\n/m);
  if(!match)throw Error("complete weight32 donor function");
  const tail=match[0].slice(match[0].indexOf("block initialize(")).replace(/\nend\n$/,"\n");
  if(!tail.startsWith("block initialize(in_data:readbuf,in_count:u64)\n"))throw Error("exact rank-count entry");
  const out=["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf","exports(native_linux_bitmap_pos_to_ord32_v1,native_linux_bitmap_pos_to_ord64_v1)"];
  for(const width of [32,64]){
    const unit=width/8,logWord=width===32?5:6,logBytes=width===32?2:3;
    out.push("fn native_linux_bitmap_pos_to_ord"+width+"_v1(data:readbuf,raw_pos:u64,raw_nbits:u64) -> (u64) effects(read,trap) entry(start)",
"block start(data:readbuf,raw_pos:u64,raw_nbits:u64)",
"  st_length:usize = buffer.len(data)",
"  st_cap:usize = const() {\"value\":4096}",
"  st_valid:bool = compare.le(st_length,st_cap)",
"  branch st_valid normalize(data,raw_pos,raw_nbits,st_length) invalid()",
"block normalize(no_data:readbuf,no_raw_pos:u64,no_raw_count:u64,no_length:usize)",
"  no_mask:u64 = const() {\"value\":4294967295}",
"  no_pos:u64 = bit.and(no_raw_pos,no_mask)",
"  no_count:u64 = bit.and(no_raw_count,no_mask)",
"  no_limit:u64 = const() {\"value\":32768}",
"  no_valid:bool = compare.le(no_count,no_limit)",
"  branch no_valid bounds(no_data,no_pos,no_count,no_length) invalid()",
"block bounds(bo_data:readbuf,bo_pos:u64,bo_count:u64,bo_length:usize)",
"  bo_outside:bool = compare.ge(bo_pos,bo_count)",
"  branch bo_outside return_not_set() target_extent(bo_data,bo_pos,bo_length)",
"block target_extent(te_data:readbuf,te_pos:u64,te_length:usize)",
"  te_log_word:u64 = const() {\"value\":"+logWord+"}",
"  te_word:u64 = int.shr.checked(te_pos,te_log_word)",
"  te_log_bytes:u64 = const() {\"value\":"+logBytes+"}",
"  te_first:u64 = int.shl.checked(te_word,te_log_bytes)",
"  te_unit:u64 = const() {\"value\":"+unit+"}",
"  te_end:u64 = int.add.wrap(te_first,te_unit)",
"  te_length64:u64 = int.cast(te_length) {\"mode\":\"wrap\"}",
"  te_enough:bool = compare.le(te_end,te_length64)",
"  branch te_enough target_initialize(te_data,te_pos,te_first,te_end) invalid()",
"block target_initialize(ti_data:readbuf,ti_pos:u64,ti_first:u64,ti_end:u64)",
"  ti_at:usize = int.cast(ti_first) {\"mode\":\"wrap\"}",
"  ti_stop:usize = int.cast(ti_end) {\"mode\":\"wrap\"}",
"  ti_zero:u64 = const() {\"value\":0}",
"  ti_bitmask:u64 = const() {\"value\":"+(width-1)+"}",
"  ti_bit:u64 = bit.and(ti_pos,ti_bitmask)",
"  jump target_loop(ti_data,ti_pos,ti_at,ti_stop,ti_zero,ti_zero,ti_bit)",
"block target_loop(tl_data:readbuf,tl_pos:u64,tl_at:usize,tl_stop:usize,tl_shift:u64,tl_word:u64,tl_bit:u64)",
"  tl_byte:u8 = buffer.load(tl_data,tl_at)",
"  tl_wide:u64 = int.cast(tl_byte) {\"mode\":\"wrap\"}",
"  tl_moved:u64 = int.shl.checked(tl_wide,tl_shift)",
"  tl_merged:u64 = bit.or(tl_word,tl_moved)",
"  tl_one:usize = const() {\"value\":1}",
"  tl_next:usize = int.add.wrap(tl_at,tl_one)",
"  tl_eight:u64 = const() {\"value\":8}",
"  tl_next_shift:u64 = int.add.wrap(tl_shift,tl_eight)",
"  tl_more:bool = compare.lt(tl_next,tl_stop)",
"  branch tl_more target_loop(tl_data,tl_pos,tl_next,tl_stop,tl_next_shift,tl_merged,tl_bit) target_test(tl_data,tl_pos,tl_merged,tl_bit)",
"block target_test(tt_data:readbuf,tt_pos:u64,tt_word:u64,tt_bit:u64)",
"  tt_shifted:u64 = int.shr.checked(tt_word,tt_bit)",
"  tt_one:u64 = const() {\"value\":1}",
"  tt_selected:u64 = bit.and(tt_shifted,tt_one)",
"  tt_zero:u64 = const() {\"value\":0}",
"  tt_set:bool = compare.ne(tt_selected,tt_zero)",
"  branch tt_set rank_gate(tt_data,tt_pos) return_not_set()",
"block rank_gate(rg_data:readbuf,rg_pos:u64)",
"  rg_zero:u64 = const() {\"value\":0}",
"  rg_empty:bool = compare.eq(rg_pos,rg_zero)",
"  branch rg_empty return_zero() initialize(rg_data,rg_pos)");
    out.push(tail.trimEnd());
    out.push("block return_not_set()","  ns_value:u64 = const() {\"value\":18446744073709551615}","  ret(ns_value)","end");
  }
  return out.join("\n")+"\n";
}
