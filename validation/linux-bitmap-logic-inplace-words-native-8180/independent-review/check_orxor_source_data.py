#!/usr/bin/env python3
"""Read only saved source, pinned reference text and recorded JSON; never invoke subjects."""
from pathlib import Path
import hashlib,json,re,stat
ROOT=Path("/tmp/heptakernel-bitmap-logic-words-8180-01")
OUT=Path("/tmp/heptakernel-bitmap-logic-words-independent-review-8180-01")
OUT.mkdir(mode=0o700,exist_ok=False)
def identity(b):
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def read(rel):
    p=ROOT/rel
    s=p.lstat()
    assert stat.S_ISREG(s.st_mode) and not p.is_symlink()
    b=p.read_bytes()
    t=p.stat()
    assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns)
    return b
pins={
 "source/src/linux_bitmap_logic_inplace_words.hepta.in":"862977179e4737fd3d1b7e1212e65492196daab2",
 "source/tests/linux_bitmap_logic_inplace_words_native.c":"6739bebbf88d09819c6c6fa8ff527577c2551c06",
 "source/tests/linux_bitmap_logic_reference.h":"73cb48676b98a14b92fc9da391f185063fb976bb",
 "upstream/lib/bitmap.c":"ed685127a1073b175f8a15352b59749b790dd8d4"}
data={p:read(p) for p in pins}
for p,b in data.items():assert identity(b)["git_blob"]==pins[p]
hia=data["source/src/linux_bitmap_logic_inplace_words.hepta.in"].decode()
fixture=data["source/tests/linux_bitmap_logic_inplace_words_native.c"].decode()
header=data["source/tests/linux_bitmap_logic_reference.h"].decode()
linux=data["upstream/lib/bitmap.c"].decode()
relation_raw=read("upstream-reference-relation.json")
relation=json.loads(relation_raw)
assert relation["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
assert relation["bitmap_c_blob"]==pins["upstream/lib/bitmap.c"]
assert len(relation["function_relations"])==2
for row,op in zip(relation["function_relations"],("or","xor")):
    original=row["original"]
    replacement=row["replacement"]
    assert original.startswith("void __bitmap_"+op+"(")
    assert original in linux and linux.count(original)==1
    expected=original.replace("void __bitmap_"+op+"(","static void reference_bitmap_"+op+"(",1)
    assert replacement==expected and header.count(replacement)==1
    assert row["only_storage_and_name_changed"] is True
macro_sources={
 "BITS_PER_BYTE":"upstream/include/linux/bits.h",
 "BITS_PER_TYPE":"upstream/include/linux/bits.h",
 "__KERNEL_DIV_ROUND_UP":"upstream/include/uapi/linux/const.h",
 "BITS_TO_LONGS":"upstream/include/linux/bitops.h"}
assert len(relation["exact_macros"])==4
macro_identities={}
for macro in relation["exact_macros"]:
    name=re.match(r"#define ([A-Z_]+)",macro).group(1)
    file=macro_sources[name]
    raw=read(file)
    assert macro in raw.decode().splitlines() and macro in header.splitlines()
    macro_identities[file]=identity(raw)
fns=re.findall(r"(?ms)^fn .*?^end\n",hia)
assert len(fns)==2
def normalized(s):
    return s.replace("native_linux_bitmap_xor_inplace_words","native_linux_bitmap_or_inplace_words").replace("bit.xor(","bit.or(")
assert fns[0]==normalized(fns[1])
for fn,op in zip(fns,("or","xor")):
    assert fn.startswith("fn native_linux_bitmap_"+op+"_inplace_words(dst:mutbuf,src:readbuf,bits:u32) -> (u32) effects(read,write,trap) entry(shape)\n")
    assert fn.count("buffer.load(")==2 and fn.count("buffer.store(")==1
    assert fn.count("borrow.read(")==1 and fn.count("loan.end(")==1
    assert fn.index("branch empty done() extent(dst,src,bits)")<fn.index("buffer.len(")
    assert fn.index('wide_bits:u64 = int.cast(e_bits) {"mode":"wrap"}')<fn.index("int.add.wrap(wide_bits,sixty_three)")
    assert fn.index("branch dst_ok source_extent(e_dst,e_src,required) short_view()")<fn.index("branch src_ok scan(s_dst,s_src,first,s_required) short_view()")<fn.index("buffer.load(")
    assert fn.index("loan.end(old_view)")<fn.index("buffer.store(w_dst,index,output)")
    assert fn.count("bit."+op+"(")==1
maximum_bits=(1<<32)-1
maximum_numerator=maximum_bits+63
maximum_words=maximum_numerator//64
maximum_required=maximum_words*8
assert maximum_numerator==4294967358 and maximum_words==67108864 and maximum_required==536870912
main=fixture[fixture.index("int main(void)"):]
values=[int(x) for x in re.search(r"const uint32_t values\[\]=\{([^}]+)\};",main).group(1).split(",")]
assert values==list(range(130))+[191,192,193,255,256,257,4095,4096,4097,65535,65536,65537]
assert len(values)==len(set(values))==142
per_count=2*3*3*4*3
ordinary_attempts=len(values)*per_count
ordinary_short=(len(values)-1)*(per_count//2)
ordinary_success=ordinary_attempts-ordinary_short
exhaustive_calls=256*256*2
boundary_calls=2*(5*2+3)
boundary_short=2*5*2
successes=ordinary_success+exhaustive_calls+(boundary_calls-boundary_short)
attempts=ordinary_attempts+exhaustive_calls+boundary_calls
short_views=ordinary_short+boundary_short
linux_calls=(len(values)-1)*(per_count//2)+exhaustive_calls
oracle_bits=sum(8*((b+63)//64)*8*(per_count//2) for b in values if b)+exhaustive_calls*64
native_raw=read("native-01/native.stdout")
actual=json.loads(native_raw)
page=actual["page_size"]
assert page==4096
whole_compared=sum(((8*((b+63)//64)+32+page-1)//page)*page*2*per_count for b in values)+exhaustive_calls*128
derived=dict(attempts=attempts,successes=successes,short_view_no_write=short_views,
             linux_reference_calls=linux_calls,oracle_bits=oracle_bits,whole_buffer_bytes_compared=whole_compared)
assert derived==dict(attempts=161770,successes=146522,short_view_no_write=15248,
                    linux_reference_calls=146300,oracle_bits=32470016,whole_buffer_bytes_compared=278659072)
assert actual["status"]=="PASS"
assert {k:actual[k] for k in derived}==derived
assert actual["guest_entries"]==0 and actual["operations"]==2 and actual["ordinary_bit_counts"]==142
assert actual["exhaustive_byte_pairs"]==65536 and actual["patterns"]==3 and actual["placements"]==3
abi_raw=read("source/compatibility/linux-bitmap-logic-inplace-words-abi.json")
doc_raw=read("source/docs/linux-bitmap-logic-inplace-words.md")
abi=json.loads(abi_raw)
assert abi["hia_source"]==identity(data["source/src/linux_bitmap_logic_inplace_words.hepta.in"])
assert abi["actual"]==actual and abi["extent"]["maximum_required_bytes"]==maximum_required
assert "These invalid-backing probes are" in doc_raw.decode()
assert "explicit low-level FFI refusal checks" in doc_raw.decode()
result=dict(schema="heptakernel.bitmap-or-xor-independent-static-peer-data.v1",
 status="SOURCE_REFERENCE_AND_FIXTURE_ACCOUNTING_STATIC_PASS",
 source_identities={p:identity(b) for p,b in data.items()},upstream_header_identities=macro_identities,
 upstream_relation=identity(relation_raw),whole_reference_bodies_only_storage_and_name_changed=True,
 exact_reference_macros=4,or_xor_hia_isomorphic_except_function_and_operator=True,
 maximum_bits=maximum_bits,maximum_numerator=maximum_numerator,maximum_words=maximum_words,maximum_required_bytes=maximum_required,
 matrix_derived=derived,ordinary_attempts=ordinary_attempts,ordinary_success=ordinary_success,ordinary_short=ordinary_short,
 exhaustive_calls=exhaustive_calls,invalid_backing_boundary_calls=boundary_calls,invalid_backing_boundary_short=boundary_short,
 recorded_native_stdout=identity(native_raw),recorded_native_counts=actual,
 component_contract=identity(abi_raw),component_documentation=identity(doc_raw),
 subjects_executed_by_reviewer=0,candidate_helpers_executed=0,
 scope="Static source/reference review and arithmetic reconstruction; recorded stdout was read, not rerun or independently established here.")
out=OUT/"source-reference-count-check.json"
out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
print(json.dumps(dict(status=result["status"],report=identity(out.read_bytes()),counts=derived,subjects_executed_by_reviewer=0),sort_keys=True))

