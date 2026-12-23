#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an explicit regular-inode metadata owner; preserve the old profile."""
from __future__ import annotations
import argparse, copy, hashlib, json, re, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_ext2_dir_fd_stat_owner_v1 as prior
from author_ext2_dir_fd_owner import HIA

SOURCE_REL='src/ext2_regular_fd_stat_owner_v1.hepta'
ABI_REL='compatibility/native-ext2-regular-fd-stat-owner-v1-abi.json'
SOURCE=ROOT/SOURCE_REL
ABI=ROOT/ABI_REL
REGULAR_OPEN='native_ext2_regular_fd_open_v1'
EXPORTS=list(prior.EXPORTS)+[REGULAR_OPEN]
IMPORTS=list(prior.IMPORTS)
MASK=(1<<64)-1
MAX_SIZE=(1<<63)-1
PINS={
 'src/ext2_dir_fd_stat_owner_v1.hepta':(218788,'3dabfe16902d1d147d492ae5c05cd697fbd3c89892543a3e7e31c87c9301036b'),
 'compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json':(15719,'152baa3bcaa130ebd311c3150cc54a01141b6a5e22e04fcdcf031fb4f26be3c0'),
 'tools/author_ext2_dir_fd_stat_owner_v1.py':(24347,'796c471f12ea7f41df0369bf5b002e8d378709164aa43c0f9fc9d5edb600c2f0'),
 'tools/author_ext2_dir_fd_owner.py':(27308,'1b611b432d1bb29100620b66da582bf3c6e7644593546d025264fc3235b05939'),
}
NEW_FUNCTIONS=['drf1_bound_regular','drf1_regular_size',REGULAR_OPEN,'drf1_fstat']
OLD_EXPORTS='exports('+','.join(prior.EXPORTS)+')\n'
NEW_EXPORTS='exports('+','.join(EXPORTS)+')\n'
BOUND_OLD='  branch v268 directory(directory_kind_context,directory_kind_index,directory_kind_row,directory_kind_ofd,directory_kind_inode) bad()\n'
BOUND_NEW='  branch v268 directory(directory_kind_context,directory_kind_index,directory_kind_row,directory_kind_ofd,directory_kind_inode) regular_ext2_kind(directory_kind_context,directory_kind_index,directory_kind_row,directory_kind_ofd,directory_kind_inode,directory_kind_kind)\n'
BOUND_ANCHOR='block directory(directory_context:mutbuf,directory_index:u64,directory_row:u64,directory_ofd:u64,directory_inode:u64)\n'
BOUND_BLOCK="""block regular_ext2_kind(regular_ext2_kind_context:mutbuf,regular_ext2_kind_index:u64,regular_ext2_kind_row:u64,regular_ext2_kind_ofd:u64,regular_ext2_kind_inode:u64,regular_ext2_kind_kind:u64)
  regbind_three:u64 = const() {"value":3}
  regbind_kind_ok:bool = compare.eq(regular_ext2_kind_kind,regbind_three)
  branch regbind_kind_ok regular_ext2_row(regular_ext2_kind_context,regular_ext2_kind_index,regular_ext2_kind_row,regular_ext2_kind_ofd,regular_ext2_kind_inode) bad()
block regular_ext2_row(regular_ext2_row_context:mutbuf,regular_ext2_row_index:u64,regular_ext2_row_row:u64,regular_ext2_row_ofd:u64,regular_ext2_row_inode:u64)
  regbind_ok:bool = call(regular_ext2_row_context,regular_ext2_row_row,regular_ext2_row_ofd,regular_ext2_row_inode) {"function":"drf1_bound_regular"}
  regbind_one:u64 = const() {"value":1}
  regbind_next:u64 = int.add.wrap(regular_ext2_row_index,regbind_one)
  branch regbind_ok rows(regular_ext2_row_context,regbind_next) bad()
"""
STAT_OLD='  branch stat_v1_is_directory stat_v1_call(stat_v1_kind_image,stat_v1_kind_context,stat_v1_kind_output,stat_v1_kind_index) unsupported()\n'
STAT_NEW='  branch stat_v1_is_directory stat_v1_call(stat_v1_kind_image,stat_v1_kind_context,stat_v1_kind_output,stat_v1_kind_index) regular_stat_kind(stat_v1_kind_image,stat_v1_kind_context,stat_v1_kind_output,stat_v1_kind_index,stat_v1_kind_kind)\n'
STAT_ANCHOR='block stat_v1_call(stat_v1_call_image:readbuf,stat_v1_call_context:mutbuf,stat_v1_call_output:mutbuf,stat_v1_call_index:u64)\n'
STAT_BLOCK="""block regular_stat_kind(regular_stat_kind_image:readbuf,regular_stat_kind_context:mutbuf,regular_stat_kind_output:mutbuf,regular_stat_kind_index:u64,regular_stat_kind_kind:u64)
  regstat_three:u64 = const() {"value":3}
  regstat_kind_ok:bool = compare.eq(regular_stat_kind_kind,regstat_three)
  branch regstat_kind_ok regular_stat_call(regular_stat_kind_image,regular_stat_kind_context,regular_stat_kind_output,regular_stat_kind_index) unsupported()
block regular_stat_call(regular_stat_call_image:readbuf,regular_stat_call_context:mutbuf,regular_stat_call_output:mutbuf,regular_stat_call_index:u64)
  regstat_result:u64 = call(regular_stat_call_image,regular_stat_call_context,regular_stat_call_output,regular_stat_call_index) {"function":"drf1_fstat"}
  ret(regstat_result)
"""
# This branch is inside nr8 only. F_GETFD keeps its original helper.
SEEK_OLD='  branch v165 directory_seek(seek_kind_context,seek_kind_index) regular_seek(seek_kind_context)\n'
SEEK_NEW='  branch v165 directory_seek(seek_kind_context,seek_kind_index) regular_seek_kind(seek_kind_context,seek_kind_kind)\n'
SEEK_ANCHOR='block directory_seek(directory_seek_context:mutbuf,directory_seek_index:u64)\n'
SEEK_BLOCK="""block regular_seek_kind(regular_seek_kind_context:mutbuf,regular_seek_kind_kind:u64)
  regseek_three:u64 = const() {"value":3}
  regseek_typed:bool = compare.eq(regular_seek_kind_kind,regseek_three)
  branch regseek_typed unsupported() regular_seek(regular_seek_kind_context)
"""

def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()
def require(ok,message):
    if not ok:raise ValueError(message)
def once(text,old,new):
    require(text.count(old)==1,'Exact source anchor differs: '+old[:96])
    return text.replace(old,new,1)
def pinned(root):
    rows={}
    for name,(size,digest) in PINS.items():
        raw=(Path(root)/name).read_bytes()
        require(len(raw)==size and sha(raw)==digest,'Pinned input differs: '+name)
        rows[name]=raw
    prior.check(root)
    return rows

def regular_binding_function():
    h=HIA()
    ctx,row,ofd,carrier=h.function('drf1_bound_regular','context:mutbuf,row:u64,ofd:u64,carrier:u64','read,trap','bool')
    inode=h.read(ctx,h.add(row,24));size=h.read(ctx,h.add(row,32))
    valid=h.all(h.equal(carrier,1),h.equal(h.read(ctx,h.add(ofd,24)),1),
        h.equal(h.read(ctx,h.add(ofd,32)),0),
        h.calc('compare.gt',[inode,h.const(0)],'bool'),
        h.calc('compare.le',[inode,h.const(0xffffffff)],'bool'),
        h.calc('compare.le',[size,h.const(MAX_SIZE)],'bool'))
    h.ret(valid);h.end()
    return '\n'.join(h.lines)+'\n'

def regular_size_function():
    h=HIA()
    im,ino=h.function('drf1_regular_size','image:readbuf,inode:u64','read,trap')
    code=h.call('dfstat1_ext2_super_validate',[im])
    h.branch(h.calc('compare.lt',[code,h.const(1<<63)],'bool'),'inode',[im,ino],'error',[code])
    im,ino=h.block('inode','image:readbuf,inode:u64')
    at=h.call('dfstat1_ext2_inode_get',[im,ino])
    h.branch(h.calc('compare.lt',[at,h.const(1<<63)],'bool'),'kind',[im,at],'error',[at])
    im,at=h.block('kind','image:readbuf,at:u64')
    mode=h.call('dfstat1_ext2_r16',[im,at])
    kind=h.calc('bit.and',[mode,h.const(0xf000)])
    h.branch(h.equal(kind,0x8000),'size',[im,at],'directory',[])
    im,at=h.block('size','image:readbuf,at:u64')
    h.ret(h.call('dfstat1_ext2_file_size',[im,at]))
    code,=h.block('error','code:u64');h.ret(code)
    h.error('directory',-21);h.end()
    return '\n'.join(h.lines)+'\n'

def regular_open_function():
    h=HIA()
    im,ctx,out=h.function(REGULAR_OPEN,'image:readbuf,context:mutbuf,output:mutbuf')
    h.branch(h.call('dfo_shape',[ctx,out],'bool'),'bound',[im,ctx],'invalid',[])
    im,ctx=h.block('bound','image:readbuf,context:mutbuf')
    h.branch(h.call('dfo_bound',[ctx],'bool'),'flags',[im,ctx],'bad',[])
    im,ctx=h.block('flags','image:readbuf,context:mutbuf')
    flags=h.calc('bit.and',[h.read(ctx,32),h.const(0xffffffff)])
    access=h.calc('bit.and',[flags,h.const(3)])
    h.branch(h.equal(access,0),'known_flags',[im,ctx,flags],'unsupported',[])
    im,ctx,flags=h.block('known_flags','image:readbuf,context:mutbuf,flags:u64')
    unknown=h.calc('bit.and',[flags,h.const(MASK^(65536|524288))])
    h.branch(h.equal(unknown,0),'directory_flag',[im,ctx,flags],'unsupported',[])
    im,ctx,flags=h.block('directory_flag','image:readbuf,context:mutbuf,flags:u64')
    want_dir=h.calc('bit.and',[flags,h.const(65536)])
    h.branch(h.equal(want_dir,0),'allocate',[im,ctx,flags],'notdir',[])
    im,ctx,flags=h.block('allocate','image:readbuf,context:mutbuf,flags:u64')
    state=h.loan(ctx,704,8992,True)
    plan=h.call('dfo_op_allocate',[state]);h.endloan(state)
    h.branch(h.calc('compare.lt',[plan,h.const(1<<63)],'bool'),'metadata',[im,ctx,flags,plan],'error',[plan])
    im,ctx,flags,plan=h.block('metadata','image:readbuf,context:mutbuf,flags:u64,plan:u64')
    inode=h.read(ctx,24)
    size=h.call('drf1_regular_size',[im,inode])
    h.branch(h.calc('compare.lt',[size,h.const(1<<63)],'bool'),'publish',[ctx,flags,plan,inode,size],'error',[size])
    ctx,flags,plan,inode,size=h.block('publish','context:mutbuf,flags:u64,plan:u64,inode:u64,size:u64')
    state=h.loan(ctx,704,8992,True)
    clean=h.calc('bit.and',[flags,h.const(524288)])
    fd=h.call('dfo_op_publish',[state,plan,clean,h.const(1)],'u32');h.endloan(state)
    index=h.calc('int.shr.checked',[plan,h.const(8)])
    row=h.add(h.calc('int.mul.wrap',[index,h.const(64)]),192)
    h.write(ctx,row,h.const(3));h.write(ctx,h.add(row,24),inode);h.write(ctx,h.add(row,32),size)
    h.call('dfo_refresh',[ctx],'u32');h.ret(h.cast(fd,'u64'))
    code,=h.block('error','code:u64');h.ret(code)
    for label,number in [('invalid',-22),('bad',-5),('unsupported',-95),('notdir',-20)]:
        h.error(label,number)
    h.end();return '\n'.join(h.lines)+'\n'

def regular_fstat_function(old):
    body=prior.functions(old)['dfstat1_fstat']
    size_segment=re.search(r'^block size\(.*?(?=^block binding\()',body,re.M|re.S)[0]
    replacement="""block size(size_image:readbuf,size_context:mutbuf,size_output:mutbuf,size_index:u64,size_inode:u64,size_at:u64)
  s18:u64 = call(size_image,size_at) {"function":"dfstat1_ext2_file_size"}
  s21:u64 = call(size_image) {"function":"dfstat1_ext2_block_size"}
  jump binding(size_image,size_context,size_output,size_index,size_inode,size_at,s18,s21)
"""
    kind_old='  s16:u64 = const() {"value":16384}\n'
    kind_new='  s16:u64 = const() {"value":32768}\n'
    notdir=re.search(r'^block notdir\(\).*?(?=^block |^end\n)',body,re.M|re.S)[0]
    wrong_type=once(notdir,str((-20)&MASK),str((-5)&MASK))
    unused=re.search(r'^block unsupported\(\).*?(?=^block |^end\n)',body,re.M|re.S)[0]
    body=once(body,'fn dfstat1_fstat(','fn drf1_fstat(')
    body=once(body,kind_old,kind_new)
    body=once(body,size_segment,replacement)
    body=once(body,notdir,wrong_type)
    body=once(body,unused,'')
    inverse=once(body,'block bad()\n',unused+'block bad()\n')
    inverse=once(inverse,'fn drf1_fstat(','fn dfstat1_fstat(')
    inverse=once(inverse,kind_new,kind_old)
    inverse=once(inverse,replacement,size_segment)
    inverse=once(inverse,wrong_type,notdir)
    require(inverse==prior.functions(old)['dfstat1_fstat'],'Regular metadata complete inverse differs')
    return body,dict(original_function='dfstat1_fstat',new_function='drf1_fstat',
        original_sha256=sha(inverse.encode()),new_sha256=sha(body.encode()),
        complete_inverse=True,changes=['require S_IFREG','omit directory-only size/geometry block',
        'wrong bound inode type returns EIO','drop unreachable directory-limit return'],unchanged_publish=True,
        removed_directory_constraints=['size > 0','size <= 1MiB','size aligned to block size','size <= volume bytes'],
        preserved_size_admission='Complete prior inode_get including revision/large-file and high<2^31 gates')

def patched_original(old):
    f=prior.functions(old)
    bound=once(f['dfo_bound'],BOUND_OLD,BOUND_NEW)
    bound=once(bound,BOUND_ANCHOR,BOUND_BLOCK+BOUND_ANCHOR)
    dispatch=once(f['native_ext2_dir_fd_dispatch'],STAT_OLD,STAT_NEW)
    dispatch=once(dispatch,STAT_ANCHOR,STAT_BLOCK+STAT_ANCHOR)
    dispatch=once(dispatch,SEEK_OLD,SEEK_NEW)
    dispatch=once(dispatch,SEEK_ANCHOR,SEEK_BLOCK+SEEK_ANCHOR)
    result=once(old,f['dfo_bound'],bound)
    result=once(result,f['native_ext2_dir_fd_dispatch'],dispatch)
    return once(result,OLD_EXPORTS,NEW_EXPORTS)

def verify_inverse(source,old,new_functions):
    f=prior.functions(source);original=prior.functions(old)
    require(set(f)==set(original)|set(NEW_FUNCTIONS),'Unexpected function inventory')
    require(len(f)==125<=128,'Compiler function limit or declared count differs')
    unchanged=[]
    for name,body in original.items():
        if name not in ('dfo_bound','native_ext2_dir_fd_dispatch'):
            require(f[name]==body,'Unrelated original function differs: '+name);unchanged.append(name)
    for name,body in new_functions.items():require(f[name]==body,'New function differs: '+name)
    restored=source
    for name in NEW_FUNCTIONS:restored=once(restored,new_functions[name],'')
    restored=once(restored,NEW_EXPORTS,OLD_EXPORTS)
    restored=once(restored,BOUND_NEW,BOUND_OLD)
    restored=once(restored,BOUND_BLOCK,'')
    restored=once(restored,STAT_NEW,STAT_OLD)
    restored=once(restored,STAT_BLOCK,'')
    restored=once(restored,SEEK_NEW,SEEK_OLD)
    restored=once(restored,SEEK_BLOCK,'')
    require(restored==old,'Whole prior source inverse differs')
    require(f['native_ext2_dir_fd_open']==original['native_ext2_dir_fd_open'],'Directory open changed')
    calls=set(re.findall(r'"function":"([A-Za-z0-9_]+)"',source))
    require(calls<=set(f)|set(IMPORTS),'Unresolved function call')
    for name in IMPORTS:
        require(source.count('import '+name+'(')==old.count('import '+name+'(')==1,'Import declaration differs')
        require(source.count('"function":"'+name+'"')==old.count('"function":"'+name+'"')==1,'External call count differs')
    return dict(complete_prior_source_recovered=True,original_bytes=len(old.encode()),
        original_sha256=sha(old.encode()),original_functions=len(original),total_functions=len(f),
        unchanged_functions=unchanged,unchanged_function_count=len(unchanged),
        modified_original_functions=['dfo_bound','native_ext2_dir_fd_dispatch'],
        added_functions=list(NEW_FUNCTIONS),directory_open_complete_bytes_unchanged=True,
        canonical_layout_unchanged=True,imports_and_external_call_counts_unchanged=True)

def author(root=ROOT):
    originals=pinned(root);old=originals['src/ext2_dir_fd_stat_owner_v1.hepta'].decode()
    regular_stat,stat_inverse=regular_fstat_function(old)
    new={'drf1_bound_regular':regular_binding_function(),'drf1_regular_size':regular_size_function(),
        REGULAR_OPEN:regular_open_function(),'drf1_fstat':regular_stat}
    source=patched_original(old)+''.join(new[name] for name in NEW_FUNCTIONS)
    inverse=verify_inverse(source,old,new)
    raw=source.encode();require(len(raw)<=1048576,'Compiler source extent exceeded')
    return raw,dict(schema='heptakernel.ext2-regular-fd-stat-owner-v1-authorship.v1',
        source_bytes=len(raw),source_sha256=sha(raw),source_git_blob=git_blob(raw),
        direct_pins={k:dict(bytes=v[0],sha256=v[1]) for k,v in PINS.items()},
        transitive_prior_pins=copy.deepcopy(prior.PINS),inverse=inverse,
        regular_metadata_inverse=stat_inverse,exports=list(EXPORTS),imports=list(IMPORTS),
        canonical_bytes=8992,context_bytes=1336192,output_bytes=4096,
        new_compilers=0,new_native_calls=0,new_guests=0,default_runtime_integrated=False)

def abi_document(root=ROOT):
    raw,report=author(root)
    abi=json.loads((Path(root)/'compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json').read_bytes())
    abi['schema']='heptakernel.native-ext2-regular-fd-stat-owner-v1-abi.v1'
    abi['source']=dict(path=SOURCE_REL,bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
    abi['derived_from']=dict(source='src/ext2_dir_fd_stat_owner_v1.hepta',
        source_sha256=PINS['src/ext2_dir_fd_stat_owner_v1.hepta'][1],
        abi='compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json',
        abi_sha256=PINS['compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json'][1],
        complete_source_inverse=True,preserved_complete_functions=119,
        modified_original_functions=['dfo_bound','native_ext2_dir_fd_dispatch'],
        added_functions=list(NEW_FUNCTIONS),old_exports_preserved=True,
        old_directory_open_complete_bytes_preserved=True,old_physical_layout_preserved=True,
        new_semantic_kind=True,old_profile_unchanged=True)
    abi['exports']=list(EXPORTS)
    abi['typed_row']['kinds']['ext2_regular']=3
    abi['typed_row']['words'][4]='directory bytes for kind 2; regular logical bytes for kind 3'
    abi['typed_row']['ext2_regular']=('Exact current OFD generation/carrier; carrier 1, mode 1, append 0; '
        'external inode 1..UINT32_MAX, logical size 0..INT64_MAX, reserved words zero.')
    abi['typed_row']['size_origin']=('Kind 2: original directory linearizer result. Kind 3: admitted '
        'regular inode low/high size obtained by the separately named regular-open export.')
    abi['request']['regular_open']=dict(export=REGULAR_OPEN,
        number_ignored=True,inode_offset=24,inode_width='full u64',flags_offset=32,flags_width='low u32',
        pathname_open=False,old_memory_descriptor_adoption=False)
    abi['order']['regular_open']=[
        'Exact context/output shapes, otherwise EINVAL before contents or image.',
        'Complete new owner guard including every typed row; failure EIO.',
        'Low32 access bits nonzero -> EOPNOTSUPP.',
        'Unknown low32 flags outside O_DIRECTORY|O_CLOEXEC -> EOPNOTSUPP.',
        'O_DIRECTORY -> ENOTDIR, before allocation/image; this export is explicitly regular-only.',
        'Unchanged op_allocate: lowest free FD/OFD; EMFILE and selected generation EOVERFLOW in original order.',
        'Unchanged full super_validate then inode_get; propagate their original errors.',
        'Admitted directory inode -> EISDIR; inode_get already rejects unsupported types and symlinks.',
        'Read admitted regular logical size, including zero/high word; no directory geometry conditions.',
        'After all admission, unchanged op_publish read-only carrier 1; publish kind3/inode/size, refresh mirror.',
    ]
    abi['order']['regular_stat']=[
        'Unchanged shape and descriptor ordering, with explicitly extended typed-row admission.',
        'Kind1 returns EOPNOTSUPP without image reads; kind2 keeps its original complete path.',
        'Kind3: unchanged super_validate then inode_get; propagate original errors.',
        'Non-regular bound inode -> EIO. Decode logical size using original file_size.',
        'Logical size must equal row+32; mismatch EIO.',
        'Read all metadata before publishing output[0:144]; no context/image change.',
    ]

    abi['order']['stat_v1'][3]=('Kind1 memory -> -EOPNOTSUPP without reading image; '
        'remaining items describe the unchanged kind2 directory path. Kind3 uses order.regular_stat.')
    abi['stat_v1']['metadata_source']=('Bound external ext2 inode for kind2 directory or explicit '
        'kind3 regular; the canonical carrier is never a source of inode metadata.')

    abi['dispatch']['5']=('Kind1 memory -> EOPNOTSUPP. Kind2 directory -> unchanged metadata. '
        'Kind3 explicit ext2 regular -> inode metadata. No carrier-derived metadata.')
    abi['dispatch']['8']=('Kind1 -> original dense seek. Kind2 -> unchanged SET0/CUR0. '
        'Kind3 -> EOPNOTSUPP for every offset/whence, preserving full context/output.')
    abi['dispatch']['217']='Kind2 -> unchanged provider/cursor transaction. Kinds1/3 -> ENOTDIR.'
    abi['dispatch']['0,17,19']='Kind2 -> EISDIR; kinds1/3 -> EOPNOTSUPP.'
    abi['dispatch']['1,18,20']='Kind2 -> EBADF; kinds1/3 -> EOPNOTSUPP.'
    abi['dispatch']['77']='Kind2 -> EINVAL; kinds1/3 -> EOPNOTSUPP.'
    abi['mutation']['regular_open']=('All refusals preserve the whole context/image/output. '
        'Success changes only canonical FD/flag/OFD rows, selected typed binding and complete mirror. '
        'All canonical inode payloads, request, header, output and coordinator scratch remain unchanged.')
    abi['mutation']['regular_stat']=abi['mutation']['fstat']
    abi['preconditions']=[text.replace('directory-binding lifetimes','ext2 kind2/kind3 binding lifetimes')
        for text in abi['preconditions']]
    abi['cursor']['ext2_regular']='Initial zero cursor; seek/data IO refused. Alias/lifecycle semantics unchanged.'
    abi['regular_v1']=dict(kind=3,explicit_regular_open=REGULAR_OPEN,parameters=[6,7,7],
        register_words=6,result=1,effects=14,contract=1,
        logical_size_inclusive=[0,MAX_SIZE],nonzero_required=False,block_alignment_required=False,
        logical_size_limited_by_volume=False,canonical_payload_size_used=False,
        sparse_metadata_allowed=True,data_blocks_read_or_mapped=False,
        parser_size_admission='Complete existing inode_get; high=0 and low<2^31, or revision1/LARGE_FILE/high<2^31.',
        flags=dict(accepted=[0,524288],access_nonzero_errno=95,unknown_errno=95,directory_errno=20),
        inode_type_mismatch_stat_errno=5,inode_directory_open_errno=21,
        image_identity_proved=False,same_immutable_image_lifetime_is_precondition=True,
        fd_reuse_requires_last_close=True,original_close_dup_errno_precedence_preserved=True,
        full_source_inverse=report['inverse'],metadata_inverse=report['regular_metadata_inverse'],
        new_compiler_processes=0,new_native_calls=0,new_guests=0)
    abi['composition_delta']=dict(owner_exports=4,owner_imports=2,owner_metadata_records=6,
        owner_relocation_count=2,replace_owner_only=True,
        proposed_five_object=dict(objects=5,records=13,relocations=5,exports=8),
        proposed_six_object=dict(objects=6,records=16,relocations=6,exports=10),
        compiled_or_linked=False,old_stack_credit_inherited=False)
    abi['excluded']=[x for x in abi['excluded'] if x!='Regular-file fstat metadata in this router']+[
        'Inferring ext2 metadata for unbound kind1 memory descriptors',
        'Kind3 seek/data IO and file block mapping','Default runtime adoption']
    return abi

def abi_bytes(root=ROOT):
    return (json.dumps(abi_document(root),indent=2,sort_keys=True)+'\n').encode()

def source_paths(root=ROOT):
    import author_ext2_dir_fd_owner as owner_author
    names=set(PINS)|set(prior.PINS)|set(owner_author.PINS)
    names|={SOURCE_REL,ABI_REL,'tools/author_ext2_regular_fd_stat_owner_v1.py'}
    return sorted(Path(root)/name for name in names)

def check(root=ROOT):
    raw,report=author(root)
    require((Path(root)/SOURCE_REL).read_bytes()==raw,'Regular owner source differs')
    expected=abi_bytes(root)
    require((Path(root)/ABI_REL).read_bytes()==expected,'Regular owner ABI differs')
    report.update(source_exact=True,abi_exact=True,abi_bytes=len(expected),abi_sha256=sha(expected))
    require(json.loads(json.dumps(report))==report,'Report is not JSON stable')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--manifest',type=Path)
    args=parser.parse_args()
    if args.write:
        raw,_=author();SOURCE.write_bytes(raw);ABI.write_bytes(abi_bytes())
    report=check()
    if args.manifest:
        args.manifest.parent.mkdir(parents=True,exist_ok=True)
        args.manifest.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
