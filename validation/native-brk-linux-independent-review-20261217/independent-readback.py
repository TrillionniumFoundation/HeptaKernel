#!/usr/bin/env python3
"""Read existing Linux02 and HIA guest03 bytes; execute no ELF.

The sole extracted repository function executed here is collection_marker, a
pure bytes predicate. Binary decoding, cpio inspection, HIA physical-page
selection and record comparison use independent standard-library code.
"""
import ast,gzip,hashlib,json,stat,struct,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
BASE=Path('/data/heptakernel-284970-build')
L=BASE/'brk-coordinator-linux-02/output'
OLD=BASE/'brk-coordinator-linux-01'
G=BASE/'brk-coordinator-guest-03/output'
PAGE=4096;HEAP=0x40008000;HEAP_END=0x40048000;ANON=0x40200000;DONE=0x7fff0001
POOL=0xc01000;OWNER=65600;PAGING=24576;RECORD=128+OWNER+PAGING+32*PAGE+65536+4096
MARKER=b'HEPTAKERNEL_BRK_PINNED_HISTORY COLLECTION_COMPLETE'
SEEN={}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def ident(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def read(path):
    path=Path(path).resolve();raw=path.read_bytes()
    row=dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    if str(path) in SEEN:assert SEEN[str(path)]==row
    SEEN[str(path)]=row
    return raw
def bound(row):
    assert set(row)=={'path','bytes','sha256'},row
    raw=read(row['path']);assert SEEN[str(Path(row['path']).resolve())]==row,row
    return raw
def fixed(path,digest,size=None):
    raw=read(path);assert sha(raw)==digest,(str(path),sha(raw),digest)
    if size is not None:assert len(raw)==size
    return raw
def u64(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def save(path,obj):Path(path).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
def summarize(rows):
    return [{k:dict(bytes=len(v),sha256=sha(v)) if isinstance(v,bytes) else v
             for k,v in row.items()} for row in rows]
def compare(a,b):
    assert len(a)==len(b)
    for ordinal,(left,right) in enumerate(zip(a,b,strict=True)):
        assert set(left)==set(right),(ordinal,'keys')
        for key in left:assert left[key]==right[key],(ordinal,key)
    return dict(status='MATCH',records=summarize(a),all_return_values_and_memory_bytes_equal=True,
                only_address_bases_normalized=True,expected_results_supplied_to_linux=False)

def elf(raw):
    assert raw[:4]==b'\x7fELF' and raw[5:7]==b'\x01\x01'
    width=raw[4];assert width in (1,2)
    if width==2:
        off=struct.unpack_from('<Q',raw,40)[0];stride,num,names=struct.unpack_from('<HHH',raw,58)
        assert stride==64;fmt='<IIQQQQIIQQ';entry=struct.unpack_from('<Q',raw,24)[0]
    else:
        off=struct.unpack_from('<I',raw,32)[0];stride,num,names=struct.unpack_from('<HHH',raw,46)
        assert stride==40;fmt='<IIIIIIIIII';entry=struct.unpack_from('<I',raw,24)[0]
    assert 0<num<4096 and names<num and off+num*stride<=len(raw)
    rows=[struct.unpack_from(fmt,raw,off+i*stride) for i in range(num)]
    table=rows[names];strings=raw[table[4]:table[4]+table[5]]
    sections={};ordered=[]
    for i,row in enumerate(rows):
        end=strings.index(0,row[0]);name=strings[row[0]:end].decode()
        assert name not in sections
        if row[1]!=8:assert row[4]+row[5]<=len(raw)
        data=b'' if row[1]==8 else raw[row[4]:row[4]+row[5]]
        item=dict(index=i,name=name,type=row[1],flags=row[2],address=row[3],offset=row[4],size=row[5],link=row[6],info=row[7],align=row[8],entry_size=row[9],data=data)
        sections[name]=item;ordered.append(item)
    symbols={};records=[]
    if width==2 and '.symtab' in sections:
        symtab=sections['.symtab'];strings=ordered[symtab['link']]['data'];assert symtab['entry_size']==24
        for at in range(0,symtab['size'],24):
            name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symtab['data'],at)
            text=strings[name:strings.index(0,name)].decode()
            row=dict(name=text,info=info,other=other,section=section,value=value,size=size)
            records.append(row)
            if text:symbols[text]=row
    return dict(width=width,type=struct.unpack_from('<H',raw,16)[0],machine=struct.unpack_from('<H',raw,18)[0],entry=entry,sections=sections,ordered=ordered,symbols=symbols,records=records)


def plan_rows(plan):
    assert plan[:8]==b'BRKPLN01' and plan[16:64]==bytes(48)
    count=u64(plan,8);assert 1<=count<=41 and len(plan)==64+count*32
    rows=[struct.unpack_from('<4Q',plan,at) for at in range(64,len(plan),32)]
    for kind,a,b,c in rows:
        assert kind in (0,1,2,3)
        if kind in (0,3):assert b==c==0
        if kind==1:assert b<=255 and 1<=c<=PAGE
        if kind==2:assert 1<=b<=PAGE and c==0
    return rows

def decode_linux(raw,plan,image,observer_raw):
    rows=plan_rows(plan);count=len(rows)
    assert len(raw)>=526 and raw[:8]==b'BRKLIN01'
    h=struct.unpack_from('<16Q',raw)
    assert h[1:7]==(1,count,len(plan),390,PAGE,64) and h[15]==1
    has_anon=any(kind and ANON<=address<ANON+64*PAGE for kind,address,b,c in rows)
    assert h[7]==int(has_anon)
    base,anon,data_bytes,limit,effective,old_soft,old_hard=h[8:15]
    assert 0<base<(1<<63) and base%PAGE==0
    assert (0<anon<(1<<63) and anon%PAGE==0) if has_anon else anon==0
    assert data_bytes>0 and data_bytes%PAGE==0 and limit==effective==data_bytes+32*PAGE
    assert old_hard>=limit
    symbols=image['symbols']
    assert image['width']==2 and image['type']==2 and image['machine']==62
    assert symbols['__data_end']['value']-symbols['__data_start']['value']==data_bytes
    phoff=u64(observer_raw,32);stride,num=struct.unpack_from('<HH',observer_raw,54)
    assert stride==56 and phoff+stride*num<=len(observer_raw)
    ph=[struct.unpack_from('<II6Q',observer_raw,phoff+i*stride) for i in range(num)]
    assert all(item[0]!=3 for item in ph)
    loads=[item for item in ph if item[0]==1]
    assert len(loads)==2 and [item[1] for item in loads]==[5,6]
    assert loads[1][3]==symbols['__data_start']['value'] and loads[1][5]==loads[1][6]==data_bytes
    fields=('sysname','nodename','release','version','machine','domainname')
    uname={key:raw[128+i*65:128+(i+1)*65].split(b'\0',1)[0].decode() for i,key in enumerate(fields)}
    assert uname['sysname']=='Linux' and uname['machine']=='x86_64'
    assert raw[518:518+len(plan)]==plan
    def normalize(address):
        if address==0:return 0
        if base-1<=address<=base+64*PAGE+1:return HEAP+address-base
        if has_anon and anon<=address<anon+64*PAGE:return ANON+address-anon
        raise AssertionError(('unrecognized address',address,base,anon))
    expected=[(2 if row[0]==0 else 3,i,12 if row[0]==0 else 14)
              for i,row in enumerate(rows) if row[0] in (0,3)]+[(4,count,DONE)]
    at=518+len(plan);semantic=[];headers=[];faults=[]
    for ordinal,(kind,step,nr) in enumerate(expected):
        assert at+128<=len(raw)
        header_at=at;v=struct.unpack_from('<16Q',raw,at);at+=128
        assert raw[header_at:header_at+8]==b'BRKREC01' and v[1:5]==(ordinal,kind,step,nr)
        ret,current,rip,pages=v[5:9];signal,code,address,error=v[10:14]
        assert pages<=64 and v[9]==anon and v[14:]==(pages*PAGE,int(has_anon)*2*PAGE)
        current=normalize(current)
        assert HEAP<=current<=HEAP_END and pages==(current-HEAP+PAGE-1)//PAGE
        size=PAGE+v[14]+v[15];assert at+size<=len(raw)
        buffer=raw[at:at+PAGE];heap=raw[at+PAGE:at+PAGE+v[14]]
        anonymous=raw[at+PAGE+v[14]:at+size];at+=size
        if kind==2:ret=normalize(ret)
        elif kind==3:
            assert signal==11 and code==1 and ret==error==4
            assert rip==symbols['linux_probe_fault']['value']
            assert normalize(address)==rows[step][1]
            faults.append(dict(step=step,signal=signal,si_code=code,rip=rip,
                               actual_fault_address=address,normalized_fault_address=normalize(address),error=error))
        else:assert ret==0
        semantic.append(dict(kind=kind,step=step,number=nr,result=ret,current=current,heap_pages=pages,
            buffer=buffer,heap=heap,anonymous=anonymous,
            fault_address=normalize(address) if kind==3 else None,error_code=error if kind==3 else None))
        headers.append(dict(offset=header_at,words=list(v),payload_bytes=size))
    assert raw[at:]==b'BRKEND01' and len(faults)==2
    meta=dict(kernel=uname,actual_heap_base=base,actual_anonymous_base=anon,original_plan_bytes=len(plan),
        original_plan_sha256=sha(plan),data_segment_bytes=data_bytes,rlimit_data_requested=limit,
        rlimit_data_effective=effective,rlimit_data_old_soft=old_soft,rlimit_data_old_hard=old_hard,
        setup_brk_queries=h[15],target_brk_calls=sum(row[0]==0 for row in rows),
        real_SIGSEGV_observations=len(faults),records=headers,raw_bytes=len(raw),raw_sha256=sha(raw),
        elf_data_file_bytes_equal_memory_bytes=True)
    return meta,semantic,faults

def envelope(raw):
    assert len(raw)>=80
    magic,version,pid,waited,status,count,a,b,c=struct.unpack_from('<8s8Q',raw)
    assert magic==b'BKPIN001' and version==1 and 1<pid<(1<<31) and pid==waited
    assert status==0 and (a,b,c)==(0,0,0) and count<=4194304
    assert len(raw)==80+count and raw[72+count:]==b'BKPEND01'
    return dict(child_pid=pid,waited_pid=waited,actual_wait_status=status,actual_exit_status=0,
                observation_offset=72,observation_bytes=count,raw_bytes=len(raw),raw_sha256=sha(raw)),raw[72:72+count]

def parse_cpio(compressed,observer,supervisor,plan):
    assert compressed[:4]==b'\x1f\x8b\x08\x00' and compressed[4:8]==bytes(4)
    raw=gzip.decompress(compressed);at=0;entries={};order=[]
    while True:
        assert raw[at:at+6]==b'070701'
        values=[int(raw[at+6+i*8:at+14+i*8],16) for i in range(13)]
        ino,mode,uid,gid,nlink,mtime,size,devmaj,devmin,rdevmaj,rdevmin,namesize,check=values
        assert ino==len(order)+1 and (uid,gid,mtime,devmaj,devmin,check)==(0,0,0,0,0,0)
        assert namesize>0;at+=110
        name_raw=raw[at:at+namesize];assert len(name_raw)==namesize and name_raw[-1:]==b'\0' and b'\0' not in name_raw[:-1]
        name=name_raw[:-1].decode();at+=namesize
        padding=(-at)%4;assert raw[at:at+padding]==bytes(padding);at+=padding
        payload=raw[at:at+size];assert len(payload)==size;at+=size
        padding=(-at)%4;assert raw[at:at+padding]==bytes(padding);at+=padding
        assert name not in entries;order.append(name)
        entries[name]=(mode,nlink,rdevmaj,rdevmin,payload)
        if name=='TRAILER!!!':break
    assert len(raw)%512==0 and raw[at:]==bytes(len(raw)-at)
    assert order==['dev','work','dev/console','init','observer','inputs.bin','TRAILER!!!']
    expected={name:(stat.S_IFDIR|0o755,2,0,0,b'') for name in ('dev','work')}
    expected.update({'dev/console':(stat.S_IFCHR|0o600,1,5,1,b''),
        'init':(stat.S_IFREG|0o755,1,0,0,supervisor),'observer':(stat.S_IFREG|0o755,1,0,0,observer),
        'inputs.bin':(stat.S_IFREG|0o400,1,0,0,plan),'TRAILER!!!':(0,1,0,0,b'')})
    assert entries==expected
    return dict(entries=order[:-1],observer_exact=True,supervisor_exact=True,original_HIA_plan_exact=True,
                expected_results_in_inputs=False,uncompressed_bytes=len(raw),uncompressed_sha256=sha(raw))

def hia_rows(raw,variant):
    assert raw and len(raw)%RECORD==0
    semantic=[]
    for ordinal,at in enumerate(range(0,len(raw),RECORD)):
        h=struct.unpack_from('<16Q',raw,at)
        assert raw[at:at+8]==b'HKBKQ001' and h[1]==ordinal and h[11]==RECORD-128 and h[14:]==(0,0)
        if ordinal==0:assert h[2]==1;continue
        assert h[2] in (2,3,4)
        owner=raw[at+128:at+128+OWNER]
        paging=raw[at+128+OWNER:at+128+OWNER+PAGING]
        pool=raw[at+128+OWNER+PAGING:at+128+OWNER+PAGING+32*PAGE]
        def page(entry):
            assert entry&1
            frame=entry&0x000ffffffffff000
            assert frame%PAGE==0 and POOL<=frame<POOL+32*PAGE
            return pool[frame-POOL:frame-POOL+PAGE]
        pages=u64(owner,368);assert pages<=64
        buffer=page(u64(paging,20480+5*8))
        heap=b''.join(page(u64(paging,20480+(8+i)*8)) for i in range(pages))
        anonymous=b''
        if variant=='retained-anon':
            active=u64(owner,280);assert active in (0,1)
            table=32768+active*PAGE
            anonymous=b''.join(page(u64(owner,table+i*8)) for i in (0,2))
        semantic.append(dict(kind=h[2],step=h[3],number=h[4],result=h[5],current=u64(owner,784),
            heap_pages=pages,buffer=buffer,heap=heap,anonymous=anonymous,
            fault_address=h[7] if h[2]==3 else None,error_code=h[8] if h[2]==3 else None))
    return semantic

def marker_fix(helper,old_helper):
    assert git(helper)=='c20ca339604730ca977a54a0afd8dad0dfb5d51a'
    assert git(old_helper)=='5cad35e41efe400765f9c8e412fe7a13d065f672'
    block='def collection_marker(raw):\n    lines=raw.splitlines();marker=b"HEPTAKERNEL_BRK_PINNED_HISTORY COLLECTION_COMPLETE"\n    assert lines and lines[-1]==marker and lines.count(marker)==1\n\n'
    before=old_helper.decode();after=helper.decode()
    pairs=[('def decode_pinned(raw):',block+'def decode_pinned(raw):'),
       ('assert b"HEPTAKERNEL_BRK_PINNED_HISTORY COLLECTION_COMPLETE\\n" in Path(row["stdout"]["path"]).read_bytes()',
        'collection_marker(Path(row["stdout"]["path"]).read_bytes())'),
       ('if label.startswith("linux-"):assert b"HEPTAKERNEL_BRK_PINNED_HISTORY COLLECTION_COMPLETE\\n" in stdout',
        'if label.startswith("linux-"):collection_marker(stdout)')]
    for old,new in pairs:
        assert before.count(old)==1;before=before.replace(old,new,1)
    assert before==after and len(helper)-len(old_helper)==89
    tree=ast.parse(helper);nodes=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='collection_marker']
    assert len(nodes)==1
    ns={};exec(compile(ast.Module(body=nodes,type_ignores=[]),'<exact collection_marker only>','exec'),ns)
    predicate=ns['collection_marker']
    original=fixed(OLD/'output/commands/linux-cold-pc.stdout',
        '9224f46ae69f891134775a8b4b1148ed5e9f4a250d3fd86839e897f0a6b4ed40',9516)
    assert git(original)=='b63d9674d326f5ad559dacfd8a6a2bb6a1485bd2'
    assert MARKER+b'\n' not in original
    assert original.endswith(MARKER+b'\r\n') and original.splitlines().count(MARKER)==1
    predicate(original)
    variants={'missing':original.replace(MARKER,b'COLLECTION_MARKER_REMOVED'),
              'duplicate':original+MARKER+b'\r\n','trailing':original+b'UNEXPECTED_TRAILING_LINE\r\n'}
    controls=[];directory=TASK/'controls';directory.mkdir()
    for name,raw in variants.items():
        target=directory/('marker-'+name+'.bin');target.write_bytes(raw)
        try:predicate(raw)
        except AssertionError:controls.append(dict(name=name,status='REJECTED',input=ident(target)))
        else:raise AssertionError(('marker mutation accepted',name))
    return predicate,dict(original_log=ident(OLD/'output/commands/linux-cold-pc.stdout'),
        original_LF_predicate_failed=True,original_CRLF_log_accepted=True,
        unique_last_line_required=True,three_exact_hunks_only=True,byte_delta=89,
        C_observer_changed=False,supervisor_changed=False,linker_changed=False,controls=controls)

def expected_commands(r,source,linker,supervisor_source):
    tools=r['tools'];observer=str(L/'observer');supervisor=str(L/'supervisor')
    common=[tools['gcc']['path'],'-std=c11','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie','-nostdlib','-static','-Wl,--build-id=none']
    result=[('selected-reference',[tools['python']['path'],'-I','-S','-B',str(L/'verify-selected.py'),r['selected_reference']['path']],0,None,L),
        ('compile-observer',common+['-O2','-Wl,-T,'+str(linker),str(source),'-o',observer],0,None,L),
        ('observer-undefined',[tools['nm']['path'],'-u',observer],0,None,L),
        ('observer-headers',[tools['readelf']['path'],'-l',observer],0,None,L),
        ('compile-supervisor',common+['-Os','-Wl,-e,_start','-Wl,-z,noexecstack',str(supervisor_source),'-o',supervisor],0,None,L),
        ('supervisor-undefined',[tools['nm']['path'],'-u',supervisor],0,None,L),
        ('supervisor-headers',[tools['readelf']['path'],'-l',supervisor],0,None,L),
        ('qemu-version',[tools['qemu']['path'],'--version'],0,None,L)]
    for variant in ('cold','retained-anon'):
        directory=L/variant
        result.append(('host-'+variant,[observer],0,ident(directory/'plan.bin'),directory))
        for board in ('pc','q35'):
            argv=[tools['qemu']['path'],'-machine',board,'-cpu','qemu64,la57=off','-m','128M','-smp','1','-accel','tcg',
                '-nodefaults','-display','none','-serial','stdio','-monitor','none','-no-reboot',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x4','-chardev',
                'file,id=records,path='+str(directory/('records-'+board+'.bin')),
                '-device','isa-debugcon,iobase=0xe8,chardev=records','-kernel',r['reference_kernel']['path'],
                '-initrd',str(directory/'initramfs.cpio.gz'),'-append','console=ttyS0 panic=-1 rdinit=/init no5lvl']
            result.append(('linux-'+variant+'-'+board,argv,33,None,L))
    return result

def rejection(name,operation,controls):
    try:operation()
    except AssertionError:controls.append(dict(name=name,status='REJECTED'))
    else:raise AssertionError(('corrupted saved data accepted',name))

def main():
    started=time.monotonic();result={'schema':'heptakernel.brk-linux02-independent-saved-review.v1','status':'RUNNING'}
    try:
        raw=fixed(L/'report.json','ba4d5916cf1f8f471c53955302ee3c1e46cb31fe1625430315e9206d4c7b8375',691910)
        r=json.loads(raw)
        assert r['schema']=='heptakernel.linux-brk-coordinator-same-history.v1' and r['status']=='PASS' and r['output']==str(L)
        hia=json.loads(bound(r['hia_report']))
        assert r['hia_report']==ident(G/'report.json') and r['hia_report']['sha256']=='0dc7a00c947d3d6b436d8f556dd52c402503f9b34febfbed87a6deb6efc81d5d'
        physical_path=BASE/'brk-guest-independent-readback01/report.json'
        physical=json.loads(fixed(physical_path,'0e8f368e6ed01be478b54a6a73833dff8ad1aebaab80704e7619b53f41a37629',17625))
        assert physical['status']=='PASS' and physical['all_original_artifacts_unchanged'] is True
        assert physical['original_reports']['guest03']==r['hia_report']
        assert physical['totals']==dict(faults=8,pool_snapshot_bytes=14417920,released=16,syscalls=94,transactions=28,zeroed=20)
        selected=json.loads(bound(r['selected_reference']))
        assert selected['status']=='PASS' and selected['selected_pinned_reference_qualified'] is True
        assert selected['development_host_only'] is False and selected['host_effects_match_pinned'] is True
        for key in ('reference_kernel','reference_configuration','reference_build_report'):
            bound(r[key]);assert r[key]==selected[key]==r['selected_reference_reverification'][key]
        assert r['kernel_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
        assert r['reference_kernel']['sha256']=='52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88'
        assert r['reference_configuration']['sha256']=='b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8'
        source_root=L.parent/'source';helper_path=source_root/'tests/linux_brk_coordinator_history_reference.py'
        source=source_root/'tests/linux_reference/brk_coordinator_history.c'
        linker=source_root/'tests/linux_reference/brk_coordinator_history.ld'
        supervisor_source=source_root/'tests/linux_reference/brk_history_supervisor.c'
        expected_sources=set(hia['source_inputs'])|set(selected['source_inputs'])|set(map(str,(helper_path,source,linker,supervisor_source)))
        assert set(r['source_inputs'])==set(r['source_snapshots'])==expected_sources and len(expected_sources)==287
        for i,(name,row) in enumerate(sorted(r['source_inputs'].items())):
            assert row['path']==name
            snap=r['source_snapshots'][name]
            assert snap['path']==str(L/'source-inputs'/(str(i).zfill(4)+'-'+Path(name).name))
            assert bound(row)==bound(snap)
        helper=read(helper_path);old_helper=read(OLD/'source/tests/linux_brk_coordinator_history_reference.py')
        predicate,fix=marker_fix(helper,old_helper)
        immutable={source:'51649e05bbb49f9b67053351ca0c13223b63200f',linker:'1dbe134164200047523611a25a38eb8570dd6e1b',
                   supervisor_source:'cc0530497c010eee4397e717cfe7a0e51d36bb98'}
        source_bound={}
        for path,blob in immutable.items():
            data=read(path);old=OLD/'source'/path.relative_to(source_root)
            assert git(data)==blob and data==read(old)
            source_bound[str(path)]=dict(git_blob_sha1=blob,identity=ident(path),unchanged_old_source=ident(old))
        assert set(r['tools'])=={'gcc','nm','readelf','python','qemu','qemu_binary'}
        for row in r['tools'].values():bound(row)
        assert r['tools']['qemu']['sha256']=='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
        assert r['tools']['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        actual_files={str(p.relative_to(L)):ident(p) for p in sorted(L.rglob('*')) if p.is_file() and p!=L/'report.json'}
        assert actual_files==r['artifacts'] and len(actual_files)==344
        for row in actual_files.values():bound(row)
        tree=ast.parse(helper)
        verify_selected=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and
            any(isinstance(t,ast.Name) and t.id=='VERIFY_SELECTED' for t in n.targets))
        assert read(L/'verify-selected.py').decode()==verify_selected
        checked=json.loads(read(L/'commands/selected-reference.stdout'))
        assert checked==r['selected_reference_reverification'] and checked['status']=='PASS'
        assert checked['source_repository']==selected['source_repository']
        assert checked['selected_sha256']==r['selected_reference']['sha256']
        expected=expected_commands(r,source,linker,supervisor_source)
        assert len(expected)==len(r['commands'])==14
        previous=r['started_ns']
        for row,(label,argv,rc,stdin,cwd) in zip(r['commands'],expected,strict=True):
            assert row==json.loads(read(L/'commands'/(label+'.json')))
            assert (row['label'],row['argv'],row['returncode'],row['stdin'],row['cwd'])==(label,argv,rc,stdin,str(cwd))
            assert previous<=row['started_ns']<=row['ended_ns']<=r['ended_ns'];previous=row['ended_ns']
            stdout=bound(row['stdout']);stderr=bound(row['stderr']);assert stderr==b''
            assert row['stdout']['path']==str(L/'commands'/(label+'.stdout'))
            assert row['stderr']['path']==str(L/'commands'/(label+'.stderr'))
            if label.endswith('-undefined'):assert stdout==b''
            if label.endswith('-headers'):assert b'INTERP' not in stdout
            if label=='qemu-version':assert b'QEMU emulator version 10.0.13' in stdout
            if label.startswith('linux-'):predicate(stdout)
        observer=bound(r['observer']);supervisor=bound(r['supervisor'])
        assert observer==read(OLD/'output/observer') and supervisor==read(OLD/'output/supervisor')
        image=elf(observer)
        result['same_actual_ELF_bytes_before_and_after_CRLF_fix']=dict(observer=r['observer'],supervisor=r['supervisor'])
        counts=dict(host_processes=0,host_target_brk_calls=0,host_setup_brk_queries=0,pinned_linux_boots=0,
            pinned_target_brk_calls=0,pinned_setup_brk_queries=0,pinned_real_SIGSEGV_observations=0,
            original_HIA_guest_boots_reverified=len(hia['guests']),new_HIA_guest_boots=0)
        histories={};controls=[];byte_totals={key:0 for key in ('buffer','heap','anonymous')}
        assert set(r['histories'])==set(hia['programs'])=={'cold','retained-anon'}
        for variant in ('cold','retained-anon'):
            item=r['histories'][variant];program=json.loads(bound(hia['programs'][variant]))
            original=program['inputs']['plan.bin'];plan=bound(item['plan'])
            assert item['original_HIA_plan']==original and plan==bound(original)
            rows=plan_rows(plan);assert program['plan']==[list(row) for row in rows]
            owner=bound(program['inputs']['owner.bin'])
            assert len(owner)==OWNER
            claims=struct.unpack_from('<6Q',owner,53312+128)
            anonymous=struct.unpack_from('<64Q',owner,8224)
            assert len(set(claims))==6 and not set(claims)&set(anonymous)
            frames=set(range(POOL,POOL+32*PAGE,PAGE));assert set(claims)<=frames and set(anonymous)-{0}<=frames
            free=frames-set(claims)-set(anonymous)
            assert len(free)==(26 if variant=='cold' else 24)
            assert sum(bool(v) for v in anonymous)==(0 if variant=='cold' else 2)
            cpio=parse_cpio(bound(item['initramfs']),observer,supervisor,plan)
            host=item['host'];host_raw=bound(host['observation'])
            meta,semantic,faults=decode_linux(host_raw,plan,image,observer)
            assert meta==host['decoded'] and host['actual_process_returncode']==0
            assert host['observation']==r['commands'][8 if variant=='cold' else 11]['stdout']
            counts['host_processes']+=1;counts['host_setup_brk_queries']+=meta['setup_brk_queries']
            counts['host_target_brk_calls']+=meta['target_brk_calls']
            for key in byte_totals:byte_totals[key]+=sum(len(row[key]) for row in semantic)
            histories[variant]=dict(plan=original,input_rows=len(rows),target_brk_calls=meta['target_brk_calls'],
                HIA_initial_free_pages=len(free),HIA_initial_claim_pages=len(claims),
                Linux_RLIMIT_DATA_additional_pages=(meta['rlimit_data_effective']-meta['data_segment_bytes'])//PAGE,
                initramfs=cpio,host=dict(observation=host['observation'],kernel=meta['kernel'],
                    actual_heap_base=meta['actual_heap_base'],actual_anonymous_base=meta['actual_anonymous_base'],
                    semantic_records=len(semantic),faults=faults),pinned={})
            assert set(host['HIA'])==set(item['pinned'])=={'pc','q35'}
            for board in ('pc','q35'):
                guest=next(g for g in hia['guests'] if (g['variant'],g['board'])==(variant,board))
                actual_hia=hia_rows(bound(guest['trace']),variant)
                assert host['HIA'][board]==dict(trace=guest['trace'],comparison=compare(semantic,actual_hia))
                pinned=item['pinned'][board];raw_envelope=bound(pinned['records'])
                env,raw_observation=envelope(raw_envelope)
                assert env==pinned['envelope'] and raw_observation==bound(pinned['observation'])
                pm,ps,pf=decode_linux(raw_observation,plan,image,observer)
                assert pm==pinned['decoded'] and pm['kernel']['release']=='7.3.4'
                assert pinned['comparison_host']==compare(ps,semantic)
                assert pinned['comparison_HIA']==compare(ps,actual_hia) and pinned['HIA_trace']==guest['trace']
                counts['pinned_linux_boots']+=1;counts['pinned_setup_brk_queries']+=pm['setup_brk_queries']
                counts['pinned_target_brk_calls']+=pm['target_brk_calls'];counts['pinned_real_SIGSEGV_observations']+=len(pf)
                for key in byte_totals:byte_totals[key]+=sum(len(row[key]) for row in ps)
                histories[variant]['pinned'][board]=dict(observation=pinned['observation'],envelope=env,kernel=pm['kernel'],
                    actual_heap_base=pm['actual_heap_base'],actual_anonymous_base=pm['actual_anonymous_base'],
                    semantic_records=len(ps),faults=pf,HIA_trace=guest['trace'],complete_memory_bytes_equal=True)
            large_steps=[i for i,(kind,a,b,c) in enumerate(rows) if kind==0 and a==HEAP_END]
            assert large_steps
            for step in large_steps:
                pos=next(i for i,row in enumerate(semantic) if row['step']==step and row['kind']==2)
                assert pos>0 and semantic[pos]['result']==semantic[pos]['current']==semantic[pos-1]['current']
            histories[variant]['authored_64_page_requests_refused']=large_steps
            if variant=='retained-anon':
                for field in ('buffer','heap','anonymous'):
                    target=next(i for i,row in enumerate(semantic) if len(row[field]))
                    changed=[dict(row) for row in semantic]
                    value=bytearray(changed[target][field]);value[-1]^=1;changed[target][field]=bytes(value)
                    rejection('changed_'+field,lambda changed=changed:compare(changed,semantic),controls)
                changed=bytearray(host_raw);changed[518+64+8]^=1
                rejection('embedded_plan_changed',lambda:decode_linux(bytes(changed),plan,image,observer),controls)
                changed=bytearray(host_raw);fault_row=next(row for row in meta['records'] if row['words'][2]==3)
                struct.pack_into('<Q',changed,fault_row['offset']+10*8,0)
                rejection('missing_actual_SIGSEGV',lambda:decode_linux(bytes(changed),plan,image,observer),controls)
        assert counts==r['counts']==dict(host_processes=2,host_target_brk_calls=47,host_setup_brk_queries=2,
            pinned_linux_boots=4,pinned_target_brk_calls=94,pinned_setup_brk_queries=4,pinned_real_SIGSEGV_observations=8,
            original_HIA_guest_boots_reverified=4,new_HIA_guest_boots=0)
        scope=dict(HIA_pool_pages=32,HIA_initial_claim_pages=6,HIA_anonymous_pages=[0,2],
            HIA_initial_free_pages=[26,24],Linux_RLIMIT_DATA_additional_pages=32,
            exact_resource_exhaustion_thresholds_claimed_equal=False,large_request_pages=64,
            both_profiles_refuse_authored_large_requests=True,expected_results_in_guest_inputs=False,
            new_HIA_guest_boots=0,default_runtime_qualified=False,full_linux_acceptance='HOLD')
        assert r['scope']==scope
        for path,row in SEEN.items():assert ident(path)==row,('input changed',path)
        assert actual_files=={str(p.relative_to(L)):ident(p) for p in sorted(L.rglob('*')) if p.is_file() and p!=L/'report.json'}
        result.update(status='PASS',original_linux02_report=ident(L/'report.json'),original_HIA_report=r['hia_report'],
            independent_prior_physical_review=ident(physical_path),prior_physical_review_reexecuted=False,
            marker_fix=fix,unchanged_C_sources=source_bound,source_input_files=len(expected_sources),
            original_artifact_files=len(actual_files),original_command_records=len(expected),counts=counts,
            complete_memory_bytes_compared=byte_totals,histories=histories,scope=scope,
            original_reports_and_artifacts_unchanged=True,all_input_files_rehashed_after_read=len(SEEN),
            saved_data_rejection_controls=controls,selected_baseline_verifier_reexecuted=False,
            only_repository_function_executed='collection_marker: pure bytes predicate extracted with AST',
            repository_module_imported=False,original_repository_verifier_reexecuted=False,
            actual_new_Linux_executions=0,actual_new_HIA_guest_executions=0,actual_new_native_executions=0,
            default_syscall_12_route='ENOSYS_unchanged',full_default_runtime_qualified=False,full_linux_acceptance='HOLD')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['duration_seconds']=time.monotonic()-started
        save(TASK/'report.json',result)
    print(json.dumps(dict(status=result['status'],counts=result['counts'],complete_memory_bytes_compared=result['complete_memory_bytes_compared'],
        original_artifact_files=result['original_artifact_files'],marker_controls=3,saved_data_controls=len(result['saved_data_rejection_controls']),
        new_Linux_executions=0,new_HIA_guest_executions=0,report=ident(TASK/'report.json')),sort_keys=True))
if __name__=='__main__':main()
