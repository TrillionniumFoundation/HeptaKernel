#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original complete transport protocol plus two immutable snapshot captures."""
from __future__ import annotations
import ast,hashlib,struct,types
from pathlib import Path
import directory_workspace327_fd_cpl3_guest_v1_transport as original

SNAPSHOT_ADDRESS,SNAPSHOT_CAPACITY=0x4000000,0x800000
SCHEMA='heptakernel.directory-workspace327-fd-cpl3-transport.v2'
sha=lambda data:hashlib.sha256(data).hexdigest()
Recorder,QMP,RSP=original.Recorder,original.QMP,original.RSP
stop_reply=original.stop_reply
json_value=original.json_value

def canonical_argv(launcher,image,machine,run):
    image=Path(image)
    assert image.name=='boot32.elf'
    snapshot=image.with_name('snapshot32.elf')
    assert ',' not in str(snapshot) and '\n' not in str(snapshot) and '\r' not in str(snapshot)
    args=original.canonical_argv(launcher,image,machine,run)
    return args+['-device','loader,file='+str(snapshot)]

def boot_metadata(memory,symbols,image):
    """Observe the actual unmodified QEMU Multiboot graph in both saved stops."""
    assert isinstance(memory,bytes) and len(memory)==0x768000
    image=Path(image);assert image.name=='boot32.elf'
    def word(at,size=4):
        assert type(at) is int and 0<=at<=len(memory)-size
        return int.from_bytes(memory[at:at+size],'little')
    assert word(symbols['multiboot_magic'],8)==0x2badb002
    info=word(symbols['multiboot_info'],8)
    assert info==0x9500 and word(info)==0x24f
    assert word(info+20)==0 and word(info+48)==0x9000
    low_end=symbols['resident_end']
    assert 0x100000<low_end<=0x5de000 and low_end%4096==0
    commandline=(str(image)+' ').encode()+b'\0'
    start=low_end
    loader=start+len(commandline)
    assert start+len(commandline)+5<=0x5df000
    assert word(info+16)==word(info+24)==start
    assert word(info+64)==loader
    assert memory[start:loader]==commandline
    assert memory[loader:loader+5]==b'qemu\0'
    return dict(info=info,commandline_address=start,commandline_bytes=len(commandline),
      loader_name_address=loader,loader_name='qemu',metadata_within_original_extra_view=True,
      actual_multiboot_metadata_unchanged=True)

def snapshot_mapping(memory,symbols,size):
    assert type(size) is int and 0<size<=SNAPSHOT_CAPACITY and size%512==0
    assert len(memory)==0x768000
    assert symbols['directory_image']==SNAPSHOT_ADDRESS
    assert symbols['directory_image_end']==SNAPSHOT_ADDRESS+size
    result=[]
    def word(at):
        assert 0<=at<=len(memory)-8
        return struct.unpack_from('<Q',memory,at)[0]
    for task in (0,1):
        root=symbols['images']+task*28672
        assert word(root)&~0x20==(root+4096)|7
        assert word(root+4096)&~0x20==(root+8192)|7
        entries=[]
        for index in range(32,(SNAPSHOT_ADDRESS+size+0x1fffff)//0x200000):
            actual=word(root+8192+index*8)
            assert actual&~0x60==(index*0x200000)|0x83
            assert actual&4==0 and actual&0x80
            entries.append(dict(index=index,entry=actual,physical=index*0x200000))
        result.append(dict(task=task,root=root,supervisor_identity_entries=entries))
    return result

def snapshot_bytes(actual,expected):
    assert isinstance(actual,bytes) and isinstance(expected,bytes)
    assert actual==expected,'complete immutable snapshot bytes'
    return dict(bytes=len(actual),sha256=sha(actual))

def derived_validate_source():
    path=Path(original.__file__);raw=path.read_bytes()
    assert sha(raw)=='94fdb2f3fe3f9b9f08770b3bbb8fc0e880880642dbf027aa806ce1586f0b05d4'
    source=raw.decode();tree=ast.parse(source)
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='validate')
    code=ast.get_source_segment(source,fn)
    edits=[
      ('text_bytes, launcher, image, output):','text_bytes, launcher, image, output, snapshot):'),
      ("    records = read_records(transcript)",
       "    assert isinstance(snapshot, bytes) and 0 < len(snapshot) <= SNAPSHOT_CAPACITY\n"
       "    assert symbols['directory_image'] == SNAPSHOT_ADDRESS\n"
       "    assert symbols['directory_image_end'] == SNAPSHOT_ADDRESS + len(snapshot)\n"
       "    records = read_records(transcript)"),
      ("            assert replay.qmp('human-monitor-command', {'command-line': line}) == ''\n\n    replay.mark('initial-snapshot')",
       "            assert replay.qmp('human-monitor-command', {'command-line': line}) == ''\n"
       "        saved = observed['snapshot']\n"
       "        target = run / (phase + '-snapshot.bin')\n"
       "        assert saved['path'] == str(target) and saved['bytes'] == len(snapshot)\n"
       "        snapshot_bytes(target.read_bytes(), snapshot)\n"
       "        assert saved['sha256'] == sha(snapshot)\n"
       "        memory = initial_memory if phase == 'initial' else final_memory\n"
       "        snapshot_mapping(memory, symbols, len(snapshot))\n"
       "        boot_metadata(memory, symbols, image)\n"
       "        line = f'pmemsave {SNAPSHOT_ADDRESS:#x} {len(snapshot):#x} \"{target}\"'\n"
       "        assert replay.qmp('human-monitor-command', {'command-line': line}) == ''\n"
       "\n    replay.mark('initial-snapshot')"),
      ('assert replay.identifier == 33','assert replay.identifier == 35'),
      ('        complete_raw_qmp=True, complete_raw_rsp=True, guest_memory_writes=0,',
       '        complete_snapshot_bytes=len(snapshot), snapshot_address=SNAPSHOT_ADDRESS,\n'
       '        complete_raw_qmp=True, complete_raw_rsp=True, guest_memory_writes=0,')]
    for old,new in edits:
        assert code.count(old)==1,old
        changed=code.replace(old,new,1)
        assert changed.replace(new,old,1)==code
        code=changed
    ast.parse(code)
    return code,dict(original_sha256=sha(raw),derived_validate_sha256=sha(code.encode()),
      exact_substitutions=len(edits),original_clients_unchanged=True,
      complete_qmp_commands=35,complete_gdb_commands=6,
      original_thirteen_transport_controls_preserved=True,
      snapshot_loader_cpu_num=None,snapshot_loader_sets_pc=False,
      actual_initial_final_multiboot_metadata_checked=True)

def validator():
    source,binding=derived_validate_source()
    namespace=dict(vars(original))
    namespace.update(SCHEMA=SCHEMA,SNAPSHOT_ADDRESS=SNAPSHOT_ADDRESS,
      SNAPSHOT_CAPACITY=SNAPSHOT_CAPACITY,sha=sha,
      snapshot_mapping=snapshot_mapping,snapshot_bytes=snapshot_bytes,
      canonical_argv=canonical_argv,boot_metadata=boot_metadata)
    exec(compile(source,str(Path(__file__))+'#derived-validate','exec'),namespace)
    return namespace['validate'],namespace,binding

def validate(row,transcript,**context):
    function,_,_=validator()
    return function(row,transcript,**context)

def mutation_controls(row,transcript,**context):
    import copy,json
    function,namespace,_=validator()
    old=original.mutation_controls
    retained=types.FunctionType(old.__code__,namespace,old.__name__,old.__defaults__,old.__closure__)
    retained.__kwdefaults__=old.__kwdefaults__
    assert retained.__code__ is old.__code__
    results=retained(row,transcript,**context)
    assert len(results)==13
    records=original.read_records(transcript)
    function(row,original.encoded(records),**context)
    def reject(name,change):
        altered=copy.deepcopy(records);changed=copy.deepcopy(row)
        change(changed,altered)
        try:function(changed,original.encoded(altered),**context)
        except (AssertionError,ValueError):
            results.append(dict(name=name,status='DETECTED',semantic_replay=True,
              outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(('snapshot transport corruption accepted',name))
    def request_record(values):
        found=[]
        for i,value in enumerate(values):
            if value['kind']=='qmp-tx':
                request=original.decode_json(bytes.fromhex(value['raw_hex']))
                line=request.get('arguments',{}).get('command-line','')
                if line.startswith('pmemsave 0x4000000 '):found.append((i,request))
        assert len(found)==2
        return found[0]
    def rewrite(values,index,value):
        values[index]['raw_hex']=(json.dumps(value,sort_keys=True)+'\n').encode().hex()
    def wrong_address(changed,values):
        index,request=request_record(values)
        request['arguments']['command-line']=request['arguments']['command-line'].replace('0x4000000','0x4001000',1)
        rewrite(values,index,request)
    reject('snapshot-physical-address',wrong_address)
    def wrong_extent(changed,values):
        index,request=request_record(values)
        old=hex(len(context['snapshot']))
        request['arguments']['command-line']=request['arguments']['command-line'].replace(old,hex(len(context['snapshot'])+1),1)
        rewrite(values,index,request)
    reject('snapshot-complete-extent',wrong_extent)
    def wrong_response(changed,values):
        index,request=request_record(values)
        matches=[i for i,value in enumerate(values) if value['kind']=='qmp-rx'
          and original.decode_json(bytes.fromhex(value['raw_hex'])).get('id')==request['id']]
        assert len(matches)==1
        answer=original.decode_json(bytes.fromhex(values[matches[0]]['raw_hex']))
        answer['return']='incomplete snapshot';rewrite(values,matches[0],answer)
    reject('snapshot-dump-response',wrong_response)
    expected=context['snapshot'];changed=bytearray(expected);changed[len(changed)//2]^=1
    for name,actual in (('snapshot-content-byte',bytes(changed)),('snapshot-truncated-byte',expected[:-1])):
        try:snapshot_bytes(actual,expected)
        except AssertionError:
            results.append(dict(name=name,status='DETECTED',semantic_replay=True,
              exact_shared_byte_validator=True,outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(name)
    memory=Path(row['initial']['memory']['path']).read_bytes()
    address=context['symbols']['images']+8192+32*8
    for name,mask in (('snapshot-user-mapping',4),('snapshot-nonidentity-mapping',0x200000)):
        changed=bytearray(memory);value=struct.unpack_from('<Q',changed,address)[0]
        struct.pack_into('<Q',changed,address,value^mask)
        try:snapshot_mapping(bytes(changed),context['symbols'],len(expected))
        except AssertionError:
            results.append(dict(name=name,status='DETECTED',semantic_replay=True,
              exact_shared_mapping_validator=True,outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(name)
    def loader_argv(name,alter):
        def change(changed,values):alter(changed['argv'])
        reject(name,change)
    loader_argv('loader-device-omitted',lambda args:args.__delitem__(slice(-2,None)))
    loader_argv('loader-device-duplicated',lambda args:args.extend(args[-2:]))
    loader_argv('loader-cpu-num-sets-pc',lambda args:args.__setitem__(-1,args[-1]+',cpu-num=0'))
    loader_argv('loader-force-raw',lambda args:args.__setitem__(-1,args[-1]+',force-raw=on'))
    loader_argv('loader-file-replaced',lambda args:args.__setitem__(-1,
      'loader,file='+str(Path(context['image']).with_name('guest32.elf'))))
    loader_argv('loader-address-override',lambda args:args.__setitem__(-1,args[-1]+',addr=0x4001000'))
    loader_argv('kernel-high-ELF-reintroduced',lambda args:args.__setitem__(args.index('-kernel')+1,
      str(Path(context['image']).with_name('guest32.elf'))))
    symbols=context['symbols'];image=Path(context['image'])
    metadata=boot_metadata(memory,symbols,image)
    modifications=(
      ('boot-info-relocated',symbols['multiboot_info'],'Q',0x9600),
      ('boot-commandline-flag-cleared',0x9500,'I',0x24b),
      ('boot-commandline-outside-view',0x9510,'I',0x4800000),
      ('boot-loader-outside-view',0x9540,'I',0x480005a),
      ('boot-commandline-byte',metadata['commandline_address'],'B',
        memory[metadata['commandline_address']]^1),
      ('boot-loader-name-byte',metadata['loader_name_address'],'B',
        memory[metadata['loader_name_address']]^1))
    for name,offset,kind,value in modifications:
        changed=bytearray(memory);struct.pack_into('<'+kind,changed,offset,value)
        try:boot_metadata(bytes(changed),symbols,image)
        except (AssertionError,ValueError,KeyError):
            results.append(dict(name=name,status='DETECTED',semantic_replay=True,
              exact_shared_metadata_validator=True,outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(name)
    assert len(results)==33
    return results
