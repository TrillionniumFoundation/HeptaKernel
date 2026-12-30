#!/usr/bin/env python3
"""Reassemble the single retained hweight archive from verified ordered parts."""
import argparse,hashlib,json,stat,sys
from pathlib import Path
denied=[]
def no_execution(event,args):
    if event in ('subprocess.Popen','os.system','os.posix_spawn','os.exec','ctypes.dlopen','ctypes.dlsym','ctypes.call_function','mmap.__new__'):
        denied.append(event);raise AssertionError('Archive restoration cannot execute '+event)
sys.addaudithook(no_execution)

def strict_json(data):
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise ValueError('Duplicate JSON member')
            result[key]=value
        return result
    return json.loads(data,object_pairs_hook=pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError(value)))

def restore(directory,output):
    directory=Path(directory).resolve(strict=True);output=Path(output).resolve()
    manifest_path=directory/'parts.json';manifest=strict_json(manifest_path.read_bytes())
    assert manifest['schema']=='heptakernel.hweight-v2.archive-parts.v1' and manifest['chunk_size']==8388480
    assert manifest['archive_name']=='raw-evidence.tar.xz' and type(manifest['parts']) is list and manifest['parts']
    assert type(manifest['archive']['bytes']) is int and manifest['archive']['bytes']>0
    assert manifest['archive']['mode']==0o644 and len(manifest['archive']['sha256'])==64
    own=Path(__file__).resolve();own_bytes=own.read_bytes()
    assert dict(bytes=len(own_bytes),sha256=hashlib.sha256(own_bytes).hexdigest(),mode=stat.S_IMODE(own.stat().st_mode))==manifest['restorer']
    source_manifest=directory/'manifest.json';source_bytes=source_manifest.read_bytes();source_stat=source_manifest.lstat()
    assert stat.S_ISREG(source_stat.st_mode) and not source_manifest.is_symlink()
    assert dict(bytes=len(source_bytes),sha256=hashlib.sha256(source_bytes).hexdigest(),mode=stat.S_IMODE(source_stat.st_mode))==manifest['source_manifest']
    assert strict_json(source_bytes)['archive']==manifest['archive']
    assert not output.exists() and output.parent.is_dir()
    assert output not in [manifest_path,*[directory/row['name'] for row in manifest['parts']]]
    full_hash=hashlib.sha256();total=0;observed=[]
    with output.open('xb') as target:
        for index,row in enumerate(manifest['parts']):
            assert row['name']=='raw-evidence.tar.xz.part-'+str(index).zfill(3)
            assert type(row['bytes']) is int and 0<row['bytes']<=manifest['chunk_size']
            assert type(row['offset']) is int and row['offset']==total and row['mode']==0o644
            path=directory/row['name'];st=path.lstat()
            assert stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_size==row['bytes'] and stat.S_IMODE(st.st_mode)==row['mode']
            local_hash=hashlib.sha256();count=0
            with path.open('rb') as source:
                while True:
                    raw=source.read(1<<20)
                    if not raw:break
                    local_hash.update(raw);full_hash.update(raw);target.write(raw);count+=len(raw)
            assert count==row['bytes'] and local_hash.hexdigest()==row['sha256']
            if index+1<len(manifest['parts']):assert count==manifest['chunk_size']
            observed.append(dict(name=row['name'],bytes=count,sha256=local_hash.hexdigest(),offset=total,mode=row['mode']));total+=count
    output.chmod(manifest['archive']['mode'])
    assert total==manifest['archive']['bytes'] and full_hash.hexdigest()==manifest['archive']['sha256']
    reread_hash=hashlib.sha256();reread_bytes=0
    with output.open('rb') as stream:
        for raw in iter(lambda:stream.read(1<<20),b''):reread_hash.update(raw);reread_bytes+=len(raw)
    assert reread_bytes==total and reread_hash.hexdigest()==full_hash.hexdigest() and not denied
    return dict(status='PASS_REASSEMBLED_ARCHIVE',archive=dict(path=str(output),bytes=total,sha256=full_hash.hexdigest(),mode=stat.S_IMODE(output.stat().st_mode)),
                ordered_parts=observed,parts_manifest=dict(path=str(manifest_path),bytes=manifest_path.stat().st_size,sha256=hashlib.sha256(manifest_path.read_bytes()).hexdigest()),
                reassembled_file_reread=True,new_compilers=0,new_decoders=0,new_targets=0,new_library_loads=0,execution_rejections=denied)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--parts-dir',default=str(Path(__file__).resolve().parent))
    parser.add_argument('--output',required=True);parser.add_argument('--receipt',required=True);args=parser.parse_args()
    receipt=Path(args.receipt);assert not receipt.exists();result=restore(args.parts_dir,args.output)
    receipt.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
