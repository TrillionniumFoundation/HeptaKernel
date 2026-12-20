#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check ordinary metadata custody using actual linked ELF64 and ELF32 files."""
from __future__ import annotations
import argparse,copy,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Ordinary runtime binding checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_ordinary_runtime_binding as owner
from virtio_blk_legacy_support import elf as image_elf,identity


def check(objects,images,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    paths=[str(Path(path).resolve()) for path in objects]
    hashes=[owner.sha(Path(path).read_bytes()) for path in paths]
    image_paths=[Path(path).resolve() for path in images]
    before=[identity(path) for path in image_paths]
    parsed=[image_elf(path.read_bytes()) for path in image_paths]
    assert len(paths)>=3 and [image['bits'] for image in parsed]==[64,32]
    proofs=[owner.bind_image(paths,hashes,image) for image in parsed]
    assert proofs[0]==proofs[1]
    proof,controls=proofs[0],[]
    def reject(label,function):
        try:function()
        except (AssertionError,KeyError,ValueError,struct.error) as error:
            controls.append(dict(name=label,rejected=True,exception=type(error).__name__))
        else:raise AssertionError(('corrupted metadata accepted',label))
    # Changes remain data; no object or image is entered as machine code.
    for path,image in zip(image_paths,parsed,strict=True):
        prefix=f"elf{image['bits']}";raw=path.read_bytes();section=image['sections'][owner.SECTION]
        for label,position in (('first-header',0),('middle-payload',section['size']//2),('last-payload',section['size']-1)):
            changed=bytearray(raw);changed[section['offset']+position]^=1
            reject(prefix+'-'+label,lambda changed=bytes(changed):owner.bind_image(paths,hashes,image_elf(changed)))
        for field,value in (('type',8),('flags',2),('alignment',16),('size',section['size']-1),('size',section['size']+1)):
            changed=copy.deepcopy(image);changed['sections'][owner.SECTION][field]=value
            reject(prefix+'-'+field+'-'+str(value),lambda changed=changed:owner.bind_image(paths,hashes,changed))
        changed=copy.deepcopy(image);del changed['sections'][owner.SECTION]
        reject(prefix+'-missing-section',lambda changed=changed:owner.bind_image(paths,hashes,changed))
        for label,payload in (('truncated',section['data'][:-1]),('unaccounted-tail',section['data']+bytes(8))):
            changed=copy.deepcopy(image);changed['sections'][owner.SECTION].update(data=payload,size=len(payload))
            reject(prefix+'-'+label,lambda changed=changed:owner.bind_image(paths,hashes,changed))
    reject('duplicate-object-path',lambda:owner.bind_image(paths+[paths[0]],hashes+[hashes[0]],parsed[0]))
    reject('missing-object-digest',lambda:owner.bind_image(paths,hashes[:-1],parsed[0]))
    reject('empty-inventory',lambda:owner.bind_image([],[],parsed[0]))
    reject('wrong-object-digest',lambda:owner.bind_image(paths,['0'*64]+hashes[1:],parsed[0]))
    reject('relative-object-path',lambda:owner.bind_image([Path(paths[0]).name]+paths[1:],hashes,parsed[0]))
    reject('omitted-final-object',lambda:owner.bind_image(paths[:-1],hashes[:-1],parsed[0]))
    reject('omitted-first-object',lambda:owner.bind_image(paths[1:],hashes[1:],parsed[0]))
    order=[0,2,1,*range(3,len(paths))]
    reject('provider-inventory-reordered',lambda:owner.bind_image([paths[i] for i in order],[hashes[i] for i in order],parsed[0]))
    # Updated hashes force these controls through structural/payload validation.
    object_raw=Path(paths[0]).read_bytes();metadata=owner.object_elf(object_raw)['sections'][owner.SECTION]
    header=struct.unpack_from('<Q',object_raw,40)[0]+metadata['index']*64
    mutations=[('allocated-object-metadata',header+8,'<Q',2),('nobits-object-metadata',header+4,'<I',8),
        ('zero-object-alignment',header+48,'<Q',0),('nonpower-object-alignment',header+48,'<Q',3),
        ('oversized-object-alignment',header+48,'<Q',16),('empty-object-metadata',header+32,'<Q',0)]
    for label,at,fmt,value in mutations:
        raw=bytearray(object_raw);struct.pack_into(fmt,raw,at,value)
        path=output/(label+'.o');path.write_bytes(raw)
        reject(label,lambda path=path:owner.bind_image([str(path)]+paths[1:],[owner.sha(path.read_bytes())]+hashes[1:],parsed[0]))
    changed=bytearray(object_raw);changed[metadata['offset']+metadata['size']-1]^=1
    path=output/'changed-object-payload.o';path.write_bytes(changed)
    reject('changed-object-payload',lambda:owner.bind_image([str(path)]+paths[1:],[owner.sha(path.read_bytes())]+hashes[1:],parsed[0]))
    assert all(owner.sha(Path(path).read_bytes())==digest for path,digest in zip(paths,hashes,strict=True))
    assert [identity(path) for path in image_paths]==before
    assert owner.bind_image(paths,hashes,image_elf(image_paths[0].read_bytes()))==proof
    report=dict(schema='heptakernel.disk-init-ordinary-runtime-metadata-controls.v1',status='PASS_METADATA_BINDING_ONLY',
        sources=[identity(Path(__file__)),identity(Path(owner.__file__))],original_objects=[identity(path) for path in paths],
        original_images=before,elf_bits=[64,32],binding=proof,negative_controls=controls,negative_control_count=len(controls),
        original_inputs_unchanged=True,hia_compilations=0,native_entries=0,guest_executions=0,
        component_or_runtime_qualification_claimed=False)
    (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects',type=Path,nargs='+',required=True)
    parser.add_argument('--images',type=Path,nargs=2,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=check(args.objects,args.images,args.output)
    print(json.dumps({key:report[key] for key in ('status','elf_bits','negative_control_count','hia_compilations','native_entries','guest_executions')}))


if __name__=='__main__':main()
