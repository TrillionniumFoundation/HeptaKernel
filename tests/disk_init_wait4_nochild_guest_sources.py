#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep retained guest oracles in one pinned, independent source domain.

The image's original verifier executes in its own producer process. Guest
modules then import from an independent mirror at their natural ROOT, including
the original open-profile module and its frame ABI. No original ROOT, ABI,
provider selection, assertion, or report is reassigned.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_wait4_owned_caller_support as sources
import run_disk_init_wait4_owned_callers as caller_owner

require,same,identity=sources.require,sources.same,sources.identity
PINS=ROOT/'compatibility/disk-init-wait4-nochild-guest-source-pins.json'
PINS_SHA256='43f13b8059ebb500e5b8471d064cf8e054888820048bf647e6edd4b6de978b89'
FIXTURE='tests/fixtures/x86_ext2_vfs_bridge.S'
FIXTURE_PIN=dict(bytes=19474,sha256='84fe5800c5a4f7f39bf0941c641848bfd12ff26df4be77501760b8a5c360ea0d')
ADAPTERS=(
    'tests/test_disk_init_wait4_nochild_guest.py',
    'tests/disk_init_wait4_nochild_guest_sources.py',
    'tests/disk_init_wait4_owned_caller_support.py',
    'tools/run_disk_init_wait4_owned_callers.py',
    'tools/build_disk_init_wait4_nochild_runtime.py',
    'tests/disk_init_wait4_nochild_guest_oracle.py',
    'tests/disk_init_wait4_nochild_oracle.py',
    'tools/author_disk_init_wait4_nochild_guest.py',
    # The derivation author reads this pinned original file without importing
    # it. An original module still cannot execute under an adapter exemption.
    'tests/disk_init_runtime_support.py',
    'compatibility/disk-init-wait4-nochild-guest-source-pins.json',
    'compatibility/disk-init-wait4-nochild-default101-source-closure.json',
    'compatibility/disk-init-wait4-owned-caller-source-pins.json')


def pin_sets():
    retained,_=sources.pin_sets()
    raw=PINS.read_bytes();require(sources.sha(raw)==PINS_SHA256,'Guest observer source pins changed')
    pins=sources.document(PINS)
    require(pins['commit']=='0956416dfd9789696ed1ccac06ba23f29cd96f2f' and
            len(pins['files'])==267,'Original guest observer cohort differs')
    extra={}
    for name,row in pins['files'].items():
        expected={key:row[key] for key in ('bytes','sha256')}
        if name in retained:same(expected,retained[name],'Guest and producer source pins disagree')
        else:
            data=(ROOT/name).read_bytes()
            same(dict(bytes=len(data),sha256=sources.sha(data)),expected,'Guest observer origin changed')
            require(hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==row['gitblob'],
                    'Guest observer Git identity changed')
            extra[name]=expected
    require(len(extra)==55 and FIXTURE not in retained and FIXTURE not in extra,
            'Original guest observer source count differs')
    extra[FIXTURE]=dict(FIXTURE_PIN)
    sources.verify_pinned_files(ROOT,extra)
    sources.verify_pinned_files(ROOT,{'tests/disk_init_runtime_support.py':retained['tests/disk_init_runtime_support.py']})
    return retained,extra


def admit(image_path,output,observer):
    image_path,output,observer=map(lambda p:Path(p).resolve(),(image_path,output,observer))
    image=sources.document(image_path)
    require(image.get('schema')==sources.IMAGE_SCHEMA,'Wrong guest image source domain')
    protected=caller_owner.image_inputs(image_path,image)
    # CI's existing build/ outputs can share a checkout with its source files.
    # Preserve every recorded artifact/input tree, and protect the actual
    # producer/adapter source directories without treating all build siblings
    # as source. The frozen baseline remains a wholly read-only source tree.
    protected.pop('candidate repository');protected.pop('adapter repository')
    for label,root in (('producer',Path(image['candidate_repository'])),('adapter',ROOT)):
        for name in ('tests','tools','src','arch','compatibility','.git'):
            protected[label+' source '+name]=root/name
    sources.execution_output(observer,protected)
    sources.execution_output(output,{**protected,'observer repository':observer})
    return image


def prepare(image_path,output,observer,*,create=True):
    """Create 610 original files separately from producer sources and evidence."""
    output,observer=Path(output).resolve(),Path(observer).resolve()
    image=admit(image_path,output,observer);baseline=Path(image['baseline_repository'])
    retained,extra=pin_sets();before=sources.verify_pinned_files(baseline,retained)
    origins={name:baseline/name for name in retained}
    origins.update({name:ROOT/name for name in extra});files={**retained,**extra}
    require(len(files)==610,'Complete guest observer source closure differs')
    created=[]
    if not observer.exists():
        require(create,'Saved guest observer repository is missing')
        observer.mkdir(parents=True,exist_ok=False)
        for name,origin in origins.items():
            raw=origin.read_bytes();same(dict(bytes=len(raw),sha256=sources.sha(raw)),files[name],
                                       'Guest observer source changed during materialization')
            target=observer/name;target.parent.mkdir(parents=True,exist_ok=True)
            with target.open('xb') as stream:stream.write(raw)
            created.append(name)
    observed=sources.verify_pinned_files(observer,files)
    same(sources.verify_pinned_files(baseline,retained),before,'Frozen producer sources changed')
    adapters={name:identity(ROOT/name) for name in ADAPTERS}
    domains=sources.SourceDomains(baseline,observer,adapters,extra_files=extra,observer_only=True)
    receipt=dict(schema='heptakernel.wait4-nochild-guest-observer-sources.v1',status='SOURCE_PASS',
        baseline_repository=str(baseline),observer_repository=str(observer),files=observed,
        baseline_sources=before,origin_sources={name:identity(path) for name,path in origins.items()},
        baseline_source_count=554,extra_observer_source_count=55,separately_pinned_guest_fixtures=1,
        observer_source_count=610,created_files=created,baseline_writes=0,original_globals_reassigned=False,
        native_calls=0,guest_executions=0)
    return domains,receipt


def verify_image(image_path,output):
    """Run the complete byte-bound original producer CLI outside guest imports."""
    return sources.verify_image(image_path,Path(output),'original-image-verifier')


def original_open_profile(domains):
    """Exercise the original path assertions before launching any guest."""
    import disk_init_runtime_open_profile as profile
    require(profile.selected() is False,'A different original open profile is active')
    selection=profile.selection;frame=selection.frame_candidate
    require(frame.ROOT==frame.frame.ROOT==frame.frame.author.ROOT==domains.observer,
            'Original open-profile modules do not share their natural observer root')
    return dict(selection=profile.binding(),frame_abi=identity(frame.frame.ABI),
                frame_author_abi=identity(frame.frame.author.ABI),
                original_abi=identity(frame.ORIGINAL_ABI),observer_repository=str(domains.observer),
                original_assertions_executed=True,original_globals_reassigned=False)


def capture_path(image,path,observer):
    path=Path(path).resolve()
    for label,root in (('observer',Path(observer)),('original',Path(image['baseline_repository'])),
                       ('consumer',ROOT),('producer',Path(image['candidate_repository']))):
        if path.is_relative_to(root):return Path(label)/path.relative_to(root)
    raise ValueError('Guest source is outside every recorded source domain: '+str(path))
