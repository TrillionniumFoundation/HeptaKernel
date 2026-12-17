#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce published TLS producers from their unmodified release source closures.

The released project trees live beside each producer directory. The old archive
and receipts are retained; fresh qualification records actual paths and tools.
"""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import time

KERNEL_PROJECT_COMMIT = 'b482eca90df6c7e57394aba72aaa9a9b0920b3a2'
TLSCALL_PROJECT_COMMIT = '3674c212e06ffd0466b3c8803ec6c21f128fe2be'
KERNEL_UPSTREAM_COMMIT = '565ee9bb13c06e6aaf748611747617379b76c4c2'
AUTHOR_UPSTREAM_COMMIT = 'f33d8da316de8fdf27b504371f1a5310997ff548'
ARCHIVE_REL = 'validation/kernel-tls-set-local-b482eca-20261214/complete-local-evidence.tar.xz'
ARCHIVE_GIT_BLOB = '0b53431e211dcc23c9b0e60656bc37260a0688c6'
ARCHIVE_SHA256 = '551ae5e695579cb8785466e655f09e72460f49c47cdffe987510b53e4b34d702'
ORIGINAL_REPORT_SHA256 = '2e65f7942c29f476d63cb0bb0ad8f7cc8c47542f72affb06bf27467a8d54f050'
BUFFER_SHA256 = 'b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a'
KERNEL_SHA256 = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
KERNEL_TLS_SHA256 = 'ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea'
TLSCALL_SHA256 = '47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4'
TLSCALL_LOCK_SHA256 = '569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f'
TLSCALL_INPUTS = [[".github/workflows/native-hia-tlscall.yml",8317,"7a442b0b91d27578b72e046a130d8a82f91448b7dc6c6a2435e8594a1dac1ba2","8ed6dab03764af6a5bffc136c647cb29e1fad850","100644"],["compatibility/disk-init-boot-stack-abi.json",2251,"a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972","69d99ca24efd3b8eae23675a713657bfe5342869","100644"],["compatibility/hia-anoncall/toolchain-lock.json",57739,"aafaee84b1a9e4a7a5563a53c70d785ba025df04f554de03ba1c8728b46e41e8","38008ca75056e2218c7b1b9b639fd850468148e7","100644"],["compatibility/hia-bootcall/toolchain-lock.json",223183,"107a106d9f117b52875fde8e2aa8920f1622d4d70ebe044e247b4c8750753c81","3a920ff6067de3ac52a24c06a0d4165122a4dcb5","100644"],["compatibility/hia-compact/toolchain-lock.json",218668,"7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac","d8491ce7d990262f4425b27277602d56f01e1ea3","100644"],["compatibility/hia-irq-user-toolchain-lock.json",3105,"1d461996105e2e95c4b1158e18947dffb3d518f014d6f6ed37e33edc07a569d9","3c64ca7f8330005dbf6060620dc8624fa9c82e91","100644"],["compatibility/hia-kernel-rf-toolchain-lock.json",1411,"0f887add966fb5260530586d8421457dbe3fd7663ebb417a225cc2289ce096e9","bc70628efbd0c1d5e4545dd30ece6bd2de7d7117","100644"],["compatibility/hia-kernel-toolchain-lock.json",1063,"a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba","6006df26ed5fa12b6c6373a0c3aaf6d01dc74710","100644"],["compatibility/hia-kernel-views-toolchain-lock.json",3250,"e782063b02a6200dc1523e6f0557e58653f50370acd014e6d2802f8d1cdd1010","1808b833f22ba774e70867631a40ef1078c71887","100644"],["compatibility/hia-link-disjoint-toolchain-lock.json",4436,"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04","a4b8a2a59ba99c11187cd93c8b0ca402088cd28f","100644"],["compatibility/hia-link-scalar-toolchain-lock.json",2379,"ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb","2dc048e20e4c208c0eccb1bf280792bbc342ef08","100644"],["compatibility/hia-link-subviews-toolchain-lock.json",3638,"77f9405a6238bd774037fe639ac547d7bee0a1431fca237148dd61cd095b86c1","69fe70f1f9cce616b0dbd088778d9f73a94cd493","100644"],["compatibility/hia-link-views-toolchain-lock.json",2823,"2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67","7e6827c207e0cb5755d9f49c5389c14a1163dc3e","100644"],["compatibility/hia-pf-user-toolchain-lock.json",1967,"76ea037ad9702070b6bd0c35db7f07a084811c0007be85872ed77af08d10d4a2","e8be70877f76651cec1cf23267c50145be90b501","100644"],["compatibility/hia-syscall-capture-toolchain-lock.json",1656,"bf83fb9cf3c4a88495beed6d4e2d9216e3814eef49272d400baba9707193809a","d8968ac4c3a84a5e319c63b88deb988087332b00","100644"],["compatibility/hia-tlscall-profile.json",4943,"0efaa6c37832d63b39503fc3e949b86ae258776bf276c1f88d95a71fa7d83b5d","8324d4f26703f3e879cff14adbc1cc06bd657975","100644"],["compatibility/hia-toolchain-lock.json",877,"d1a2c7ca6c87b0159ffcc10216588f6b02dbfb4de7f5e364aff5b78793d6f420","80031138e797f9dce282ca7e876012639cc6dbd7","100644"],["compatibility/hia-user-frame-toolchain-lock.json",1365,"c8e3e5436f7a5aded2b531198cfa15118c15064402a97f0fa025fa48860c7440","386a9109307101da849ffad6a52a0465e969c4d5","100644"],["compatibility/hia-user-views-toolchain-lock.json",63600,"0d3663775b66709bf52a674d82e1854131ee0a9feeaea5b91e422dd65296f2a5","15489480105ca0f78c735527f211e81139d49a10","100644"],["compatibility/hia-usercopy-toolchain-lock.json",2855,"869c086624f044fb053d8e490fb71bdc4744060388b0f12ba813e3e5886d3cea","215a64cb54c07fd1a6e5ae467ccd3234842c087e","100644"],["compatibility/hia-vfs-usercopy-dispatch-lock.json",7629,"7334eb60510d009ffcb4cf43456932c2127825eb8cca0250434577417f6a24ff","5ac843dd3b8a03bd76da2404dce6b422bf077dc1","100644"],["compatibility/hia-view-prelink24-lock.json",1965,"d549f8717cc6337e27a6f265e540db8d29b53fcd941dbcde0d9b22f1259781f0","ba640e68787471ce49d0c5a14f255751406260e3","100644"],["compatibility/hia-view-prelink32-lock.json",2400,"519391c3cef0b2915faeedea00c3e443c61c4a231d6cc1ba955a44a59d759a3e","fddb15d8354c034338ead2193573bc0a968aa8c4","100644"],["compatibility/hia-vm-views-toolchain-lock.json",63954,"485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8","765e65820585c25c1eb308ffc884d109d7d09671","100644"],["compatibility/linux-shmem-reference-lock.json",1967,"8a0c978b0dfe1a426415a4542de6ce366efb62ff3a733e989f819371343cbd9c","30d58ebc844868b48bb560a89ef71f72c385e0bb","100644"],["compatibility/linux-source-lock.json",2595,"6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27","dabc591ebc7ecb40cb4a6760d783b44412428b89","100644"],["compatibility/qemu-pf-rsvd-toolchain-lock.json",2042,"48f31ab2dd696d86ec3a7ffb84f9b0919ac1e70010178de7d481b663a32593e3","b78083f959e30ad8df717a2098690a417f0d1244","100644"],["docs/native-hia-tlscall-qualification.md",8077,"14e5e27e77203824d508d8b06ec9ea3b0aadc23b153cbeb9a60059584b0acf0e","7473ef0bee0e3de91a226c4e9ac7e75a76d494b0","100644"],["src/disk_init_pmm.hepta",45075,"301bedd412957834f5a597590aa28c1f17a2121123548b85e019cd11a5e1651b","5091f03ecb9a9b281c85df4339b0fab6b45b8718","100644"],["src/disk_init_user_memory_claim.hepta",59644,"5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7","4c6ce86694a0ec999192699390fdd275da736c4f","100644"],["src/guest_anon_map.hepta",70151,"022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3","d340872a8cba3643b8170e87b9f63fe5e5eb1fb4","100644"],["src/hia_view_prelink.hepta",106691,"7e12a3e15d5b51e30d8d6a61f6e65dd1429739ff5237a06422ba6919aa6619b5","62bd5e8820c744ee08b3aa509603200948e15cac","100644"],["src/x86_vfs_write_commit.hepta",14163,"9c84ab2f0c52f77ea2f549134115b6d914211d0f44f2cc72b22f78814338d6b3","6e4d0ec4dfc7cedbdc37a857790c82c5cc57e940","100644"],["src/x86_vfs_write_preflight.hepta",28709,"6d1f8c6ef5af3cd09f1391a00fdb53754fead3ab94431512b1e1d4914463fcb4","7e9a739e953cc027964a19f4516746f97172b5c3","100644"],["tests/hia_link_disjoint_support.py",10510,"9f7555fc1eda4bbe9e65869a2893a74be9291e38f4ccfbef5769433fdc0796e1","e00a0119928c44bda4d21f78202accb6bc705177","100644"],["tests/hia_link_scalar_support.py",10416,"a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7","def4050e08d9a2b64489d4c39e3739a8f0f7853e","100644"],["tests/hia_link_subviews_support.py",11455,"fb1abbce8439c9d7a1a409a9b06fb6e44ecd7b048f4a239244987ca6832c5016","8f62a0ec58f802822225139c0bbaff0f6376fef8","100644"],["tests/hia_link_views_support.py",10537,"cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455","877500b099b2c8a9e790ec6854316e0b62f18829","100644"],["tests/test_hia_link_scalar.py",21565,"4ec54c04433c1c6b5a835e68711cbcfe082dcde733dc18307674c88dbbdd2b8e","95c9d743f4c16d17d69e1fa1c8be9b51678dbbf8","100644"],["tests/test_hia_tlscall_transport.py",37835,"f9aaf227eee2052789e74bc50167199d83839d87b7afdbf84e9d0b2f8a049812","9d08e74d8a8c11d564b7f83e24599cdc2688e4a0","100644"],["tests/virtio_blk_legacy_support.py",30195,"5d7766e71206871ed1248eac88a279e4a98acc8a9e5b630f3bd7751ea271bdab","18c7dcabc9fbd29844ea570496ee3b1d55f5159e","100644"],["tools/author_hia_scalar_prelink.py",17612,"3134709227429371e35459772e83c9d3aa5ccedc3e50cca94aae30d19abac910","d8e1fcbfdccfb8a7954929f2d33e5650d356d7a5","100644"],["tools/author_hia_view_prelink.py",3787,"6c3a07fa560eff4521a320dcfd59bffe9eff1f0edb4aaa4c18196768f1ba7869","e714293148e8946202a9a81530a315209ea3d0a5","100644"],["tools/bootstrap_hia_kernel.py",4799,"abf680b69737560a408965e9e37ace51fcd04fafbc3f9887809175a7f8a0f998","bbf52e4621e97ecddbe90973a6573999f5a9b572","100644"],["tools/bootstrap_hia_link_disjoint.py",9066,"97df19ed108c05c8c265b339f2b818577e0eeda7f9c92641ad088bb3bcfdf8c5","c35730ec8a805ae615cd7b1976f11d5c464548e2","100644"],["tools/bootstrap_hia_link_scalar.py",7545,"a977495086f3e937bd2a8aeefe45ad3868d4fbdac844b2d71ac1469ed89fb57c","40af5215a9a96202fe37c9ed48997266e6a50e5e","100644"],["tools/bootstrap_hia_link_subviews.py",8887,"1ddc555492ee9e00f5f6d7fcf1f776609544b50858a0ba198eafacab5415840f","2e930fa473762d031dd8999deb029d1e0ca51978","100644"],["tools/bootstrap_hia_link_views.py",8292,"9d32791c14e4a71ef4751d66968099939823c44974e871ebc705194d1454434e","d1ff192c44aea76f14f6cd563109c5f4d3919457","100644"],["tools/bootstrap_hia_tlscall.py",19411,"9ea4129cb00aab9f9b7c2958315bd9ea521e2dd8f649819d8830f665971fd272","40f2022e83b2a3d2a02e9561b946d06342723544","100644"],["tools/check_disk_init_boot_stack.py",32251,"bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37","21dc285a6edaff200e0207a59ad6c95a097646c6","100644"],["tools/hia_link_disjoint_overlay.py",9775,"9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4","53524b17d126dce551c69d81f4610210a2629d6a","100644"],["tools/hia_link_scalar_overlay.py",17992,"6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872","6fff5b8c428dc19e03d46b1f9bcfbc885e651275","100644"],["tools/hia_link_subviews_overlay.py",7422,"28a6e06f7edbc12dfcdfa7ba8b0377d5e14058452c59b3b387eb375d457248f2","3410d72ab0ab5e41f813cf7e7cd10bc497673308","100644"],["tools/hia_link_views_overlay.py",13305,"81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b","3b0ec64518bfa5b52eeb11fd8fafe14bad0728db","100644"],["tools/hia_object_snapshot.py",3068,"2691a290e8f94dfda828359650fbfb0ed6f7a1c590e5050cf6881e49d492df09","b6dbe58633301c5b8e467bd87abf74a7004d15fd","100644"],["tools/hia_tlscall_overlay.py",4677,"ae0ee0c850dd8c0d3e97b3e118dbe93550e2b05143690dc86845fb4506bab45f","13a2238bc6d373917283a352999da5e1b78dbeec","100644"],["tools/hia_vm_views_overlay.py",9417,"8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f","2e070db2beb39ae3cb7757adc8e79e5ca92041ad","100644"],["tools/record_hia_tlscall_ci.py",12497,"fef9f2fd530011c68f529a6e6a0878499c24e8ca106a70c6c0b6dd5bcae6a020","a82fea47878a73032ed3d484d9e55436e62a2fde","100644"],["tools/tlscall_contract.py",7644,"84f30f9a399646670de80b9142166956362154886f494350faf37d50bbe7f1dc","8a8fc219d42188f682953bb1fee7d9d2164bdba2","100644"]]

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}

def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def clean_upstream(path, commit):
    actual = subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip()
    dirty = subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain', '--untracked-files=normal'])
    assert actual == commit and not dirty, (str(path), actual, dirty.decode(errors='replace'))
    return {'path': str(path), 'commit': commit, 'clean': True}

def regular_archive(archive, destination):
    """Retain original regular files without following archive links."""
    members = {}
    with tarfile.open(archive, 'r:xz') as tar:
        for member in tar:
            relative = PurePosixPath(member.name)
            assert not relative.is_absolute() and '..' not in relative.parts, member.name
            path = destination.joinpath(*relative.parts)
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            assert member.isfile(), ('non-regular original archive member', member.name)
            assert member.name not in members, member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = tar.extractfile(member).read()
            assert len(raw) == member.size
            with path.open('xb') as stream:
                stream.write(raw)
            path.chmod(member.mode & 0o777)
            assert path.read_bytes() == raw
            members[member.name] = {'bytes': len(raw), 'sha256': sha(raw), 'mode': stat.S_IMODE(path.stat().st_mode)}
    return members

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repository', 'upstream-kernel', 'upstream-author', 'kernel-compiler-dir',
                 'disjoint-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--kernel-tls-archive', type=Path,
                        help='optional already retrieved exact original archive; default is the committed repository path')
    args = parser.parse_args()
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve())
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    report = {'schema': 'heptakernel.tls-runtime-producer-prepare.v1', 'status': 'RUNNING',
              'source_helper': identity(__file__), 'original_receipts_modified': False,
              'source_or_allowlist_modified': False, 'native_kernel_runtime_build_started': False,
              'runtime_qualified': False, 'full_linux_acceptance': 'HOLD',
              'commands': {}, 'projects': {}}
    def save():
        temporary = out / 'report.tmp'
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        temporary.replace(out / 'report.json')
    def run(label, arguments, timeout=1800):
        stdout, stderr = out / (label + '.stdout'), out / (label + '.stderr')
        row = {'argv': [str(x) for x in arguments], 'status': 'RUNNING',
               'started_unix_ns': time.time_ns()}
        report['commands'][label] = row
        save()
        print('START', label, flush=True)
        try:
            with stdout.open('wb') as so, stderr.open('wb') as se:
                process = subprocess.run(row['argv'], cwd=args.repository, stdout=so, stderr=se,
                    timeout=timeout, env={**os.environ, 'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                    'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
            row.update(exit=process.returncode, status='PASS' if process.returncode == 0 else 'FAIL')
        except subprocess.TimeoutExpired as error:
            row.update(status='TIMED_OUT', error=repr(error), timeout_seconds=timeout)
            raise
        finally:
            row.update(stdout=identity(stdout), stderr=identity(stderr), finished_unix_ns=time.time_ns())
            save()
        print('EXIT', label, process.returncode, flush=True)
        assert process.returncode == 0, (label, process.returncode, str(stderr))
    try:
        save()
        report['upstreams'] = {
            'kernel': clean_upstream(args.upstream_kernel, KERNEL_UPSTREAM_COMMIT),
            'author': clean_upstream(args.upstream_author, AUTHOR_UPSTREAM_COMMIT)}
        archive = args.kernel_tls_archive or args.repository / ARCHIVE_REL
        raw = archive.read_bytes()
        assert len(raw) == 1079976 and sha(raw) == ARCHIVE_SHA256 and git_blob(raw) == ARCHIVE_GIT_BLOB
        report['original_archive'] = {**identity(archive), 'git_blob_sha1': ARCHIVE_GIT_BLOB}
        original = out / 'original-kernel-tls'
        original.mkdir()
        members = regular_archive(archive, original)
        original_report_path = original / 'evidence/producer/report.json'
        original_report_bytes = original_report_path.read_bytes()
        assert sha(original_report_bytes) == ORIGINAL_REPORT_SHA256
        original_report = json.loads(original_report_bytes)
        assert original_report['status'] == 'PASS'
        report['original_report'] = identity(original_report_path)
        report['original_archive_members'] = members
        projects = {'kernel-tls': out / 'kernel-tls/release-project',
                    'tlscall': out / 'tlscall/release-project'}
        for path in projects.values():
            path.mkdir(parents=True)
        kernel_rows = {}
        for key, row in original_report['source_inputs'].items():
            if not key.startswith('project/'):
                continue
            relative = key.split('/', 1)[1]
            source = original / 'evidence/producer/inputs' / key
            raw = source.read_bytes()
            assert sha(raw) == row['saved']['sha256'] == row['original']['sha256']
            target = projects['kernel-tls'] / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            kernel_rows[relative] = {'bytes': len(raw), 'sha256': sha(raw), 'archived_input': identity(source)}
        assert len(kernel_rows) == 44
        report['projects']['kernel-tls'] = {'release_commit': KERNEL_PROJECT_COMMIT,
            'source_root': str(projects['kernel-tls']), 'source_files': kernel_rows,
            'binding': 'unchanged complete project closure retained by the pinned original qualification archive'}
        tls_rows = {}
        for relative, size, expected_sha, expected_git, mode in TLSCALL_INPUTS:
            candidates = [args.repository / relative, original / 'evidence/producer/inputs/project' / relative]
            source = next((p for p in candidates if p.is_file() and not p.is_symlink()
                           and sha(p.read_bytes()) == expected_sha), None)
            assert source is not None, ('released TLS-call source unavailable', relative)
            raw = source.read_bytes()
            assert len(raw) == size and git_blob(raw) == expected_git
            target = projects['tlscall'] / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(int(mode, 8) & 0o777)
            tls_rows[relative] = {'bytes': size, 'sha256': expected_sha, 'git_blob_sha1': expected_git,
                                  'restored_from': str(source)}
        assert len(tls_rows) == 59
        lock_relative = 'compatibility/hia-tlscall/toolchain-lock.json'
        lock = (args.repository / lock_relative).read_bytes()
        assert len(lock) == 21222 and sha(lock) == TLSCALL_LOCK_SHA256
        lock_path = projects['tlscall'] / lock_relative
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.write_bytes(lock)
        tls_rows[lock_relative] = {'bytes': len(lock), 'sha256': sha(lock),
                                  'role': 'unchanged release lock, excluded by original bootstrap input_paths'}
        report['projects']['tlscall'] = {'release_commit': TLSCALL_PROJECT_COMMIT,
            'source_root': str(projects['tlscall']), 'source_files': tls_rows,
            'binding': 'all 59 published project source Git blobs plus the unchanged released lock'}
        snapshot = out / 'snapshot-compiler'
        raw = (original / 'evidence/qualified-inputs/prior-buffer-compiler').read_bytes()
        assert len(raw) == 912902 and sha(raw) == BUFFER_SHA256
        snapshot.write_bytes(raw)
        snapshot.chmod(0o755)
        kernel_compiler = args.kernel_compiler_dir / 'compiler-rebuilt-2'
        assert identity(kernel_compiler)['sha256'] == KERNEL_SHA256
        report['snapshot_compiler'] = identity(snapshot)
        save()
        run('qualify-original-kernel-tls', [sys.executable, '-I', '-S', '-B',
            projects['kernel-tls'] / 'tools/bootstrap_hia_kernel_tls.py',
            '--upstream', args.upstream_kernel, '--producer', snapshot,
            '--kernel-compiler', kernel_compiler, '--output', out / 'kernel-tls/producer'])
        kernel_report = out / 'kernel-tls/producer/report.json'
        qualified = json.loads(kernel_report.read_bytes())
        assert qualified['status'] == 'PASS' and qualified['all_four_native_compilers_byte_identical']
        for number in range(4):
            value = identity(out / 'kernel-tls/producer' / ('compiler-' + str(number)))
            assert value['bytes'] == 928263 and value['sha256'] == KERNEL_TLS_SHA256
        verify_kernel = ("from pathlib import Path;import sys,json;"
            "sys.path[:0]=[str(Path(sys.argv[1])/'tools'),str(Path(sys.argv[1])/'tests')];"
            "import bootstrap_hia_kernel_tls as m;r=m.verify(Path(sys.argv[2]));"
            "print(json.dumps({'status':r['status'],'compiler':r['compiler'],"
            "'ordinary_calls':r['normal_subjects']['native_subject_calls'],"
            "'guest_executions':r['guest_executions'],'runtime_qualified':r['runtime_qualified']},sort_keys=True))")
        run('verify-original-kernel-tls', [sys.executable, '-I', '-S', '-B', '-c',
            verify_kernel, projects['kernel-tls'], kernel_report])
        report['kernel_tls_compiler_report'] = identity(kernel_report)
        report['kernel_tls_compiler'] = identity(out / 'kernel-tls/producer/compiler-3')
        save()
        run('qualify-original-released-tlscall', [sys.executable, '-I', '-S', '-B',
            projects['tlscall'] / 'tools/bootstrap_hia_tlscall.py',
            '--root', args.upstream_author, '--kernel-compiler-dir', args.kernel_compiler_dir,
            '--disjoint-compiler-dir', args.disjoint_compiler_dir, '--output', out / 'tlscall/producer'])
        tls_report = out / 'tlscall/producer/report.json'
        qualified = json.loads(tls_report.read_bytes())
        assert qualified['status'] == 'PASS' and qualified['released'] is True
        for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
            value = identity(out / 'tlscall/producer' / name)
            assert value['bytes'] == 890814 and value['sha256'] == TLSCALL_SHA256
        assert json.loads((out / 'tlscall/producer/candidate-lock.json').read_bytes()) == json.loads(lock)
        verify_tls = ("from pathlib import Path;import sys,json;"
            "sys.path[:0]=[str(Path(sys.argv[1])/'tools'),str(Path(sys.argv[1])/'tests')];"
            "import bootstrap_hia_tlscall as m;"
            "print(json.dumps(m.validate_compiler(Path(sys.argv[2])),sort_keys=True))")
        run('verify-original-released-tlscall', [sys.executable, '-I', '-S', '-B', '-c',
            verify_tls, projects['tlscall'], out / 'tlscall/producer'])
        report['tlscall_compiler_report'] = identity(tls_report)
        report['tlscall_compiler'] = identity(out / 'tlscall/producer/compiler-rebuilt-2')
        for name, project in report['projects'].items():
            for relative, row in project['source_files'].items():
                raw = (Path(project['source_root']) / relative).read_bytes()
                assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], (name, relative)
        assert original_report_path.read_bytes() == original_report_bytes
        assert clean_upstream(args.upstream_kernel, KERNEL_UPSTREAM_COMMIT) == report['upstreams']['kernel']
        assert clean_upstream(args.upstream_author, AUTHOR_UPSTREAM_COMMIT) == report['upstreams']['author']
        report['cli_inputs'] = {
            'tls_snapshot_compiler': str(snapshot),
            'kernel_tls_compiler_report': str(kernel_report),
            'tlscall_compiler_dir': str(out / 'tlscall')}
        report.update(status='PASS', original_source_closures_reread_unchanged=True,
                      all_reproduced_compiler_bytes_match_original=True,
                      fresh_reports_record_actual_host_tools_and_paths=True)
        save()
        print(json.dumps({'status': report['status'], 'cli_inputs': report['cli_inputs'],
            'kernel_tls_compiler': report['kernel_tls_compiler'], 'tlscall_compiler': report['tlscall_compiler'],
            'report': identity(out / 'report.json'), 'runtime_qualified': False}, sort_keys=True), flush=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        save()
        raise

if __name__ == '__main__':
    main()
