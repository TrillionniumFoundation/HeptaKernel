# SPDX-License-Identifier: GPL-2.0-only
"""Compose the signal-enabled task frame and ordinary file, metadata and process providers."""
import build_disk_init_file_ops_split as split
import build_disk_init_mknod as node
import disk_init_signal_wait as signals
from build_disk_init_credential_queries import compile_bridge, digest, require, COMPILER

FRAME = "23a166c79e03f5b0ae052d8f3d33f1d98c6d28b8fa48d2b918c2c604576579fd"
FILES = node.FILES_SHA
EDGE_COMPILER = "89e470d87d15205ea6ceba6f0e78c8879b11437ad539a01d3415c54a5afef998"


OBJECTS = {
    "mknod": (FRAME, FILES),
    "memfd": ("71a64813180f02dcafcabb923741c0c3df01c64217e204dc41c7f33e701788e7",
              "dae2f207bd912bf70cb37201addeda86d3793e4e6c0f852f5cccc0dc31d0e8cf"),
    "tmpfile": ("13187b2afedb9265ee202f7d72e4e5b3ac7908152f63a8894ce3cdd03f9ba526",
                "b166bd9eb058183a43b1be0e3aa18de1843be9747b9c82310f62743ec069fc52"),
    "linkat": ("5d5834229a4b19f5c68fceb0d7fbc64518e288c598a33026d7a422ae7e0dfbda",
               "18efc876584774d3e93a12cce8081ff62fdf9e0e36c4e42e90123dfc7938c836"),
    "hardlinks": ("90d91b77c46a7b441d51909a4351d840f0590c45a679c3e88b3734c2802611d5",
                  "10cc68a50e259183a834f413f1cd5bf027ce870246d80e5bccf6b1ee6c80ade7"),
    "utimes": ("da826cdeab1caeb8318429959cfb8699fae59c9f95a47e2fef5e6e9f2f91c4ad",
               "c1316deb4f937599897280eb8db677bf50fa44ece1e0e1174ccf51d7b3dd454b"),
    "xattr": ("32ecfe112b7b3621878dc99bd1e995e088a56fdec6c919145a0108ec12f6925d",
              "ee3039f471cadbfd31e39f59a4a0c8a192ccce8080a1a310580c258d695dfe8d"),
    "xattrat": ("5667e07dc75525b8245e91503a7b5c69b8c92a13b19b7e21b2566fbcc299e674",
                "891d93797055bdd209215e8876ef93018509cfee018ed1b5ad99e851502f61d5"),
    "ofd_locks": ("c0fd46d79bd0ae3b14ec1cb991d428b1472d070db12febe9bfa8fa4d88f52213",
                  "fbe2721ab7149f8c0d62a390605a8044273a760da2069bb1a5b2503764cefa37",
                  "f2ee2aae825da62cf04c0ce6ae54862750b28fad3427169408308ad813aa79b1"),
    "posix_locks": ("6bd9805fa1671751e1faf188ac373a92c01ef31c535ad400e319c15a540af047",
                    "fbe2721ab7149f8c0d62a390605a8044273a760da2069bb1a5b2503764cefa37",
                    "5055f59904f8c0358d2704f75b63498c38cc3655e9f7f2bbaf41912df045f718"),
    "fcntl_owner": ("e4003a5d0364bd746ad9ee76162e1689963d6aa2ec5e857d4f290a67b6e2ac95",
                    "eef80d225d3d7a3a0def58101c1259931394b1adf23c81687ad78aedd423d841",
                    "8ff6ac02ccd19c831dc304c9ec788b1900c8e89391ec2bb139fcf2fae500414a"),
    "file_status": ("7f75332ba71f4f7cc2168146e7d2e26ce83f5d253feb91491840481b1c542ae8",
                    "986e4d01e558513e3c1045ace77db551dd5e0f246bb961c3cb381e3ac41e4c27",
                    "0026805d5d962fa35a7a54599241db59425c79cb61a08a701aa7a06c4b301e74"),
    "nonblock_open": ("d4de0f87fabd20cd1d2a7819d274f3ec8bae0fd907a02cc143d8e92d62d1b457",
                    "e8e9aa2589e133b93985ee2b1e0f71400df4125d95dc01653cd09b10c4a2c6cb",
                    "0026805d5d962fa35a7a54599241db59425c79cb61a08a701aa7a06c4b301e74"),
    "fd_queries": ("d110eea2122c3a51023adf20cd7dde9685e3085d6b38f892ffcdc85494d5ac57",
                    "97938a5e6e0ac1fad895c70eae48660d209e374bb74a112d1707e71b8f240ea1",
                    "cc0ee21e5cfea050d32c82f39613499f3bf2fd9a35da2e6cd813f9af50969929"),
    "ram_advice": ("ba74b9d528c833bc2f9fefdfba7d48fee62d82c34c898a9384569ebdf2c2bad9",
                    "97938a5e6e0ac1fad895c70eae48660d209e374bb74a112d1707e71b8f240ea1",
                    "19099155560cc3c7150062feff0fd043af3dfabed5463d526836736d90a5bfe8"),
    "metadata_route": ("41abee7a441ea68a1a0bdce722695211aa59589ec41109987c689763c92817b3",
                    "97938a5e6e0ac1fad895c70eae48660d209e374bb74a112d1707e71b8f240ea1",
                    "312ad6c15579309fe843e9bc24e55ede695015fa12ce99c8c65a5635ca1d87a0"),
    "memfd_shrink": ("d5ced4d10c5ee19764fa9224c829cc490cadcb91a7ed05059ca8e751e7e893da",
                    "a960e26f5e7b1e2e2b008310d171e4630a37830f1589fa2e433fed3009e6da11",
                    "312ad6c15579309fe843e9bc24e55ede695015fa12ce99c8c65a5635ca1d87a0"),
    "memfd_write": ("46231e89a2b91bccfc56a96103c74ffc3dc0fa63eee388cfdc2a38d32e2ab55c",
                    "20e48efd43f1979f79750fdfeb92fec7632c66adf8d6bffe66ec5e7a1f1c2908",
                    "79c9985144f8fbf085171f3028aec13cf2d6eb5634b57a0d7219d3989ae74d2d"),
    "memfd_grow": ("46231e89a2b91bccfc56a96103c74ffc3dc0fa63eee388cfdc2a38d32e2ab55c",
                    "dfba5a0d41ccbc267598b07ee6cb4a67c62a974f74fdb414ef7368ff8ad3fab9",
                    "3be0e5c62cfede96e4e54cd22b221600d5aae1df0a76471d68695492436b573f"),
    "memfd_exec": ("46231e89a2b91bccfc56a96103c74ffc3dc0fa63eee388cfdc2a38d32e2ab55c",
                    "2c07c516b61d2336a7f8fe10b3e76e7fb10571afb205043ecb0f63125be8ba1b",
                    "2ab74e7915e9dc609e617fab246fc4d9e5d9b6e96952bc6f9acc39c32665c93a"),
    "open_status": ("84d522403d7a1413f3e9107e8b9c9ce781f2c3cbf85636f4c56cccdc9578805e",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "c31d8cc4af1c20d2fcba6800d79cf5d28e22218be4942c92baca6b26cfe1eafb"),
    "priorities": ("84d522403d7a1413f3e9107e8b9c9ce781f2c3cbf85636f4c56cccdc9578805e",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "d22194a2d9fe067ee75d367a67ad6863b01368d9ae20382abc6712a577e668cf"),
    "scheduler_policy": ("84d522403d7a1413f3e9107e8b9c9ce781f2c3cbf85636f4c56cccdc9578805e",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "20a020d467fdd21201cdbb43a14fb294156c28789a7f7a8a73a6e81156b37767"),
    "scheduler_attr": ("84d522403d7a1413f3e9107e8b9c9ce781f2c3cbf85636f4c56cccdc9578805e",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "39e57fd8f04aa33da6676918b4471b4eca96f7e1abe34bb1d1af7ba0bee30f7b"),
    "scheduler_cpu": ("84d522403d7a1413f3e9107e8b9c9ce781f2c3cbf85636f4c56cccdc9578805e",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "006447c0c664d8bd4d5d8924e92d058a55d8d0a0f5d206cdbaa2c45b8620bbbd"),
    "thread_addresses": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "db1a522ef083106e081a96039fa0d59a801da992d6112ebc22524588459ba60f"),
    "futex_words": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "9f124db0b27a7c30a7abf0f4bddf7efd7b88a3754e838e0edf3ac0cb16250802"),
    "futex_vector": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "c3df89d98909a71276d5f903e777e46bee9a5ef3d109bd3536bd0178b715a08d"),
    "capabilities": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "f3af3e1c157a74bd5b53e6bec7e26e8671ed9cfe0cef956fd9a0a2788f87d11a"),
    "identity_controls": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "79fb0892cda49949b2b1df49a34ee1a8a349a2df7a25ca3d9cb6c69515ad840b"),
    "chown": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "fb25fac31853bfa02a5a35a20d2a6f041ce14a393c3b6ecb530688206d098ebd"),
    "child_processes": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "2dbee5271acd458629c396c33afd3f002853bbcd2c3d2963480af45573b0a671"),
    "process_vm": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "311a02533c0bc0fd90a5b34c466675d14aa85a06e13847b4c6ccefd62fa9c611"),
    "process_ops": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "26e98d2df53fee854745fb3fe4ba72e3ada6b4641146bed749ce32ea36d9371b"),
    "rseq": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "e90451940be4fa02ad578eafef575eda914b86c1ce4a8aa50c77db000c8113b4"),
    "sigaltstack": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "96343d862b37c5daad79bf469112a93da8e94d0bde621d0aa2c6b90e6b4c0329"),
    "resident_pages": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "61882219f305669e6066fb0493d64e817fbf66d13cf6c96fd8568af5bad75676"),
    "madvise": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "92bc56ef5e9557e80ae6466978c618f48b9484a02df4ecb376cc74202f3be3ca"),
    "page_locks": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "b650b2b72c6669588e9f942f03403e236141530dde3443eb0fc037915805b09d"),
    "mempolicy": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "2e833c0fe082978bf819097530826738adb78f2e96bb10c835d732871267f7d8"),
    "mbind": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "941cfc0a51d4c0b1f77eb568427992ef06102af0e8a533cdf22305a5fca226ac"),
    "move_pages": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "7a96809c5fb6adcfeac56831f0488b86766ac2c4697176a48efb3cc788c66562"),
    "home_node": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "5cc36dec650190a290c2b278b5644b9e851f7ffbd9cde552ed328ed85d100da5"),
    "migrate_pages": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "cd240e0e8f1492e22cfad1144f9faf33fa0577f3e4fb5de6de9de7b80beb11bd"),
    "kcmp": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "d1b8f25d22a76b4becaf86e20606fc7d435801f2efe5525634edfa211e2d5446"),
    "memlock_limit": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "4b41e33fd1afe0333061b25b1e3bdeb0b738f2b9c98607956b5203239c9771ff"),
    "lockall": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "055434e780308105cc8be02d60d57aca615c3eadc516745666f4aa43fc8f775b"),
    "sysfs": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "bca90360d4a50d6e7bbd52c4d0e26a20494ebe276ea61347654a8c7eecd5feb3"),
    "personality": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "6a16caa7d633d13cabbe8df8ab9c0fbd607f42b2d6d6962ab06750cd546897b8"),
    "membarrier": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "f5ccbc3f792fc4d7d794780bd667e7b416e9e5a09dda37f731873fb0e97583be"),
    "itimer": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "c2217cc66ad220cb2c624c61576bba64dc4bccb9223480b699c50a48048c7597"),
    "accounting_ops": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
                    "3bf5a2365781d4e4348541abbebcb37291ab8150e7015ce220f4b72fbb902803"),
    "cachestat": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
                    "34d87075e572fd23115d483fab3e83a129333647cce81bec64122a10fc7af0b9"),
    "file_attr": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
                    "efa818aaa0ddacf8f320e8620ea941177fa5e8afe712f1c86bb785b3657765f3"),
    "file_attr_path": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
                    "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
                    "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
                    "fb91a863f74c1c46bd3ec7cdc8eccc34513fad2715e5e7db83cc085bc0eacff3"),
    "listmount": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "eeea95939e149c3c4a0d57e6c1ab328f9aba6d0d139439f113903d0161d25609"),
    "statmount": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "e1d2fd8fbf5647e6db8b55f6b5a2067df4d9f2eb0aed868141af693d567ca038"),
    "listns": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "0211cf697c8b4cd071ebf11a1cbb6d67cb6a26362dfd0c76ae7f291b33bb7908"),
    "file_handle": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "504e1152f7d4eaa331b2b5e5e7e3d5835033b8ed36ad138caa16368deac76243"),
    "ustat": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "095db79d8596b9c56b8cc08e424a9df881c538afd028d95a09582316fc3bb5af"),
    "memory_seal": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "d03c763cb2bb57f3193e23182d6bf4ce4891f5a3a7360b0e5e444619d31c2157"),
    "task_policy": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "2ed51fac0d33ad81a21b5fa5c6329399a51a4e66973f0a048b6e99163ab9c779"),
    "private_resources": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "aa2ababec8cd345d5656a2f32d5c94c51107d4950ff461b276b1e5d0a57fb893"),
    "mdwe": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "0adb4dfc1502fd34029fe42b8303e0ea5b657a604a306a203c491275d506403a"),
    "semaphore": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "bbcd81c814031e6f33a5f240272985835a0871d62c0d69834bb62fb2812f061c"),
    "semop": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "1205d742dd84f94af7dfb11e1f05cfc47a23bd85f6a0f56b88e1c1227f937ea9"),
    "sem_undo": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "842fc3790fcd108a830c6eedf4e4e104f287d69036940d77d34f5926a8836c25"),
    "sem_metadata": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "a3be8c18d22e2f52d4d8b77a46f20a19aedb5d809e0e50367e27fd89e75f2885"),
    "sem_info": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "08c47bf8429ce86d96485b8ca3c9cff18fb5a32c842775665ecee7d6938630b5"),
    "msg_queue": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "47e61884b98156310231663033f2aa245406d2e787069d890b0860cf793846f8"),
    "msg_send": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "a113c6d22bbe5215427c2da97a24810bfd38a58bf97cea3efffd10aa5ecfcaee"),
    "msg_receive": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "78b2a32bbbe021e4785f42e913b79f0973783bf5965948645ee44a7ff99b41ba"),
    "msg_info": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "e851add19fd3b3ecc35772daa01cc2be95567585016f44ffbb6b2092af935a36"),
    "msg_copy": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "0bda5efd3f367f5d9529b366523151618d4b8b257891ffd7633da18fdbf30633"),
    "msg_key": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "8b303306cfc5f67cb71f625d48ecc911cc992a82d018a8a3c0f3aa5668ea058c"),
    "shm_segment": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "110a9f05fba8bcd6462b61b0dd0ae81064cc2b31769ddb03b979dd0fbb305662"),
    "shm_info": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "d9f01e03fd6437e17a0973a9c8e7ee8105174a5b5a4057a056dfc52f1a121db0"),
    "sem_key": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "1feb569222fd6b3cb89224e3e400f4cd389d1c05ab1a708326b274d86d325f91"),
    "shm_lock": ("9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "62619f0e57a9be235af391e717956e04fe4acc76fd3c8822a3588365d5755fed"),
    "posix_timer": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "21d8b2d5093c1fabda33c6d3a140c0f9f91ce2e99c841f3db1ed22d93d134540"),
    "timer_disarm": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "d6013442aa15e208ecff74d44b76d618dcffdb52ed963c7f1ffd96593e4769be"),
    "zero_sleep": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "f8776fc75721294fd8c8d123b65cfbd620021ffb9356cbb0ddd3316abb258650",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "process_advice": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "82b0a0e91ae2bd7b1332d1acb6b5fbafbb724a87ad7d7f88a2d27ac468e65c3f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "pidfd_signal": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "30c3fe603449d51b6f4d9e2bf3a82b429d434ce0f178328ab7078bd0b2078e64",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "queued_signals": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "473b23f1aa36ba8ce0b034262f35d52076bc95ecd99e6b13fb3d60a4950be607",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "keep_caps": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "9d4577ebd0345fb1c76b8ff3edb65fe842e66d7f7c4fe61d01c75b182015e870",
                    "188f670e5f6103051cf199a24cc7dfb86517481655223b06a65183ef26768db2",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_counter": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "83f643dc357a5e322be3c8837e0cee01c0e037e01f837497e4635bb3e6ba9aed",
                    "981e725d1802ad6be19b853fecb2283ffedc5632f6a4f441b3e09ada3a9f31f4",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_vectors": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "83f643dc357a5e322be3c8837e0cee01c0e037e01f837497e4635bb3e6ba9aed",
                    "891ec13edf1ba73cb934f1d47e07399ccfd1dcb4a3f72ad761d7e262d878c72f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_poll": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "91c0dcaaeab807651126907c65e782fe5eb483885864f135f83e985293f19662",
                    "46c4ae77892549ef3eb0f5d7c1cd9af5c6144c4dc809892c3da482760669c71f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_pwait": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "91c0dcaaeab807651126907c65e782fe5eb483885864f135f83e985293f19662",
                    "6621f5746ace00b4a7cb2b8949f0af52e1513acfcb58fbb75cd142c45a3a06f4",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_oneshot": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "91c0dcaaeab807651126907c65e782fe5eb483885864f135f83e985293f19662",
                    "e28c0ea720467bf93a79aebe11eabba1b1795402a6c90e102397c0b36206cb4c",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_edge": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "91c0dcaaeab807651126907c65e782fe5eb483885864f135f83e985293f19662",
                    "f0ce34dcf016eb6a241a65db2987d836fb20a4a4e84ae30dcd18a68878e53011",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_pollfd": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "91c0dcaaeab807651126907c65e782fe5eb483885864f135f83e985293f19662",
                    "443557766e24f4ff9eb57dc9a1a9d9e0c0135dd5ba6d07080fcd4da763b91d8d",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "timerfd": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "cd134b92a961239234b3732e1f9dc2773955de23a20ed8c044f96579f0cafb31",
                    "011aaa2c5e0e66eebe1115cec9796fdc085bdd9aea748617b240d7245f96b46e",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "signalfd": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "48bcc85b0703d5772d88c9db0ea9786777731c75aa469328c6ed8c11de623cab",
                    "3bcabc9dd53261b046cf804e101720d2ea6a9cbebfb8b6eb1f08c75dcf4f12a5",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_select": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "48bcc85b0703d5772d88c9db0ea9786777731c75aa469328c6ed8c11de623cab",
                    "792e69875b140a445c2ecc3983c118d4b97e7369c51b2d6e64d85f728c898359",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3"),
    "event_ops": ("18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1",
                    "48bcc85b0703d5772d88c9db0ea9786777731c75aa469328c6ed8c11de623cab",
                    "9d0b562221e6bee64efb0f7779fe45db322df4c68ca68df0809066aebfd37fb5",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "149342d725d11aeeff3ac8cc8d5aa2bafe7752aab6aaba2084d2420e37ca2ec3",
                    "8af9390921ceb7eb48eee6fae6e6768cd07283c0152d2198bd06a822bbc625b4"),
    "pipe_pair": ("62c8c7f810f882618a31709989f9f2aa55a410fb97502c1f279d6c8984e5bcff",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "9d0b562221e6bee64efb0f7779fe45db322df4c68ca68df0809066aebfd37fb5",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "296797528f35ffa0d9fc7287c51f08aa592c7931bbe3c5a7761c6e623d20d73a"),
    "pipe_vectors": ("62c8c7f810f882618a31709989f9f2aa55a410fb97502c1f279d6c8984e5bcff",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "9d0b562221e6bee64efb0f7779fe45db322df4c68ca68df0809066aebfd37fb5",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "7f29d04e5dd670a7372e2c687d5e08886189e3d835318bc6401b2806f54bd70a"),
    "pipe_splice": ("62c8c7f810f882618a31709989f9f2aa55a410fb97502c1f279d6c8984e5bcff",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "9d0b562221e6bee64efb0f7779fe45db322df4c68ca68df0809066aebfd37fb5",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "05ee45d9cd4fe4df677c484fb0443d54080a90adf737cae72548b0cfb6a18fab"),
    "pipe_vmsplice": ("62c8c7f810f882618a31709989f9f2aa55a410fb97502c1f279d6c8984e5bcff",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "9d0b562221e6bee64efb0f7779fe45db322df4c68ca68df0809066aebfd37fb5",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "3e3d16f6bd20a6f5cf59109375f47bbe22a93b5db817a5c1f6cc1ce233a1b0a2"),
    "pipe_control": ("62c8c7f810f882618a31709989f9f2aa55a410fb97502c1f279d6c8984e5bcff",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "c1a4ee4d86f28e2008ddca47ff4f8fa4edae94da124d587d82302489093c953f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "52e2f864371519dd23375cd76d7f80fdfc4074722201c814271b5ea8ffb5c01c"),
    "inotify_init": ("62c8c7f810f882618a31709989f9f2aa55a410fb97502c1f279d6c8984e5bcff",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "c1a4ee4d86f28e2008ddca47ff4f8fa4edae94da124d587d82302489093c953f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "ced01b0824ea17bcd17362d0ac29a9ec86c89af293e1463dd1e7a3163c63750f"),
    "inotify_watch": ("d656708cf9744817072c8cde3af2a52115abf4ea37471a0d7915c39c59b1b742",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "c1a4ee4d86f28e2008ddca47ff4f8fa4edae94da124d587d82302489093c953f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "8d5970856f2a7feb9962a371a27fbde00ac5927085a84d7367b720a64435f21d"),
    "inotify_oneshot": ("a4478957136cea603c01afd367466442ffd6757a25198374dc4c55baa89d1121",
                    "9ebdbfa49d1e1bd74ad398fbf28e78caff55811a6ef9d97419a87e5c9739b284",
                    "c1a4ee4d86f28e2008ddca47ff4f8fa4edae94da124d587d82302489093c953f",
                    "0f9d63424dcc1db4e30a03d36c16697fbef67b72918654a25a7914a236aad1b5",
                    "5936574aa79899d09459027cc1bbd20276bccf964b72ae33d81b07648af57ff1",
                    "461ca0fea20844a1dca97caaeeef5fc59f81e5adf8dcedc1cbd9fd4c7f05989d"),
}


def source(profile="mknod"):
    require(profile in OBJECTS, "unknown split file profile")
    parent = signals.compose()
    require(digest(parent) == "76ec5e8ce88bf7a25da0f236173af36ad60233a67f2913cb7efb7c81f5d5305a",
            "signal frame drift")
    pair = node.augment(*split.partition(parent))
    stage = tuple(OBJECTS).index(profile)
    if stage >= 1:
        import build_disk_init_memfd as memfd
        pair = memfd.augment(*pair)
    if stage >= 2:
        import build_disk_init_tmpfile as tmpfile
        pair = tmpfile.augment(*pair)
    if stage >= 3:
        import build_disk_init_linkat as linkat
        pair = linkat.augment(*pair)
    if stage >= 4:
        import build_disk_init_hardlinks as links
        pair = links.augment(*pair)
    if stage >= 5:
        import build_disk_init_utimes as times
        pair = times.augment(*pair)
    if stage >= 6:
        import build_disk_init_xattr as xattr
        pair = xattr.augment(*pair)
    if stage >= 7:
        import build_disk_init_xattrat as at
        pair = at.augment(*pair)
    if stage >= 8:
        import build_disk_init_metadata_ops as metadata
        import build_disk_init_ofd_locks as ofd
        pair = ofd.augment(*metadata.augment(*pair))
    if stage >= 9:
        import build_disk_init_posix_locks as posix
        pair = posix.augment(*pair)
    if stage >= 10:
        import build_disk_init_fcntl_owner as owner
        pair = owner.augment(*pair)
    if stage >= 11:
        import build_disk_init_file_status as status
        pair = status.augment(*pair)
    if stage >= 12:
        import build_disk_init_nonblock_open as nonblock
        pair = nonblock.augment(*pair)
    if stage >= 13:
        import build_disk_init_fd_queries as queries
        pair = queries.augment(*pair)
    if stage >= 14:
        import build_disk_init_ram_advice as ram
        pair = ram.augment(*pair)
    if stage >= 15:
        import build_disk_init_metadata_route as route
        pair = route.augment(*pair)
    if stage >= 16:
        import build_disk_init_memfd_shrink as shrink
        pair = shrink.augment(*pair)
    if stage >= 17:
        import build_disk_init_memfd_write as writes
        pair = writes.augment(*pair)
    if stage >= 18:
        import build_disk_init_memfd_grow as growth
        pair = growth.augment(*pair)
    if stage >= 19:
        import build_disk_init_memfd_exec as execution
        pair = execution.augment(*pair)
    if stage >= 20:
        import build_disk_init_open_status as ostatus
        pair = ostatus.augment(*pair)
    if stage >= 21:
        import build_disk_init_priorities as priority
        pair = priority.augment(*pair)
    if stage >= 22:
        import build_disk_init_scheduler_policy as policy
        pair = policy.augment(*pair)
    if stage >= 23:
        import build_disk_init_scheduler_attr as attributes
        pair = attributes.augment(*pair)
    if stage >= 24:
        import build_disk_init_scheduler_cpu as cpu_policy
        pair = cpu_policy.augment(*pair)
    if stage >= 25:
        import build_disk_init_thread_addresses as addresses
        pair = addresses.augment(*pair)
    if stage >= 26:
        import build_disk_init_futex_words as futex
        pair = futex.augment(*pair)
    if stage >= 27:
        import build_disk_init_futex_vector as vector
        pair = vector.augment(*pair)
    if stage >= 28:
        import build_disk_init_capabilities as caps
        pair = caps.augment(*pair)
    if stage >= 29:
        import build_disk_init_identity_controls as identity_changes
        pair = identity_changes.augment(*pair)
    if stage >= 30:
        import build_disk_init_chown as chown_ops
        pair = chown_ops.augment(*pair)
    if stage >= 31:
        import build_disk_init_child_processes as child_ops
        pair = child_ops.augment(*pair)
    if stage >= 32:
        import build_disk_init_process_vm as self_io
        pair = self_io.augment(*pair)
    if stage >= 33:
        import build_disk_init_process_ops as processes
        pair = processes.augment(*pair)
    if stage >= 34:
        import build_disk_init_rseq as rseq
        pair = rseq.augment(*pair)
    if stage >= 35:
        import build_disk_init_sigaltstack as sigaltstack
        pair = sigaltstack.augment(*pair)
    if stage >= 36:
        import build_disk_init_resident_pages as resident_pages
        pair = resident_pages.augment(*pair)
    if stage >= 37:
        import build_disk_init_madvise as madvise
        pair = madvise.augment(*pair)
    if stage >= 38:
        import build_disk_init_page_locks as page_locks
        pair = page_locks.augment(*pair)
    if stage >= 39:
        import build_disk_init_mempolicy as mempolicy
        pair = mempolicy.augment(*pair)
    if stage >= 40:
        import build_disk_init_mbind as mbind
        pair = mbind.augment(*pair)
    if stage >= 41:
        import build_disk_init_move_pages as move_pages
        pair = move_pages.augment(*pair)
    if stage >= 42:
        import build_disk_init_home_node as home_node
        pair = home_node.augment(*pair)
    if stage >= 43:
        import build_disk_init_migrate_pages as migrate_pages
        pair = migrate_pages.augment(*pair)
    if stage >= 44:
        import build_disk_init_kcmp as kcmp
        pair = kcmp.augment(*pair)
    if stage >= 45:
        import build_disk_init_memlock_limit as memlock_limit
        pair = memlock_limit.augment(*pair)
    if stage >= 46:
        import build_disk_init_lockall as lockall
        pair = lockall.augment(*pair)
    if stage >= 47:
        import build_disk_init_sysfs as sysfs
        pair = sysfs.augment(*pair)
    if stage >= 48:
        import build_disk_init_personality as personality
        pair = personality.augment(*pair)
    if stage >= 49:
        import build_disk_init_membarrier as membarrier
        pair = membarrier.augment(*pair)
    if stage >= 50:
        import build_disk_init_itimer as itimer
        pair = itimer.augment(*pair)
    if stage >= 51:
        import build_disk_init_accounting_ops as accounting_ops
        pair = accounting_ops.augment(*pair)
    if stage >= 52:
        import build_disk_init_cachestat as cachestat
        pair = cachestat.augment(*pair)
    if stage >= 53:
        import build_disk_init_file_attr as file_attr
        pair = file_attr.augment(*pair)
    if stage >= 54:
        import build_disk_init_file_attr_path as file_attr_path
        pair = file_attr_path.augment(*pair)
    if stage >= 55:
        import build_disk_init_listmount as listmount
        pair = listmount.augment(*pair)
    if stage >= 56:
        import build_disk_init_statmount as statmount
        pair = statmount.augment(*pair)
    if stage >= 57:
        import build_disk_init_listns as listns
        pair = listns.augment(*pair)
    if stage >= 58:
        import build_disk_init_file_handle as file_handle
        pair = file_handle.augment(*pair)
    if stage >= 59:
        import build_disk_init_ustat as ustat
        pair = ustat.augment(*pair)
    if stage >= 60:
        import build_disk_init_memory_seal as memory_seal
        pair = memory_seal.augment(*pair)
    if stage >= 61:
        import build_disk_init_task_policy as task_policy
        pair = task_policy.augment(*pair)
    if stage >= 62:
        import build_disk_init_private_resources as private_resources
        pair = private_resources.augment(*pair)
    if stage >= 63:
        import build_disk_init_mdwe as mdwe
        pair = mdwe.augment(*pair)
    if stage >= 64:
        import build_disk_init_semaphore as semaphore
        pair = semaphore.augment(*pair)
    if stage >= 65:
        import build_disk_init_semop as semop
        pair = semop.augment(*pair)
    if stage >= 66:
        import build_disk_init_sem_undo as sem_undo
        pair = sem_undo.augment(*pair)
    if stage >= 67:
        import build_disk_init_sem_metadata as sem_metadata
        pair = sem_metadata.augment(*pair)
    if stage >= 68:
        import build_disk_init_sem_info as sem_info
        pair = sem_info.augment(*pair)
    if stage >= 69:
        import build_disk_init_msg_queue as msg_queue
        pair = msg_queue.augment(*pair)
    if stage >= 70:
        import build_disk_init_msg_send as msg_send
        pair = msg_send.augment(*pair)
    if stage >= 71:
        import build_disk_init_msg_receive as msg_receive
        pair = msg_receive.augment(*pair)
    if stage >= 72:
        import build_disk_init_msg_info as msg_info
        pair = msg_info.augment(*pair)
    if stage >= 73:
        import build_disk_init_msg_copy as msg_copy
        pair = msg_copy.augment(*pair)
    if stage >= 74:
        import build_disk_init_msg_key as msg_key
        pair = msg_key.augment(*pair)
    if stage >= 75:
        import build_disk_init_shm_segment as shm_segment
        pair = shm_segment.augment(*pair)
    if stage >= 76:
        import build_disk_init_shm_info as shm_info
        pair = shm_info.augment(*pair)
    if stage >= 77:
        import build_disk_init_sem_key as sem_key
        pair = sem_key.augment(*pair)
    if stage >= 78:
        import build_disk_init_shm_lock as shm_lock
        pair = shm_lock.augment(*pair)
    if stage >= 79:
        import build_disk_init_posix_timer as posix_timer
        pair = posix_timer.augment(*pair)
    if stage >= 80:
        import build_disk_init_timer_disarm as timer_disarm
        pair = timer_disarm.augment(*pair)
    if stage >= 81:
        import build_disk_init_zero_sleep as zero_sleep
        pair = zero_sleep.augment(*pair)
    if stage >= 82:
        import build_disk_init_process_advice as process_advice
        pair = process_advice.augment(*pair)
    if stage >= 83:
        import build_disk_init_pidfd_signal as pidfd_signal
        pair = pidfd_signal.augment(*pair)
    if stage >= 84:
        import build_disk_init_queued_signals as queued_signals
        pair = queued_signals.augment(*pair)
    if stage >= 85:
        import build_disk_init_keep_caps as keep_caps
        pair = keep_caps.augment(*pair)
    if stage >= 86:
        import build_disk_init_event_counter as event_counter
        pair = event_counter.augment(*pair)
    if stage >= 87:
        import build_disk_init_event_vectors as event_vectors
        pair = event_vectors.augment(*pair)
    if stage >= 88:
        import build_disk_init_event_poll as event_poll
        pair = event_poll.augment(*pair)
    if stage >= 89:
        import build_disk_init_event_pwait as event_pwait
        pair = event_pwait.augment(*pair)
    if stage >= 90:
        import build_disk_init_event_oneshot as event_oneshot
        pair = event_oneshot.augment(*pair)
    if stage >= 91:
        import build_disk_init_event_edge as event_edge
        pair = event_edge.augment(*pair)
    if stage >= 92:
        import build_disk_init_event_pollfd as event_pollfd
        pair = event_pollfd.augment(*pair)
    if stage >= 93:
        import build_disk_init_timerfd as timerfd
        pair = timerfd.augment(*pair)
    if stage >= 94:
        import build_disk_init_signalfd as signalfd
        pair = signalfd.augment(*pair)
    if stage >= 95:
        import build_disk_init_event_select as event_select
        pair = event_select.augment(*pair)
    if stage >= 96:
        import build_disk_init_event_ops as event_ops
        pair = event_ops.augment(*pair)
    if stage >= 97:
        import build_disk_init_pipe_pair as pipe_pair
        pair = pipe_pair.augment(*pair)
    if stage >= 98:
        import build_disk_init_pipe_vectors as pipe_vectors
        pair = pipe_vectors.augment(*pair)
    if stage >= 99:
        import build_disk_init_pipe_splice as pipe_splice
        pair = pipe_splice.augment(*pair)
    if stage >= 100:
        import build_disk_init_pipe_vmsplice as pipe_vmsplice
        pair = pipe_vmsplice.augment(*pair)
    if stage >= 101:
        import build_disk_init_pipe_control as pipe_control
        pair = pipe_control.augment(*pair)
    if stage >= 102:
        import build_disk_init_inotify_init as inotify_init
        pair = inotify_init.augment(*pair)
    if stage >= 103:
        import build_disk_init_inotify_watch as inotify_watch
        pair = inotify_watch.augment(*pair)
    if stage >= 104:
        import build_disk_init_inotify_oneshot as inotify_oneshot
        pair = inotify_oneshot.augment(*pair)
    if stage >= 55:
        original = b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
        dense = b"hia-asm.v1 hepta.hia.program.edge.v1 selfhost_elf\n"
        require(all(s.startswith(original) for s in pair[1:]), "unexpected provider header")
        frame_source = pair[0]
        if view_edge(profile):
            parent = b"hia-asm.v1 hepta.hia.program.userviews.v1 selfhost_elf\n"
            require(frame_source.startswith(parent), "unexpected user-view frame header")
            frame_source = b"hia-asm.v1 hepta.hia.program.viewedge.v1 selfhost_elf\n" + frame_source[len(parent):]
        return (frame_source, *(dense + s[len(original):] for s in pair[1:]))
    return pair


SELECT_FRAME = "ca8ae4f8841d2b439aea879655088f0ba68bd015af951fe834e1452e9eba4adb"
EDGE_SELECT_FRAME = "1221db9ec50da35174a36d52a863caae291450e1836c26e61218bb73904ad373"


def view_edge(profile):
    return tuple(OBJECTS).index(profile) >= tuple(OBJECTS).index("posix_timer")


def task_compiler_sha(profile):
    if view_edge(profile):
        from rebuild_disk_init_viewedge import COMPILER as viewedge
        return viewedge
    return split.task.COMPILER


def descriptor_edges(profile):
    return tuple(OBJECTS).index(profile) >= tuple(OBJECTS).index("signalfd")


def scalar_edges(profile):
    return tuple(OBJECTS).index(profile) >= tuple(OBJECTS).index("event_pwait")


def owner_edges(profile):
    return tuple(OBJECTS).index(profile) >= tuple(OBJECTS).index("event_counter")


def edge_select(profile):
    # Preserve earlier profiles and keep the message queues below the fixed GDT.
    return tuple(OBJECTS).index(profile) >= tuple(OBJECTS).index("msg_queue")


def select_frame(profile):
    import disk_init_select
    raw = disk_init_select.compose()
    if not edge_select(profile):
        return raw
    head = b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
    require(raw.startswith(head), "unexpected select frame header")
    source = b"hia-asm.v1 hepta.hia.program.edge.v1 selfhost_elf\n" + raw[len(head):]
    require(digest(source) == "752e5f5c18d6a8f14990a271fcfd2e1ff8135307d501eea9707801474a891871",
            "select frame source changed")
    return source


def compiler_sha(profile):
    return EDGE_COMPILER if tuple(OBJECTS).index(profile) >= tuple(OBJECTS).index("listmount") else COMPILER


def frame(profile="mknod"):
    return source(profile)[0]


def build(directory, compiler, disjoint, profile="mknod"):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == task_compiler_sha(profile) and digest(disjoint.read_bytes()) == compiler_sha(profile),
            "split compiler identity")
    sources = source(profile)
    expected = OBJECTS[profile]
    require(len(sources) == len(expected) and len(expected) in (2, 3, 4, 5, 6), "unexpected file partition")
    raw = compile_bridge(compiler, sources[0])
    others = [compile_bridge(disjoint, s) for s in sources[1:]]
    require(sources == source(profile) and tuple(map(digest, (raw, *others))) == expected,
            "split object drift")
    info = dict(compiler_sha256=compiler_sha(profile), frame=split.measure(sources[0]), files=split.measure(sources[1]))
    if profile != "mknod":
        info["profile"] = profile
    paths = []
    for index, data in enumerate(others, 1):
        kind = ("file", "metadata", "process", "accounting", "event")[index - 1]
        path = directory / f"native/{101 + index}-{kind}-ops.o"
        path.write_bytes(data)
        paths.append(path)
        (directory / f"{kind}-ops.hepta").write_bytes(sources[index])
        item = dict(source_sha256=digest(sources[index]), object_sha256=expected[index])
        if index == 1:
            info.update(item)
        else:
            info[kind] = dict(item, shape=split.measure(sources[index]))
    return raw, paths, info


def verify_metadata(image, info):
    profile = info.get("profile", "mknod")
    expected = OBJECTS[profile]
    require(info.get("compiler_sha256") == compiler_sha(profile), "provider compiler drift")
    require(("metadata" in info) == (len(expected) >= 3)
            and ("process" in info) == (len(expected) >= 4)
            and ("accounting" in info) == (len(expected) >= 5)
            and ("event" in info) == (len(expected) == 6), "metadata profile mismatch")
    if len(expected) == 2:
        return
    sources = source(profile)
    require(len(sources) == len(expected), "provider count changed")
    for index, unit in enumerate(sources[2:], 2):
        kind = ("metadata", "process", "accounting", "event")[index - 2]
        extra = info[kind]
        obj = image / f"native/{101 + index}-{kind}-ops.o"
        require(extra["shape"] == split.measure(unit)
                and (image / f"{kind}-ops.hepta").read_bytes() == unit
                and digest(unit) == extra["source_sha256"]
                and digest(obj.read_bytes()) == extra["object_sha256"] == expected[index],
                f"{kind} identity")
