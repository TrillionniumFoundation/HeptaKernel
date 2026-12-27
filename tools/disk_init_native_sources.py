# SPDX-License-Identifier: GPL-2.0-only
"""Compile the unchanged disk-init providers directly from their HIA programs."""
from dataclasses import dataclass
from hashlib import sha256

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_elf_export as exports

DIRECTORY = "rebuilt-native"
ENTRY = ("syscall-capture", "user-frame", "irq-user")


@dataclass(frozen=True)
class Provider:
    filename: str
    profile: str
    source: str
    source_sha256: str
    object_sha256: str
    export: str = ""
    raw_sha256: str = ""


# All target digests are from the runtime102 provider manifest.
COMPILERS = {
    "anoncall": "73196576952764fbe49bc92a97fd451590a05608049008692fbf4260d739d594",
    "bootcall": "312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d",
    "disjoint": "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07",
    "irq-user": "d088b932587f56688175e44ef68108b4f81e6ea5b33cc99814154d75c37931ce",
    "kernel-tlb": "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78",
    "syscall-capture": "117f55eb36f0dacf39b236a518f2e462821ef6f579d5a28bdc30888c50b71c07",
    "timercall": "04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759",
    "user-frame": "63a2d4abc62c49df324025112c9ba1977eea6ff79c0ba2d4d39aba850d286b83"
}

SLOTS = {
    31: Provider("031-init-stack.o", "disjoint", "disk_init_start_stack.hepta",
        "921abf8743b5bc1e9d0ef2390c973e5ddaeceb6a981e0b7d3d0cd83288b258c4",
        "68c749a016577de8e7c47b5ceccf75083658678efbf1ffaf630bcb78bae51257"),
    32: Provider("032-named.o", "syscall-capture", "x86_native_syscall_dispatch.hepta",
        "1d86f69c360e01992e40c207aa85255c8190736fb65f030b6109fd5b2b962ac6",
        "79a8bdf9ed2ee76920870baf416007cd8b74766a41e9e44bc9ba00d90d99a73c",
        "native_syscall_capture",
        "5f4f0a6d6288bcc2d52f10235d6c90bf8948a5ae9f137efa91ceb5b3f100d5b9"),
    33: Provider("033-named.o", "kernel-tlb", "disk_init_syscall_setup.hepta",
        "a8f9e20ee37983bbad734ea7dc8ef68f37716ab48c29b4de1dcd84348d7595a9",
        "0040478581744119c7d04a683f96774ea7d88cd74649b8da38e2e489c160ca37",
        "native_syscall_setup",
        "57725f93f930ef24f6be6c66f2a6900309613d1c2ff4754c2d3f82cc39228ab1"),
    34: Provider("034-named.o", "kernel-tlb", "disk_init_syscall_gs.hepta",
        "15de0aadb1620f36a45c3e4802af4ad2fb5d129ee936ccef39629302659d2d8f",
        "7cd07c1f1a66c118294875d8af7f3a97c5ac856c4ab0128000005a69ec84ca47",
        "native_vfs_syscall_gs",
        "bf30d1a706feca6649184a15ed9e26e1654c9f5199a24981f937ae684cee1666"),
    35: Provider("035-named.o", "user-frame", "@user-frame",
        "d218974c3dfd6d4bf0d86a0f1d80f35d5641a5ad6c77a3700c227de982bf71de",
        "9a3c87953116a8af6ed92586f37d56be129fcf4e9daae53009ef6896f8c104d4",
        "native_enter_user",
        "11aed7a569b7c554423b578c904e501f39e0f24382141154fe951a07b413a9f6"),
    36: Provider("036-named.o", "kernel-tlb", "@snapshot",
        "1e25adfbcf330e96ba81948223a6508b65f8fd7eb009ab0023970e8c6d4ea16f",
        "01b4e2bf15dfb247a10f77b04e17796e31131120dd185cc2f6c6dc9bf7f747bb",
        "native_vfs_snapshot",
        "b7cb5faf1225c8633c4456bc1dde9e0bd9329c77b414e8c94c76d0b70001608b"),
    37: Provider("037-named.o", "kernel-tlb", "x86_idt_activate.hepta",
        "ccb63ef7fa13fd1425fa30f748ce4017b916543ad325ad314a7568f2c54ea3a1",
        "b30a11c42e6f35987135fddabe00c69df71130e10c3a52c9339dcf54d145c84f",
        "native_disk_init_idt_activate",
        "050fc9629b6d3cc73d1637477456255f300a13cf068f71da819094a747de35ed"),
    38: Provider("038-named.o", "kernel-tlb", "x86_tss_activate.hepta",
        "491ba97161c935007fb1268242a8ef10a77c569526b24286c02234ee7d2b849b",
        "a2de87a0a17a46a30110bf82433d94c63c70430df87181e3a8cbe312ba17647e",
        "native_disk_init_tss_activate",
        "9aae65423e3992af1811b17aa4555bab4c5c9bd7bb4d71e1a8f21b3404ae8424"),
    39: Provider("039-named.o", "kernel-tlb", "x86_cr3_switch.hepta",
        "66d170eb094b5ebac550c5aac8e37032c5debdf224b8b0eeff51a41d2864127b",
        "c2c97bc7f5bddd714ecc5d0414b9baaac1add4968a1c5745a251a45d25267b3e",
        "native_disk_init_cr3_reload",
        "9bb63c2f8525efca0570c6fd8caaa82df07aba94182834ac9bbe3ebc91cc13f5"),
    40: Provider("040-named.o", "kernel-tlb", "x86_pic_mask_all.hepta",
        "c854490f0b0ea654e50718b0507ba34513c43a3499de0ea8a797b12388473998",
        "b60086d95f59428323faa515571b8738237e0401c27c471dd9469ad038e30a0f",
        "native_disk_init_pic_mask_all",
        "dbfbf84d69b28c157d01054c120b1a748973079b177f1d85f3f0991e061716b8"),
    41: Provider("041-named.o", "kernel-tlb", "disk_init_stop_report.hepta",
        "a4f1ab68ee152ccc259927acec70e159a05ea4f470f0e42299a781d24a0e83e4",
        "b116436a9591aee303e6f98bf78361fbc2a6205ca5a4dcb68f493036ad1f87ed",
        "native_disk_init_stop_report",
        "c3c953735477e2ecd92699985bb9bea53f716fb75cf735fd5b4c0122d9a55e9f"),
    42: Provider("042-named.o", "irq-user", "x86_native_irq_user.hepta",
        "a0fd2237ae5f14c7ba55f0329c973e72f682a999f9cee6563f36ed08b0a2e461",
        "98dd3d8af1be71429d64a844015cc039f5e0d2193ea458db3bea2afa20951af1",
        "native_disk_init_irq_user",
        "f64f3bfe337673b4766df948fc3c841114be3c8c9d63a2eea1d062b8838834f3"),
    43: Provider("043-named.o", "kernel-tlb", "disk_init_timer_start.hepta",
        "6644511e5499d117afea30927dc94c6213959ca489edaae7437a3c0dc96fe462",
        "59ceac9cdeb1c7e48ed3efff83c00f6e3fcef3891c25304e610b8b66bf28ba80",
        "native_disk_init_timer_start",
        "cb1f690ce0d4af733974e646bc71da2642934d25ea066118b2d7106596124f81"),
    44: Provider("044-named.o", "kernel-tlb", "disk_init_timer_irq.hepta",
        "c181ff79580abcff5906376c08d1d7659aa9bfd4f25c53b36799a4bddd585b3b",
        "0e6822a027275c60df6aa7ad702e0c0065bcfb60227b90a6f9e66744c9780452",
        "native_disk_init_timer_irq",
        "0443f1b85638241f73cec6c01e31e6f0507fa620a2f1fca765d762d99d740707"),
    52: Provider("052-user-context.o", "disjoint", "disk_init_user_context.hepta",
        "6667fdca8812dfa71fdeeb2200d0aee1ddcf7cdd586d7ef84fc2cec9bf995bb3",
        "f63c1af8dcaf0ddcfc0b93bf8c11e6ccd4b8df8999dc07720cc0f31003c4b472"),
    57: Provider("057-named.o", "kernel-tlb", "disk_init_loader_alias_retire.hepta",
        "5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec",
        "e37b4c5c4c3cd3f87df38ec2f674a8f672a90b37f5e65a76a267bf13aeb8657b",
        "native_disk_init_loader_alias_retire",
        "0af7ff5e7a9bdf2c7fe0251795b53ee56d20d8b5be18d761b877aa88d5c52f62"),
    61: Provider("061-named.o", "kernel-tlb", "disk_init_arena_anon_publish.hepta",
        "8a9ee4bb19cd1e2adb6b5b937e38de016038d77020859d9e51361dd0eb4b0e6a",
        "387951bc7779ab10b7c4fb4c45dbcc826fe8adfda97c603e2170c495fe03c2f2",
        "native_disk_init_anon_publish",
        "5d714c6162be9acbed6a3d13f6f6de1890fe9c4f83d78a20b8eaf6d3b4ff384d"),
    62: Provider("062-named.o", "kernel-tlb", "disk_init_arena_anon_zero.hepta",
        "c7b800acb3d6c2d7272868778cb3c58096d25b1047b13021b523f3486e054e56",
        "ca37843779a7447775752e4b1a7c804b3c1cd02512edb069389bb887a921fd78",
        "native_disk_init_anon_zero",
        "bff99063d7c621bbb1140dfdca03d876d2a340b6c051e5adf26ac0ed583dd92f"),
    76: Provider("076-named.o", "kernel-tlb", "disk_init_usercopy_transfer.hepta",
        "b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff",
        "27a516ee19e789752b2c3b2ed38c2befe218c3eeebb1a9e5c9ecc9a1ea3d9d92",
        "native_disk_init_usercopy",
        "a6cc3e6325c344be060fcc5b2c738a0b466c6d93b69feb77c5be38b9f62cf3d7"),
    81: Provider("081-exec-start.o", "disjoint", "disk_init_exec_start.hepta",
        "6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957",
        "833b16d182c4b096e1025c41cf87f26a0bd2dd6bb6bf4a18efb3f9c069248bad"),
    82: Provider("082-stack-start.o", "disjoint", "disk_init_stack_start.hepta",
        "11441328f64cb8c15120db09d91b4b0fe3146fd4a2d6dc7d3b3f02e6c2f87e10",
        "890b6f1d84a728e7b28bf9d2a240af8ca0b1ce3f003b4aa42ef09ac0f71a87be"),
    83: Provider("083-context-start.o", "disjoint", "disk_init_context_start.hepta",
        "a6c42a597a325d8ea8a4a365c7fec35c2e50c3f49ca3b77282ecf838e3d53048",
        "c0830a098e5606a4b6d1e6ff8c7e03488041cdafc1fde359b8b95790bd2e443a"),
    85: Provider("085-anon-start.o", "anoncall", "disk_init_anon_start.hepta",
        "fe49863909dbea08cf2825a8c5a1b6e6d0968af7b47ec62ad8c79d6644ee1954",
        "adb76bbaf54e8971ee735cff6a1858a94dfe190c734035a258ea4fd4d433bd9e"),
    86: Provider("086-paging-start.o", "disjoint", "disk_init_paging_start.hepta",
        "9544bc17b13c5275c9c7c47010b2729d1ce0e44e7aa95d0576750332f9bf923c",
        "5437fe076cd63eaf90affb3a098d0cea03069b6e52efd6fb0953bea4caa99029"),
    87: Provider("087-fault-publish.o", "disjoint", "disk_init_fault_publish.hepta",
        "b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79",
        "e6618c94b7da3973b2ff5cce9342b03edfcf5c575b245b6084209b03520de32b"),
    88: Provider("088-exit-publish.o", "disjoint", "disk_init_exit_publish.hepta",
        "7a1e17eec4015544fb00465dda09c5227d4798acbd3151f55d769859623b876a",
        "03e262cfedfc566bc92174a83c50f5bee0a4ce69d67c914e9fe2c86a59142608"),
    89: Provider("089-callback-observe.o", "disjoint", "disk_init_callback_observe.hepta",
        "492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287",
        "e95d31d3e2b4c0dc0474e3c1ad1c6ec2d87f56384110a8b204c7593e743ed2c8"),
    90: Provider("090-callback-finish.o", "disjoint", "disk_init_callback_finish.hepta",
        "ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330",
        "f272dd478eaf856f9ac1f1a0e0e08f0a7a4b2a6ecc5159598efeb92284d58985"),
    92: Provider("092-activation-start.o", "bootcall", "disk_init_activation_start.hepta",
        "20a1b479107148c6d68be6923790a8ec2139ca9df86af5f137b1a734655e063a",
        "b4c75de4b08970657254fec18199fd2d34df76a7a50bf28b89526f28cd927972"),
    93: Provider("093-paging-activate.o", "bootcall", "disk_init_paging_activate.hepta",
        "809d3c68b1814af514e71def086e06d16b8f147747bcb98f6cf4a8c15eea1dbc",
        "35a2856bf291f039a70e992015694a6f6064207e51d57d4dbfa6cd16e6d37ca9"),
    94: Provider("094-descriptor-start.o", "disjoint", "disk_init_descriptor_start.hepta",
        "e072aee336f4618b47fb8ffedd76d5419ead48bbe343999d9c4a4d9d78656892",
        "3e3f728236938e9e4cbd8dd8d7f4850bddc30f0112c700723ec7526392a64714"),
    95: Provider("095-device-prepare.o", "disjoint", "disk_init_device_prepare.hepta",
        "6b7b173fb819b1108fab62a67fa779b68a241af9f43dd610a3e73fcc95727a79",
        "4671370d760c5496e6b6f7e2af95d567a18fa30bb14b9b784fd969221c56f04b"),
    96: Provider("096-import-prepare.o", "disjoint", "disk_init_import_prepare.hepta",
        "d3303260b5ef288f3b7566e902bca10cb4d377a139d81e87b71b715fe21f9957",
        "6e86dcacaace15dede3e3b188abb4590bf19631a035f53b217fc9a5884dc2abb"),
    97: Provider("097-syscall-start.o", "kernel-tlb", "disk_init_syscall_start.hepta",
        "bc0abb5d0368732de58f56659d5bb1e2b7c357857d243bca24366fada0785321",
        "567fb94051c415a506363689e82707ef5430a6895f89b17b854454d2004455d3",
        "native_disk_init_syscall_start",
        "90a32686837dcd58995cd08b2066188c34ecbdcd119ef9f02a3dcce9e0960b20"),
    98: Provider("098-timer-activate.o", "timercall", "disk_init_timer_activate.hepta",
        "0241034faa5f9a48dff1015b865cf207ad8c8d67f254d2598fb51d38c72bf580",
        "210db95c1b08bd8906638c4cd20760285d68d0f5f392c0fbef8b612e21956cac"),
    99: Provider("099-loader-alias-start.o", "kernel-tlb", "disk_init_loader_alias_retire_start.hepta",
        "1a6c169a1e9fbfd7df9df7fb0101642e31c869e0f5a898aae6eea779c40b03b8",
        "26ba471f8e976c25ba2a04c75da234dfb483e14cd34f7be26655c222e57a075a",
        "native_disk_init_loader_alias_retire_start",
        "a42a38e9f976577117a5a0efa4d855520724d139ce806721fc854522fe5b8b53"),
    100: Provider("100-callback-dispatch.o", "disjoint", "disk_init_callback_dispatch.hepta",
        "f854552c4cd42f543e643f0c79fbd2f0aafcab26ebab8975e434d19aa0bd35f1",
        "8fef3e8d4596cf3ddf0293857849c1c82d7e3d6bd3ef789a8eada55d70906a8d"),
    101: Provider("101-fault-controls.o", "kernel-tlb", "disk_init_fault_controls.hepta",
        "952c33c43fbdc99d8f5c613faa352d8e4e7403893442b831f13d37536931a2e8",
        "9651aa0e09c2762126482db5438e3fbeff64735d6f4cdddcfed2210408d27d8a",
        "native_disk_init_fault_controls",
        "dbce04ae8792d1cc4867134bf1a96238debcae17ac7e64577ca2195e3cb1b63c"),
}


def compiler_inputs(kernel, disjoint, anon=None, boot=None, timer=None, *, entries=None):
    paths = {"kernel-tlb": kernel, "disjoint": disjoint, "anoncall": anon,
             "bootcall": boot, "timercall": timer}
    if entries is not None:
        paths.update({name: entries / name / "compiler-rebuilt-2" for name in ENTRY})
    require(kernel and disjoint, "native source compiler set")
    return {name: path.resolve(strict=True) for name, path in paths.items() if path is not None}


def source(provider):
    if provider.source == "@snapshot":
        from disk_init_snapshot_import import predecessor
        data = predecessor()
    elif provider.source == "@user-frame":
        import bootstrap_hia_user_frame as user
        data = user.load_overlay().program()
        if isinstance(data, str):
            data = data.encode()
    else:
        data = (ROOT / "src" / provider.source).read_bytes()
    require(sha256(data).hexdigest() == provider.source_sha256,
            "native provider source changed: " + provider.source)
    return data


def check_profile_set(profiles):
    require({"disjoint", "kernel-tlb"} <= profiles <= COMPILERS.keys() and
            profiles.intersection(ENTRY) in (set(), set(ENTRY)), "native compiler profiles")


def compile_all(output, writer, paths):
    check_profile_set(set(paths))
    folder = output / DIRECTORY
    folder.mkdir()
    for name, path in paths.items():
        require(digest(path) == COMPILERS[name], "native compiler identity: " + name)
    objects = {}
    for index, provider in SLOTS.items():
        if provider.profile not in paths:
            continue
        compiler = paths[provider.profile]
        program = source(provider)
        raw = run(compiler, input=program, cwd=folder, env={"PATH": ""})
        require(sha256(raw).hexdigest() == (provider.raw_sha256 or provider.object_sha256)
                and raw == run(compiler, input=program, cwd=folder, env={"PATH": ""})
                and source(provider) == program, "native compiler output: " + provider.filename)
        (folder / f"{index:03d}.hepta").write_bytes(program)
        if provider.export:
            (folder / f"{index:03d}.raw.o").write_bytes(raw)
            obj = exports.emit(writer, raw, provider.export, 0xa4)
            require(obj == exports.emit(writer, raw, provider.export, 0xd7), "unstable provider export")
            exports.verify_pair(raw, obj, provider.export)
        else:
            obj = raw
        require(sha256(obj).hexdigest() == provider.object_sha256, "native object: " + provider.filename)
        objects[index] = obj
    require(all(digest(path) == COMPILERS[name] for name, path in paths.items()), "compiler changed during build")
    return objects


def metadata(output, profiles, linked):
    check_profile_set(profiles)
    folder = output / DIRECTORY
    inputs, items = set(), {}
    for index, provider in SLOTS.items():
        if provider.profile not in profiles:
            continue
        name = f"{index:03d}"
        program = name + ".hepta"
        inputs.add(program)
        require((folder / program).read_bytes() == source(provider), "native source copy changed")
        path = output / "native" / provider.filename
        obj = path.read_bytes()
        require(sha256(obj).hexdigest() == provider.object_sha256, "native provider output changed")
        if provider.export:
            filename = name + ".raw.o"
            inputs.add(filename)
            before = (folder / filename).read_bytes()
            require(sha256(before).hexdigest() == provider.raw_sha256, "original provider changed")
            exports.verify_pair(before, obj, provider.export)
        active = linked["names"][index+3] == "native/" + provider.filename
        if active:
            require(linked["object_sha256"][index+3] == provider.object_sha256,
                    "native object differs in linked kernel")
        items[name] = dict(source_sha256=provider.source_sha256, object_sha256=provider.object_sha256,
                          profile=provider.profile, filename=provider.filename, linked=active)
    require({p.name for p in folder.iterdir()} == inputs, "native provider file inventory")
    return dict(compilers={name: COMPILERS[name] for name in sorted(profiles)}, slots=items,
                rebuilt=len(items), linked=sum(item["linked"] for item in items.values()))


def verify(directory, report):
    active = "native_sources" in report
    require((directory / DIRECTORY).is_dir() == active, "native source evidence")
    if active:
        receipt = report["native_sources"]
        require("kernel_link" in report and "native_exports" in report and
                receipt == metadata(directory, set(receipt["compilers"]), report["kernel_link"]),
                "native source bindings")
