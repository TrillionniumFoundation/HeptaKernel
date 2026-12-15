# HIA Linux内核重写：本轮进展与剩余阻塞

整体验收仍为 **HOLD**，完整重写标志为false。以下区分已实际验证的部件、已保存的源码和仍未闭合的全内核义务。

## 已实际完成的增量

| 增量 | 真实证据 | 本次闭合范围 |
| --- | --- | --- |
| TLS混合门禁生成与固定栈 | [9205648 / run49438258289](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49438258289) | 两次相同生成、两次empty-PATH编译、完整文本与密封链接；89个原生函数、739条调用边 |
| 门禁栈容量 | 同一真实运行 | C=19,752；3×(8+C)+4,096=63,376≤65,536，余2,160；原限额不变 |
| 独立timer对象 | [ccdef896 / run49436265143](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49436265143) | 原kernel作者完整双编译；C=5,112，所需19,456≤65,536 |
| 当前main源码基线上的正常双任务 | [1fd8f69 / run49440432569](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49440432569) | PC/Q35×8案例；16启动、120真实入口、56返回、104完整轨迹、8阻塞父任务恢复、16子任务终止 |
| 默认帧任务 authority 原生编译 | [3d70dfd / run49445192540](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49445192540) | 五套原 producer 全通过；3对象、16 ABI记录、4重定位、cap24，三个对象各双编译，12个导出完整静态栈全部通过 |
| 双域配对页池原生编译 | [50d0e1d / run49456695197](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49456695197) | 五套原producer、3对象/6记录/2重定位、每个对象各双编译（共6次）、2016字节完整metadata及4个完整导出栈全部通过；0新subject/guest |
| 默认帧任务 authority 普通行为 | [0a90f8f / run49452322050](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49452322050) | 7,827实际普通返回、2,592根复用、14,538完整分配范围、38,096,718字节payload与4,385,280字节guards全回放；0guest/真实硬件观察 |
| 双任务源码闭包 | ccd8及1fd8实测 | 原生/镜像/观察输入175/203/208；192项共同输入相同，仅增加16实现文件，保留main原有246个独有文件 |
| Runtime98原产物只读回读 | [eafdc2e / run49450336629](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629) | 固定1,778,159,362字节ZIP、94,876成员、原35,658,974字节报告、486源码与98有序对象全部实际回读；明确旧stop断言与实际协调器不一致，原aggregate仍FAIL |
| 原作者失败诊断 | [1a4dd61 / run49437559405](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49437559405) | 原ZIP61成员与15选取原件回读；936原FAIL、0次成功编译、未知C保持原值 |

1fd8是独立新运行，没有与旧c57的计数相加。新证据保存在 `validation/task-pair-normal-main-base-1fd8-ci-20261215/`。资格只覆盖保留资源、不复用槽位的双任务正常流程。

| 每张完整任务对镜像的栈 | 路径峰值 | 按3×+4,096所需 | 原容量 | 余量 |
| --- | ---: | ---: | ---: | ---: |
| Boot | 7,536 | 26,704 | 65,536 | 38,832 |
| Fault（静态） | 96 | 4,384 | 16,384 | 12,000 |
| Syscall | 18,288 | 58,960 | 262,144 | 203,184 |
| IRQ | 11,328 | 38,080 | 262,144 | 224,064 |

8张镜像全部通过。新矩阵为0故意故障、0保护探针、0修改机器码执行、0特权host执行、0观察到的异常。原provider数量来自绑定调用流，未冒充独立入口计数。75,355,534字节artifact由原upload日志与API绑定；根审阅者已读完整API日志、精确输出和源码身份，没有另下载外层ZIP。

## 正在闭合的直接阻塞

1. **完整103对象静态镜像。** 原[c73812f / run49439467862](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49439467862)已实际FAIL，并非超时：第18步完整构建在旧physical observer的80字节构造请求断言处失败；旧观察器仍要求word8为native_disk_init_timer_irq，而103生成器明确发布native_disk_init_tls_irq_callback。原1–17成功、19–20跳过，原失败完整证据已随[c3d0aa5](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c3d0aa50621fe97fcc1c4925c42370ee269a98d5)保存。严格修复[ccd1f59](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ccd1f59a7864e7f80e89b9e784a85ef135fcb3cf)保留完整旧physical函数，仅按锁定的两处文本变换适配已发布回调，并与独立publication的整个请求SHA交叉核对；IRQ仅更新两项输入身份。四栈容量、旧检查器、全部provider与完整工作流不变。修正后首次[run49451344882](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49451344882)现也实际FAIL，仍非超时或已测栈超量：前1–17步成功，18失败，19–20跳过。根侧完整回读207,792字节原日志（SHA19f2e9e6ec4f015580efa34aa982e460ebcda75d8df6797868e1987e4513b15a）确认第二条遗留路径：新版syscall证明先通过自身binder，随后wiring.physical_views又调用legacy.bind_physical，重新触发旧80字节请求断言。完整原件已保存[6a61759](https://github.com/TrillionniumFoundation/HeptaKernel/commit/6a61759e4390dc77817db315312845165b0ea34b)，304,743,047字节原artifact仅核API和上传记录，未重新下载/执行。进一步只读检查又找到timer_wiring.physical_views的同类间接路径，正在为两份完整helper及三个实际调用点补严格版本绑定，保留旧模块和全部比较。原TLS-call同SHA成功不能替代103对象、两ELF、31项普通gate、四栈与完整IF证明。未重跑失败构建或启动新TLS guest。
2. **正常TLS用户态观察。** [226a6fe](https://github.com/TrillionniumFoundation/HeptaKernel/commit/226a6fe9ebbc6c6092bb5671971179c5184de510)已推完整独立字节模型、正常runner、CI回读器和窄分支工作流。保留原103静态步骤的23,557字节全文，所有前置门通过后才允许PC/Q35×2变体运行；计划4启动、8次CPL3停点、84返回（72 TLS与12原getpid），实际新正常guest仍为0。真实GS状态、所有CPL异常事件、启动失败计数及显式FS/GS初始化边界均已核对。两个停点间每例至少8个新增IRQ，完整owner、用户根、寄存器和执行文本必须一致。源码审查不授运行资格。
3. **默认帧与真实退出清理接线。** [3d70dfd](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3d70dfd59ad4ea0de20dc4e98c65f26bd525a01a)的实际编译流程已全成功，原始回执为COMPILED。新调用方对象SHA256为0321ea4b158f16129aeee26becd862b01ef03be01800950cc0fd01cb2ff462a5，完整text 82,877字节；原wait两对象f557704e…与dbbb8256…保持。最大dispatch导出C=16,584，加外CALL后16,592，3×+4,096=53,872≤65,536，余11,664。177个组件输入、8个CI输入、3,074个输出文件共85,263,278字节经过原CI回读，根审阅者独立核对完整API日志、原打印回执和12组栈公式；外层ZIP未另下载。新subject库未动态加载，0新subject/0guest。原始完整编译证据已推[7b5c465](https://github.com/TrillionniumFoundation/HeptaKernel/commit/7b5c46536c90e1ef8e8b7360ede46994aabf6a6b)。独立全根行为源码[0a90f8f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/0a90f8f732f9c31664ccee02666a42eff98ba4c2)已完成根侧和peer全文审查并推远端，实际[run49452322050](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49452322050)现已全SUCCESS：7,827 attempted=returned、2,592已分配根复用、14,538分配范围，先0调用prepare，再同HEAD原五producer、6次编译与全部静态gate，最后完整before/after/guards/精确u64和journal回放；普通host行为PASS。完整加载text124,325字节/SHA41d258a3bb263994ce1a8b5858e7288daf9b25b78b5101dfa722659ace075879，原共享库SHA仍fbbf042ad09d0b99fa598c384118b6bab308b412cb0af89f28391fe845c56ac8。原CI回读177 native/182 host源码及3,462输出共121,333,907字节；独立collector全读182源2,921,896字节，根侧核完整373,872字节API日志、5份原打印JSON、182 Git身份及12份全文。证据连同接线审计已推[593448e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/593448e1c0d705fa7399852d7acbde93435ce255)；原23,216,472字节ZIP未被根侧再次下载。bridge18拒绝后供应bridge16仅是host输入复用，不能为真实cleanup/wake失败重试背书。真实双context接线审计又确认原匿名页owner只认本context六初始页和本账本：复制pristine pool会重分同一物理页，掺入另一任务位图会违背旧guard。已新增两个不交叠域的配对页池和版本化owner组件，进度见后两项；实际物理唯一分配及默认context接入仍未闭合，不能把两个一致的私有账本当作硬件admission。CR3/TSS/GS/TLS来源、原bridge同一Csrc前后绑定、受保护continuation、原VFS委派和完整四栈仍未闭合。首版仅SYSCALL和零用户TLS，通用调度/PIT切换仍待实现。
4. **配对初始页池。** 新HIA原生caller按真实boot输入分别发现[0xc01000,0x2000000)和[0x2000000,0x4000000)两域，保留两套原PMM对象与每次完整返回/位图转移。实际[run49456695197](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49456695197)已全SUCCESS，原caller对象SHAa4b646a5182111025971418fed389b73f3690650a73ce82e47709776c2123174。3对象/6记录/2重定位、原cap24、2016字节metadata均绑定；最大validate C=19,320，3×(8+C)+4,096=62,080≤65,536，余3,456；init所需60,880。原CI回读173组件输入、8 CI输入和3,067输出共85,520,400字节；根侧核完整205,378字节原日志、完整原打印回执、34 Git身份和6份源码全文。完整证据已推[3b6d264](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3b6d264550f48c7f290c1cadddf75f0c6a5cdb40)。独立普通模型/runner已修正两处源码发现并推[aefbc213](https://github.com/TrillionniumFoundation/HeptaKernel/commit/aefbc213500a22e98a53578fccb6155ffef02c23)，计划1,636调用（init754/validate882）、420根复用和4,488实际分配。首次[run49458214659](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49458214659)截至2026-12-15 04:00 UTC仍queued、0步骤；这些数量仍是设计值，未冒充行为PASS。完整根/guards/精确u64/journal回放及same-HEAD原静态流程均保留。
5. **版本化域owner与新页表消费者。** 已推[71a480fa](https://github.com/TrillionniumFoundation/HeptaKernel/commit/71a480faabc40c264c9827be5b1fec5b4566fadf)：3个普通HIA导出验证新域记录、初始化4,640字节owner并证明完整当前bitmap恰等于六初始页与本匿名账本的无交并集。32函数中18原helper仅精确改名，6旧consumer整源不变；源码和编译工作流全文peer/root审查已随[d6f786b](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d6f786b4689a2eb5efd4b2219de1e478f87fe465)保存。首次窄[run49459443231](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49459443231)截至04:00 UTC仍queued；目标1对象/3记录/0导入重定位、992字节metadata、3完整导出栈，尚无实际编译资格。普通独立模型/案例和新初始页表构造器正在作者阶段。完整原pair/当前boot来源、唯一live-owner授权、实际双context/独立copy窗口/页表/父状态alias及CR3/TSS/GS接线均仍是未闭合义务。
6. **Runtime98完整流程。** [原run49393941323](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323)已FAIL：第30步aggregate在test_disk_init_stop_paths.py旧直接终止符号断言处失败，第31 positional与第32最终receipt被跳过。该断言在本组程序生成与guest启动之前，不是360分钟超时。完整312,300字节API日志、289条逐行JSON、97项原始请求库存与8项源码绑定已保存在[480ec9e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/480ec9e5673cd8f4e99e740e2f4249aab617222a)；90条PASS打印不计作90个目标完成。严格接口适配候选[5435930](https://github.com/TrillionniumFoundation/HeptaKernel/commit/54359304b12141502c8cef59b7371b441a63b670)保留原病例和全部比较，只补充当前HIA协调器、原terminal及完整frame/stack/root绑定；仅源码已推、0新执行，完整动态资格仍HOLD。固定原ZIP现已由只读[run49450336629](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629)完整回读并成功：94,876成员/展开9,155,772,738字节逐CRC/SHA，486源码、19,283原manifest文件、98有序对象哈希与两份原ELF核对通过。两ELF在0x101017均为e837142200，真实目标0x322453是native_disk_init_stop_start，底层provider仍native_disk_init_stop_report。511份选取原件共64,598,000字节再读，全部原三栈证明保留但未重算。证据已推[84578b2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/84578b2e970e1777e31bb2c9426c893d752a508c)：根侧核对90,816字节完整原API日志、12,349字节原打印收据、4源码与metadata；没有另下载新的1.91GB外层ZIP。新增author/compiler/decoder/native/provider/guest全0，原aggregate FAIL、31/32 skipped、总guest未知保持；只闭合精确原因定位与产物身份，不改写原运行资格。
7. **main自动执行范围。** 各新增部件使用已逐项审查的专用分支与完整资格工作流。既有task-pair源码差异若推main会命中55份，其中8份存在已确认的额外故障/保护内存执行路径；该冻结审计覆盖280份工作流、182变化路径和498段run文本。新增domain-owner时过滤库存已到285份，本次10路径差异对source分支命中0，对专用compile分支只命中新编译工作流。这不是55项均被审批拒绝的声明；旧streaming-SHA/heap-ownership直接引用未发现，普通SHA压缩/digest是不同组件。main及原触发器、权限和验收门槛保持，功能工作继续在验证范围明确的分支推进。

## 本次通过后的剩余行为义务

默认任务authority的7个公开入口已经形成可重复构建的原生代码。已通过的普通缓冲区验证覆盖完整初始化、捕获、身份/让出、原wait PENDING、退出前撤销可运行资格、原清理完成、发布、唤醒/消费、重复ECHILD和原VFS委派完成。硬件witness在host阶段仍是输入数据；只有后续真实受保护捕获与完整镜像证据才能认证其来源。已经通过的编译、普通host行为和静态栈结果保持各自资格范围。

## 全内核范围

当前main `10c363047c13fc5bdb9960de4d361cd9133ea8d2` 记录422条x86-64 syscall：38项IN_PROGRESS、384项NOT_IMPLEMENTED。arch/drivers/fs/net/security/kernel/mm共347项源码义务。计数不代表行为完成百分比，inventory_complete与full_rewrite_complete仍为false。

| 全范围验收门 | 当前main状态 |
| --- | --- |
| scope-source-inventory | IN_PROGRESS |
| hia-target-purity | IN_PROGRESS |
| hia-machine-semantics | IN_PROGRESS |
| reproducible-build | IN_PROGRESS |
| boot-platforms | IN_PROGRESS |
| memory-management | IN_PROGRESS |
| scheduler-processes | NOT_IMPLEMENTED |
| linux-user-abi | IN_PROGRESS |
| vfs-filesystems | IN_PROGRESS |
| block-storage | IN_PROGRESS |
| networking | IN_PROGRESS |
| drivers-platforms | IN_PROGRESS |
| security-isolation | IN_PROGRESS |
| concurrency-ordering | NOT_IMPLEMENTED |
| upstream-test-compatibility | NOT_IMPLEMENTED |
| whole-system-workloads | NOT_IMPLEMENTED |
| full-hia-closure | NOT_IMPLEMENTED |

基线保持Linux7.3.4、`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`。固定双任务、单resident init、已映射窗口或PC/Q35局部结果不能覆盖全架构、全部驱动、通用SMP/资源回收、通用进程/信号/exec、所有文件系统/网络或未修改Linux工作负载。全内核验收要按确切源码和实际运行分别闭合这些义务。
