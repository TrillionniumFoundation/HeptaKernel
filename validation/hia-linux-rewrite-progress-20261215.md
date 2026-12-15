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
| 双任务源码闭包 | ccd8及1fd8实测 | 原生/镜像/观察输入175/203/208；192项共同输入相同，仅增加16实现文件，保留main原有246个独有文件 |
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

1. **完整103对象静态镜像。** [c73812f / run49439467862](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49439467862)仍待最终真实结果。全部103对象、两种ELF、31项普通门禁调用（2接受/29惰性数据拒绝）、四栈和完整条件IF证明必须同时成立。前置原工具链、strict TLS-call、原typed seed和745项KTLS成功不替代最终资格。
2. **正常TLS用户态观察。** [226a6fe](https://github.com/TrillionniumFoundation/HeptaKernel/commit/226a6fe9ebbc6c6092bb5671971179c5184de510)已推完整独立字节模型、正常runner、CI回读器和窄分支工作流。保留原103静态步骤的23,557字节全文，所有前置门通过后才允许PC/Q35×2变体运行；计划4启动、8次CPL3停点、84返回（72 TLS与12原getpid），实际新正常guest仍为0。真实GS状态、所有CPL异常事件、启动失败计数及显式FS/GS初始化边界均已核对。两个停点间每例至少8个新增IRQ，完整owner、用户根、寄存器和执行文本必须一致。源码审查不授运行资格。
3. **默认帧与真实退出清理接线。** [3d70dfd](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3d70dfd59ad4ea0de20dc4e98c65f26bd525a01a)的实际编译流程已全成功，原始回执为COMPILED。新调用方对象SHA256为0321ea4b158f16129aeee26becd862b01ef03be01800950cc0fd01cb2ff462a5，完整text 82,877字节；原wait两对象f557704e…与dbbb8256…保持。最大dispatch导出C=16,584，加外CALL后16,592，3×+4,096=53,872≤65,536，余11,664。177个组件输入、8个CI输入、3,074个输出文件共85,263,278字节经过原CI回读，根审阅者独立核对完整API日志、原打印回执和12组栈公式；外层ZIP未另下载。新subject库未动态加载，0新subject/0guest。下一门是合法已分配buffer的独立全根行为验证；CR3/TSS/GS/TLS真实来源、受保护continuation、原VFS委派与完整四栈接线仍未闭合。首版仅SYSCALL和零用户TLS，通用调度/PIT切换仍待实现。
4. **Runtime98完整流程。** [原run49393941323](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941323)已FAIL：第30步aggregate在test_disk_init_stop_paths.py旧直接终止符号断言处失败，第31 positional与第32最终receipt被跳过。该断言在本组程序生成与guest启动之前，不是360分钟超时。完整312,300字节API日志、289条逐行JSON、97项原始请求库存与8项源码绑定已保存在[480ec9e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/480ec9e5673cd8f4e99e740e2f4249aab617222a)；90条PASS打印不计作90个目标完成。严格接口适配候选[5435930](https://github.com/TrillionniumFoundation/HeptaKernel/commit/54359304b12141502c8cef59b7371b441a63b670)保留原病例和全部比较，只补充当前HIA协调器、原terminal及完整frame/stack/root绑定；仅源码已推、0新执行，完整动态资格仍HOLD。原1.78GB ZIP尚未独立逐成员回读，原报告的实际目标字段仍待只读artifact验证。
5. **main自动执行范围。** 当前窄分支只触发原完整task-pair工作流；相同源码差异推main会命中55份，其中8份存在已确认的额外故障/保护内存执行路径。280份工作流、182变化路径、498段run文本及具体源证据已保存。这不是55项均被审批拒绝的声明；旧streaming-SHA/heap-ownership直接引用未发现，普通SHA压缩/digest是不同组件。main及原触发器、权限和验收门槛保持，功能工作继续在验证范围明确的分支推进。

## 本次通过后的剩余行为义务

默认任务authority的7个公开入口已经形成可重复构建的原生代码。下一轮普通缓冲区验证需要覆盖完整初始化、捕获、身份/让出、原wait PENDING、退出前撤销可运行资格、原清理完成、发布、唤醒/消费、重复ECHILD和原VFS委派完成。硬件witness在host阶段仍是输入数据；只有后续真实受保护捕获与完整镜像证据才能认证其来源。已经通过的编译和静态栈结果保持原资格范围。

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
