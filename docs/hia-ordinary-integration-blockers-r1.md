# HIA 普通组件接入与剩余门禁审计

## 当前结论

已按增量推送 brk RLIMIT_DATA admission、times 数值投影、fs-context umask owner，以及普通 child reap 到 canonical accounting owner 的连接层。新增源码和预期数据的远端全文、字节数、SHA-256、Git blob 与文件模式已核对。**本批新增实现仍是 SOURCE_ONLY / UNEXECUTED，未取得新的 Python/model、HIA 编译、native 或 guest 执行通过记录。全量 HIA Linux 重写未完成。**

本次接入审计固定到 `1685db10b424d3fc68b1adf056991b193fba68a3`。该提交相对 `a7728e68` 只更新覆盖与验证材料，HIA/工具源码未改。审计覆盖明确列出的普通 resident VFS、typed ext2 open ABI、brk admission/planner 及默认构建入口，不代表穷尽了全部私有或动态实现。完整源身份、审阅范围与原始连接错误见 [audit.json](../validation/hia-ordinary-integration-blockers-r1/audit.json)。

## 已推送的实质增量

| 工作 | 提交 | 已完成内容 | 仍需完成 |
| --- | --- | --- | --- |
| brk RLIMIT_DATA admission | [3c1d3499](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3c1d34995b1bcf0d58a73fdf477e51e6ed2bdee6) | 校验完整旧 state 与 capture，先检查 byte minimum，再调用固定原 data-limit scalar；保留 private status 与旧 break 返回的区别 | 实际 task/limit 获取、完整调用者、真实 backend 和 syscall12 接入 |
| brk 独立预期数据 | [0ef1a8a6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/0ef1a8a602591eee7308ceb19c982ec72cc16434) | 144 个预期子例：142 个 admission 预期、2 个 model-domain 预期；含全部64个绑定尾部字节差异 | 参考模型和全部候选尚未执行 |
| times supplied-value core 与数据 | [700e2828](https://github.com/TrillionniumFoundation/HeptaKernel/commit/700e28285ad3b3080711c2364e6330c3ae141ac1)、[39506cfd](https://github.com/TrillionniumFoundation/HeptaKernel/commit/39506cfd44985a874d4cc810fc3579bbe0de75b0) | 四项 CPU counter 投影，NULL 选择绕过 owner，raw CLOCK64 与 private status 分离；94 个完整输入/预期输出 | 真实 accounting 与 jiffies 获取、faultable copyout、成功返回处理及 syscall100 |
| fs-context umask owner 与数据 | [02d82e08](https://github.com/TrillionniumFoundation/HeptaKernel/commit/02d82e08964ed3e5f360d0e83ec38cae33bf1171)、[babcbd53](https://github.com/TrillionniumFoundation/HeptaKernel/commit/babcbd5344609837aa8221d5ade236e7571ff682) | 完整身份/版本匹配，mask 归一化、opaque 保留和不回绕私有 revision；107 个预期用例，其中101个 private-return、6个 model-domain | 实际 current→fs 关联、共享寿命/同步、Linux atomic exchange、创建权限与 syscall95 |
| child reap → canonical CHILDREN | [a7728e68](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a7728e688bd1f196c0d24cfa5999741f1bb4b26a) | 完整旧 wait4-rusage step 和 accounting publisher 在私有区域组合成功后，再提交外部 owner/ledger | 真实 terminal sample 权威、任务寿命/锁、完整 wait 语义、用户拷贝及 native 调用图 |
| 交互验证计划与覆盖记录 | [1685db10](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1685db10b424d3fc68b1adf056991b193fba68a3) | 10类 reap 交互计划；仅更新61/95/98/100的源码/证据说明；保留全部旧门禁与状态 | 计划中的 observed 全为 null，不能计作通过 |

这些预期数量均不是通过数量。已有历史组件的 native 结果也没有转移成新组合的运行资格。完整增量记录见 [progress.json](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1685db10b424d3fc68b1adf056991b193fba68a3/validation/task-accounting-reap-v1-source/progress.json)。

## reap 连接层实际补上的数据流

新 `src/task_accounting_reap_v1.hepta` 使用原完整 `task_wait4_rusage_step` 与 `task_accounting_owner` publisher。父 CHILDREN 总量直接来自 canonical owner，避免再由调用者另外提供一份累计总量。15件固定源码/ABI/锁/工具/文档共198232字节，原十件 provider 文件保持不变。

1. 将原 terminal ledger、父 CHILDREN 和 child terminal 输入放入私有工作区，调用原完整 step。
2. 对 normal child，匹配父身份，构造私有 accounting owner 与 publication request，再调用原 publisher。
3. 只有两个 provider 都返回完整 u64 private success，才提交外部 owner、已消费 ledger 和公有结果，最后写 READY。
4. PENDING、WNOHANG 无事件和 ECHILD 不新增 owner canonical/revision 检查，也不发布 accounting 更新。

源码契约要求 normal nonzero 保持全部 live576 与 public272；私有 scratch 可以变化，shape 拒绝还必须保持全部 work。owner revision 为 MAX 时，晚期 publisher 拒绝不能消费外部 ledger。正常成功只合并一次 CHILDREN，保留 SELF/THREAD 与 child 原始输入，RSS 使用原 unsigned maximum，原 page 单位保持到投影阶段。

[独立验证计划](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1685db10b424d3fc68b1adf056991b193fba68a3/validation/native-task-accounting-reap-v1-20261230/source-validation-plan-r1.json) 覆盖一次消费、stale/fresh replay、无 child 遇到 corrupt/MAX owner、完整身份、真实 provider 拒绝、独立 revision/registry 耗尽、page 单位和完整字节保留。它没有候选执行记录；READY-last 也不等于硬件原子提交、并发证明或 fault rollback。

## umask 的接入缺口是文件创建状态模型

这里已确认的缺口超出了一个取 mask 函数。

| 审阅位置 | 当前事实 | 对接入的影响 |
| --- | --- | --- |
| `fs_umask_owner_v1.hepta` | 64B owner 的 mask 在+40，identity/revision 在+16/+24/+32 | 已有 canonical mask owner，可复用 |
| `x86_vfs_open_normalized.hepta::vfs_open_syscalls` | 支持位掩码591363不含 O_CREAT=64；ABI将单独创建列为 EOPNOTSUPP | 当前入口没有新文件创建分支 |
| `op_publish` 与 `vfs_open_owner::plan_open` | mode 为 `(flags & 3) + 1`，即 FD/OFD 访问码1–3；plan_open只接受已有 inode1–2 | 对这个 mode 应用 umask 会混淆访问码和 inode 权限 |
| `op_directory_valid` | namespace 来自只读请求 q[128..224)，两个48B行必须各有有效名称和 inode1–2 | 没有空闲行表示，也没有可提交新名称的 mutable namespace |
| `inode_base` | inode 位于768+(id−1)×4112，既有模型保存 generation、size、data | 没有已定义的持久创建 permission 字段 |
| `native_vfs_fstat`、`pst_emit` | st_mode 固定33152，即0100600 | 当前 stat 不能反映 requested mode 与 mask 的创建结果 |
| typed ext2 openat v1 ABI | request+48是 ignored_noncreate_mode_u64，create/truncate/write 在 excluded 范围 | 这条已审路径也不是现成的创建接入点 |

因此，下一项完整的普通源码范围必须同时包含：

- 版本化 mutable namespace/inode 状态：空闲槽、新 inode 的寿命/代际、持久 permission 字段与已有状态迁移规则。
- 缺失路径的 O_CREAT 创建分支：读取并验证既有 fs owner，完成新 inode 与名称发布，复用已存在的 FD/OFD 分配逻辑。
- path stat/fstat 读取保存的权限；普通打开已有文件时不重新扣 mask、不改变权限。
- 明确现有路径兼容、失败时完整状态保留、共享 fs-context 同步、实际 task 关联与 syscall 接线。

当前没有改旧8992/9024B状态的既有字段，也没有把 O_CREAT 直接加进支持位掩码。这两种单点改动都不能产生完整创建行为。

固定 Linux 基线 `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` 的 `mode_strip_umask` 只在无 POSIX ACL 且未设置 SB_I_NOUMASK 时直接扣 mask。`vfs_prepare_mode` 还保留 setgid、允许权限位与文件类型的处理顺序；`vfs_create` 将准备好的 mode 传给实际 inode create 操作。通用 credentials、ACL、idmap、LSM 与完整文件系统语义仍需单独实现和验证，不能由普通无 ACL 子集取得完成状态。固定原文位于 [include/linux/namei.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/namei.h) 与 [fs/namei.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/namei.c)。

## brk 的消费者仍缺失

新 admission 的检查顺序已固定：完整形状、旧 state canonical、capture 格式、完整 identity/generation 与64B state 绑定，然后 byte minimum 和 RLIMIT_DATA。它没有获取 current，也没有调用旧 planner。

旧 `native_disk_init_brk_plan` 仍按原协议构造128B plan，`brk_emit_plan` 写入全部16个字；`native_disk_init_brk_finish` 重新核对原计划后使用调用者给出的 outcome。新 gate 应置于旧 planner 发出计划之前，不能后置到 same-page、grow 或 shrink 分支之后。

| admission 结果 | 既有契约要求 |
| --- | --- |
| 0 | 仅新增 gate 准入；继续调用旧 planner，旧 ceiling/arena/epoch 仍可拒绝 |
| 1：低于 minimum | 可信调用者返回旧 break，不调用 planner/finish；当前合法状态域内 requested0也走此分支 |
| 2：RLIMIT_DATA 拒绝 | 返回旧 break，不把私有2或 scalar errno直接输出给 Linux 用户态 |
| private −22/−5/−11 | 输入契约、完整性或 stale binding 错误；独立于 Linux brk 返回 |

state+40 是旧绝对 byte ceiling，capture+64 才是 RLIMIT_DATA；不能相互覆盖。capture 中的 mm 几何、PID/incarnation 和 limit generation 仍需来自同一真实任务并在完整事务期间保持一致。

本次普通入口审计没有找到已接入的 brk runtime/step。固定主构建器 `tools/build_disk_init_runtime.py` 与 `src/kernel.hepta` 的完整文本没有 brk 子串；这项文本检查本身不是全程序证明。更直接的契约证据是旧 planner ABI 明确记录 `new_syscall_12_route_installed=false`、`physical_backend_imports_in_this_component=0`、`full_runtime_stack=false`，现有 [组件文档](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1685db10b424d3fc68b1adf056991b193fba68a3/docs/native-disk-init-brk-components.md) 也明确保留 default runtime、syscall routing 和 heap integration。

实际 task 绑定、限额与内存状态的同步、精确 backend transaction、真正返回路径及完整调用图仍是接入工作。一个由调用者填0的 outcome不能证明真实 backend 已提交。本次没有修改真实/特权发布、zeroing、transfer 或 image 路径。

## 执行受阻与保留边界

原桌面第14次只读复查仍在 SSH 代理阶段失败：

- host：desktop。
- 精确路径：`/tmp/heptakernel-0095-legacy-dirent-desktop-native-controller-r1/materialize.py`。
- 回执：SSH255，`mm_receive_fd: recvmsg: expected received 1 got 0`；`proxy dialer did not pass back a connection`。
- 文件是否存在、内容是否匹配均未得到确认；新 host job、materialization、compiler、native、guest 与 CI 调度均为0。

已知 UNKNOWN 的历史创建/上传没有重发，也没有迁移到别的主机执行候选。连接恢复后仍应先核对原精确候选和已有任务状态，再按原审阅顺序继续；新组件不能继承旧候选的资格。

另有新 legacy 目录枚举参考实现被自动审批审查以“possible cybersecurity risk”拒绝。原 [停止记录](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1685db10b424d3fc68b1adf056991b193fba68a3/validation/native-ext2-dir-fd-stat-enumeration-legacy-v1-20261230/core-source-r1/reference-preparation-block.json) 保留；该动作未恢复，也未换名称或位置重建。

## 全量目标仍未闭合

固定覆盖快照保留：

| 指标 | 当前值 |
| --- | --- |
| x86-64 syscall 条目 | 422 |
| IN_PROGRESS / NOT_IMPLEMENTED | 45 / 377 |
| 总门禁 | 17 |
| 门禁 IN_PROGRESS / NOT_IMPLEMENTED | 14 / 3 |
| full_rewrite_complete | false |
| inventory_complete | false |

上游测试套件兼容、未修改 Linux 工作负载、完整 HIA 闭合三项仍为 NOT_IMPLEMENTED。其余14项也仍需各自完整候选的独立证据。已重建的96081个源叶项与6285个树位置、1938个所选 Kconfig 文本，不等于已完成 evaluated Kconfig、全部架构 ABI、generated/exported UAPI 和 driver ID 语义。

本轮没有改这些完成标准、提升门禁状态或宣称已持续完成40小时。已提交的源码工作、未执行的预期数据、真实运行资格和全内核验收保持明确区分。
