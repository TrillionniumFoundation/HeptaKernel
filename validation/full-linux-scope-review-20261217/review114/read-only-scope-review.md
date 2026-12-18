# Full Linux 范围与下一 owned-buffer 模块：只读复核

## 结论与精确身份

整体验收仍为 **HOLD**。本轮重新取得 GitHub 提交、完整递归树、实际 coverage 字节和相关检查器。开始时 main 确为 `61b75bf7d07708f963ae549240e3a285bec57b9f`；复核期间又前进至 `d7bed0488b6cfd8acd5264cb907531c38127cf5c`，新树和新增部分资格凭据也已补读。本文的“最后读取的 main”指后者。

| 对象 | 完整提交 | 完整树 | 叶节点 |
| --- | --- | --- | ---: |
| 起始 main | `61b75bf7d07708f963ae549240e3a285bec57b9f` | `0c6b99a05ffcfad5bb8192f5ae783b95a357a212` | 6,240 |
| 最后读取的 main | `d7bed0488b6cfd8acd5264cb907531c38127cf5c` | `29a7165e9c861298861f7acbd311d9ae504cad0d` | 6,249 |
| 指定集成树 | `865704bc817849812b7a9d61e733b61901ee087a` | `015e7aa982e465fe8f3ab1eff893e6a650cf91f9` | 8,824 |

三份递归树均 `truncated=false`。本轮按 Git tree 原始编码重算所有目录和根 OID，均匹配；这是路径/mode/OID 清单完整性，不是运行资格。[新 main 提交](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d7bed0488b6cfd8acd5264cb907531c38127cf5c)；[集成提交](https://github.com/TrillionniumFoundation/HeptaKernel/commit/865704bc817849812b7a9d61e733b61901ee087a)。读取原件在 `remote/`，完整机械结果在 `scope-analysis.json`。

main 当前 coverage blob 为 `8d32ff128ce67ffb4176c692c4023ff0dc256002`，61b75→d7bed 未改变；指定集成树重新读取后确认为 `3f42bcf3774d0362961c5a10c3dc2ef3e3e84a68`。两份 JSON 的差异仅在编号 12 的 brk 行之实现路径/evidence 增补和 verified_subset 文本，下述状态计数相同。没有用旧 cd963/3f42 报告代替本次读取。

## 当前义务清单

两份 coverage 均为 `inventory_complete=false`、`full_rewrite_complete=false`。目标仍是固定 Linux 7.3.4 提交 `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` 的完整源码与行为，首批 x86-64 组件不缩小此范围。[当前 main coverage](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/compatibility/coverage.json)

| 范围 | 本轮重算 | 解释 |
| --- | ---: | --- |
| 整体验收门 | 17：12 IN_PROGRESS，5 NOT_IMPLEMENTED | 17 个全部仍未闭合 |
| 源码族义务 | 347：3 IN_PROGRESS，344 NOT_IMPLEMENTED | 是粗粒度源码族行，不是 Linux 文件数 |
| x86 syscall 表项 | 422：39 IN_PROGRESS，383 NOT_IMPLEMENTED | 422 行全部未取得完整 syscall 义务的最终资格 |
| 这些义务中的 qualification 引用 | 0 | 无可引用的当前完整候选 qualification 绑定 |
| 空 evidence 数组 | gate 5、source 344、syscall 383 | 仅空数组计数，未声称重放所有非空 evidence |

422 行分别为 common 339、64 47、x32 36；不是所有架构的 syscall 总数，36 个 x32 专用行也不含所有共享调用。源码族为 arch 21、drivers 144、fs 76、net 66、security 13、kernel 22、mm 5。仅 `drivers/block`、`drivers/virtio`、`fs/ext2` 标为 IN_PROGRESS。逐行身份、状态和引用保存在 `main-obligation-ledger.json`、`integration-obligation-ledger.json`。

| 验收门 | 当前状态 | 未闭合范围 |
| --- | --- | --- |
| scope-source-inventory | IN_PROGRESS | 配置求值、全架构 ABI、生成 UAPI、已解析设备 ID |
| hia-target-purity | IN_PROGRESS | 全目标执行节的 HIA 来源及仍存架构汇编/桥接路径 |
| hia-machine-semantics | IN_PROGRESS | 完整指令、内存及编译语义 |
| reproducible-build | IN_PROGRESS | 同一完整候选的全配置、工具链和镜像证据 |
| boot-platforms | IN_PROGRESS | 固定 QEMU 子集之外的平台和启动范围 |
| memory-management | IN_PROGRESS | 一般地址空间、回收、并发生命周期与 Linux MM |
| scheduler-processes | NOT_IMPLEMENTED | 一般进程、调度、阻塞/唤醒和任务生命周期 |
| linux-user-abi | IN_PROGRESS | 完整 syscall、兼容模式和用户接口 |
| vfs-filesystems | IN_PROGRESS | 一般 VFS 与文件系统行为 |
| block-storage | IN_PROGRESS | 全存储模型、设备和持久化语义 |
| networking | IN_PROGRESS | 有界协议装置以外的完整 Linux 网络栈 |
| drivers-platforms | IN_PROGRESS | 全驱动和平台范围 |
| security-isolation | IN_PROGRESS | 一般权限、凭据、隔离和安全策略 |
| concurrency-ordering | NOT_IMPLEMENTED | SMP、并发所有权及同步/排序语义 |
| upstream-test-compatibility | NOT_IMPLEMENTED | 全部适用上游测试和同候选证据 |
| whole-system-workloads | NOT_IMPLEMENTED | 一般完整系统工作负载 |
| full-hia-closure | NOT_IMPLEMENTED | 以上范围在同一个完整候选上的最终闭合 |

状态直接取自清单，最后一列说明对应验收范围，不是本轮执行失败的测试列表。清单另有 `first_tranche.status=VERIFIED_SCOPE`，明确只给单 arena 帧分配器组件信用，不能转移给上述门。

### 检查器与旧审计的边界

本轮全文读取了 [check_closure.py](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/tools/check_closure.py)，其 blob 在两棵树中同为 `7188be9bc7caa9db6277913461fea51643d784d8`。它要求固定义务身份、有效实现/evidence、最终状态、绑定当前全部源码 digest 的 qualification，以及两个完成标志，并明确机械就绪不能证明 Linux 兼容或 HIA 安全。本轮只解析 AST 字面常量并重算清单身份，没有导入/运行项目检查器或制作“新 closure PASS”。HOLD 可由当前 false 标志和非最终义务状态直接推出。

[linux_inventory.py](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/tools/linux_inventory.py) 明确是词法清单。[x86 表投影器](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/tools/linux_x86_syscall_matrix.py) 明确编号投影不证明 compat 约定、Kconfig 激活或 syscall 行为。当前 coverage 声明已重建 96,081 个上游叶节点、6,285 个树位置并重验 1,938 个选定 Kconfig blob；这不等于求值完配置依赖和生成 ABI。本轮没有重跑那个上游清单 campaign。

当前 `src/`、`arch/` 下 main 有 410 条 `.hepta` 路径，集成树有 423 条；按当前 closure 后缀规则分别有 41、43 条非 HIA 源码候选路径，名称及 blob 身份全部保存于 JSON。这里是树路径统计，没有重查所有 HIA 文件头或最终链接节。旧审计里的 318/40 和 evidence 6/347/397 是历史快照数字，不能充当现在的测量。

## 已有运行证据与最新 main 的新增阻断

### 历史完整 82-target campaign

本轮只读 GitHub API 确认 [run 49768412257](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49768412257) 为 `completed/success`，准确 head 为 `255dbe3992576596bbbf57732f1fc01cb13714db`。从仓库保存的完整 `job.log` 解析出唯一最终 receipt JSON，逐值等于保存的 `receipt-from-log.json`：82 targets、90 objects、437 inputs、full Linux HOLD。[保存的原日志与说明](https://github.com/TrillionniumFoundation/HeptaKernel/tree/d7bed0488b6cfd8acd5264cb907531c38127cf5c/validation/callback-observe-full-matrix-8180-20261216/qualified-240-minute-run)

这是一个准确源身份上的完整有界历史运行，不是最新整树的重新验收。本轮没有独立下载并重验整个原始 ZIP。

### 最新 d7bed 的 91-object runtime 仍为部分资格

新 main 追加 callback-finish 组件，并改变默认架构 transport 和 runtime builder。其发布凭据明确：

- `status=BUILD_AND_COMPONENTS_VERIFIED_GUEST_CAMPAIGNS_PENDING`；91 objects，保留 90 predecessors。
- 本地报告记载 host 1,248、transport 96、binding controls 62、stack controls 19。
- `published_guest_execution_credit=0`；normal/process 为 PENDING，readonly 为 IN_PROGRESS。
- terminal-exit stack controls 为 `RETRY_IN_PROGRESS_AFTER_SIGKILL`。
- `ordinary_user_return_qualified=false`，full Linux HOLD。

来源：[最新部分资格 receipt](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/validation/native-disk-init-callback-finish-20261218/receipt.json) 和 [runtime 合同](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/docs/native-disk-init-callback-finish-runtime.md)。这些是发布 receipt 中的字段，本轮没有重放其全部本地原始文件。不能把历史 90-object/82-target PASS 改称新 91-object PASS。路径中的 `20261218` 是仓库文件名，没有据此改写客户端日期。

## wait 系列：实装、历史记录和仍缺的资格

| 部件 | main / 指定集成树的实装 | 能引用的证据 | 仍缺的范围 |
| --- | --- | --- | --- |
| terminal/wait owner | main 四导出；集成树五导出，增加 observe | main 历史 receipt 记载 5,678 entries；本轮核对 source/ABI SHA 与当前 main 字节一致 | 真实任务生命周期、默认 syscall、调度、并发所有权 |
| raw wait4 planner | 两树 HIA 同 blob `9ed33e60…`；集成树元数据改绑五导出 owner | main 原 stdout/receipt：2,097 总 entries，其中 1,585 raw wait4、512 辅助 owner | 当前仅私有 planning；没有 HIA 单调用组织 planning→consume→公开结果；五导出新图不能借用旧四导出图资格 |
| waitid admission / normal step | main 无此新增系列；集成树有源、ABI、author、host/build 支持 | normal-step 原 summary：3 objects、11 records、4 relocations，3,215 attempts/returns；original 3,198、source controls 17 | 不接默认 247/529，不证明真实任务/UID 来源、copyout 或 block/wake |
| waitid siginfo formatter | 集成树发布完整六源和独立 Make/CI 入口 | 当前树保存源审阅和 `FROZEN_PUBLISHED_SOURCE_REQUEST_NOT_SUBMITTED` 请求冻结原件 | 冻结请求/已写 workflow 不等于已完成 native campaign；树外后续尝试不由本记录推定 |
| normal-step→siginfo 组合 | 集成树有四份冻结源及独立 peer | 源码审阅 PASS；新完成的两份支持源码 peer 是另存产物，未在该 865704 树的生产路径出现 | 五对象组合仍须自己的实际 build、完整 host/saved 和绑定原件 |

原件：[terminal receipt](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/compatibility/evidence/task-terminal-wait-local-4cca6875/local-receipt.json)、[wait4 receipt](https://github.com/TrillionniumFoundation/HeptaKernel/blob/d7bed0488b6cfd8acd5264cb907531c38127cf5c/compatibility/evidence/task-wait4-plan-local-8950d002/local-summary.json)、[normal-step 原 summary](https://github.com/TrillionniumFoundation/HeptaKernel/blob/865704bc817849812b7a9d61e733b61901ee087a/validation/task-waitid-normal-step-20261217/native01/original-summary.json)、[formatter 请求冻结原件](https://github.com/TrillionniumFoundation/HeptaKernel/blob/865704bc817849812b7a9d61e733b61901ee087a/validation/task-waitid-siginfo-normal-20261217/execution01/request-freeze-receipt.json)。本轮读取和核对增加 0 次组件执行。

完整 syscall 行 `61/common/wait4`、`247/64/waitid`、`529/x32/waitid` 在当前两份 coverage 中仍为 NOT_IMPLEMENTED，implementation/evidence 数组为空。这不等于仓库没有相关 helper；它说明完整 syscall 义务没有被 standalone 子集关闭。

wait 系列走到完整 Linux 仍缺：真实当前任务与凭据绑定、多子进程/PID 生命周期、进程组和 pidfd、线程组选项、signal/stop/continue/ptrace/reparenting、真实 rusage、阻塞/唤醒、并发 reap、实际用户输出及各默认/compat 路由的精确镜像证据。固定 Linux [kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c) 的 `wait_task_zombie` 和 `kernel_wait4` 展示任务 reap、资源计数和用户输出的不同步骤；本轮核对该文件 Git blob `25a68e1a…`、SHA256 `f5442019…` 与现有 ABI 锁一致。一个内核拥有的 UID 数字、私有 ledger 或 formatter 不建立这些外部事实。

## 下一处独立可实现模块

建议新建 **`task_wait4_normal_step`**：复用 raw wait4 planner 和原 `native_task_wait_consume`，在私有 ledger/reply 上运行；只有两个实际 callee 都返回完整 u64 零才提交 live ledger 与公开结果。它补上当前明确存在的“只有 planner，后续由宿主组织 consume”接缝，使用已有普通 typed-buffer 能力。

`next-owned-wait4-step-design.md` 给出建议 64/128/640 三根布局、实际返回门、PENDING 与完成返回的区分、精确 provider 身份和必要验证。这是候选设计，不是已实现或已编译组件。其源码准备可以与 waitid 组合的实际资格工作并行，但不能替代后者缺失的执行原件。

更大的多进程 registry、真实 block/wake、status/rusage usercopy 需要现有合同没有提供的任务、调度和地址空间来源；重复实现已经存在的 raw PID/options 归一化也不能补上当前接缝。

## 当前 main 与集成树不可混同

起始 61b75 相对指定集成树有 9 条独有 HMAC 路径；指定集成树有 2,593 条独有路径，88 条共有路径不同。新 d7bed 又在 61b75 上新增 9、修改 26、删除 0 条叶路径。最后读取的 d7bed 与指定 865704 集成树精确比较为：main 独有 15、集成树独有 2,590、共有路径内容或 mode/type 不同 95。完整最新差异保存在 `latest-main-versus-integration.json`，包含各路径 mode/type/blob。后续集成必须保留 main 的 HMAC 文件和新的 callback-finish transport/runtime，以及各分支已有更新；不能把旧集成树整体覆盖到新的 main。本轮只提供差异，没有移动 ref。

本轮保存 30 份下载的源正文，核对 47 条 commit/path/source identity 绑定；其中最后读取的 main 复用 19 份在新树中 blob 完全相同的已读正文。47 是身份绑定数，不是 47 份不同源码。本轮只执行 GitHub GET、源码阅读、JSON/AST 字面值分析、源字节 identity 核对、tree OID 重算、原日志 JSON 解析，并写独立审阅目录。项目模块导入、coverage/closure 项目检查器、广泛测试、HIA/C 编译、native、h、CI 启动、生产文件更改、Git 写入均为 0。
