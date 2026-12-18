# 下一候选：普通 owned-buffer wait4 normal step

状态：**设计建议，尚未实装、编译或运行。** 本文件只读现有合同后给出可独立推进的一处完整模块，不授予 default wait4 或 full Linux 资格。

## 具体缺口

当前 raw wait4 源 `src/task_wait4_plan.hepta` 已负责原始 PID/options 的低 32 位语义、Linux 参数顺序、canonical request 构造，以及原 owner 的私有 plan 调用。它明确只规划，不消费 child，也不公开最终结果。既有 host campaign 另外直接调用原 owner 的 publish/consume 来组织历史。这一“规划→消费→结果发布”的顺序仍没有单独的普通 HIA 调用负责。[wait4 当前合同](https://github.com/TrillionniumFoundation/HeptaKernel/blob/865704bc817849812b7a9d61e733b61901ee087a/docs/native-task-wait4-plan.md)

建议新增 `src/task_wait4_normal_step.hepta` 和独立 ABI/author/doc/build/host 支持。保持现有 raw planner、五导出 terminal/wait owner 和 waitid 系列源字节不变。此候选只覆盖当前 owner 的一个 parent/child 槽和 normal terminal event。

## 必须保持的来源

| 输入 | 当前指定集成树 Git blob | 内容 SHA256 |
| --- | --- | --- |
| `src/task_wait4_plan.hepta` | `9ed33e60cc977e8c151d05674f1fb60c7a7b84f4` | `33b4038fd566b8e9ea2111796ee91c4f508b553cdfc3ba7f62248ad6c9150efa` |
| `src/task_terminal_wait.hepta` | `34e801b1c9819ac3cfe5e5dd9c0c5ab02d364e0b` | `324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c` |
| `compatibility/task-wait4-plan-abi.json` | `8ba9860c0508dd90772f671497ee2b4d4a1824e5` | 在本轮 source-identities 中保存 |
| `compatibility/task-terminal-wait-abi.json` | `74cdd959c445bde0ea8c8532301e4bd65f65be44` | `e731e551d1b429972f4e4ecdbd69120c72e1869a5074f59a8d106fae04d14298` |

五导出 owner 的已有独立 native object 身份为 `3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19`，37,143-byte text 为 `030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28`，见 [normal-step 的既存 provider 原件](https://github.com/TrillionniumFoundation/HeptaKernel/blob/865704bc817849812b7a9d61e733b61901ee087a/validation/task-waitid-normal-step-20261217/native01/original-summary.json)。它提供可复核的 provider 来源，不是新 wait4 组合的执行证明。

main 的 terminal owner 仍是四导出 blob `4e3b8883…`，旧 wait4 2,097-entry 历史证据绑定该旧图。集成树虽然保留 raw planner HIA 本体，却已更换其完整 provider；不能把旧图资格直接移植到新图。

## 建议的三根合同

候选 public export：`native_task_wait4_normal_step(raw:readbuf, live:mutbuf, work:mutbuf) -> u64`。三根完整拥有、互不重叠，分别为 **64 / 128 / 640 bytes**，合计六个 pointer/length 机器字。640 是设计建议，需在源码借用审阅后冻结 ABI。

| work 范围 | 用途 |
| --- | --- |
| `[0,128)` | 公开、带新 schema 的结果包 |
| `[128,256)` | staged ledger 的完整 128-byte 副本 |
| `[256,608)` | 原 raw wait4 planner 的完整 352-byte workspace |
| `[256,320)` | 上一范围内的 canonical request64 |
| `[320,608)` | 上一范围内的原 plan288 |
| `[608,640)` | 原 consumer 的完整 reply32 |

raw64 保留原 planner 的八个 u64 字段：version、expected epoch、parent PID、parent incarnation、raw PID、raw options、两个 reserved。只有 PID/options 遵循低 32 位语义，前三个 authority/epoch 数字保持 full-u64。它们是调用者提供的数据，不是新的任务身份认证。

公开结果建议为 16 个 u64：新 READY、version、bytes=128、disposition、return_present、planned_linux_result、wait_status_present、encoded_wait_status、normal_child_pid、consumed、registry_epoch_after、event_epoch，以及四个固定零 reserved。新 schema 需明确区别 waitid 结果，不默认声称二者二进制兼容。

## 具体调用与提交顺序

1. 三个 exact shape 检查先于任何 payload 读取或写入；shape 拒绝保留所有根。
2. 借 live 的 readonly 视图和 work `[256,608)` 的 mutable 视图，调用原 `native_task_wait4_plan`。原 planner 继续拥有 raw format、options/PID 优先级、规范化和 plan 创建，避免复制第二套 Linux 参数解释。结束借用，检查实际返回的完整 u64。
3. 第一返回非零立即返回；没有 live/public 写入。原 planner 的 preflight 无写入和 private READY 失效规则保持原义。只有第一返回为零，才复制 live128 到 work `[128,256)`。
4. 从 work 借互不重叠的 plan288 readonly、staged-ledger128 mutable、reply32 mutable 三个 sibling 视图，调用原 `native_task_wait_consume`。这个 consumer 已在源码中重新验证完整 plan、原 request 和 ledger 快照；normal-child disposition 才改变 staged ledger，其他 disposition 保持其内容。
5. 结束全部借用，检查第二个实际完整 u64 返回。任何非零都保留 live128 和公开 result128；private work 可改变。消费者已经改变的只是私有副本，这不需要宣称“回滚”真实 task。
6. 只有两个真实返回均为零，才由经过验证的私有 reply、plan 与 staged ledger 构造公开结果，提交 staged ledger 到 live，最后发布新公开 READY。所有可能拒绝的检查放在公开写入之前。

这是独占串行所有权下的正常返回提交合同。它不是跨根硬件原子性，不承诺 fault、trap、并发读者或真实资源释放的回滚。完整 buffer extent 和 borrow lifetime 必须在 author/source peer 中逐项核对，不能为通过编译放松既有 profile。

## 准确的返回语义

| 原 owner disposition | 新包的含义 | ledger 变化 |
| --- | --- | --- |
| BLOCK_PENDING | `return_present=0`，没有已完成阻塞 syscall 结果 | 无变化 |
| WNOHANG/no event | 完成的 planned result 0，`wait_status_present=0` | 无变化 |
| no eligible child | 完成的 planned `-ECHILD`，`wait_status_present=0` | 无变化 |
| normal child | 完成的 child PID、low8 exit code 编码的 wait status，status_present=1 | 正常消费一次并增加 epoch |

组件 status 0 仅说明私有步骤和结果包构造成功；BLOCK_PENDING 绝不解释为 blocking wait 返回了 0。WAITABLE 在 UINT64_MAX 的 consume headroom 拒绝保持原 owner 语义；不绕过检查，不重写 epoch 来获得消费资格。

Linux-valid 但该 normal 子集不支持的 selector/options 继续使用已记录的组件范围拒绝，不宣传成 Linux 本身的 errno。raw planner 已实现非法 options 优先于 PID INT_MIN，WEXITED/WNOWAIT 对 wait4 是非法位；没有必要再实现一个重复 admission 模块。[固定 Linux kernel_wait4](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c)

该固定 Linux 实现先 do_wait/reap，再按条件写 status 和 rusage。本候选不接受用户地址、不输出伪造 rusage，也不把私有 ledger 的保留合同扩展成“Linux copyout 失败不会消费 child”。真正 copyout 的顺序与部分失败必须由以后适用的独立边界处理。

## 可检查的完成条件

新 caller 只需直接导入 raw wait4 planner 和 consumer；planner 内部仍导入原 wait-plan。若按该设计冻结，预计完整图为 **3 objects、10 ABI records、3 external relocations、7 exports**。这些是源码预计值，必须由真实编译产物重新核实。现有普通 gate、两份完整 provider、编译器来源和 stack policy 不变；全部七个 export 的 full text 和调用栈都要重新测量，不借用旧数字宣布 64 KiB 足够。

必要普通 host 序列包括：全部形状和原 raw 归一化/错误优先级；epoch/parent/incarnation full-u64；normal exit 0..255；NONE/LIVE/WAITABLE/CONSUMED；any/exact/miss；无重置同地址重复消费、旧 request 拒绝与新 epoch ECHILD；旧公开 READY 在当前非零返回下不得获得新授权；完整 public/live/private/guard/tail 与每次复用原字节保存。

必须用完整受控 provider 的普通返回，建立“consumer 已消费私有 ledger、随后返回高 32 位非零”的见证：staged epoch/state 已变，live/public 完整保留；原生产图在同一根、不重置 scratch 上重试后消费一次，随后 stale 和 fresh ECHILD 行为正确。另一个完整 planner 高位非零返回见证应阻止 consumer。只使用正常分配的合法 buffer 和源级控制；不用改机器码、坏指针、故障/保护页 probe。

prepare/build/nativeverify/host/saved 必须独立，记录真实调用/编译计数，全部 raw 先落盘再断言，失败时不丢失已发生事实。保存重放逐条重算结果和根复用，证据绑定当前精确源码、工具、对象和完整图。现有 waitid host 的 phase-counter 修复可作为实现参考，但不能借用它的 1,826 条计划数充当本模块测试覆盖。

即使这个模块完成，默认 61/247/529、x32 ABI、task/UID 认证、物理退出、rusage、usercopy、信号/stop/continue、进程组/pidfd、真实 block/wake、SMP 和 full Linux 义务仍保留各自边界。此轮只有设计和只读源依据，新增 HIA/C/native/h/CI/Git 写入均为 0。
