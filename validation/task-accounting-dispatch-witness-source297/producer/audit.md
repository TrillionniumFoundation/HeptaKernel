# Receipt294 的下一个真实 producer 接口：被动源码审计

## 结论与本轮边界

下一处有明确源码依据的改动，是在真实 dispatcher 内分别保全 **`f32` 的原始调度返回**与 **`f33` 的原始 EOI 返回**，随后再向 receipt294 提供普通记录。现有外层终态不足以重建这两个事实：旧 terminal 将 EOI 非零合并成 71；failstop 会陷入 trap；stack-bounded 的成功返回已经变成 frame 地址。这不是新增一个接受 caller-supplied status 的普通 helper 就能建立的 producer provenance。

本轮固定审计 owner commit `594928c2052aafa24866172602eaf45e70ead006`，tree `452a30d44760319ccaf8e37e6a014016599c7c3e`。实际标准库检查 `76d010` exit 0，stderr 0：44 份完整选定源码/合同共 879401 字节，逐 blob 绑定当前树；5 个完整、非截断 Git tree 逐项重算相符。原 terminal、failstop、stack-bounded 的 27 个共同函数全文相同。报告为 `source-evidence-check.json`，126042 字节，SHA-256 `ae1f5f044b706104c953cfc77cccd7141d3d9531996453f706273131305642cd`。

仅执行了新写的标准库文件/JSON/hash/文本检查。项目 import、项目函数、模型、HIA、编译器、decoder、DSO、native、guest、CI 和 Git 写入均为 0。原有 guest 文档中的成绩仅是历史声明，本轮没有重新授予运行资格。第一次只读摘录器错误地搜索 `func` 而非 `fn`，产生 `af926d` exit 1 / IndexError；原回包保留，随后只修正读文本表达式。该错误不是组件运行失败。

## 1. 实际入口与两个不可替代的原始返回点

| 当前生产源码 | 当前 Git blob | 实际入口行为 |
| --- | --- | --- |
| `src/x86_native_terminal_dispatch.hepta` | `3f2d12698793483d2d8065544e9dd895e0d000de` | `f0` 保存 MSR，调用 `f32`；只对 raw 0/64 调用 `f33`；EOI 0 保留 raw，EOI 非零返回 71 |
| `src/x86_native_dispatch_failstop.hepta` | `906b65f82ace84d5f06ccb8f170c6fc8a8babc42` | `f34` 保留上述组合；`f0` 仅允许 0/64/65/66/69 正常返回，其他值执行 `trap user` |
| `src/x86_native_stack_bounded_dispatch.hepta` | `6cea876a60f0864377722ec220dc79394dd5d6ef` | `f0` 直接调用 `f32`，再经 `f37` 调用 `f33`；EOI 后继续检查 owner、slot、ISR、`f36` frame 内容，成功 `ret(finalframe)`，不是 raw 0/64 |

上述三份源码的实际头部都是 `hepta.hia.program.kernel-tlb.v1`，其公开 `f0` 是六个 `u64` 参数。它们不是 receipt294 的三 typed-buffer 入口。

**保全点 A**：stack-bounded `f0` 的 `dispatchresult = call(...){"function":"f32"}` 之后，`f37(savedmsr,dispatchresult)` 之前。这里第一次知道实际调度原返回。先把该完整 u64 值保存到独立记录，再进入可能覆盖返回值的 EOI 阶段。

**保全点 B**：`f37` 中 `ack = call(apic,ackmsr){"function":"f33"}` 返回之后，比较 ack 和转成 71 之前。旧 terminal 的同等位置在 `f0`，failstop 的同等位置在 `f34`。EOI 原返回必须独立保留，不能只保存派生的 71。

**第三个、不同含义的事实**：stack-bounded 在 EOI 后还可能因 owner/frame/ISR/content 不合格选择 trap。其数值 terminal 组合值与最终 frame-return/failstop 选择是两个阶段。receipt294 的 `terminal_observed = EOI_observed` 是既有数值组合契约；不能把它升级为“已经返回 frame”或“已经执行 IRET”的证据。

这些保全点目前都没有实际普通记录写入。一个仅位于最外层、等待原 `f0` 返回的包装器无法实现完整保全：71 可能根本不返回，而成功路径也可能只返回 frame 地址。

## 2. 六个真实参数如何映射到 receipt

| 原 `f32` / terminal 参数 | 实际含义 | 可映射的 receipt 字段与限制 |
| --- | --- | --- |
| `packed & 0xffffffff` | owner word 所在地址 | 地址本身不是 owner word，也不是 TID；不能填入 before-owner 字段 |
| `(packed >> 32) & 0x3f` | scheduler count | 对应 profile count；完整 terminal 另外保留 `count−1` 为 idle |
| `(packed >> 38) & 31` | departing slot | 必须等于 `prior & 31`，并与绑定的当前 leaf slot 一致 |
| `(packed >> 43) & 31` | selected slot | 必须符合真实 ready policy；不是 caller 可以自由选择的另一个 leaf |
| `packed >> 48` | reason 0 preempt / 1 block / 2 wake | receipt294 当前普通 transition 不验证完整 ready-policy 或 reason；producer 必须另行限定 |
| `prior` | 预期完整 owner word | 才是 receipt 的 before-owner；真实 `f30` 以 owner CAS read-back 核对 |
| `table_ready` 的低/高 32 位 | frame table / ready-word 地址 | 不是 group membership 或 incarnation |
| `frames` 的低/高 32 位 | departing / target frame 地址 | 不是 task IDs，也不构成资源拥有权证明 |
| `tops` 的低/高 32 位 | departing / target stack top | 是两个 packed stack tops，不是时间，也不是任意表指针 |
| `before` | 完整 ready bitmap/generation word | **不是 before-owner，也不是 timestamp**；低 32 位是 ready bits，高 32 位是 ready generation |

`f15` 的实际成功 owner 发布式为 `((prior & 0xffffffffffffffe0) + 32) | selected`。实际 `f32` raw 0 可以在独占、固定 BSP 调度契约下支持这个 source-derived after-owner；这不等于另做了一次 fresh owner load。raw 64 支持 owner 不切换。其他 raw 值不能被转换成“已提交到推算 owner”。

`f32` 总是先调用 `f30`，后者对 STAY 和 SWITCH 都要求 `prior < 18446744073709551584`。因此不能用 STAY 路径绕过 generation 门。该门只约束本次真实 transition，不允许据此重写 receipt294 的已提交 owner 数值域或已完成重放。

## 3. 新发现的完整 terminal 与两成员模型边界

`f20`、`f31` 和 `f26` 把 `count−1` 定义为 idle；ready bitmap 中 idle 及更高位必须为零。`f31` 还要求 `departure == idle` 当且仅当 reason 为 wake。BLOCK 无 ready peer 时会选 idle。PREEMPT 无 peer 时会留在 departing task。

receipt294/245 的两个 leaf 是普通任务 lifetime，不是一个任务加一个虚构的 idle task。对真实 producer，count=2 且两个 distinct bound slots 覆盖 0/1 会强迫一个普通 leaf 占用 idle 1，不能声称是正确的两普通任务来源。

可明确声明的第一个真实调度子域是：`3 <= count <= 32`，两绑定 task slots 均严格小于 `count−1`，reason=0，departure 与最终 selected 均属于这两个固定 lifetime，ready candidates 限于这两个普通 task slots。这样空 ready set 是 STAY，非空 peer 是两成员之间的 PREEMPT。该限制只用于**新的 producer 候选**，不改变冻结的 receipt294 普通数值域，也不把当前 164 个普通 host 数据记录全部改称真实 scheduler 可达案例。

进入 idle、从 idle wake、其他 group task、槽重用、真正 exit/reap 都需要另一份生命周期/成员契约。`count32, slots30/31` 的已有普通数值 MAX 历史仍是它原本的数值覆盖；slot31 在真实 terminal 中是 idle，不能直接拿该历史证明两普通任务的硬件 producer。

## 4. 当前时间和身份源码能提供什么

| 完整已绑定源码 / 函数 | 可用事实 | 不能据此填写的字段 |
| --- | --- | --- |
| `x86_task_lifecycle.hepta` / `f0` | 64B 两行记录，每行 TID/TGID/PPID/active；spawn 填 worker，exit 清 worker 四词 | 无 task/group incarnation、无序号拥有者、无 CPU-running 绑定；同 TID 再次出现无法区分 lifetime |
| `x86_syscall_task_view.hepta` / `f0` | request 第二词由 caller 选择 slot，再读 tasks | 不能把 caller 选择当真实 current task |
| `x86_native_bounded_owner.hepta`、`x86_native_three_task_owner.hepta` | scheduler slot 与 generation 所有权发布 | generation 不等于 task incarnation，也不颁发 TGID/group incarnation |
| `x86_native_percpu_descriptor/irq/lease.hepta` | 固定 callback、stack 和 IRQ lease 机制 | 没有普通任务 lifetime/CPU accounting authority |
| `x86_apic_calibration.hepta` / `f1` | 读取 APIC delta 后停止 counter，再检查停止完成 | 不是可直接复用的连续纳秒采样函数 |
| `x86_apic_calibrated_periodic.hepta` | 固定 PIT 校准窗口与周期初值推导 | 不等于连续 clock domain、分数余数与精确 ns epoch |
| `x86_native_delivered_tick.hepta` / `f12` | 原 counter+1 的一次 CAS，奇偶选择 quantum | IRQ 递送计数不是已消耗 CPU 纳秒；重新传新 expected 也不是事件身份去重 |
| `net_e1000_pit_clock.hepta` / `f13` | 读取 completed PIT-window epoch，busy/error 返回独立数值；成功/拒绝路径还会更新 telemetry | 完整 elapsed CPU ns 仍没有来源；不能把普通非零误当此 clock 对其内部 state 完全零写入 |

`docs/net-pit-clock-native.md` 的完成窗口合同只给出成功读数差 d 的下界 `max(0,d−1)*58976 PIT cycles`。首次窗口可能部分，服务与重启间隔未计入，且没有有限上界。即使采用该固定文档的频率常量，也不能把 epoch 乘一个常数当精确 task CPU ns。

本轮没有断言全仓库绝对不存在任何时钟实现。结论限于当前完整读取和哈希绑定的实际候选路径；已审固定来源不足以签发 receipt 的 clock-domain/epoch/end-ns、task/group incarnation 或 USER/SYSTEM capture-point 分类。中断入口时处于 CPL0 也不自动证明整个前一区间都属于 SYSTEM；当前固定 frame 说明主要覆盖 CPL0，不能凭一个 class 常量补成 Linux task cputime。

## 5. 推荐阶段分割与正常失败语义

| 阶段 | 必须保留的事实 | 失败/未完成时的边界 |
| --- | --- | --- |
| 0：在独占生命周期内预留普通记录，取得 clock/identity 与真实 current tuple | 域、epoch、capture ordinal、旧 event token、完整请求与本次六标量 dispatch 参数 | 新 invocation 不应开始；无实际 clock/identity issuer 时不能称 trusted producer |
| 1：receipt294 capture 返回 0 | public 处于 CAPTURED，owner 仍为旧 interval owner；provider 只做了私有 preflight | 正常非零 public800 保留，private 可按既有合同变化；不得接着 dispatch |
| 2：真实 `f32` 返回 | 完整 raw u64 立即记录；仅 raw0/64 派生 after-owner/kind | 非 0/64 也应记录实际 raw；不伪造 after-owner，不调用 EOI；294 仍 CAPTURED |
| 3：真实 `f33` 返回 | 单独记录 full-u64 EOI raw，再计算旧数值 terminal 组合 | 71 不能撤销第2阶段；记录不存在时保持 UNKNOWN，不能填0 |
| 4：EOI 后 outer frame/restore gate | 另记准备 return frame / recoverable return / failstop 的选择 | gate 失败不能倒写 raw 调度或 EOI；“选择 trap”不等于已观察 trap，也不等于返回用户态 |
| 5：安全的 ordinary accounting context 消费记录 | 生成112B observe envelope，PENDING→ACCOUNTED 后 token/seq 各推进一次 | 无安全的栈/调度上下文不能假定已消费；EOI 失败仍保持原 failstop 路径，不为了补记账恢复旧任务 |

阶段2和3之间只应做有限、已预留普通记录写入。将完整 receipt capture/account 深调用直接放进现有 IRQ 任务栈，需要单独的源码和实际整图资格；本审计没有这种资格。选择 defer accounting 也必须拥有不会在下一次 dispatch 前丢失/覆盖未处理 capsule 的容量和调度规则，不能默认其存在。

65/66/69 不是可直接送给 receipt294 observe 的成功 receipt。旧 contract 故意保持 CAPTURED；它没有 abort/cancel API。把 CAPTURED 擦回 IDLE 会丢失本轮上下文，而且 fresh capture 已清除了上一轮 receipt 元数据，不能假装恢复成旧 ACCOUNTED。对实际未提交/补偿后的 IRQ-liveness，需要新的明确协议，不应在 producer wrapper 内暗改294。

## 6. 为什么当前不能声称已可直接 link/route

六个现有 scalar 参数已用完 SysV 六字。添加第七个 witness pointer 不是目前接口的微小兼容改动。另将两个 profile 的 header 改名、把 typed-buffer 转成裸地址，或把 privileged edge 混进 ordinary metadata，都不是被本轮证明的能力。

读取到的 separate kernel-view 合同并不是任意 kernel-tlb dispatcher 的通用桥；本轮不采用它，也不恢复任何已停止的 usercopy/共享视图路线。没有修改 lock、compiler、policy、router 或旧 source。

原 stack-bounded 文档保持 16384B task stack、16376B usable span。其历史 normal longest chain 15136B 与 overhead/canary 预算属于固定 BSP fixture，不能与新普通图的 65536B policy 混用。root 对实际295原报告的被动读数是 capture raw19240，对应 `3*(19240+8)+4096=61840`；剩余3696 policy bytes，即约1232 raw bytes，也只是 **standalone** 的余量。默认 boot 已有65056/65536（余480 policy bytes）的 checkpoint 也没有因此得到扩容。

所以立即可交给下一源码任务的是 `task-dispatch-witness-source297/contract/revision1.md`：14557B，SHA-256 `661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045`。它规定 one-shot256B record 与两个真实返回保全点，并给出现在可实现的单入口 ordinary projection：read256/mut800/mut2328，经stage112调用冻结294observe。它**不是已实现的真实writer，不是已验证kernel producer，不授予编译/native/guest/CI权限**。真实writer是否采用新descriptor入口或另一个既有可证明ABI，仍需单独审阅；不以策略放宽解决。

## 7. 下一源码增量的可审核验收点

1. 新独立文件，冻结294/245/terminal/stack-bounded原文不变；真实 `f32`/`f33` 来源全文保持，并记录新增 entry/callsite，而非手写一个看似相同的模拟 dispatcher。
2. raw 调度保存严格先于 EOI；raw EOI 保存严格先于71合并；frame/failstop disposition 独立。完整 u64 返回，不用低32位判定。
3. 同一 capsule 绝不再次调用 dispatcher。记录的重复消费只走 ordinary 验证/重放，不能通过重跑硬件来“确认”第一次发生了什么。
4. 非0/64 raw 的记录保留且不产生成功 receipt；无隐含恢复294 CAPTURED、无回滚已提交 owner、无假造 EOI0。
5. first producer subset 明确排除 idle、其他 group、槽/epoch复用、真实 reap、非CPU并发生产者。clock/identity/capturepoint缺失继续列 OPEN。
6. 源码、ABI、普通纯数据 reference 和边界用例分别审阅；任何数值模型只证明其数据状态机。新真实图的 ABI/relocations/stack 都由后续独立实际构建测量，保留原65536门和原IRQ栈要求。

## 证据位置

`originals/` 保存本轮选定完整原文；`source-evidence-check.json` 给出逐 path/mode/bytes/SHA-256/Git blob、原 archive member 和函数体 hash；`github-read-originals.json`、`additional-read-originals.json` 保存只读 Git 原 SDK；`actual-source-evidence-tool-original.json` 保存本轮机械核对原终态。下一个 source patch 的设计与本轮 PASSIVE 检查严格分开。
