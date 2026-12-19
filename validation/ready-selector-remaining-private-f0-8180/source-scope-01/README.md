# Remaining seven private f0 bodies: fixed source and dependency scope

本记录只整理固定源码、已有保存字节证据和最小后续边界。没有写入或调用新的 verifier，没有重跑旧 decoder、compiler、proof、owner、native 或 guest。

九个公共 wrapper 的唯一 revision03 实际为 `9d6782` / exit 0；完整 actual READY 为 `8871e824fc1862ccc2df49826117576566fa343c`，原结果为 `64c96d19ef6ae8c6872cee134d0be269e66dcc05`。ROOT 已在 `acbb1b2ed966d9acdb8899183c77e690fe6e58b0` 采纳完整原件与 K 独立 peer。该范围仍是公共参数/返回运输及私有入口前缀；以下七个完整私有 f0 没有因此通过。

## 精确剩余范围

七份完整源共 532,435 B，202 个函数，257 处显式内部调用的目标均在各自完整源内。七个 f0 共 20,453 B 源码、19 处调用，机器范围合计 18,075 B。每个 f0 均接收 `packed, prior, table_ready, frames, tops, before` 六个 u64，返回 u64，effects 为 privilege/atomic/read/write/trap。声明的 effects 不等于该函数自身一定含全部硬件操作。

| 模块 | 私有 f0 .text 范围 | 机器字节 | 帧字节 | f0 源字节 | 直接调用，按源码顺序 |
|---|---:|---:|---:|---:|---|
| dispatch_compose | [58697,63502) | 4805 | 2976 | 4715 | f30, f31, f20, f16, f17, f30, f10 |
| dispatch_failstop | [65767,66444) | 677 | 960 | 896 | f34 |
| frame_content | [67632,70911) | 3279 | 2320 | 3784 | f35, f36 |
| restore_select | [66444,69505) | 3061 | 2224 | 3507 | f35 |
| rollback_compose | [28588,30473) | 1885 | 1584 | 2344 | f14, f9, f10 |
| stack_bounded_dispatch | [66742,70373) | 3631 | 2512 | 4276 | f32, f37, f36 |
| terminal_dispatch | [65030,65767) | 737 | 944 | 931 | f32, f33 |

七个完整范围都与已采用的 43 个私有函数范围不相交。现有 wrapper 结果分别只解码了各自 106 B / 17 条私有入口指令，合计 742 B / 119 条。不能用这些入口行补成完整函数体。

`dependency-inventory.json` 保存每份完整 source/object 的精确 bytes、SHA256、Git 内容身份，f0 源偏移/完整内容身份、源块/调用实参、前缀身份，以及完整的有限依赖集合。完整源码与文本证据已实际从 Git 读回；截取函数和二进制 slice 的 Git 值表示内容身份，不声称每一项另有裸 blob。当前盘点没有新开二进制文件。

## 已成立的整段源码关系

下面每项仅改函数声明名；全部参数、effects、块、callee 名称、常量和其余字节均相同。

- `rollback_compose.f0` = 另外六份源中的 `f17`。
- `dispatch_compose.f0` = failstop / frame_content / restore_select / stack / terminal 五份源中的 `f32`。
- `terminal_dispatch.f0` = failstop / frame_content / restore_select 三份源中的 `f34`。
- `dispatch_failstop.f0` = frame_content / restore_select 两份源中的 `f35`。

因此 failstop 的直接 callee `f34` 是完整 terminal-dispatch 层；它不是直接调用 dispatch_compose。frame_content、restore_select、stack 自己的 f0 之间没有这种完整声明改名等式。

依赖集合以每个模块自己的 f10/f11/f12/f38/f39 这五个已匹配成员为切口。所有七项的保守调用闭包都会到 f10；除 rollback_compose 外，还在切口之前直接到 f38。切口前仍有 10 至 23 个不同源函数，集合完整列在 JSON 中。这是包含所有静态调用分支的集合，不是可达性证明。f31 不属于这 43 个成员；其已有独立条件关系另有记录，本盘点没有重做或扩大该资格。

## 已有完整 listing 的可用程度

完整旧 listing `7ff647b8a6260fb63f47725ada246aca29d72e99` / 656,037 B 已整读。它绑定旧对象 `8bf6013c3dcbc8e5db53f79d1e816caa570f180c` 和旧源 `5830f63c108abc299d63ced1e45cbdebade3f0fe`。当前 stack 的 f17/f32/f33/f37/f36/f0 六个完整源体与旧源逐字相同。

| 剩余入口 | 旧 stack listing 候选 | 旧报告指令数 | 下一步仍需绑定 |
|---|---|---:|---|
| dispatch_compose.f0 | f32，[58697,63502) | 765 | 当前对象全段字节及 CALL/branch 目标 |
| rollback_compose.f0 | f17，[28588,30473) | 309 | 当前对象全段字节及 CALL/branch 目标 |
| stack_bounded_dispatch.f0 | f0，[66742,70373) | 597 | 旧/新对象该完整区段的精确连接 |

在此次固定证据集中，其余四项只有完整保存对象和已解码入口前缀，尚未定位已采用的完整函数体行关系。旧 listing、旧固定帧结论和源码相同，分别只是可用证据；它们没有自动形成当前对象的值/设备语义证明。

## 最小下一边界

建议先限定 `dispatch_failstop.f0` 的完整 677 B / 3 源块。条件关系很小：被调用的 f34 正常返回任意完整 u64 值 q 后，q 属于 `{0,64,65,66,69}` 时原样返回；其余 q 到达显式 trap。五个比较与四个 bool.or 可直接逐项连接机器条件链，无需猜测 f34 的返回值范围。

仍需新证据完整绑定 677 B、所有分支与 CALL 位移、六实参、结果槽、保存的 output/BP/RET、栈探针、opaque CALL 后 flags 的新定义和最终 RET/trap。callee 的正常返回及行为 frame-condition 必须单列，不能由物理地址不重叠直接推出。960 B 只表示自身分配，不是完整传递栈界。源相同的两个 f35 副本可作为后续复用对象，但必须分别全段绑定真实字节和相对目标，不能只按源码等式采纳。

这一步可以闭合最小 caller 条件关系；f34 中 terminal/dispatch/MSR/MMIO 链的产品行为仍待单独处理。当前没有为此写新 checker、准备器或申请新 gate。

## 保持的产品语义边界

terminal 自身先读 MSR 27，仅 q=0/64 才调用 f33；ack=0 返回原 q，ack 非零改为 71，其余 q 原样返回。restore/frame/stack 的数值帧检查没有证明映射、存活、所有权或恢复有效；同值 CMPXCHG 仍是需写访问的正常原子 primitive，多次读取也不是自动成立的并发快照。frame/stack 的 f36 还观察五个帧字段。MSR/MMIO 正常访问、设备含义、物理别名、无干扰、normal RET/CET、嵌套 callee 保持和完整传递栈界都仍须保留。trap 只表示异常边界，不能升级为关闭 IRQ、物理停机或 handler 资格。

本记录只新增只读源/保存数据盘点。所有已有停止路径保持停止，ref 写入为 0。
