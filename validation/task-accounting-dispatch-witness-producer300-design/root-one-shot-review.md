# Producer300：一次调用与未知结果补充审查

状态：SOURCE_DESIGN_SUPPLEMENT_ONLY。本文补充 design-original.md；原设计的16383B完整原文和身份保持不变。没有创建、编译或执行生产入口，也没有改变冻结297的四阶段格式。

## 一次性租约必须先于真实调用

ARMED或raw_dispatch_seen=0只说明capsule尚未完整记录一次正常返回。它无法区分尚未调用、正在调用、内部trap、记录中断或结果未知。这是观察格式的信息限制：两个不同执行历史可以留下相同的阶段1字节。

因此，可信控制面必须在真实f32调用前，将独立的一次性租约不可重复地置为IN_FLIGHT；只有取得该次转移的执行者能发起一次f32。该状态属于另行分配和证明的控制描述符，不能占用capsule保留字段，不能复用public token或已有IRQ lease。

一旦租约为IN_FLIGHT而没有完整返回证据，就保留UNKNOWN。观察者不能按ARMED或seen=0重跑dispatcher，也不能复位租约后重用同一事件。EOI也只能由既定真实路径在接受调度结果后调用至多一次。恢复需要独立的故障与拥有权合同，不能把重跑当作证据恢复。

| 可观察情形 | 能作出的判断 | 仍不能推断的事实 |
| --- | --- | --- |
| 取得租约前拒绝 | 尚未由该租约发起调用 | 不能填入调度raw或phase4 |
| IN_FLIGHT且capsule仍ARMED | 尚无完整正常返回记录 | 不能推断调用从未发生 |
| 有完整phase2 | 已保全真实f32正常返回 | 不能推断EOI已返回 |
| 有完整phase3 | 已保全真实f33正常返回及其raw值 | 不能把非零raw自动解释为MMIO未发生 |
| 有完整phase4 | 已保全外层返回或failstop选择 | 不能推断随后trap或IRET已经发生 |

阶段词最后写只是独占写入协议的一部分。当前设计没有证明并发快照、acquire/release发布、跨CPU可见性或断电持久性。ordinary消费者必须先取得同一代三个roots的真实拥有权，不能用读取到的phase值自行制造这种能力。

## 原设计仍待闭合的四个前提

1. 独立存储与issuer：证明完整、对齐、仍存活且全局互不别名的capsule256/public800/work2328，以及CPU、任务和组lifetime、generation与唯一调用权。当前32B per-CPU描述符只有callback/stack-low/stack-top/lease；不能覆盖旧lease或推测后续地址可用。
2. capture位置与容量：actual295中capture的raw栈界19240B不能直接放进现有16KiB IRQ栈。延后observe/account不解决先capture的位置；capsule ring也不解除public已CAPTURED/PENDING时下一capture的BUSY。新顺序或取消合同都尚未实现。
3. 时间与归属：PIT完成窗口只能给保守下界，不能提供精确task CPU时间、任务generation或USER/SYSTEM分类。真实clock与lifetime issuer仍OPEN。
4. 原调用图与栈：保留16384B allocation、16376B usable span、15352B最长链门及两个分别保留的512B区域。历史normal链15136B只留下216B历史差值，不能当作新writer的实测余量。新入口、字段writer及所有间接/次级回调须重新审查整图。

## 来源与本次审阅边界

Root完整读取并重新计算了下列三个固定Git blob；完整请求与回包保存在 root-primary-source-read-originals.json。设计作者此前报告的13份完整来源审阅属于作者的独立记录；本补充不把其中尚未转交root的原始SDK声称为root已独立保存。

| 来源 | Git blob | 作用 |
| --- | --- | --- |
| docs/x86-native-stack-bounded-dispatch.md | 95022147092d089733be9a2cde19838f4f6568c5 | IRQ栈预算与历史链 |
| src/x86_native_percpu_descriptor.hepta | 3635671af756f0a34608a08485d568feed6bfb67 | 现有四词、stride32布局 |
| docs/net-pit-clock-native.md | e5a65be544541377f6363867417676998f421d77 | PIT下界与遗漏时间限制 |

这三份文件可在父版本[594928c](https://github.com/TrillionniumFoundation/HeptaKernel/tree/594928c2052aafa24866172602eaf45e70ead006)查看。actual295栈证据见已提交的 task-accounting-dispatch-receipt-build295 验证目录；297的capsule合同见 docs/native-task-accounting-dispatch-witness-contract-v1.md。

该补充是源级推理，新的项目导入、模型、编译、decoder、DSO、native、guest、CI均为0。整体full_linux_acceptance=HOLD，full_rewrite_complete=false。
