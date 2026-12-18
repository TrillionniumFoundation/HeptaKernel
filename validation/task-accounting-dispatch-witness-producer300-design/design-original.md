# Producer300：真实返回点到普通 witness 的窄接入设计

状态：SOURCE_DESIGN_ONLY / TRUSTED_ISSUER_AND_RUNTIME_INTEGRATION_OPEN。没有可执行生产入口，没有新编译、模型、decoder、DSO、native、guest、CI 或子进程；没有修改现有源文件、路由、默认入口或编译器策略。当前 executor offline，本文件完整文本先保全在 agent store，落盘仍 PENDING。

## 1. 可以立即固定的结构

建议新增独立 kernel-tlb 入口，保留原 f0 和整个现有 dispatcher 原件；新入口的六个标量依次是：

```text
capsule_base:u64, capsule_bytes:u64,
public_base:u64, public_bytes:u64,
work_base:u64, work_bytes:u64
```

长度固定 256/800/2328。此处只是六个原生标量的传输约定，**不等同** kernel-tlb 已接受三个 typed-buffer，也不授予任意地址访问权。既有调用者的六词含义不同，必须另行审阅新 callback/调用点，不能把旧 ABI 静默改解释。

capsule W14..W19 正好包含原 f32 的六个参数。新入口在取得真正的三根独占租约后，从这六词读取 packed/prior/table_ready/frames/tops/ready_before，直接调用固定 f32；完整 prior 不截位、不占用高位藏指针。不添加第七个参数，不扩大六参数调用能力。

IRQ 路径只读 capsule W0..W19、只写 capsule W20..W29 和阶段 W1。public800 与 work2328 在该路径不读、不写，也不调用297/294/245。后续有足够栈和明确所有权的普通上下文，将**同一代、同一组**三个 roots 交给已冻结297 adapter。该 ordinary 调用仍是六个寄存器字；它没有因此获得 privileged bridge 资格。

## 2. 源码原点与精确插点

完整固定 stack-bounded 来源：Git 6cea876a60f0864377722ec220dc79394dd5d6ef，82892B，SHA256 cd7f6762c281973cc88d18df9b5af2dbb882d13c72fcb4534af679675baac6e7。terminal 与 failstop 两份完整原文也逐 Git blob 重新核对。冻结297合同是14557B/661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045。

A：f0 中实际 dispatchresult = call(...f32) 的紧后面，现有 result = call(savedmsr,dispatchresult){f37} 之前。保存 full-u64 dispatchresult。不能等 f37 或 f0 最终返回再补写。

B：f37 的 acknowledge block 中实际 ack = call(apic,ackmsr){f33} 紧后面，compare.eq(ack,0) 与转换71之前。保存 full-u64 ack。EOI_return_seen 仅表示 f33 正常返回；f33 返回6/9/8/11时未必执行EOI MMIO写，返回13可能在写后检查失败。

C1：f0 的 returned block，在 ret(rval) 前，保存 recoverable-return 的选择。
C2：f0 的 content_return block，在 ret(finalframe) 前，保存 frame-return获准的选择和非零 frame 数值。
C3：f0 的 fatal block，在 trap user 前，保存 failstop选择。它不证明随后实际 trap 或 IRET 已发生。

原 f32/f30/f31/f20/f22/f15/f33/f36 的行为保持完整固定；不新增一次 owner load来冒充after-owner。after-owner只按真实raw0/64和原参数的固定语义派生。所有 raw、EOI、owner、token、ordinal 均全宽64位。

## 3. 阶段写入表

所有写入均在已经取得的独占、完整普通RAM capsule内；不在此声明 fault/atomic/usercopy 能力。阶段词最后写，并不单独构成并发快照协议。消费者必须等待真正的所有权移交，不能在写者活动时读取半更新capsule。

| 真实事件 | 写入payload | 最后阶段 |
| --- | --- | --- |
| f32返回 raw0 | W21=0；W22=1；W23=((W15 & ~31)+32)\|selected；W26=W27=0；W20=1 | W1=2 |
| f32返回 raw64 | W21=64；W22=1；W23=W15；W26=W27=0；W20=1 | W1=2 |
| f32返回其他raw | W21=raw；W22=W23=0；W26=1；W27=raw；W20=1 | W1=2 |
| 已接受raw后f33返回 | W25=ack；W24=1；W26=1；W27=(ack==0?W21:71) | W1=3 |
| 原raw65/66/69选择正常返回 | W29=raw；W28=2 | W1=4 |
| 已接受raw、EOI0、frame检查通过 | W29=finalframe；W28=1 | W1=4 |
| 原路径选择failstop | W29=0；W28=3 | W1=4 |

阶段1已由受信任的准备者完整清零W20..W31，W3/W30/W31持续0。f32成功分支不提前填EOI或terminal-seen；f33非零原值不能被71覆盖。raw不接受时根本不调用f33；不制造EOI0。phase4保留全部早期事实，不把later failstop倒写成“调度未发生”。

W23的计算前提包括实际原f30 prior < 18446744073709551584。真正两普通任务子域还须满足count3..32、reason0、两slot<idle、departure/selected映射同一固定两lifetime，以及冻结297的STAY/SWITCH ready-generation门。ARMED本身不是对历史地址合法性的完整证明；实际f32仍做原检查，所有正常拒绝raw也必须记录。

## 4. 三根 lifetime 的实际缺口

三个buffer总payload为3384B；若每根起点16字节对齐且顺序放置，最少3392B覆盖payload与末尾padding。可以把一份64B控制描述符与payload放到独立3456B普通RAM allocation中：control[0,64)、capsule[64,320)、public[320,1120)、work[1120,3448)、padding[3448,3456)。这只是可实现的布局建议，不是现有allocator已颁发的资源。

控制描述符可以容纳三组base/length（48B）、独立租约代号（8B）和移交状态（8B）。数值自洽不等于可信；最终issuer必须证明分配来源、可写性、物理不别名、实际CPU/lifetime拥有者及当前代号。不能把这些64B塞进capsule保留字段，不能借用public协议token或调度owner generation作为租约。

当前per-CPU descriptor为32B，固定词是callback/stack-low/stack-top/lease；stride32，GS-base匹配这一描述符。它的区域布局还包含每CPU20480B stride和固定epoch偏移。已读源码没有三个新roots或延迟消费者的分配/销毁协议。不能未经审查把desc+32、desc+24或所谓“空闲页”当作新arena，不能把原IRQ lease计数当作capsule incarnation。

最小有意义的拥有权链必须同时成立：

1. 单独issuer分配完整三根，绑定同一CPU、协议/调度epoch、固定task/group lifetime和本次capture ordinal/token；all-live普通内存互斥，且与owner/table/ready、两个frame/栈、descriptor、代码及既有控制区不重叠。
2. 准备者是public800唯一mutator，成功取得CAPTURED状态，形成不可变W0..W19；capsule中的六dispatch参数与将执行的真实调用完全相同。public/work不能被另一个capture/account任务同时修改。
3. 新IRQ写者取得一次性lease后，最多调用一次原f32和至多一次原f33；不能因观察缺失而重跑硬件。public/work在整个真实dispatch及最终disposition阶段保持原地址、长度、bytes和allocation寿命。
4. 安全移交后，ordinary消费者获得capsule只读与public/work独占可变能力，调用297。控制面不得从capsule自报指针或标签自行制造能力。
5. observe成功与account完成是不同事件。297不account、不推进token；capsule重复消费不再次dispatch。完整记录仍需保留以支持EOI enrichment和旧retained事件重放。新generation allocation与旧记录寿命不混为一谈。
6. capsule销毁/复用必须等待所有读者和该事件保全完成。冻结297本身无reset/reuse API；本设计不添加隐含reset。单个persistent public/work context可在明确代际协议下继续，但这不是当前已有能力。

只保证三个根互不重叠仍不够。还要保证它们在整个跨IRQ/ordinary过程不失效，不能在IRQ返回后释放栈上allocation，也不能在消费者跑完前复用capsule。后续纯ordinary实验只准完整有效owned roots；本设计不要求任何别名、越界、非法地址或权限探针。

## 5. 为什么预先CAPTURED和单slot仍是实质OPEN

原审计建议先294capture成功，再执行dispatcher。这给出清楚的协议顺序，却没有证明capture可在当前16KiB IRQ栈上运行。actual295 standalone capture的raw bound19240、policy requirement61840/65536不能放进旧IRQ栈；把consumer延后并没有自动解决“先capture”的调用位置。

可供下一份合同选择的只有明确方案，当前均未实施：

- 找到确实位于安全栈、且能与真实待执行dispatch保持同一临界区/clock sample/owner snapshot的预备点，在那里完成capture，再进入薄IRQ producer。
- 或另立经过审阅的延迟capture协议：先保全硬件事实及完整请求，之后安全消费者才capture/observe。该次序不是本设计获准对冻结294偷偷作出的解释；必须证明ordinal/token、failure与liveness，无权在此直接采用。

单slot满了后不能覆盖未消费capsule，不能为追赶consumer忽略一个真实interval，也不能擅自跳过dispatcher/EOI。增加capsule ring并不能解除同一public800已CAPTURED/PENDING而下一capture会BUSY的限制。需要明确容量、backpressure和调度规则。

raw65/66/69会被297作为INCOMPLETE保留；294没有abort/cancel，不能擦回IDLE或假装回到旧ACCOUNTED。raw67/70/EOI失败依旧走原failstop选择；不能为了消费witness恢复已停止的任务。failstop后的安全证据读取权和保全机制另待设计。

## 6. 时钟、事件身份与任务归属

当前读取的x86_task_lifecycle只有两行TID/TGID/PPID/active（64B），没有task/group incarnation、current-CPU归属或capture序号issuer。scheduler slot/generation也不是task incarnation。固定两slot只能在外部生命周期合同保证不复用时绑定两个普通成员；不能把idle slot当第三种普通task。

PIT clock完成窗口epoch只是保守时间下界：差d最多能按已声明规则给出 max(0,d-1)*58976 cycles 的下界，原文明确没有遗漏时间的有限上界。APIC计数、IRQ tick、ready generation都不是精确task CPU ns。新clock issuer仍须给出W10/W11采样点、单调domain/epoch、换算精度/余数、暂停/迁移边界和USER/SYSTEM分类。中断时处于CPL0不证明前一区间全部SYSTEM，IRQ处理开销归属不能默认为零。

W4..W9来自既有retained上下文而不是writer自增。每次真实调用究竟由谁消耗capture ordinal、谁拥有before_event_token、谁阻止重复调用，必须由独立issuer/lease合同规定。W8=MAX的旧事件重放仍合法；不得复用这个事实去允许新capture溢出。

## 7. ABI、写原语与栈的限定

kernel-tlb固定来源是compatibility/hia-kernel-toolchain-lock.json，Git6006df26ed5fa12b6c6373a0c3aaf6d01dc74710；普通disjoint锁不替换。现有kernel-view协调器是不同的hepta.hia.program.kviews.v1/.hia.kabi/contract2，只有列明的非privileged导入边可跨contract1。它不证明任意kernel-tlb→disjoint边合法，本任务不采用该路线，更不重开usercopy等停止范围。

原kernel源码已经使用x86.atomic.cmpxchg64读写普通控制词。未来局部writer可在真实issuer已证明的aligned、exclusive普通RAM上，用固定偏移、固定expected值的一次CAS保全一个u64。它不需要MMIO写普通RAM，不需要第七参数或新opcode。不过CAS成功仍不是allocation authority；若准备/独占前提失效，怎样保留已发生的硬件事实并处置后续EOI，是新failure合同的一部分，不能在这里简单忽略返回或偷偷改变原recoverable/failstop路径。

配套kernel-boundary-skeleton.hia.fragment.txt仅记录精确插点、局部函数签名和一个由原opcode构成的字段CAS函数。文件无module header/exports，不是可编译候选；PENDING_前缀操作是设计占位而非HIA指令。没有实际writer→ordinary导入。这样保留可落实的控制流，同时不会把缺失issuer假装为已经可调用的生产者。

如果另写普通mutbuf field-capture模块，它只能证明“调用方供给的raw值按格式被写入buffer”；真正来源仍须由这两个真实return点调用保证。可以后续独立实施下列普通函数，但不能将其单独PASS作为producer闭合：
- arm(context160 readbuf,capsule256 mutbuf)：四寄存器字，纯header/清零；不签发身份。
- record_dispatch(capsule256 mutbuf,raw u64)：三字，ARMED到phase2。
- record_EOI(capsule256 mutbuf,raw u64)：三字，accepted phase2到phase3。
- record_outer(capsule256 mutbuf,disposition u64,value u64)：四字，phase2/3到phase4。
所有初步range/phase验证须先于该普通函数的第一store，借read loan必须先结束再写；它们仍不能直接插入kernel-tlb图。当前没有这些正式导出或承诺的错误码。

原stack-bounded文档的16KiB不是可扩大的建议值：16384B allocation、16376B usable、独立最长链门15352B、512B fixed frame/overhead reserve和独立512B底部canary。历史normal链15136B，因此到原15352门只有216B链余量。这个减法不是新writer的实际stack测量。

新entry必须直接调用固定f32，不能在旧f0外套一层存活wrapper；字段capture helper在f32返回后才调用且在进入f37前返回。f37带capsule的三个标量不超过ABI，但新f0存活值、helper本地frame、call对齐和所有fixed prologue都要重新量整链。既有mutually-exclusive保守算法、所有indirect/secondary callbacks和原保留区都保留。NMI/异常嵌套、任意CPU/SMP尚无资格。普通297整图65536 gate与原IRQ15352 chain gate是两个分别必须满足的边界，绝不互相替代。

## 8. 下一步应固定的最小合同，而非立即接路由

最小可以审阅的生产补丁应只产生三个差异面：
1. 一个独立的新六标量transport入口，完整保留旧f0及调用者原件；明确由哪个受信任入口发起并如何验证该lease和三根generation。
2. 原f32返回后的capsule保全，以及带capsule的新薄f37在f33返回后保全；三个outer选择点仅追加记录。原f32/f33/f36等所有完整函数字节保持，原EOI/raw分类和返回/trap政策不变。
3. 一个明确ordinary消费handoff；不在IRQ调用297/294/245，不把CPL0或指针长度变成所有权证据。consumer调297后仍需要单独account策略；本任务不执行account。

进入正式producer源码前，root需选择并冻结allocation/一次性lease、可信clock+identity/capture点、CAPTURED先序与BUSY/非accepted处理。存储空间布局和六词接口已经具备具体方案；上述缺口是语义前提而非多跑一次普通模型即可补齐。当前不给出具有真实issuer含义的可执行入口，避免从未证明的能力构造一个看似闭合的运行时路径。

## 9. 实际审查与保全

本轮重新从固定Git对象读取13份完整原文，纯V8计算每份完整Git blob身份和SHA256全部匹配；冻结297合同从先前保全的完整原字节核对。相关函数f0/f15/f20/f22/f30/f31/f32/f33/f36/f37精确片段在provenance报告内。

h文件服务看不到本executor workspace，随后环境明确offline；没有通过反复exec或另起环境绕过。也没有把新读取当作原审计SDK。原receipt294-next-producer-audit仍是独立历史，完整来源和原终态由其现有文件/归档负责。本轮只增加Git只读原回包及新设计文本。

本轮计数：new child/project/model/compiler/decoder/DSO/native/guest/CI调用0；Git写0；现有文件修改0。当前local persistence=PENDING_OFFLINE。store中的完整原始SDK、完整13sources、固定合同、纯hash helper和本方案都准备在环境恢复后新建到witness300-producer-design，不补造任何本地执行终态。

## 10. 不能合并的失败边界

新入口的任何pre-dispatch admission/lease/capacity拒绝，都发生在真实f32之前。它只能保留ARMED或单独的控制面失败收据；不得写raw_dispatch_seen、不得把自己的错误码记作f32 raw，也不得借用phase4（phase4要求真实dispatch已返回）。未来实现必须给该分支独立出口，不能为了共用代码把它接到已插桩的post-dispatch fatal block。

相反，真实f32返回之后的记录写入前提失效，属于“硬件事实已发生、witness可能不完整”的不同故障。不能把它表示成普通preflight拒绝，不能用重新dispatch修补，也不能让记录失败覆盖真实raw状态。该故障的EOI与failstop处置要另行固定；目前没有批准新行为。源级effect顺序和阶段最后写还须经未来固定编译器整图审阅，不能从一段CAS源片段直接宣布原子快照或可靠跨CPU发布。

