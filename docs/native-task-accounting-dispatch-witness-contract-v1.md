# Witness → receipt294 observe：revision 1 固定接口合同

状态：独立普通 HIA 实现候选合同；本文件冻结不代表模型、编译或 native 通过。该 adapter **不是真实 scheduler/clock/identity producer**。

## 1. 固定来源、导出与所有权

固定消费者为 `src/task_accounting_dispatch_receipt.hepta`，Git blob `15ce30c6355a11813974fcf42ce688af4bac2825`，80149B，SHA-256 `292787d384f30d62dcb428cb1bcb03c3ff130d8da3cb4d8cb1695fc44cdfc208`。对应原294 observe 契约、四入口及其他旧来源均不改。原 profile arithmetic 来源是 terminal blob `3f2d12698793483d2d8065544e9dd895e0d000de`；完整 preempt ready-policy 同时依据其字节相同的 f20/f22/f30/f31/f32。current owner `594928c2052aafa24866172602eaf45e70ead006` 的 stack-bounded blob `6cea876a60f0864377722ec220dc79394dd5d6ef` 揭示最终 frame-return/trap 边界。

候选文件为 `src/task_accounting_dispatch_witness.hepta`，导出：

```text
native_task_accounting_dispatch_witness_observe(
    capsule:readbuf, public:mutbuf, work:mutbuf
) -> u64 effects(read,write,trap)
```

profile 为既有 `hepta.hia.program.disjoint.v1`。三个 root 精确长度为 **256/800/2328**，完整分配、有效、互斥、独占、运行期间稳定；六个 SysV register words。只导入原 `native_task_accounting_dispatch_receipt_observe(readbuf,mutbuf,mutbuf)->u64 effects(read,write,trap)`。不调用 account、capture、clock、dispatcher、EOI 或任何 privileged 接口。不把 buffer 转为裸地址。

work[0,112) 为私有投影 stage；work[112,2328) 为原2216B provider work。所有 borrow offset/length 为 literal usize；结束 stage mut loan 后，才能同时借 stage read112 与 tail mut2216。provider 直接从薄入口调用；完整u64返回，不增加任何 public store。所有 loans 在返回前结束。不同root允许借用的事实不替代调用方的实际所有权前置条件。

## 2. capsule256 完整布局

所有词都是 little-endian u64。历史地址仅作为不解引用的数值保留。W0..W31：

| word | byte | 字段 | 定义 |
| --- | --- | --- | --- |
| W0 | 0 | version | 1 |
| W1 | 8 | phase | 1 ARMED / 2 DISPATCH_RETURNED / 3 EOI_RETURNED / 4 OUTER_DECISION_RECORDED |
| W2 | 16 | capsule_profile | 1：本文固定两普通成员 PREEMPT 记录；标签不是来源认证 |
| W3 | 24 | reserved | 0 |
| W4 | 32 | protocol_epoch | 非零 |
| W5 | 40 | scheduler_domain | 非零 |
| W6 | 48 | scheduler_epoch | 非零 |
| W7 | 56 | cpu_tag | 完整u64 |
| W8 | 64 | capture_ordinal | 1..MAX |
| W9 | 72 | before_event_token | 0..MAX−1 |
| W10 | 80 | interval_start | 完整u64 |
| W11 | 88 | interval_end | >=W10 |
| W12 | 96 | clock_domain | 非零 |
| W13 | 104 | clock_epoch | 非零 |
| W14 | 112 | dispatch_packed | 原f32第1参数 |
| W15 | 120 | dispatch_prior | 原第2参数；完整 before-owner word |
| W16 | 128 | dispatch_table_ready | 原第3参数；低/高32位是table/ready地址 |
| W17 | 136 | dispatch_frames | 原第4参数；低/高32位是departing/target frame地址 |
| W18 | 144 | dispatch_tops | 原第5参数；两个packed stack tops |
| W19 | 152 | dispatch_ready_before | 原第6参数；低32 ready bits、高32 ready generation |
| W20 | 160 | raw_dispatch_seen | 0/1 |
| W21 | 168 | raw_dispatch_status | 原完整u64返回 |
| W22 | 176 | after_owner_valid | 0/1 |
| W23 | 184 | after_owner_word | 固定成功语义派生；不是另一次fresh owner load |
| W24 | 192 | EOI_return_seen | 0/1；指f33正常返回，不等于EOI成功或必然执行写入 |
| W25 | 200 | raw_EOI_status | 原完整u64返回 |
| W26 | 208 | derived_terminal_valid | 0/1；数值terminal组合可确定 |
| W27 | 216 | derived_terminal_status | 旧数值组合值，不是stack-bounded最终frame返回 |
| W28 | 224 | outer_disposition | 0未决定 / 1 frame-return获准 / 2 recoverable-return已选择 / 3 failstop已选择 |
| W29 | 232 | outer_return_value | disposition1为非零frame数值；2为原恢复status；0/3时0 |
| W30 | 240 | reserved | 0 |
| W31 | 248 | reserved | 0 |

没有新 incarnation issuer 或 epoch 计数器。W4..W13来自已保留的 receipt 上下文，不能由 adapter 签发为可信标签。capsule 是一次 invocation 的记录，无reset/reuse API；独占分配者负责防止同一硬件调用被再次执行。adapter 的重复消费不调用任何硬件。

## 3. capsule canonical：先保留所有正常返回，再判断是否可投影

共同域：W0=W2=1；W1∈{1,2,3,4}；W3=W30=W31=0；W4/W5/W6/W8/W12/W13非零；W9<MAX；W11>=W10；W20/W22/W24/W26∈{0,1}；W28∈0..3。所有比较是完整u64。W14..W19在此阶段只是六个u64；实际dispatcher的正常数值拒绝也必须可保留，不能在这一层只保留成功输入。

### Phase 1：ARMED

W20..W31全0。context与本次六参数固定。尚无任何 raw/EOI/outer 返回事实。

### Phase 2：DISPATCH_RETURNED

W20=1；W24=W25=W28=W29=0。

- 若W21∈{0,64}：W22=1；W26=W27=0；W23稍后按成功调度域检查。
- 否则：W22=W23=0；W26=1，W27=W21。后者只是固定 f37 非accepted直通的派生值，不声称f37或EOI已经运行。

### Phase 3：EOI_RETURNED

W20=W22=W24=W26=1，W21∈{0,64}，W28=W29=0。W25=0时W27=W21，W25≠0时W27=71。完整W25原值始终保留；高32位非零不能被当成0。

### Phase 4：OUTER_DECISION_RECORDED

W20=1，且恰好满足以下一种：

- accepted raw + EOI0：W22=W24=W26=1，W27=W21；W28=1且W29≠0，或W28=3且W29=0。
- accepted raw + EOI非零：W22=W24=W26=1，W27=71，W28=3，W29=0。
- 非accepted raw 65/66/69：W22=W23=W24=W25=0，W26=1，W27=W21，W28=2，W29=W21。
- 其他非accepted raw：W22=W23=W24=W25=0，W26=1，W27=W21，W28=3，W29=0。

W28是已作出的outer选择，不是trap/IRET实际执行证据。普通adapter不解引用W29，不从其值授予frame权限。

## 4. 第一成功子域：完整 f20 PREEMPT 两非idle成员

仅对phase2/3/4且raw0/64继续。解码：

```text
count = (W14 >> 32) & 63
departure = (W14 >> 38) & 31
selected = (W14 >> 43) & 31
reason = W14 >> 48
prior = W15
bits = W19 & 0xffffffff
ready_generation = W19 >> 32
```

先检查不依赖public的数值域：reason=0；3<=count<=32；departure、selected都<count−1；departure==(prior&31)；prior<18446744073709551584；bits>>(count−1)==0；bits中departure位为0。

- STAY：W21=64；selected=departure；bits=0；W23=prior；ready_generation<4294967295。
- SWITCH：W21=0；selected≠departure；bits恰好等于1<<selected；W23=((prior & 0xffffffffffffffe0)+32)|selected；ready_generation<4294967294。

两个generation上限有意不同：f31对STAY的例外仍不能跳过完整f20→f22的generation<0xffffffff门。SHIFT之前必须已验证count/slot范围。成功域的owner加法受prior门约束，不回绕。

之后还需核对departure/selected都在public内的固定两个成员slot中。当前raw成功但其他ready task同时存在，即使某个真实一般scheduler可能处理，也属于本文更小的两成员子域之外，返回INVALID。

这不改294数值profile；count2、idle选中、reason1/2、多group/槽复用均不在新adapter成功域。旧count32 slots30/31→MAX数值历史不因此变成两普通任务的实际producer历史。

## 5. 本层public读取范围与精确优先级

H为public[0,160)头部20词，R为public[160,320)保留请求20词，O为public[320,800) owner。读取只是普通固定偏移；不会从O里的任何数值派生地址。

固定次序：

1. 三个root精确长度。错误INVALID，全部根不写。
2. 第3节完整capsule canonical和共同域。错误INVALID，全部根不写。
3. 若ARMED或raw不是0/64：INCOMPLETE，全部根不写。非accepted真实事实仍完整保留在capsule；不伪造成功receipt。
4. 第4节不依赖public的成功调度域。错误INVALID，全部根不写。
5. public**局部header域**：H0=1、H18=1、H1∈{1,2,3,4}、H2/H3/H4非零、H19∈3..32。错误INVALID。若H1=IDLE1，立即INCOMPLETE；这只是缺少retained事件的本层判定，不宣称其余public已完整canonical。
6. 对其余phase，仅核必要局部域：H6非零、H7<MAX；O4和O5不同且都<H19−1；R0=R19=1、R1/R2非零、R4<MAX、R13>=R5。错误INVALID。
7. **域内上下文匹配**：W4..W9分别等于H2..H7；decoded count=H19；W9=R4、W10=R5、W11=R13、W12=R1、W13=R2、W7=R3；W15=R7、departure=R6、selected=R14、W23=R15。不等返回STALE。
8. departure和selected必须各在{O4,O5}中。否则INVALID。第4节已保证ready只有selected peer或空；此处完成两任务cohort限制。
9. 所有本层检查通过后才写stage112，调用原294observe一次，完整原样返回u64。

本层没有重写完整294 canonical算法。R的TGID/TID、group/task incarnations、old/new class、OLD leaf sequence与generation、嵌入229/245所有state，以及ACCOUNTED严格等号，都由真正294observe验证。若某处public尚未检查的字段坏了，而本层先遇到capsule错误、域内mismatch或IDLE，则按以上顺序返回；不得说所有本层拒绝都已验证完整public。

O4/O5是静态slot映射，不比较当前O6 member与旧departure。在ACCOUNTED中当前member本来可能已经变为selected；匹配旧上下文始终读取retained R，不能错误要求旧请求仍等于当前owner。

## 6. 精确112B投影

| observe word | 值 |
| --- | --- |
| 0 | 1 |
| 1 | W4 |
| 2 | W5 |
| 3 | W6 |
| 4 | W7 |
| 5 | W8 |
| 6 | W9 |
| 7 | 0 |
| 8 | W15 |
| 9 | W23 |
| 10 | W21 |
| 11 | W24 |
| 12 | W25 |
| 13 | W27 |

phase2 accepted的W24/W25/W27必须全0。phase3/4 accepted按原EOI数值组合。outer选择failstop不把已经记录的raw0/64撤销。

实际调用借用为stage read work[0:112]、原public800 mut、provider work mut work[112:2328]。必须先结束此前的stage mut loan；两个同parent子视图全部literal且不重叠。不能增加query provider或低32status门。

## 7. 返回、私有写入、重放与EOI enrichment

本层状态复用294：ACCEPTED0；INVALID18446744073709551594；STALE18446744073709551605；INCOMPLETE18446744073709551501。provider其他返回全部原样传回。

- 任意本层拒绝：capsule256、public800、work2328完整不变；0 provider调用。
- 到达provider：capsule256始终不变；work[0:112]已被完整投影覆盖，可在成功、重放或provider拒绝时改变。
- 固定原294observe本身对其2216B work在所有正常路径都不写。因此本adapter的work[112:2328]应保持原字节，包括provider非零路径。这是绑定原source的明确行为，不是任意未来provider能力。
- provider正常非零：public800完整不变；不能把已写的112B私有stage回滚为旧值，也不承诺整个work不变。
- provider返回0：public仅由原observe改变。新adapter不调用account，不改变任何interval/event token或leaf sequence。

重放/Enrich的完整集合由原294observe执行：

1. CAPTURED中匹配的raw0/64观察可建立PENDING，EOI可未见或已见。
2. PENDING和ACCOUNTED中core必须与retained receipt相同。
3. 已存EOI未见、输入仍未见：原observe的精确重放0，public不变。
4. 已存EOI未见、输入已见：唯一允许的metadata enrichment，原observe更新EOI/derived-terminal字段；不产生第二次event。
5. 已存EOI已见、输入完全相同：精确重放0。
6. 已存EOI已见、输入退回未见，或EOI raw/terminal冲突：STALE。
7. ACCOUNTED仍必须满足原精确token和OLD leafseq等号；未来nonCPU推进没有隐式放行。capsule旧序号相等不豁免这些检查。

新adapter在第9步前不自行复制这些public phase转移。原observe重放零写public不意味着adapter的stage零写入；stage规则始终如上。

只比较retained ordinal，不做+1；ordinal=MAX的合法现存事件仍可重放/enrich。新capture ordinal耗尽仍由原capture处理。capsule旧ordinal与新retained事件不同返回STALE，不重新执行dispatcher以补证。

## 8. 真实writer的源码保全点：仍OPEN

未来新独立writer必须按实际调用结果写capsule：

- 在真实f32正常返回后、进入EOI之前，保存完整raw与可派生after-owner；phase最后写2。
- 仅raw0/64调用真实f33；其正常返回后、转换71之前，保存EOI原值与派生terminal；phase最后写3。
- 原outer frame/return/failstop选择另记W28/W29，phase最后写4；不能把该选择说成实际trap或IRET已观察。

非accepted raw也必须完整记录，但本adapter返回INCOMPLETE且不解除294 CAPTURED。65/66/69的IRQ-liveness、显式cancel/abort，以及67/70/EOI失败后的安全读取仍是独立问题；不得暗自擦除CAPTURED、回滚真实owner或恢复已failstop的任务。

现有kernel-tlb六scalar ABI已满；typed privileged bridge、专用记录存储、CPU/task lifetime issuer与clock采样点未确定。本合同不允许第七参数、跨profile假设、改compiler policy或恢复stopped usercopy/exec路径。PITepoch/IRQ tick/readygeneration不换算成精确task ns；class来源与IRQ开销归属不虚构。

实际295 standalone capture要求61840/65536，原stack-bounded任务栈16384/usable16376，二者不同。新adapter全图stack仍PENDING且65536门不变；没有在原IRQ栈内插入深调用的许可或资格。

## 9. 后续独立reference范围（当前未执行）

新的reference只对普通byte arrays作本层状态/投影判断，并通过明确ProviderReply接口表达调用原observe；独立authoring，不读取新HIA author逻辑。若后续组合固定294数值oracle，必须单列真实模型调用次数、源hash和raw私有记录；不把fixture reply称原provider或native。

必需数据组：正确count3两成员STAY/SWITCH；count2/idle/第三ready位/出发位拒绝；STAY readygen0xfffffffe与0xffffffff；SWITCH0xfffffffd与0xfffffffe；prior阈值；全宽raw/EOI/ordinal/token高位；phase1与unsupported raw完整保留；EOI未见→已见0/非零及冲突/回退；post-EOI failstop仍保留raw成功；ACCOUNTED旧member请求重放；MAX ordinal；上下文组合错误优先级；本层拒绝work全保留；到provider后stage可变但tail2216不变；全widthprovider返回透传；固定literal借用与薄入口。

shape错误只属于未来纯数据模型，不授权任何异常根/指针/alias/permission/fault/native实验。当前没有执行模型、旧selftest、HIA author、编译器、decoder、DSO、native、guest或CI。
