# Dispatch witness299：控制器源码、独立审阅和接续状态

**状态：SOURCE_PRESERVED_WORKSPACE_OFFLINE_EXECUTION_PENDING。整体 Linux 验收仍为 HOLD，full_rewrite_complete=false。** 本目录保存完整 host 与 controller 源码、两个独立手工审阅、明确不可执行的计划模板，以及环境恢复后的绑定顺序。

## 当前交付与实际验证

| 阶段 | 实际完成 | 不能据此声称完成的事项 |
| --- | --- | --- |
| 295 | 五对象、20 ABI记录、13导出已实际编译并保留完整产物；组件入口调用0 | 不替代新增六对象图的资格 |
| 296 | 164条普通原生记录，51成功、113预期非零；完整历史、原始结果和saved验证通过 | 不是真实内核任务CPU时间或完整syscall验收 |
| 297 | 完整HIA witness adapter、作者工具、ABI、reference与合同；193条reference记录实际完成，58成功、135预期非零 | reference结果不是原生结果，也不是真实dispatcher/EOI采样 |
| 298 | 103份完整源码、9份关键AST、30项外部记录的根检查实际通过；验证器、控制器和清单已提交 | 编译命令尚未派发；没有新的库或14导出的实测栈结果 |
| 299 | host此前静态检查通过；host与新controller独立全文手工审阅通过；本批完整保全controller与模板 | 新controller尚未Python AST检查；实际298绑定和185条原生调用均未开始 |
| producer300 | 完整窄接入设计、一次性租约与UNKNOWN补充推理、三个根读取的完整来源SDK | 没有生产入口实现、可信issuer或真实内核接入资格 |

前述实际证据分别保存在相邻的 build295、host296、source297、build298-preparation 目录。本批父提交是 [efcf49e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/efcf49ea1c306f4d8a56e53cd88205086113afc0)。此前297模型的原始失败记录也保留：第一次在唯一case标签检查处退出，尚未调用transition/provider；仅标签修复后第二次193条完整记录通过。

## 299 controller 的具体行为

[controller-source-draft.py](controller-source-draft.py)共56816B；SHA256为80304005fc4455d497edc8fe9b55edae6dc213cfb09d707c782a983efa97326a。它与固定296控制器相比，12个完整定义保持字节一致，只修改输入绑定、inventory验证、host验证和main四个定义。

控制器要求真实298报告与完整归档共同证明6对象、22 ABI记录、14导出、13条外部rel32和7232B metadata，以及103份current/saved源码。栈要求从实际14行结果重新计算，并与报告、freeze和最终plan完全相同；旧295的61840不能代替新结果。19项既有资源控制以及inventory/host/saved的120/1200/600秒上限保持。

待执行集合来自已完成297模型的185条普通记录：58条成功、127条预期非零，6段历史共42条，483个完整、仍存活且全局互不重叠的roots。6条shape模型记录和2条synthetic-provider记录明确排除。58/127等是冻结预期，并非已经观测的299原生计数。

[controller-plan-template.json](controller-plan-template.json)故意保留driver、实际report、stack和最终输入为null；它只有phase_templates，没有可执行phases。它不能作为最终plan直接运行。独立审阅只做完整文本、字节身份和纯V8比较，不宣称Python语法检查或运行通过。两份报告分别是[independent-source-review.json](independent-source-review.json)与[controller-independent-source-review.json](controller-independent-source-review.json)。

## 环境中断的精确边界

执行环境在写298 launch-review时失联。第一次await的文件写入失败，后续读回和exec_command均没有到达。因此298编译和299原生调用都没有启动；这不是一次正在后台运行的未知native尝试。后续只读pwd检查仍在exec-server能力查询时返回HTTP502。

此前文件可能存在未完成写入；恢复后必须先检查实际文件、进程/session与唯一输出路径，再重新核对全部输入和固定资源条件。已有用户直接推送授权持续有效，这里不需要再次请求推送许可。

[continuation-state.json](continuation-state.json)记录了实际与预期的分界以及恢复次序。原299数据计划47189B、单成员模型归档11752B和旧局部静态报告6059B在离线前已成功落盘，但本批没有恢复它们的完整原件；新模板不是这些原件的重建。完整297模型报告仍在已经发布的297归档中。

## 真实生产者仍需解决的事项

[完整原设计](../task-accounting-dispatch-witness-producer300-design/design-original.md)固定了f32真实返回、f33真实返回和外层返回/failstop选择三个记录位置，并给出独立六标量接口和3456B候选arena布局。这是方案，不是已颁发的内存能力。原稿提及的非可构建骨架及作者342KB完整SDK未包含在本快照中；原稿本身16383B已完整按SHA256核对保全。

[根补充审查](../task-accounting-dispatch-witness-producer300-design/root-one-shot-review.md)指出：ARMED不能证明真实调用尚未发生。独立的一次性租约必须在调用前进入IN_FLIGHT；没有完整返回记录时保留UNKNOWN，不能按phase1重试。普通观察重复不应导致真实dispatcher或EOI重复。

存储与lifetime issuer、可信时钟和USER/SYSTEM归属、capture安全调用点、CAPTURED/BUSY容量策略、跨上下文拥有权和IRQ整图栈资格仍OPEN。现有capture raw栈界19240B超出16KiB IRQ栈；把consumer延后不能自动解决它。历史15136B链与15352B门的216B差值不是新writer测量。

## 全量目标仍保留为未完成

compatibility/coverage.json在本批未改变：17个门中12项IN_PROGRESS、5项NOT_IMPLEMENTED，0项verified；347个family中3项IN_PROGRESS、344项NOT_IMPLEMENTED；422个syscall条目中39项IN_PROGRESS、383项NOT_IMPLEMENTED，inventory_complete=false。组件、源码审阅和模型通过不会把这些门自动改成完成。

本次直接发布源码与证据，没有创建定时续研任务，也没有声称离线后存在无人值守worker或已经连续运行40小时。manifest.json列出本批完整文件身份；Git树和分支更新在根发布流程中按父版本比对并完整读回。
