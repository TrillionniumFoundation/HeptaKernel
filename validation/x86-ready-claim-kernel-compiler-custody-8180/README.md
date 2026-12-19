# ready_claim：历史 kernel 编译器来源、混合宽度与新构造方案

## 本次结论

新 ready_claim 的 f2/f3 混合宽度通路，在**精确历史 authoring 源码**中没有发现类型或内部调用不兼容：u32 是已支持的标量类型，块参数与边实参精确核类型，内部调用用参数/结果暂存区，u32 运算后归一化，u32→u64 的 wrap cast 保留规范化的值。这是源码审阅结论，完整 e84c kernel 模块尚未由本包观察到编译结果。

原来编译旧 ready_claim 的编译器镜像 SHA-256 为 970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4，生成编译器源码 SHA-256 为 42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715。原始日志和固定上游源码来源已经找到；**两个完整原始归档目前直接读取均返回 404，原编译器二进制和生成出的 42f8 源文件仍未恢复。**

本包另提供一个可审阅的**新 data-only 源构造方案**。它尚未实现或执行。即使新构造以后匹配 42f8，也应记为可重现的源码构造，不应冒称下载恢复了原始归档，更不能由此声称恢复了原970a镜像。

## 原始来源及保留的证据

上游固定版本是 [Hepta 25c165ba7c80e3e1124acd4efb083c637fbb275a](https://github.com/TrillionniumFoundation/Hepta/tree/25c165ba7c80e3e1124acd4efb083c637fbb275a)。HeptaKernel 旧工作流明确检出该版本，再运行当时的 qualifier。本包保存了整个旧工作流文件，当前没有运行它。

| 原记录 | 实际 checkout | 本包只读观察 |
| --- | --- | --- |
| Hepta push run45540708362 / job138958240803 / attempt1 | 25c165ba7c80e3e1124acd4efb083c637fbb275a | 完整原API、13个成功终结步骤、完整原日志；日志中的bootstrap报告绑定970a/42f8 |
| Hepta PR run45540783478 / job138958485320 / attempt1 | merge65157863f1c193267b19cc86873f39b82dac65ee | 保留API head=25c165与实际merge checkout的区别；两棵完整2862项树逐项相同 |
| HeptaKernel run45644780592 | 旧工作流检出上游25c165 | 完整原run API、当前artifact列表和冻结工作流；未重跑该任务 |

两个上游原bootstrap日志报告都声明 shape=133 functions /1847 blocks /9560 operations、三次历史native generations、两次empty-PATH self rebuilds。它们是历史报告中的值，不是本次新执行。

原push归档14989660446的日志上传记录为6282262B，ZIP SHA-256 dc7bc9ce93eab83195489672111a661ef272dbd31f9db87be4b901a07b61ff4b。原PR归档14989765381为6282266B，ZIP SHA-256 c01a4c5bfce88a9b9ed8a01f23e2bb0e035c48d2eec3b022a067ad4194dac9aa。当前两个run的artifact列表均为空，直接artifact下载工具也返回 NOT_FOUND/404；没有收到任何ZIP字节。HeptaKernel旧run的当前artifact列表也为空。原工作流配置retention-days:7，但本包没有证据证明特定归档的确切删除原因。

保留了完整日志，而非只截取成功行。derived/*bootstrap-report-log-payload.json 是完整单行JSON内容加LF，已和原日志精确对应；**它不是未恢复的、可能采用不同排版的原report.json文件**。head-tree.json是完整API树对象重新序列化的数据；其他标为raw的API正文保留connector给出的完整文本，未增补终端LF。所有文件的完整字节、SHA-256、Git blob身份均见input-manifest.json。

原工作流：
- [HeptaKernel e99fd4d 的 bounded-slot 工作流](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e99fd4d256af2ffff45b4a53d2b4131c2dda505a/.github/workflows/x86-native-bounded-slot-dispatch.yml)
- [Hepta 25c165 的原上游工作流](https://github.com/TrillionniumFoundation/Hepta/blob/25c165ba7c80e3e1124acd4efb083c637fbb275a/.github/workflows/hia-kernel-selfhost-invlpg.yml)

## 混合宽度的具体依据

| 新源中需要的行为 | 固定旧源码中的依据 |
| --- | --- |
| f3(word:u64)返回u32 | type3=u32；scalar_type和read_result_types接受该标量；结果数与类型单独记录 |
| scan/advance/result携带u32计数 | parse_params保留类型；edge精确比较对应目标参数类型并暂存所有实参后复制 |
| 内部 f2→f3 调用 | instruction核对参数和结果类型，copy_argument/return_results/call_results通过暂存区传递；没有把公开SysV EAX约定误当内部ABI |
| u32计数归一化 | operation在运算后normalize；type3生成89c0，即mov eax,eax，清零高32位 |
| u32→u64 wrap cast | integer_type接受源3和目标1；目标u64不截断已规范化的源word |
| 计数有效值 | f3从0开始，每次将u64剩余word右移1并计数，最多64次；u32计数不会溢出 |
| kernel扩展影响 | 六个固定extend_source添加profile、opcode或专用terminal路径，没有替换以上标量调用规则 |

完整函数摘录及身份保存为review/selected-mixed-width-source-functions.json；完整原文件也全部保留。这里没有执行这些函数，未调用任何原项目解释器或语义验证器。

主要来源：
- [generate_hia_selfhost.py](https://github.com/TrillionniumFoundation/Hepta/blob/25c165ba7c80e3e1124acd4efb083c637fbb275a/tools/generate_hia_selfhost.py)
- [hia_selfhost_multi_results.py](https://github.com/TrillionniumFoundation/Hepta/blob/25c165ba7c80e3e1124acd4efb083c637fbb275a/tools/hia_selfhost_multi_results.py)
- [hia_selfhost_signed.py](https://github.com/TrillionniumFoundation/Hepta/blob/25c165ba7c80e3e1124acd4efb083c637fbb275a/tools/hia_selfhost_signed.py)
- [qualify_hia_kernel_selfhost_invlpg.py](https://github.com/TrillionniumFoundation/Hepta/blob/25c165ba7c80e3e1124acd4efb083c637fbb275a/tools/qualify_hia_kernel_selfhost_invlpg.py)

## 为什么不能直接把原42f8送给现有普通编译器

原qualifier固定生成的首行为：

    hia-asm.v1 hepta.hia.program.v8 selfhost

现存普通compiler的完整镜像只读身份是Git56a78bd57f33313b8ecbec3a87cf10794940956f、810457B、SHA-256 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4。其实际authoring源、candidate源、authoring报告、bootstrap报告及lock均完整保留。review/current-ordinary-compile-function.txt保存完整入口函数。

| 项目 | 原日志所报42f8 shape | 现存compiler的v8限制 | 专用compiler profile限制 |
| --- | ---: | ---: | ---: |
| functions | 133 | 128 | 192 |
| blocks | 1847 | 1536 | 2048 |
| operations | 9560 | 8192 | 10000 |
| relocation容量 | 原候选设16000 | 12000 | 16000 |

因此即使恢复原42f8字节，直接v8编译仍超过三个明示限制。本次没有用实际编译去重复发现这个已可由源码证明的拒绝条件。

现存compiler显式支持hepta.hia.link-compiler.v1及hepta.hia.view-link-compiler.v1扩大容量。这些profile禁止exports及alloc效果；旧生成document无exports，每个函数仅声明read/write/trap，已知shape也在扩大容量内。旧kernel编译器的输入源码本身是普通Core数据解析与字节写入逻辑；kernel token/指令是该编译器处理的常量数据。

拟议的新输入只在**先匹配完整42f8源**之后改变第一行为：

    hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec

完整首个LF之后的body必须逐字相同，并分别保存旧源、新源和body身份。新profile有明确编译器入口依据；它不是改写e84c kernel模块的header。实际源字节数、每函数限制、输出字节数、完整接受结果仍须由以后独立的新编译过程观察。本包没有制造新compiler镜像，也不宣称它等于970a。

## 新 data-only 构造方案

source-generation-plan.json列出全部22份生成输入的完整身份、1份仅供边界审阅的verifier参考源，以及8个阶段。方案先从固定字面量和纯文本构造式重建authoring文本，再做明确的AST→Core construction-data转换，最后仅按纯renderer拼写字节并要求完整SHA42f8。

不能直接import旧generator或qualifier：chain helper的Code.__new__会选择可配置native encoder；原verify_program及public renderer也有native provider路径。新构造器必须使用独立、审阅过的数据逻辑，没有原项目导入、旧Code实例化、原验证器调用、可执行映射或主体执行。chain片段中的call编码只写入字节和relocation数据，不调用任何目标。

原CFG压缩与renderer中的验证包装不能被静默冒充为已执行。计划采用独立命名的数据转换和纯拼写函数，不产生VerifiedProgram或Core接受资格。若构造出的完整源码不等于42f8，停止并保存失败输出，不进入编译器构建。新构造器本身仍待实现与独立源码审阅。

## 本次实际执行了什么

只运行了新写的数据读取脚本review-original-kernel-source.py。它读取并哈希全部保存输入、解析API/日志JSON、比对完整树与原报告绑定、从Python文本的AST常量中提取源码函数，并执行只读来源核对。它没有import或调用原项目函数。原终端chunk ef894c，exit0；完整终端记录同包保存。

本次project methods=0、compiler calls=0、native subjects=0、guest boots=0。所有旧停止路径保持停止。源码静态支持、历史报告、原件缺失、新源构造方案及未来编译资格分别记录，不能合并成“完整模块已经构建”或“Linux重写已完成”。
