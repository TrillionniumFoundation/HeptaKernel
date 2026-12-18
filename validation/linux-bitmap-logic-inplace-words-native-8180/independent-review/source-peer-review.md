# OR/XOR word-rounded HIA：独立静态审查

## 结论与范围

**在声明的独占可变目标、不可变且不重叠来源、有效 backing 和 LP64 borrowed-view ABI 范围内，未发现实质源码或 fixture 缺陷。**

本次逐行审查两项 HIA 实现、完整 C fixture、参考 header、组件 ABI 文档和 pinned Linux 原文。仅运行独立的 Python 源码/数据检查器，原始终态为 `e0ecfe / exit 0`。未执行 HIA 编译器、候选 helper、链接器、native 映像或 guest，也未移动 refs。已保存 native.stdout 只用于和源码推导计数比对；原 native 执行的资格与收据仍由 ROOT 的原始执行报告承载。

## 完整输入身份

| 输入 | Git blob |
| --- | --- |
| HIA 两项实现（4,178 B） | `862977179e4737fd3d1b7e1212e65492196daab2` |
| C fixture | `6739bebbf88d09819c6c6fa8ff527577c2551c06` |
| Linux reference header | `73cb48676b98a14b92fc9da391f185063fb976bb` |
| pinned Linux lib/bitmap.c | `ed685127a1073b175f8a15352b59749b790dd8d4` |
| 独立源码/计数检查结果 | `4a0f648caef842345dbe7c748f501413270301bf` |

Linux 基线为 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`。数据检查读取完整文件并计算 SHA-256/Git blob 身份；完整结果还记录三个上游 header、关系、组件文档和原 stdout 的身份。

## HIA 控制流与整数边界

两函数的公开签名均为 `(mutbuf, readbuf, u32) -> u32`，声明 `read, write, trap` effects。其完整函数体在仅替换导出名称及 `bit.or`/`bit.xor` 后逐字相同，避免两种运算出现独立的边界处理差异。

入口先比较 bits 是否为 0，直接返回 0 的分支位于任何 buffer.len、load 或 store 之前。非空请求先取目标长度，目标不足直接返回 2；目标足够后再核对来源长度，来源不足也返回 2。两条拒绝路径都在第一次读取 backing 之前，因此声明的拒绝语义与控制流一致。

计数先从 u32 扩到 u64，再加 63，右移 6 后左移 3。完整 u32 范围的最大中间值如下：

| 量 | 最大值 |
| --- | ---: |
| bits | 4,294,967,295 |
| bits + 63 | 4,294,967,358 |
| rounded words | 67,108,864 |
| required bytes | 536,870,912 |

这些值均落在 u64 中，两个 checked shift 的位数分别恒为 6 和 3。循环索引从 0 开始，每次加 1；仅在 index < required 时访问。required 最大为 2^29，因此 index 的递增不会发生 u64 wrap，转为目标 LP64 usize 也不会截断有效索引。长度检查覆盖整个 rounded extent。

每轮先读取来源字节，再创建目标的临时 read loan、读取旧目标字节并结束 loan，随后写入 OR/XOR 结果。loan.end 位于 store 之前。目标可变视图和来源只读视图在有效成功调用下不重叠，因此来源读取不会被已完成的目标写入污染，调用后来源仍保持不变。

## 与 Linux 原体的对应关系

Linux `__bitmap_or` 与 `__bitmap_xor` 的完整循环体均更新 BITS_TO_LONGS(bits) 个 unsigned long，最后一字的未用高位也参加计算。HIA 顺序处理同一 rounded extent 的全部字节，等价于将第一个 Linux 输入专门绑定为目标。OR/XOR 的逐位操作与字节划分相容，不需要尾部 mask；额外容量不会进入循环。

独立检查在完整 pinned lib/bitmap.c 中定位两段唯一原函数，验证参考 header 只修改存储类别和函数名，函数签名、局部变量、循环和运算表达式其余字节完全一致。以下四条宏也与三个 pinned 上游 header 原行相等：

- BITS_PER_BYTE
- BITS_PER_TYPE
- __KERNEL_DIV_ROUND_UP
- BITS_TO_LONGS

C fixture 的静态断言要求 unsigned long 和 size_t 都为 8 B，CHAR_BIT 为 8。原 BITS_PER_TYPE 使用 sizeof(long)，在 LP64 中使 round-up 表达式按 size_t 宽度计算；最大 rounded word 数也可装入 unsigned int nr。

## Fixture 的独立性与内存观察

逐 bit oracle 以布尔逻辑 `a || b` 和 `a != b` 计算答案，并按单独 bit 写入 expected 副本。它没有复制 HIA 的 OR/XOR 机器操作流程；修改一个 expected bit 不会改变后续其他 bit 的原值。另一个参考路径将两个输入复制到对齐的 malloc 缓冲，调用完整 Linux 原体，再和 bit oracle 比较。短视图不进入任一读取/计算 oracle。

ordinary 矩阵覆盖 142 个计数、两种运算、三种来源模式、九种来源/目标 placement 组合和四种容量形状。三个 placement 分别把视图放在前 guard 附近、尾 guard 之前和非对齐偏移 1；每次候选调用前将完整来源 backing 改为只读。候选调用后比较整个来源和目标 backing，既检查结果，也检查来源未写和目标范围外未写。

exhaustive 矩阵覆盖全部 65,536 对输入 byte，每对同时检查 OR/XOR。它使用不同偏移的八字节视图，bits 为 1，因而会观察最后字中全部高位参与运算的行为。

26 个 PROT_NONE/NULL boundary probes 中，20 个检查 short-view 拒绝，6 个检查零计数。这些 declared extent 不具备正常有效 backing 的探针是低层 FFI 无访问检查；其中别名指针不能作为支持 overlapping successful loans 的证据。组件文档已明确限定该点，未将它们冒充为合法超大 view 的成功调用。

## 从源码推导的完整计数

| 来源 | 调用 | 成功 | 短视图 |
| --- | ---: | ---: | ---: |
| ordinary：142 × 2 × 3 × 3 × 4 × 3 | 30,672 | 15,444 | 15,228 |
| exhaustive：256 × 256 × 2 | 131,072 | 131,072 | 0 |
| inaccessible boundary | 26 | 6 | 20 |
| 合计 | 161,770 | 146,522 | 15,248 |

非空 ordinary 成功的 15,228 次，加 exhaustive 的 131,072 次，得到 Linux 原体对照 146,300 次。按每个 rounded extent 再逐 bit 累加得到 32,470,016 次 bit oracle 计算。按记录的 4,096 B page size 推导完整 backing 比较量为 278,659,072 B；这是累计比较计数，不是互不重叠的唯一字节数。六项推导值全部与保存的原 native.stdout 精确一致。

## 结论的边界

本审查支持公开组件契约与有限 fixture 设计，不扩展为原 Linux C ABI、重叠 view、并发访问或内核采用的证明。成功用例的最大计数为 65,537 bits；最大 u32 的 512 MiB extent 由源码整数边界论证覆盖，未声称做过该大小的成功分配。此静态审查也不替代 compiler lowering、ELF text/metadata、native 原执行 custody、stack、IRQ、SMP 或 guest 资格；这些应继续引用各自的原始证据。

没有需要修改这三个已冻结源文件的实质问题。
