# Runtime98 callback dispatch：实际 host 验证记录

日期：2026-12-19。源码候选：[1467ab314d473695bd5bb8250b68b373f4bf2d0b](https://github.com/TrillionniumFoundation/HeptaKernel/tree/1467ab314d473695bd5bb8250b68b373f4bf2d0b)，分支 `codex/hia-ext2-callback-dispatch-runtime98-20261219`。

这里记录已经完成的组件构建、实际机器码调用、当前汇编 transport、原 provider 复用与纯读回。四个本地 build/campaign 报告及 qualifier 读回直接列出的 178 个 HeptaKernel 源码输入，均逐字节对应上述 candidate 的 Git blobs，映射见 `source-bindings.json`。Producer 的上游源码身份继续由各自工具链 lock 与资格报告约束。原共享工作区的 HEAD 与 candidate 可以不同；本记录以已保存输入、文件摘要和 candidate Git 对象之间的直接比较建立源码关系。

## 已完成结果

| 项目 | 实际结果 | 范围及观察 |
|---|---|---|
| `build/d98-component/report.json` | `COMPILED` | 两个原始 HIA 对象、三个 ABI records、一个外部相对调用；capacity-24 原 gate 未变；caller text 为 997 bytes |
| `build/d98-component-host/report.json` | `PASS` | 1,125 次 dispatcher 调用：885 ordinary、232 protected-page、8 个已编译错误 caller 控制；所有控制必须正常返回并被 oracle 识别 |
| `build/d98-transport/report.json` | `PASS` | 当前生产 suffix 原样复制，72 bytes 完整绑定；672 次 dispatcher 调用，其中 352 使用原 HIA graph，320 使用明确标注的 C provider observer |
| `build/d98-component-reuse/report.json` | `COMPILED` | 实际走 `original_provider_build` 分支；原 finish 对象和 report 的路径、字节摘要均保留，重新编译 caller 与第一次构建的对象逐字节相同 |
| `build/d98-component-host/qualifier-readback.json` | `PASS` | 新 qualifier 重新计算 1,117 条正确 caller 观测并认证 8 个错误变体；读回新增 dispatcher execution 为 0 |

组件 campaign 实际到达原 provider 261 次，其中 203 次通过原 provider 的形状准入；controlled provider 到达 154 次。Transport campaign 到达原 provider 96 次、controlled provider 64 次；其最终路径计数为正常返回 104、fatal 返回 440、terminal 返回 128。所有 672 次 transport 都比较完整 frame/runtime payload 和保护字节，共 451,584 payload bytes 与 86,016 guard bytes。Controlled provider 的结果与副作用只用于检查 dispatcher 和 transport，单独计数。

复用图的 caller object SHA-256 为 `8fef3e8d4596cf3ddf0293857849c1c82d7e3d6bd3ef789a8eada55d70906a8d`。共享原 provider 的 report SHA-256 为 `a6b77000410d070866a7735a26f7c4c003f8d09d64d9bb8ab3b38a9ee8cbf152`。复用报告继续引用第一次组件构建下的 `original-finish/report.json`，构建器未在复用目录中重建 provider。

## 实现边界

HIA 接管 bridge result 的低 32 位 terminal/error/normal 策略分类，同时保留非终止诊断的完整 64 位值。汇编 transport 将完整 bridge RAX 放入 R9，提供原 160-byte frame、512-byte runtime 和 frame scalar，并对 dispatcher 返回的动作执行完整 64 位比较。成功路径恢复 captured-frame 地址至 RAX，再经过原 saved-register epilogue。汇编仍负责动作转移与寄存器恢复。

本次 standalone 静态 stack 结果为 export transitive bound 3,352 bytes，加一个调用返回槽为 3,360 bytes；原策略 `3 * 3360 + 4096 = 14176` 小于原 65,536-byte standalone reservation。Runtime98 的实际 syscall/callback stack 证明需要绑定完整新镜像并包含 dispatcher 深度，其既有 262,144-byte 容量及三倍最大深度加 4,096 bytes 的门槛保持不变。

本归档的 qualification 范围为 host 组件、当前生产 transport 和构建分支复用。记录中的 guest execution、privileged host execution、frame-bridge execution 均为 0。完整 runtime98 镜像、默认 guest 行为、当前矩阵及 30-campaign 联合结论由各自后续报告承担；完整 HIA Linux rewrite 与 whole-Linux acceptance 仍为 `HOLD`。

## 归档与复核

完整本地 `local-evidence.tar.gz` 为 7,551,487 bytes、927 个文件，SHA-256 为 `ff55585b892361cb06a9cbd5f2444cec19ba8a7ae78c5269c51c131626ddbe09`。它保存四个完成的 `build/d98-*` 输出目录，以及实际使用的 `.toolchain/core-compiler` 和 `.toolchain/disjoint-compiler-r2` 两个 producer 输出目录。它保留源输入副本、原始 HIA 对象、shared libraries、gate 输入/输出、所有编译 stdout/stderr、guarded-root traces、protected-page 记录、错误变体及 producer 资格材料。宿主解释器、系统 C compiler、linker 与 libc 按报告记录的身份使用；其系统安装由执行环境提供。

仓库上传集合采用四个按顺序连续切分、各不超过 2 MiB 的 `local-evidence.tar.gz.partNN` 文件；完整 tar.gz 仅在本地保留，避免重复上传。`archive-manifest.json` 记录每个 part 的顺序、offset、大小与 SHA-256，以及 927 个归档成员的名称、大小、权限、SHA-256 和完整流的摘要。创建后已重新读取每个归档成员，并再次读取所有原文件以验证一致性。`summary.json` 给出报告、源绑定和归档的精确 receipts；`upload-manifest.json` 列出上传文件，明确排除完整本地 tar.gz。

从仓库根目录进行纯读回；脚本直接从 parts 在内存中无损重建完整流，校验全流摘要和每个 member，无需本地完整 tar.gz：

```sh
python3 -B validation/disk-init-callback-dispatch-runtime98-host-20261219/verify_archive.py
```

实际执行命令及选用 producers 为：

```sh
python3 -u -B tests/disk_init_callback_dispatch_build_support.py \
  --core-compiler .toolchain/core-compiler/native-compiler \
  --disjoint-compiler-dir .toolchain/disjoint-compiler-r2 \
  --output build/d98-component

python3 -u -B tests/test_disk_init_callback_dispatch_transport.py \
  --native-report build/d98-component/report.json \
  --output build/d98-transport

python3 -u -B tests/test_disk_init_callback_dispatch.py \
  --native-report build/d98-component/report.json \
  --output build/d98-component-host
```

复用构建通过同一 `disk_init_callback_dispatch_build_support.build` 入口，传入第一次构建的 `original_provider_build`，并使用同一 Core/disjoint producer 路径。每个实际输出目录在开始时均为新目录。`capture.py` 只生成此证据包，不重跑 native 或 guest campaign。

在上述 native campaigns 之前，一个宽泛的静态/import 探针被中断，另一个 15 秒诊断在 Python 编译既有 support module 时结束；它们没有创建 dispatcher 执行记录或获得 execution credit。上述四个归档 build/campaign 的最终状态与实际计数以其报告为准。
