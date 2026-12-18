# Dispatch witness 298 / 299：源码保全与执行中断

本提交保存已完成的六对象验证器、受限编译控制器、完整输入清单及185条普通记录的原生测试框架。四份恢复文件的完整字节、SHA256和Git blob均与离线前原件相同。

**298编译器命令未发出，299原生调用为0。当前是源码与准备材料交付；full_linux_acceptance=HOLD，full_rewrite_complete=false。**

## 完成的实现

| 文件 | 字节数 | SHA256前缀 |
| --- | ---: | --- |
| validator.py | 44,211 | 8296e3471245a410 |
| controller.py | 29,416 | de782c895cbcc20a |
| controller-input-manifest.json | 39,385 | 3a6110999550bb47 |
| ../task-accounting-dispatch-witness-host299-preparation/host.py | 61,924 | 4d1ef6c2ebcf0d23 |

298验证器覆盖witness、receipt、caller、coordinator、leaf、group六对象。代码要求22条ABI记录、14导出、13处rel32和7232字节元数据，检查完整对象/链接text以及全部导出的调用图栈界；这些是待实际构建验证的要求。

编译控制器保留build1200秒/native-verify300秒、单CPU4、nice15、每子进程2GiB、32MiB单文件/96MiB总输出、终态进程组确认和原件先保全再验收。standalone栈门仍为65536字节，不能代替16KiB IRQ资格。

离线前root实际a11063/exit0核验103源的完整字节/模式、9AST、30外部身份；原95源、20项external、27项编译器输入锁不变。完整实际SDK见root-final-binding-tool-original.json。独立peer已完整人工审阅代码，未发现阻断；它自己的全绑定机械checker未执行，报告明确区分这两件事。

299使用成功模型中的185条普通记录，排除6条shape和2条synthetic。预期58成功/127非零，6组历史42步；所有capsule256/public800/work2328完整分配、全局互不重叠并保持存活，附64字节保护区。历史沿用实际状态不刷新；比较完整u64、全部公共/私有字节。14条provider非零结果允许前112字节改变，其余2216字节不变。

299作者实际77项静态检查exit0，完整工具返回已保存。新299控制器仅另有未经解析/审阅的内存草稿；实际298报告、DSO绑定和host-freeze仍未建立。

## 中断与恢复

环境转为offline。g11:417在写launch-review.json时失败，随后读回和exec_command表达式未执行；只读pwd返回exec-server502。298没有启动，299没有原生调用；恢复后仍须检查可能的局部文件。

root-launch-review-intent-NOT-DISPATCHED.json只保存当时准备文本。不能直接把它当作恢复后环境已经通过启动门。GitHub连接可用，因此本次从保留的完整原读回和固定donor精确恢复代码，没有执行候选文件。

1. 恢复工作环境，检查目录、会话及局部启动文件；重新核对源/工具/外部原件和资源。
2. 从295已发布完整preparation archive恢复原95文件。exact-source-recovery.json标出6个与当前仓库不同或不在生产路径的原路径；不能用当前checkout猜代。
3. 加入297的6个源/合同文件、本次validator及aggregate freeze，核对103项清单；取回execution-state.json中尚未恢复的原件。摘要和新生成文件不能冒充原件。
4. 完成准确输入的启动审阅，再执行298两阶段并保留全部结果。
5. 使用新298实际图完成299控制器和绑定审查，再运行185条普通记录。此前295/296通过不能代替新图资格。

execution-state.json列出尚在离线工作区的原报告/计划，包括58928字节绑定报告、62637字节旧代码peer、47189字节299数据计划、11752字节单成员模型包和6059字节静态报告。本提交没有伪造它们的全文。

297的193条实际独立模型、首次标签失败和完整原件由父提交eabba5ddf4dc6824a9b8f258b378e34916fbefef保留。真实调度/EOI生产者、可信存储与生命周期、时钟/身份签发、IRQ栈、并发及全Linux兼容性继续开放。
