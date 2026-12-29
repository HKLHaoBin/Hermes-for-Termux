# M1 断网文件组装

在同一个固定 Git HEAD 的 Linux 配方根运行，使用 Python 3.12+、Git、GPG/gpgv、dpkg-deb、patchelf 和 packaging。需要已合入 inputs、node、python、audit 模块及其锁、策略与探针。目录参数可含空格，输出目录须不存在、父目录可写。不要把供体安装到系统。

两种输入途径均要事先在 `.work/upstream` 和 `.work/psutil` 放置独立干净的固定 Git 检出。上游还须含原始 `refs/tags/v1.0.8` 对象，核对标签对象、剥离提交、树和上游锁文件；本地重新打同名标签无效。示例中的大写名称为路径占位符。`INPUTS` 必须是新目录，仅在校验、归档和封存后出现。离线复用还须保留由联网 `fetch` 生成的 `SOURCE_PROVENANCE_STORE`：它位于 `MATERIAL_STORE` 的同级 `source-provenance/`，包含校验后的 `manifest.json`、`archives/` 和 `recipes/`，不得改名、删项或用符号链接替代。

- 联网：执行下面的 `fetch`，只从锁定 URL 获取，校验后直接复用已取得的 Linux ARM64 构建工具，不会再向首选地址重复下载。
- 本地归档：将下面的 `fetch` 换为 `python3 -B offline.py collect MATERIAL_STORE NODE_STORE INPUTS`。两个显式源目录分别存放 `m1_inputs.py fetch` 和 `m1_node.py fetch` 的原件；第三个 `MATERIAL_STORE/../source-provenance/` 目录存放上述 source evidence。只复制当前锁列出的摘要对象和 source evidence；缺件、内容不符或验签失败都会终止，不回退联网。源与输出分离，需要独占目录。该步骤不是冻结 KIT 或原生编译，不能用 M0 成品或已安装目录替代这些库。

    python3 -B offline.py fetch INPUTS
    python3 -B offline.py prepare INPUTS WORK
    python3 -B offline.py webapp INPUTS WEB

prepare 供 ARM64 Bionic 构建使用，原生构建在独立的 Bionic 容器 /work 内进行。WORK/native 只能含四个指定轮和 build.json，后者绑定 WORK/origin.json 的 head 与 inputs。Webapp 在 Linux ARM64 主机上用独立 HOME 预构建，仅在本机保留 WEB 内 dist-webapp 和 webapp.json。构建可能联网，不属于断网证明。

    python3 -B offline.py freeze INPUTS WORK/native WEB KIT
    sha256sum KIT/manifest.json

freeze 复核签名供体、Git 树、原料库、轮及前端；一次性验证树不进入 KIT。调用方在可信阶段独立保存上述摘要，跨边界传入 SHA256，不得在组装端重新取值自证。清单不是构建者签名，预构建来源及同次任务由 CI 保证。

在外层禁止网络、只读挂载 KIT 和完整配方（含只读 Git 元数据，不含 .work），为非特权进程提供独立空 HOME、临时目录和可写输出父目录。保持文件模式，不用递归 chmod 代替只读挂载。

    python3 -B offline.py assemble KIT SHA256 FIRST
    python3 -B offline.py assemble KIT SHA256 SECOND
    python3 -B offline.py compare FIRST SECOND
    python3 -B m1_audit.py check FIRST REPORT.json

组装按 replace、装轮、Node install、Python install、PM 核验顺序运行，最后重验 KIT 后才改名交付。FIRST 本身就是候选根。只在候选中覆盖 app/pm/lock.json 的 Bionic Node 原料选择；原锁摘要在 pins.json，派生锁和安装事实摘要在 assembly.json。PM 使用固定 Agent 的 Facts 刷新工具树摘要，分别记录 PM 版本、实际原料版本、文件和 ELF 代码段摘要。stamp 的 builtAt 固定为上游提交时间。compare 检查内容、模式、相对链接和空目录，不比较 mtime、属主或压缩包字节。

组件回归：python3 -B -m unittest test_offline test_recipe test_m1_pm。静态 PM 检查不执行 Android 程序，不证明运行时库映射、设备兼容性或发行许可。审计、容器、真机及发布是独立门禁。
