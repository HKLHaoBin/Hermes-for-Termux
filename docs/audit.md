# M1 静态审计与重建

在固定配方根目录运行，Python 3.12+，不执行候选代码。最终组装、RUNPATH 处理及锁复制完成后冻结 ROOT，先运行：

```sh
python3 -B -m unittest -v test_m1_audit
python3 -B m1_audit.py check '.work/runtime' out/check.json
python3 -B m1_audit.py release '.work/runtime' out/release.json
```

输出父目录须已存在且在 ROOT 外；0 仅表示所选范围通过，1 为审计拒绝，2 为调用或 I/O 失败。不得沿用旧报告。可选 `python3 -B test_m1_audit.py --m0 ZIP` 只在显式指定原 M0 ZIP 时比较：核验外层和内层固定摘要后解入私有临时目录，检查 ELF、API、页面、npm 实例并要求拒绝。它不是 M1 原料。优先用区分大小写、保留权限的 Linux 文件系统；Windows 不证明 Unix 可执行位。输入须为静止的独占组装树，不支持并发改写。

## 接入和拒绝条件

- ROOT 下 `pins.json`、`node.lock.json`、`materials.lock.json` 必须与审计器所在配方的同名非空 JSON 对象逐字节一致。原料签名、锁语义、原包到最终文件的变换、四轮子和 Webapp 来源由组装流程另验。报告记录实际相对路径、大小、模式、SHA-256、链接及解析目标；按魔数扫描全树，拒绝损坏 ELF、错误架构、越界或断链。不能以一份自报清单覆盖实物。
- POSIX 上，必需的原生工具、`rg`、`hermes-ft` 和 `bin/` 下的 `node`、`npm`、`npx` 入口都必须指向非空普通文件，且最终文件须有属主执行位。仅组用户或其他用户可执行（如 `0645`）不能通过。
- API 24 目标，Android note 是构建声明，不是符号可用性证明。静态 `tools/ripgrep/rg` 与 ET_REL `.o` 分列；无依赖 ICU 数据库缺 API 标记仍阻断发行。只允许策略内的系统库。每个动态对象使用自己的 `$ORIGIN` RUNPATH，不假定父进程 RUNPATH、宿主 PREFIX、环境或同名文件能救场。Node 的所有库放在 `tools/node/` 内。逐个修复 ELF 的相对路径，删去宿主回退，复核探针实际 maps、TLS 和 dlopen。包含未使用库也要闭合：为 `libharfbuzz-cairo.so` 补齐锁定的 `libcairo.so.2` 和传递依赖，或证实不用后在组装阶段裁掉、重制清单。审计器不改包。
- `.so`、带数字版本的 `.so`（如 `.so.1.2`）和 `.node` 链接即使没有使用者，最终目标也必须是树内通过解析的 ELF 文件。指向普通文本的库链接不享有贡献者记录豁免。
- SONAME 与请求名不同时，仅允许 `DT_NEEDED` 请求 `libvulkan.so`，实际目标为 `runtime-libs/lib/libvulkan.so`，SONAME 为 `libvulkan.so.1`，且目标与同目录的普通文件 `libvulkan.so.1` 内容摘要一致。其他请求名即使链接到同一目标也不享有此例外。
- `app/contributors/emails/` 中有两个 Git 模式 `100644` 的贡献者记录以 `.so` 结尾。`policy/runtime.json` 的 `contributor_blobs` 仅为这两个文件记录「UTF-8 根相对路径 SHA-256 → 原始内容 SHA-256」。升级上游时须从新锁定提交用 `git ls-tree` 和 `git show` 复核类型与原始字节，不忽略目录。仅非执行普通文件且路径和内容均匹配时豁免后缀检查；ELF 魔数检查始终生效。计算修订后，输出报告才用 `sha256-<路径摘要>` 代替该目录下含 `@` 的文件名，不修改原件。
- `4K-only` 只供隔离试验。对所有 LOAD 检查对齐和偏移同余，区分 RELRO 后仍有可写尾部。重编低对齐 WebP 库，复验 Pillow/FFmpeg 编解码及静态 rg 检索。`16K-static-only` 不代表设备验收；错误报告不得用于决定兼容性。

## 从同一份报告复核通知和来源

`check` 与 `release` 读取同一冻结树，使用相同的 `rights` 和 `release_blockers`。许可线索不足不改变合法结构的 `check` 结果；断链、缺库和锁不一致仍是 `errors`。`rights.reviewed` 由已签入的 `policy/license-review.json` 审查清单推导（见下「发行阻断与修订」），不再硬编码 false，但清单不完整、任一组件 blocking、或编解码边未处置时仍为 false（fail-closed）。不要把发现的通知或原料锁当成构建来源或许可批准。

- `rights.components` 以实例目录为键。`venv/` 内各 `.dist-info` 只读取普通文件 `METADATA` 的唯一 Name/Version 头，与目录的规范化名和版本核对；`tools/npm/` 内逐层查 `node_modules/包名` 和 `node_modules/@作用域/包名`，包括 npm 本身。只投影与安装路径相符的 `package.json` 名称及限定数字版本（含有限预发布后缀），不采信其他字段。即使同名同版也不合并。缺元数据记 `metadata-missing`；链接、重复字段、错配或超出支持格式记 `metadata-invalid`，名版均为 null，不从锁或目录猜测。
- `notices` 只关联实例根及直接 `licenses/` 下的常规通知文件，不继承父包或集中声明。通过 `links[路径].resolved` 查实际目标，再用 `files[路径].sha256` 复核通知和元数据。两类证据只读已盘点的普通文件，限 1 MiB，复核内容摘要。空白、常见 404 响应、二进制或不可读作 UTF-8 的通知分别记 `notice-empty`、`notice-placeholder`、`notice-invalid`，不计入发现。没有可用本地通知记 `notice-missing`，不等于无许可。不回显正文、作者、网址或任意元数据。除 npm 作用域外，含 `@` 的路径段在计算修订后以摘要代称。
- `pillow-heif` 的 `licenses/LICENSES_bundled.txt` 中 libheif 的 Git tree 版本引用也要核对。当前随附声明指向 `1.23.7`，配方锁为 `1.23.6`；检测到差异记 `notice-version-mismatch`，保留通知路径、`notice_versions` 和 `material_hint`。匹配、无法识别或缺可信对照仍记 `notice-version-unverified`，不是已验证外置库版本。应按自编轮与实际外置库复核，不要用随轮通用声明替代。
- `codec-source` 按每条受关注的 `DT_NEEDED` 分列：`path` 是消费者，`needed` 是请求名，`provider` 复用 `elf[path].providers` 的静态解析结果（未解析为 null），`corresponding_source` 固定为 `unverified`。用 `files` 查两端最终摘要。分别追踪 `_pillow_heif` → libheif 和 FFmpeg → libavcodec，再看各自对 x264、x265、Xvid 等的依赖；只处理 `CODEC_PACKAGES` 所列媒体库，不涵盖静态嵌入和动态加载。`material_hint` 只给逐字节匹配配方的 `materials.lock.json` 中唯一候选 deb 的包名、版本、输入 SHA-256；无可信线索为 null。它是按请求名找原料的索引，不证明提供者归属、对应源码、补丁或重建结果。

## 发行阻断与修订

`release` 由 `rights.reviewed` 与全部 `release_blockers` 共同决定（`release_ready = 无 errors 且无 blockers 且 reviewed`）。审查清单 `policy/license-review.json`（2026-12-26，按 `materials.lock.json`/`pins.json` 与树内通知逐项核对）为 `policy/runtime.json:pending_source_review` 的 11 个组件（app、dist-webapp、hermes-ft、runtime-libs、tools/node、tools/npm、tools/ffmpeg、tools/uv、tools/python、tools/ripgrep、venv）逐项记录 license、evidence、corresponding_source、disposition（include-with-notices / include-clean / exclude-replace）、review_date 与 blocking/blockers。审计器校验清单与实际树：缺条目、字段不完整、blocking=true、exclude-replace、清单格式损坏或编解码边未处置都以机器可读原因（`license-review-*` / `source-review` reason）保持 `reviewed=false`。当前真实状态（2026-12-26，诚实记录，非法律判断、非法律批准）：hermes-ft、tools/node、tools/npm、tools/uv、tools/python、tools/ripgrep 有明确 license 证据且非 blocking；app、dist-webapp、runtime-libs、venv 仍 blocking（per-file/资产通知、NOASSERTION 包、对应源码未随树保留）；tools/ffmpeg 为 exclude-replace——FFmpeg 8.1.3 按 `--enable-gpl --enable-version3` 构建，libavcodec/libheif 到 x264/x265/xvid 的边无对应源码，故整件与编解码边保持 blocking，直至换用非 GPL 构建或保留并核验完整 GPL 合规证据后复审。libheif 版本差异亦未解：pillow-heif 随附声明指向 1.23.7，配方锁为 Termux 1.23.6 deb（NOASSERTION），记 `notice-version-mismatch`，不得以随附声明替代实际外置库复核。先修复 FFmpeg 工具树内版权断链；核对实际 GPL/version3 构建、libheif 到 x264/x265 的独立链接、库版本和修改。补齐各包及静态依赖、Webapp 资源、Agent OAuth 身份限制与自有脚本的逐项审查。对每件成品保留可持续取得的原料、许可和归属声明、确切对应源码、补丁、构建/安装脚本和适用的重链接材料；不清楚就移除或替换并复验。不能只引用临时缓存。清空待审列表无效，须通过受审配方变更更新清单并复跑审计。本节为工程证据记录，不是法律建议（not legal advice）。

`revision` 为独立于 Agent 版本、Debian 修订的内容编号：`runtime-r<策略代>-<SHA256>`，对 recipe 摘要和脱敏前的 files、links、directories 以键排序紧凑 JSON 计算。使用原始根相对路径，改名为报告中的别名也会改变编号；不含临时目录、时间或报告名。仅对通过 check 的树登记编号，在外部不可覆盖的台账绑定配方提交、工具链和制品摘要。工具、原料、ABI/API、补丁、编译器/镜像、路径/入口、前端或通知有变就重建；未反映在文件或锁内的变化必须先增加 `runtime_epoch`。禁止同号换件，变更后重跑离线组装、静态审计和同候选的独立运行验收。编号不能代替签名、逐字节复现或真机结果。
