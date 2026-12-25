# M1：原料交接、冷组装与容器验证

`m1.yml` 只在 `feat/issue-2-independent-runtime` 或 `integration/m1-runtime` 的 push 上运行，不使用 M0 的工作流或产物。仅 `contents: read`，Action 固定提交，checkout 不持久化凭据。同一个 Linux ARM64 job 检出本次 SHA、Agent 和 psutil 的固定提交；另取真实 v1.0.8 标签供 `recipe.checkout()` 核对原始标签对象、剥离后的提交及树。不能用同名分支或自行补打标签代替。

## 交接边界

- 单个 `ubuntu-24.04-arm` runner 运行配方测试及 `offline.py fetch .work/inputs`，在本机分开构建 Bionic 原生轮和 Linux Webapp。未经许可审查的前端、原生轮、KIT 和运行时不经过跨作业制品服务。
- `offline.py prepare .work/inputs .work/build` 的目标必须是新目录。只将此工作目录和所需只读配方文件交给指定镜像的 UID 1000。`native.sh HEAD INPUTS_SHA256` 用暂存 CPython 在 Bionic 内构建四个 wheel；`ci/native.py` 核对准备身份，记录真实 dpkg 包版本、头文件摘要、目标和 wheel 校验值。不从构建目录交付运行时。
- Bionic 步骤结束后，`offline.py webapp` 在 Linux 主机上使用空环境、独立 HOME 及上游 `pm/lock.json` 的 `linux-arm64` Node 和 pnpm 调用官方构建脚本，不执行 Android Node。`ci/web.py` 核对本次配方提交、前端清单、锁及实际文件后才可冻结。任一检查失败即停止，重跑时重新准备两套输入。Termux 编译工具、Cargo 和前端依赖获取可能联网；断网证明只覆盖下述组装和离线探针。

## 冷组装与运行检查

`ci/cold.sh` 用 `offline.py freeze INPUTS WORK/native WEB KIT` 封存，独立计算一次 `KIT/manifest.json` 的 SHA-256。每次 `assemble` 都用该值、新的输出目录和新建的 mount、network、PID 命名空间。`ci/jail.sh` 仅以 root 建挂载，私有临时根内只读挂载系统工具、独立 detached 配方和 KIT；不映射原工作区、宿主 HOME、运行中的服务套接字或另一份输出。降为普通 UID，清空继承环境，设置独立 HOME、GPG、临时目录及只读 Git 选项，确认只见回环接口。任一权限、挂载、Git 或网络检查失败都不降级。`offline.py compare` 比较内容、权限和相对链接，再显式运行 `m1_audit.py check`，不是 `release`。

`verify.sh` 归档前和 `ci/checks.py receipt` 写收据前都使用 `ci/cold.sh` 留在 `out/kit.sha256` 的单条校验记录，复核当前配方身份、KIT 全树和工作副本中的输入清单、原生构建记录、四个 wheel 及 Webapp 清单。归档前从封存的 wheel 原字节重放重定位，逐字节比对安装结果（含非代码区），并核对组装记录及前端文件。工作副本或组装记录自报的摘要不能替代外部留存值。

`verify.sh` 生成 runner 本地 `out/hermes-ft-aarch64.tar.gz` 与 `out/SHA256SUMS`，校验、重新解包并与原树比较。只读挂载该候选至带空格的路径；每条探针启动全新的非特权容器和临时 HOME。CLI 的 `HFT_HOME` 指向 `$HOME/.hermes-ft`；两次独立 Node 探针各自将 `HFT_HOME` 设为本容器已挂载、UID 1000 可写的 `$HOME` tmpfs 根目录，不依赖前一个容器创建子目录。先 `--network none` 验证 `--verify-runtime`、`--verify-children`、CLI 版本、Webapp 帮助、Node offline；离线报告通过后才在单独的 bridge 容器运行 Node online。探针须以退出码表示失败，运行时、子进程和 Node 探针标准输出须为单个非空 JSON 对象，诊断写 stderr。具体子进程功能和 DNS/TLS 断言由相应探针执行。

ARM64 只上传 `out/receipt.json`：固定范围、版本身份、run/attempt 及摘要，不上传原料、包、探针原文、审计详情、账号或日志。没有发行或设备验收门禁的豁免；容器不能证明标准 Termux 启动、Gateway、真实模型对话或会话恢复。

## 本地检查

仓库根下用 Python 3.12+ 执行 `python -B -m unittest -v test_m1_ci`；Linux 配方全套用 `python3 -B -m unittest -v`。另对 `native.sh`、`verify.sh` 和 `ci/*.sh` 逐文件执行 `bash -n`，解析 YAML 并对各 `run` 块做语法检查，具备工具时运行 `actionlint .github/workflows/m1.yml`。单测中的临时 ZIP、报告仅用于校验接口，不是构建、断网或设备证据。联合模块缺失时工作流必须失败，不提供绕过入口。
