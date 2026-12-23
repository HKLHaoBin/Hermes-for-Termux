# Hermes for Termux — M0 构建验证

非官方实验。目标是同一份上游 v1.0.8（`a6a705983d77be85fa50121eb5f7768f4f6c321d`）的 Android aarch64 Python 运行环境与官方浏览器端。不是 `.deb`，不注册系统命令、不启动 Gateway、不接触现有账号。容器结果不替代 #1 的真机对话验收。

## 构建与复核

`.github/workflows/m0.yml` 在实现分支及 main 推送时运行，进入默认分支后可手动触发。只需要 `contents: read`。固定的 Action 使用完整提交，checkout 不保留凭据，不用发布密钥。上游源码仅在 runner 检出。

- **bionic**：原生 ARM64 runner，先在宿主验证 Git 树、锁、签名索引及原包，再用上游锁定的 Termux Docker 镜像内的 Rust / Clang / maturin 和包内 Python 3.14.6 编译。不用 glibc wheel；仅在 Android 内对本次本机生成的 `linux_aarch64` 标签调用上游 retag 工具。编译工具来自构建时的 Termux 签名仓库，不承诺工具链字节可重复。AnyDoc 的 Python 源码包移除了 Node/WASM 工作区，锁仍含相关条目；按 Cargo 实际解析结果移除 23 个不再使用的条目和 5 个可选依赖边，锁的前后摘要均固定，保留的 168 项不升级版本或更换来源，仍用 `--locked` 编译。
- **webapp**：Linux x64，按 `pm/lock.json` 校验 Node 与 pnpm，调用 `node apps/desktop/scripts/build-webapp.mjs` 冻结安装、构建，保存 `dist-webapp` 与逐文件清单。不是 Dashboard。
- **verify**：在另一台 ARM64 runner 上核对原生 wheel 和落盘 `.so` 一致性及前端文件摘要；全新、离线、无开发目录的 Termux 容器只读挂载 `/isolated/work/hft test`，核对解释器、模块来源、Bionic 映射、动态库、75 项依赖的版本和模块来源、独立用户目录和功能，试跑 `--version`、`webapp --help`。固定容器的 `/system` 是到 `$PREFIX/opt/aosp` 的链接；将 `/system/lib64/libc.so` 的解析结果、实际映射及镜像内文件 SHA-256 三者核对，不接受任意目录下的同名库。只看 `verified-termux-v1.0.8` 作为验证完成的组合产物。

`trust/` 为官方 canary 的公钥和签名快照（2026-12-04），用于索引滚动后的离线验证。公钥主指纹以官方 Termux 指南为锚。原包取自 `https://hermes-assets.nousresearch.com/releases/termux/canary/` 加签名字段 Filename；取不到或任何校验失败时停止，不换用 latest。只提取工具、运行库、旧 site 的 RECORD 所有文件，不执行安装脚本。旧 `bin`、`app`、`.pth`、`pyvenv.cfg`、绝对 venv 链接均不进入最终运行时。

`pins.json` 中 dependencies 三列是旧版本、目标版本、输入。目标为上游 `uv.lock` 的核心 + `acp`，Android / aarch64 / CPython 3.14.6。52 个原安装依赖按 RECORD 留用，22 个差异项取锁定文件（其中三个源码包），另从锁定 Git 提交 `380bd2b59c67b0e1b04bbf3a90b11744f4f96644` 构建 psutil，不声称旧包 8.0.0 的来源已证。已安装文件从不冒充 wheel。

构建时重新生成 `manifest.json` 和 `venv`。所有依赖都在 `venv/lib/python3.14/site-packages`；`venv/bin/python` 通过相对链接指向包内解释器，新建的 `pyvenv.cfg` 不引用旧安装目录。启动器默认使用 `$HOME/.hermes-ft`，可用绝对路径 `HFT_HOME` 指定独立目录。`HERMES_INSTALL_STATE_DIR` 固定在该目录下的 `install-state`，让上游 PM 只选随包环境，不读取原安装的选择记录，也不支持原地变更依赖。探针先调用上游 PM 并核对实际选择、解释器和导入目录，再验证模块；CLI 仍走未修改的上游启动逻辑。

## 在测试用 Termux 中复核

从同一次成功的 Actions 下载 `verified-termux-v1.0.8`，解压外层 ZIP，在该目录执行。不要在 Android 共享存储内解包运行时；不要使用 `pkg install` 安装旧包。命令会创建全新的目录，仅使用相对本次运行时的路径。

```sh
set -eu
sha256sum -c SHA256SUMS
trial=$(mktemp -d "$HOME/hft-test.XXXXXXXX")
mkdir "$trial/runtime" "$trial/home"
tar -xzf hermes-ft-aarch64.tar.gz -C "$trial/runtime"
export HFT_HOME="$trial/home"
"$trial/runtime/hermes-ft" --verify-runtime
"$trial/runtime/hermes-ft" --version
"$trial/runtime/hermes-ft" webapp --help
```

`--verify-runtime` 是严格的无旧安装环境检查，有旧版或 `/work` 的机器应改用干净测试环境，不要删除现用程序。保留 `build.json`、`imports.json`、`webapp.json`、`SHA256SUMS` 作为复核依据。未对外发布或承诺所有可选扩展、手机浏览器和真实模型可用。
