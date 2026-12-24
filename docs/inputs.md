# M1 原料与供体替换

## 离线依赖差异门禁

仓库根使用 Python 3.12+、`packaging`、`gpg`、`gpgv`。报告放在已存在的目录，不可写入 STORE 或 ROOT。

`m1_inputs.py replace` 的 `ROOT` 和 `m1_diff.py --root` 都可以写成相对当前工作目录的路径，如 `../work/runtime`。先逐级检查原路径，再处理 `..`：即使后面紧跟 `..`，也不能经过符号链接、目录联接（junction）、缺失目录或普通文件。此规则不放宽 wheel 成员或 RECORD 的路径限制。

```sh
python3 -B m1_diff.py "$STORE" before.json
# 原生安装完成、最终候选就绪后
python3 -B m1_diff.py "$STORE" installed.json --root "$ROOT"
M1_TEST_STORE="$STORE" M1_TEST_REFERENCE_ROOT="$ROOT" python3 -B -m unittest -v test_m1_diff
```

不执行包或安装脚本。验签固定快照、校验索引、供体身份和摘要，流式读取其 METADATA。以固定 pyproject 的 core + acp 为入口，在 Android aarch64 CPython 3.14.6 下分别以 Linux、Android 为 platform_system，遍历 uv.lock 和实际分发依赖两套图，核对分支、extras、版本范围、来源与 Git 树，再与已签入清单比对。目标元数据来自 wheel、sdist PKG-INFO、签名供体保留包和固定 psutil 源码静态声明。非通用求解器。

JSON 的 `graphs`、`categories`、`distributions` 给出双图及供体差异。已知冲突和 `unknown_git` 是要处理的差异，不是复用许可。`--root` 再核对 app 入口、安装戳、实际 METADATA、依赖图、模块入口及 RECORD；`installed` 列出结果。不接受自报 Git 来源，逐个对照 psutil 的 Python 源文件，并检查原生入口架构。供体与重新构建的二进制可能完全相同；静态检查不能证明构建历史，仍须独立验证原生构建来源和 wheel 交接。`ok` 只表示所选层检查通过；不匹配非零退出，`errors` 仅给出错误码和已知包名。未指定测试环境变量时跳过对应实物测试。

## 原料管理

从仓库根，Python 3.12+。`STORE` 是独立目录，可含其他模块的摘要对象；所有本模块对象按无扩展小写 SHA-256 寻址。仅 `fetch` 联网，八路并行，固定 URL 和摘要备选；已有损坏文件不会被覆盖。`verify` 不访问网络，按摘要列出所有缺失或损坏。锁的规范 JSON 摘要在模块中固定，变更必须另审。

```sh
python3 m1_inputs.py fetch "$STORE"
python3 m1_inputs.py verify "$STORE"
# 集成在此离线运行原配方 prepare（保留 GPG 验签、Git 树和供体戳检查）
python3 m1_inputs.py replace "$STORE" "$ROOT" > replacements.json
# 然后才允许 native.sh
```

集成可用 `m1_inputs.read_material(store, url, digest, size=None)` 替代原 `recipe.fetch` 的联网部分，返回当次校验的原字节。原配方仍须准备干净的两个 Git checkout；原料中另存上游锁文件与 psutil 的精确 Git 树归档。单独的新版 Android Node 锁不在这里；旧 Node 仅用于供体对照，Linux Node 仅用于 Webapp 构建。不能用通用 PM 版本覆盖 Android 实物版本。Docker 镜像、滚动编译环境、Cargo 和 pnpm 传递依赖未全部归档，不等于全离线编译。许可字段是原始通知线索，不代表获准发行。

`python-diff.json` 是固定版本的比较结果，不是通用解析器。依据目标 METADATA 与 pyproject 核心 + acp、uv.lock 的双路闭包，Android aarch64 CPython 3.14.6，platform_system 取 Linux 和 Android 两次；以已验签供体的 RECORD 投影和实际 PyPI 归档比较。目标 75 项：同版 52、冲突 21、缺少 defusedxml、psutil 同版但来源未证。41 个纯轮子直接投影原文件（含原 RECORD，移除供体安装标记，不生成脚本），保留 9 个原生包和 2 个有 .data 的包。另 19 轮、3 源码及 psutil Git 走后续步骤。供体文件指纹为相对路径到 [长度,SHA256] 字典的排序紧凑 JSON 摘要。仅对独占、一次性、已按 prepare 裁剪的构建树执行，不能对用户安装或已运行的树执行。变动后须重做闭包、来源、档案和安装实物比对。
