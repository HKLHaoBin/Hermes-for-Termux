# Python / FFmpeg 运行时隔离

Linux 组装，Python 3.12+、GNU readelf 和 patchelf 0.18。先完成 venv、原生 wheel、工具、Node 的安装，并用 `verify_inputs.py` 对照原始 wheel 字节；然后在**一次性、未封存**的候选树执行：

```sh
python3 -B -m unittest -v test_m1_python
python3 -B m1_python.py install "$ROOT" > "$REPORT_DIR/python-relocation.json"
```

JSON 保存每个改动 ELF 的根相对路径、前后 SHA-256、实际读回的 RUNPATH，以及修复的链接、裁剪项。组装失败丢弃该次未封存候选，不在旧安装上重试。集成应对照变换前后的 wheel 清单、重算 `tools/facts.json` 里的工具树摘要及最终清单；原 RECORD 和原始工具摘要只反映变换前内容。不要用新的二进制覆盖旧 revision。旧 `test_recipe.test_launcher_abi3_search_path` 断言必须广播 LD_LIBRARY_PATH，与 M1 相反，集成时需迁移到本模块用例。

每个 Python 解释器、共享库、标准和第三方扩展分别查找私有 Python 库与共用库，FFmpeg 仅用自己的库和共用库，uv/uvx 仅用系统库，静态 rg 不改。对没有 Cairo 提供者和调用者的已知哈希 `libharfbuzz-cairo.so` 才裁剪；修复 FFmpeg 的 GPL 文本相对链接不代表完成再分发许可审查。Python 包底层开发脚本不作为外部接口提供，不将其 bin 加到入口 PATH。未改上游、Node 或 npm。venv 私有 sitecustomize 保留上游 PM 的依赖选择，去掉其导出的包内 PYTHONPATH，确保 PM 调整 PATH 后仍优先 bin 和 venv；Gateway 的 `sys.executable -m` 无需旧安装。禁用 cryptography 的可选 legacy provider，避免加载宿主模块。

patchelf 扩展 `.dynstr` 时可能新增 `PT_LOAD`。每个文件的 `--page-size` 取 16 KiB 与其全部输入 `PT_LOAD.p_align` 的最大值，避免混合 16/64 KiB 的扩展被错误地按 16 KiB 布局。输入与暂存输出均按各段自己的对齐值检查文件边界、内存大小及 `p_vaddr ≡ p_offset (mod p_align)`；动态节读回不匹配或段校验失败时，不替换原文件、不输出成功 JSON。这不代表已满足 16 KiB 设备的全部发行条件。

在获准的干净 ARM64 Termux 中，以独立绝对路径指定 `HFT_HOME`，程序树只读、可含空格：

```sh
HFT_HOME="$NEW_HOME" "$ROOT/hermes-ft" --verify-runtime
HFT_HOME="$NEW_HOME" "$ROOT/hermes-ft" --verify-children
```

前者保留原 JSON 和四项功能校验，增加扩展导入和映射。后者让 FFmpeg、Node、宿主 sh 与 Python 实际共存，检查 `/proc`、原始视频帧及子进程结果，对照绝对宿主 Python 的清洁和继承环境，再运行以下工具矩阵。Gateway 只测模块帮助，不启动服务。宿主单测仅覆盖源码入口、合成数据、宿主管道握手和无机器码 ELF 表；不能证明上游工具或 ARM64/Bionic 运行成功。

## `--verify-children` 调用边界

只在构建后只读、断网容器（`--network none`）或获准的无旧安装干净标准 Termux 设备上运行。调用方先隔离 HOME、HFT_HOME、TMPDIR、cwd，清空凭据及个人配置，持续保证断网。探针再于 `$PREFIX/tmp` 建 0700 一次性短目录，单独设置 HOME、Hermes 状态和工作目录，按白名单重建环境。须有可用的前缀 Bash、PTY、`/proc` 自有子进程读取权限和本地 Unix 域套接字；Python 审计钩子仅为附加限制，不能替代外部断网。不调用模型。失败非零，禁止将原始 stdout/stderr、挑战、PID、任务或会话 ID 加入收据。

核对 `pins.json` 的 `upstream`、`tree=0226d3eb1179b675d4cc54ea522c58d9244c3b04`、安装戳、工具源文件 SHA-256 和实际导入位置。此版本 `tools/process_registry.py`、`tools/environments/local.py` 是转发层，实际实现是 `terminal_backends/{process_registry,local}.py`。

- `tools.terminal_tool.terminal_tool` 走 local，分别 `(background,pty)=(false,false),(true,false),(true,true)`；前台传 `pty` 无效。三者均由 shell `exec` 绝对解释器，保留搜索环境，不用 `-I/-E` 屏蔽污染。不强制批准，不直接拉起替代进程。后台启动的 `exit_code=0` 不是完成；用完整 ID、owner、命令、PID 绑定注册表 `get/poll/wait`，要求 running → exited、正常完成且无裁切。`spawn_local` 可能退化为管道，拒绝 `pty_fallback`、缺 PTY 句柄或实测不符。
- `tools.code_execution_tool.execute_code` 用 local/project、独立 task、`enabled_tools=[]`、`reset=False`。内置用默认 `sys.executable`，外部仅调用期间将 `VIRTUAL_ENV` 指向 PREFIX。`tools/code_execution_env.py` 先试 `bin/python` 再试 `bin/python3`，失败可能退回内置，必须由实际映射识别。直接测 kernel，不在 cell 里再开解释器；仅准其私有 `hermes_kernel_*` 辅助目录。`tools/code_kernel.py` 需要短 TMPDIR 下的 AF_UNIX RPC；`SystemExit(0)` 对应 `status=success, kernel.ended=true`，另验首次未复用、无重置、零工具调用、无裁切、退出码和进程消失。只清理本次 owner。
- 每次由子进程实调 array、SSLContext、内存 SQLite，内置还调用 AnyDoc；父进程在其等待期间独立比对 PPID、启动时钟、`/proc/<pid>/exe` 和 maps 与子进程 `/proc/self` 样本，核验 0/1/2 的 isatty，之后才下发随机挑战。工具返回必须含正确 PID 和挑战，原进程世代必须已退出。后台失败靠空挑战或自身截止时间退出，不按 PID 杀进程。

## JSON 契约（字段定义，不是设备收据）

保留顶层 `internal, external_python, external_shell, node, node_version, ffmpeg, gateway, tools`，新增 `tool_paths`，精确键如下：

```text
tool_paths = {upstream: "a6a705983d77be85fa50121eb5f7768f4f6c321d", complete: bool,
              foreground: Pair, background: Pair, pty: Pair, execute_code: Pair}
Pair = {internal: Proof, external_python: Proof | {status: "not-installed"}}
Proof = {status: "verified", challenge_verified: true, child_verified: true,
         isatty: bool, exit_code: 0, version: str, python: [str], imports: [str],
         exe: str, libraries: [str], modules: {模块名: str}, ...各路径附加字段}
```

- `isatty` 仅 pty 为 true。foreground 无附加字段；background 和 pty 仅加 `process_status:["running","exited"]`；execute_code 仅加 `cell_status:"success", kernel_ended:true`。退出码为整数，不接受布尔值。`version, python, imports` 等于对应顶层对照，`python` 为排序后的 libpython 文件名，`imports` 顺序为 `array,ssl,sqlite3`，内置追加 `anydoc`。同一解释器四路的 `exe, libraries, modules` 也必须相同，均已与直接对照比较。
- 路径使用 POSIX 相对形式，不含设备目录：内置相对 ROOT，外部相对 PREFIX。令 `P=tools/python/data/data/com.termux/files/usr`（外部为 `.`）、`X=python3.<次版本>`。`exe=P/bin/X`；`modules` 精确包含 `ssl=P/lib/X/ssl.py`、`sqlite3=P/lib/X/sqlite3/__init__.py`、`array,_ssl,_sqlite3` 的 `P/lib/X/lib-dynload/模块名[.cpython-ABI].so`；仅真正编入解释器的 array 可为 `built-in`。内置再含 `anydoc._anydoc=venv/lib/python3.14/site-packages/anydoc/_anydoc.abi3.so`。
- `libraries` 是去重排序后的目标实测映射：全部上述 `.so` 扩展，内置 `P/lib/libpython3.14.so` 和 `P/lib/libpython3.so`，以及 `runtime-libs/lib/{libssl.so.3,libcrypto.so.3,libsqlite3.so}`。外部为前缀 `lib/` 下唯一的 `libX.so`、可选 `libpython3.so` 和各一份 `libssl.so,libcrypto.so,libsqlite3.so`，这些外部库可带数字版本后缀。非目标系统库不输出。路径按 maps 前五列后完整读取，勿用空格分词。
- 仅当两个前缀入口都不存在时，顶层及四路的 `external_python` 均精确为 `{"status":"not-installed"}`，`complete=false`，仅供容器缺项诊断，**不能通过完整验收**。两入口均存在须同一实际目标。完整验收须 `complete=true`、顶层外部 `status=verified`、四路双解释器全部满足契约；进程返回 0 本身不够。
