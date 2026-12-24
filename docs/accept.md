# M1：在干净的标准 Termux 做两段验收

这是给另获授权的测试者执行的工具，不是已通过的验收。只在专用实体 ARM64 Android、全新 com.termux 里操作。不要在有现用程序、账户、会话或私人文件的环境试；发现旧安装、开发缓存或已有监听就换环境，禁止迁移、清理、抢占。工具不安装、不操作网络、不代发消息、不输入密钥。离线必须有独立控制方式，不能断掉唯一控制链。Android 容器只能做构建/导入测试。

先独立核验同一 Actions 候选、配方和归档摘要，并在私有目录解包，保留权限、链接。不要在共享存储运行。工具与 acceptance/ 放在独立目录，以下均从该目录执行；不把它写进候选。**真机必须已有独立的 Termux Python**；`$PREFIX/bin/python` 与 `python3` 至少有一项存在，两者存在时必须解析到同一前缀解释器。验收器本身用 Python 3.12+，也可用下方包内解释器引导；引导不代替外部对照。不要 export HFT_HOME、HERMES_*，不启用 proot、代理或其他用户配置；路径用标准绝对路径，可含空格，私有目录短些（gateway.sock 全路径最多 100 字节）。

```sh
umask 077
T=$(mktemp -d "$HOME/m1.XXXXXXXX")
R="$T/runtime test"; H="$T/h"; O="$T/results"
mkdir "$R"
# 将已独立验证的候选解包到 R。H、O 不存在或空且 0700。
# 手工关 Wi-Fi、移动数据、VPN、共享网络等并确认无路由。
python3 m1_accept.py offline "$R" "$H" "$O"
# 或用包内解释器运行验收器：sh acceptance/run.sh offline "$R" "$H" "$O"
# 成功后保持三个目录和验收器不变，手动恢复网络；确认授权和消费范围。
python3 m1_accept.py online "$R" "$H" "$O"
# 或 sh acceptance/run.sh online "$R" "$H" "$O"
```

仅在本机交互终端输入方括号内的确认词。断网为人工确认加 IPv4/IPv6 UDP 路由查询（不发包）和周期采样；超时、权限拒绝不算无路由。这不是防火墙或无间断抓包。只支持 `127.0.0.1:9120`。固定 v1.0.8 的 `gateway run --listen` 前台子进程必须与 `gateway.pid`、实际解释器、启动时钟、私有 gateway.sock 内核对端、`identify` 和 `webapp-status` 相符；拒绝备用端口。按上游 `gateway/webapp_listener.py`、`hermes_cli/web_routers/webapp.py` 交换单次票，检查页面构建脚本、匿名 401、重放 403、鉴权 socket-ticket 和注销后旧凭据 401；只给自己的子进程发 SIGINT，退出和端口复核后才记成功。超时不强杀，需测试者检查自己的子进程。

离线先核对包内 Python 的导入、扩展与系统 Bionic 映射，以及 Python、FFmpeg、Node 子进程的实际库映射、外部 shell 与工具结果。两阶段都要求 Node 使用系统 libc（不接受 CI 镜像）、完整私有映射和 npm/npx 本地脚本证据。离线 `network` 必须显式为 null；联网须有 `registry.npmjs.org` 两种 DNS 查询的正整数结果数、TLS 1.2 或 1.3、证书授权及错误主机名拒绝的布尔真值。仅退出成功或汇总标志不能替代探针原始观测。探针失败不进入本阶段网关，不写本阶段成功收据。

## Python 工具路径与收据

`--verify-children` 只在断网时运行。按 [Python 探针契约](python.md) 核对 `tool_paths.upstream` 为 `a6a705983d77be85fa50121eb5f7768f4f6c321d`。`foreground`、`background`、`pty`、`execute_code` 每路都要有 `internal` 和 `external_python`，真机须 `complete=true`。每次须验证子进程和挑战、整数零退出；仅 PTY 的 `isatty` 为真，后台和 PTY 均须从 running 到 exited，代码单元须成功且 kernel 已结束。版本、导入顺序和 libpython 名称与各自顶层直接对照一致。探针另将完整来源与直接对照比较；验收器核对实际解释器、标准库、扩展和库路径的归属、唯一提供者及同角色四路一致性。未安装、缺项、重复键、多余字段、类型错误或旧版报告都不能通过真机验收。

真机 `offline.json` 的 `probes.tool_paths` 只保留四路有序名称 `routes`、`internal: "verified"`、`external_python: "verified"` 和 `complete: true`，不保存进程、会话、挑战、路径或探针输出。联网授权前和开始前均复核这份完整摘要和原有连续性绑定；旧收据、仅有 `children: true` 或容器摘要均不能替代。联网阶段不重跑子进程探针，`online.json` 用 `offline_sha256` 引用离线结果。

CI 的 `ci/checks.py offline` 在容器联网前校验 `children.json`，`receipt` 写收据前再次校验并对同一份原始字节取摘要。**仅容器**允许外部两个入口均未安装：此时顶层及四路 `external_python` 必须全是 `{"status":"not-installed"}`，`complete=false`，内置四路仍须全部通过。`out/receipt.json` 的 `tool_paths` 使用同一脱敏格式，明确标为 `external_python: "not-installed"`、`complete: false`，这不是外部 Python 验收。外部已安装则不允许降级；无论是否完整，`scope` 都是 `arm64-bionic-container-only`，不能代替真机结果。

## 联网时只有测试者能做的步骤

1. 禁止录屏、日志转发、复制登录地址、共享私有目录。准备可信且隔离的本机浏览器；第二个 Termux 窗口中令 H 指向同一新测试目录。在 READY 前准备 `termux-open --view --content-type text/html "$H/open.html"`，只选择可信浏览器。READY 后马上在第二窗口执行，60 秒内点 Open Hermes。该页仅在私有目录短暂承载一次性入口，按 OPEN 后移除；绝不上传或经聊天中转。如果不能安全打开、页面显示源码、浏览器不允许本机页面跳转或授权失败，立即中止，不换公共地址、不复制票据。仅在官方 Webapp 内由本人配置获准的真实在线测试模型；禁用非必要工具、记忆、自动任务和其他集成。测试者须核对服务商用量，不使用本地模拟服务。不要把个人密钥发给验收器。
2. 只新建一场中文对话。把下句文件路径换成 `$H/workspace/sample.txt` 展开后的实际绝对路径（不是变量名，不读文件内容）：**只调用一次 read_file 读取文件「绝对路径」，不要调用其他工具，用中文回答并逐字给出其中全部数字。** 确认确有流式中文答复再按 STREAM。刷新仍能看到已发消息和回复才按 REFRESH。工具将删掉自己的随机挑战文件并重启本次网关。
3. 原标签页重载，选回**同一会话**，只发：**继续，不要用工具，用中文复述上次文件中的全部数字。** 不要提供答案。确认真实返回才按 RESUME。等待注销、关停成功。

只读打开本次 `state.db`：按锁定 `persistence/sqlite/_schema_ddl.py` 和 `gateway/session_policy.py` 核验 desktop 来源、结构化 read_file 路径、调用 ID 与成功结果、重启前缀不变及主模型调用量/输出增长。整张 `messages` 表在首轮和刷新后须恰好四行，重启续聊后恰好六行，每行均为 `active=1`；非活动记录也计入总数。两次中文终答都须逐字给出完整的 16 位挑战数字，前后不能紧邻其他十进制数字；两次提示都不得包含答案。只接受单次工具、纯文本、有效结束标识和有用量统计的模型；多工具、另开会话、仅草稿、无统计、其他编码均不算成功。观感、流式、物理机、提供商真实性由测试者核验，不把本地元数据说成远端签名。

只分享 `$O/offline.json` 和 `$O/online.json`。摘要绑定整树、版本、验收脚本及上一段收据，私有连续性标记防误混而非对抗同 UID 篡改。用户主目录、工作区、账号和聊天都留在专用 H，勿分享。失败为非零，保留现场，未经授权不重试、不清理。本机 `python -B -m unittest -v test_m1_accept` 仅为合约夹具自测，不产生设备成绩。