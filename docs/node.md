# M1：隔离的 Android Node

在仓库根运行，Python 3.12+、gpgv、curl；组装另需 Linux dpkg-deb、GNU readelf。只对无人并发读写的候选目录操作，禁止对在用安装执行。STORE 和 ROOT 不能互相包含。准备好 ROOT/tools（通常由 prepare 生成）。

```sh
python3 -B -m unittest -v test_m1_node
python3 m1_node.py fetch "$STORE"
HFT_NODE_STORE="$STORE" python3 -B -m unittest -v test_m1_node
# 以下阶段无需联网。保存输出到 ROOT 之外。
python3 m1_node.py install "$STORE" "$ROOT" > node-install.json
```

不提供 STORE 时单测不做实物组装；指定后缺料或错误均失败。fetch 和 install 都用锁内指纹及快照重验 gpgv、签名内压缩和解压索引、唯一包行及 Depends/Pre-Depends 闭包。`trust/node` 来自锁内 termux-keyring 公钥及 termux-main 的 `dists/stable/InRelease`、`dists/stable/main/binary-aarch64/Packages.bz2`（2026-12-23 UTC）。签名覆盖 11 个 deb 的索引，不覆盖 npm 和 5 份补充许可文本。npm 依据指定 Agent 的 pm/lock.json 和已核长度锁定；许可文本按 `node.lock.json` 的 `notice_sources` 固定上游提交、长度和 SHA-256。空 STORE 取齐后共 17 份原料。同一 STORE 可与其他模块共用。原址滚动或坏缓存不换版；换料要重新审核整个锁、签名、配方内锁摘要和探针摘要。

只从已验证内存读取控制段和数据段，不执行维护脚本。仅选 1 个 Node 和 10 个私有 ELF，按 NEEDED 名落盘；在 readelf 已确认的唯一 RUNPATH 槽原位补零并回读。Node 使用 `$ORIGIN/../lib`，库使用 `$ORIGIN`，无 RUNPATH 的 libc++ 仅依赖系统 libc、libdl、libm。openssl3 与 resolv-conf 是包管理依赖，不装 OpenSSL 3、不覆盖 DNS、不写 PREFIX；保留锁定 CA。不保证所有网络允许 c-ares 直连 DNS。预存 Node 和 npm 必须匹配原供体树；保留原 npm 并逐文件对照注册表，空树直接从 tgz 组装。先暂存再替换，拒绝覆盖未知入口；异常撤销重命名，不承诺断电原子性。不要将中断的候选直接打包。

集成时将 ROOT/bin 置于 PATH 首位，HERMES_NODE 指向 ROOT/bin/node；不要将 tools/node 的 lib 加入任何全局搜索路径。没有改写上游或 tools/facts.json。PM 对照用 node.lock.json `packages.nodejs` 的 url、sha256 替换 Android 平台原 `replaces.sha256`，通用版本 26.15.1，npm any 仍为 12.2.2。`node-install.json` 的 result.node、result.npm 给出 entry、target、version、artifacts、实算 PM digest，另有 images 的包名、变换前后摘要、依赖和 RUNPATH。统一生成 facts 时保留 owners，env.PATH 应指向公开入口而非供体脚本；所有模块完成后重算树摘要。

直接调用 `node`、`npm`、`npx` 时，启动器重设 PATH 为 `ROOT/bin:$PREFIX/bin:/system/bin`。仅在 `node` 收到非空生命周期事件，且 `npm_execpath`、`npm_node_execpath` 分别指向本包的 `npm-cli.js` 和私有 Node 时，才在 `ROOT/bin` 之后按由近到远的顺序保留 npm 注入的 `node_modules/.bin`。npx 也通过 npm exec 使用这两个路径。查找从 `npm_package_json` 所在目录逐级向上，只保留 PATH 中已存在的完整绝对目录，支持空格，不展开通配符、不跟随目录别名，不沿用其他搜索路径。这是命令查找隔离，不是执行不可信脚本的沙箱。

在标准干净 ARM64 Termux 另设已存在、绝对、可写且与只读 ROOT 分离的 HFT_HOME：

```sh
export HFT_HOME
"$ROOT/bin/node" "$ROOT/node_probe.cjs" offline
# 获准联网后，同一候选
"$ROOT/bin/node" "$ROOT/node_probe.cjs" online
```

两种模式都检查实际映射、npm/npx 版本与本地脚本子进程。`npm run smoke` 和 `npx hft-local` 启动的 Node 都必须按名称再执行 `hft-local --child`，并核对实际命令路径；带参数的调用只回报路径，不会递归启动 Node。online 额外检查 registry.npmjs.org 的系统 DNS、c-ares A 查询和带 SNI、证书链与主机名验证的 TLS，不调用模型。外部 Python、FFmpeg 共存仍须联合 --verify-children；宿主静态检查不能代替以上运行。

许可字段取自 `termux_recipes` 指定提交的 `packages/<包>/build.sh` 和 npm 元数据，并非发行授权。组装器不跟随包内链接：对预期的集中许可链接写入锁定的 Termux 文本；仅对 libicu 79.1 包中 14 字节的 `404: Not Found` 占位内容改用锁定的 ICU `release-79.1` 许可。检查 `result.notices` 中每个包的相对路径、来源（`deb` 或 `notice:<键>`）、长度和摘要。缺料、校验失败或链接目标不符时停止。写入这些文本不代表已补齐所有归属声明或对应源码；完成再分发审查前仅用于测试。
