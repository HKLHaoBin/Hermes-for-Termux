# Hermes for Termux .deb 安装说明

`hermes-for-termux` 是非官方独立打包（与官方 `hermes` 包无隶属关系），
将与上游固定提交同源的运行时、后端、TUI 与官方 Webapp 组装后打成单个
`.deb`，安装到标准 Termux 前缀
`/data/data/com.termux/files/usr/lib/hermes-for-termux/`，命令为
`hermes-ft`。

## 安装（干净 Termux）

在干净的 Termux（默认标准前缀）中：

```sh
# 先校验包完整性（见下「校验 .deb」），然后安装
dpkg -i hermes-for-termux_1.0.8-1_aarch64.deb
```

`dpkg -i` 不解析依赖：本包运行时自包含，不依赖官方 `hermes` 包，
系统仅需 Android 提供的 `libc`/`libandroid` 桩库。安装完成后直接运行
`hermes-ft` 即可（首次启动会在 `~/.hermes-ft` 下自建用户数据目录）。

## 与官方 hermes 并存

本包与官方 `hermes` 包三重分离，可同时安装、互不干扰：

- 包名不同：`hermes-for-termux` 与官方包名不同；
- 命令名不同：本包提供 `hermes-ft`，不占用 `hermes` 命令名，
  control 中不声明 `Provides/Conflicts/Breaks: hermes`，也不会接管官方包；
- 数据目录不同：本包用户数据在 `~/.hermes-ft`，与官方包数据互不覆盖。

## Webapp 静态资源的第三方通知

安装后可在 `$PREFIX/share/doc/hermes-for-termux/THIRD-PARTY-NOTICES.txt`
查看通知。它是运行时目录之外的独立文件，不改写 Webapp 资源。

通知仅覆盖三个 npm 包（`katex@0.19.1`、`@vscode/codicons@0.0.45`、
`emojibase-data@16.0.3`）的部分静态资源。文件包含 6 份许可全文、
12 份字体声明和 64 条资源归属记录（63 个独立文件及 1 个 CSS 内嵌的
data URI）。构包和回解检查核对的是通知文件本身，不是对每次构建的
资源重新做来源比对。

这不是整个 Webapp 或运行时的许可清单。复合 JS/CSS、其他素材、
上游源码与 npm 包的对应关系及 Unicode/CLDR 数据范围仍须另行核查。
随包附带通知不代表再分发已获批准，`release_ready` 仍为 `false`。

## 数据保全（卸载 / purge 不删数据）

- 用户数据（会话、`state.db`、配置等）统一存放在 `~/.hermes-ft`，
  不在包文件内。
- `dpkg -r hermes-for-termux`（卸载）只删除包内文件，不删除
  `~/.hermes-ft`。
- `dpkg -P hermes-for-termux`（purge）同样只删除包内文件，不删除
  `~/.hermes-ft`。如需彻底清除用户数据，请在卸载后手动
  `rm -rf ~/.hermes-ft`（务必先备份）。

## 升级与回滚

升级：下载新版 `.deb` 后直接 `dpkg -i 新版.deb` 覆盖安装，
`~/.hermes-ft` 内的数据与安装状态不受影响。

回滚：保留旧版 `.deb`，流程为先卸载新版、再安装旧版：

```sh
dpkg -r hermes-for-termux
dpkg -i hermes-for-termux_<旧版本>_aarch64.deb
```

注意：`dpkg -i --force-downgrade 旧.deb` 的直接降级路径尚未在真机上验证，
须先在目标设备上实测确认可行后才可使用；在确认前请使用上述
「先卸载再安装」的兜底流程。用户数据 `~/.hermes-ft` 始终保留，与升级/回滚无关。

## 已知限制

- 16K 页（16 KB page size）设备不受支持，此类设备上无法运行。
- 仅支持标准 Termux 前缀 `/data/data/com.termux/files/usr`；
  非标准前缀（如多用户、克隆应用改前缀）不支持。
- Android API 下限尚未在更多设备上证明：已验证仅限已测试设备，
  更低 API 版本或不同设备上是否可用未经验证，请先在干净环境实测。

## 校验 .deb

发布时会附带 `.deb` 的 SHA-256 摘要（构建脚本输出 `sha256:` 行，
或独立的校验文件）。下载后在 Termux 中校验：

```sh
sha256sum -c hermes-for-termux_1.0.8-1_aarch64.deb.sha256
```

其中校验文件每行格式为 `<sha256hex>  hermes-for-termux_1.0.8-1_aarch64.deb`。
`sha256sum -c` 输出 `OK` 且退出码为 0 表示文件完整；若失败请重新下载，
不要安装被篡改或损坏的包。
