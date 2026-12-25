# M1 试验包：仅限 4 KiB 系统页

`hermes-ft`（含两个验证模式）、`bin/node`、`bin/npm`、`bin/npx` 和 `acceptance/run.sh` 的两阶段引导只在确认运行时页大小为 **4096 字节** 后继续。判定发生在定位候选根、访问用户目录、检查 npm 项目或运行候选 ELF 之前。非 4 KiB、读数不明或探测失败均非零退出，仅向 stderr 写一行固定诊断。没有环境变量开关。不要直接调用 `venv/bin/python` 或 `tools/` 下的私有程序绕过入口。

- 先清除 `LD_LIBRARY_PATH` 和 `LD_PRELOAD`。依次查找 `/system/bin/getconf`、`/data/data/com.termux/files/usr/bin/getconf`，只用第一个存在的工具查询 `PAGE_SIZE`。必须成功且只输出 `4096`（可带行尾 LF）；失败、异常输出或不支持的读数不再尝试其他来源。
- 仅当两个工具都不存在时，用固定系统和 Termux 目录中的 `od` 读取 `/proc/self/auxv`，兼容最小镜像。按小端 ELF64 键值对逐字节检查，要求唯一 `AT_PAGESZ`（键 6）值为 4096，完整的空终止记录必须在末尾。只有两个平台目录都不存在的 Linux 配方宿主才从 `/usr/bin` 找 `od`，仍需得到真实读数。工具或 procfs 不可用时不猜测。
- 探测在子 shell 中完成，不采用调用者的 PATH、PREFIX 或自报页大小。Node 组装时从配方 `hermes-ft` 内嵌门禁，验收脚本自带同一段代码，不从待验包加载辅助脚本。探测后仍按原规则筛选 npm 注入的本地 `.bin` 目录。

宿主回归：`python3 -B -m unittest -v test_m1_pages test_m1_python.LauncherTests test_m1_node`。测试只在临时副本中映射平台路径，使用 shell 记录器、二进制 auxv 夹具和宿主工具，不是 Bionic、真机或 16 KiB 兼容性证明。静态 ELF 审计及发行限制不变。

## 系统 Python 直调验收（待维护者集成）

`python3 m1_accept.py ...` 不经过 shell 引导。建议在 `device()` 中先独立保留原 `sys.platform == 'android' and platform.machine() == 'aarch64'` 的 `require(..., reason)`，再插入下列检查，随后继续原 `os.getuid()` 起的条件（特别是 `USER_HOME.stat()`）和其余设备校验：

```python
    try:
        pages = os.sysconf('SC_PAGE_SIZE')
    except (AttributeError, OSError, ValueError):
        raise Blocked('page-size-unknown') from None
    require(pages == 4096, '4096-byte-pages-required')
```

这样非 Android 宿主仍返回 `standard-termux-required`，查询失败或返回 `-1` 也不会进入 `trial()`。这项建议不能代替执行包内解释器之前的 shell 检查。
