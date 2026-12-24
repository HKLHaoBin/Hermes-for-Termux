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

前者保留原 JSON 和四项功能校验，增加扩展导入和映射。后者让 FFmpeg、Node、宿主 sh 与 Python 实际共存，检查 `/proc`、原始视频帧及子进程结果，并对照绝对宿主 Python 的清洁和继承环境。宿主 Python 缺失时只报 `external_python.status=not-installed`，不能当作外部 Python 对照通过。无权读取自有子进程 maps 则失败。Gateway 只测模块帮助；终端/PTY、后台、实际代码工具、服务重启及联网验收另做。主机单测的 ELF 仅是无机器码表结构，不能证明设备兼容性。
