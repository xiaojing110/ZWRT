# 观察 OMCI MIB 同步

用于排查 ONU 已进入 O5，但业务配置迟迟没有就绪的情况，例如 [#838](https://github.com/fxfall/ZWRT/issues/838)。脚本只读驱动现有的 OMCI 捕获环，不改配置、不重载服务、不发控制帧。适用于带 `ucode`、`fs` 模块及 `zte-ponctl omci-dump --json --redact` 的设备。

## 现场使用

把 [omci-mib-watch.uc](omci-mib-watch.uc) 放到设备的 `/tmp`，在需要观察的时间段运行。已有业务时可等下次维护，不必为采集单独重启。下面的例子观察 15 分钟，按 Ctrl+C 可提前结束。

```sh
ucode /tmp/omci-mib-watch.uc 900
```

默认 60 秒，接受 1 至 1800 之间的整数。每 250 毫秒尝试一次快照，首份含启动前还留在环内的最多 32 帧。启动得太晚就看不到较早的交互。输出为逐行 JSON，只保留 ONU Data（ME 2、实例 0）相关的同步事件、计数、序号和相对时间。只分享检查过的脚本输出，无需上传原始 `omci-dump`、私有属性或配置。

## 怎样读结果

- `initial.retained` 是第一份快照保留的帧数。相对时间 `ms` 从该窗口最早保留的帧算起。`origin_ms` 是该起点的单调时钟毫秒数。用 `(origin_ms + ms) / 1000` 与同次开机的 `/proc/uptime` 在未休眠时近似对齐。Next 批次分别代入 `from_ms`、`to_ms`。勿与开机时可能跳变的墙钟直接相减。
- `reset_rx`、`upload_rx` 的 `same_tci_ms` 仅表示同一事务号、动作和格式上次出现至今的时间差。同号不一定是重发。响应中 `rx_tx_us` 是本机捕获收发之差。TX 表示本机发送路径返回成功，无法据此确认对端收到。
- `upload_tx.records` 给出本次快照的记录数 N。正常的 `next` 序号从 0 到 N−1。每 64 个正常串行请求汇总一次，列出首末序号、跳号或回退次数、范围外请求和最慢响应。一次读取缺口之后无法从余下的序号反推此前进度。MIB 实例总数也不能用作业务是否就绪的判据。
- `ambiguous` 表示同一事务的多个请求在响应前重叠，相关响应不参与耗时统计或推断 N。`rx_only` 与 `tx_only` 统计未配对的记录，窗口边缘和采样覆盖也会造成未配对。
- `ring_gap` 表示快照之间有帧已被覆盖，`missed` 统计所有被覆盖帧，不能解释成光路丢包。`counter_reset` 表示计数或时序不连续。`untrusted_mic` 与 `untrusted_frame` 表示工具主动中断配对，不代表设备丢弃了这些消息。遇到这些事件应分段看，避免把前后的请求与响应配在一起。
- `summary.failed=true` 表示读取或解析出错，脚本会以非零状态退出。总帧数包括无关帧，不能拿总帧数当作 MIB 请求数。

## 用合成数据回归

在有 Python 3 和 ucode 的测试环境中运行以下命令。无需连接光猫。测试覆盖基线与扩展帧、重复和重叠请求、坏帧、字段脱敏、计数回绕及捕获环覆盖。`--stdin` 支持每行一个紧凑 JSON 快照，输入按敏感数据处理。

```sh
python3 tests/test_omci_mib_watch.py /usr/bin/ucode
```
