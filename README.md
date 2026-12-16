# 如何在中国半稳定使用克劳德

Windows 用 Clash，iPhone 用小火箭。国内和局域网流量按规则直连，海外流量经中转连接固定家庭出口。Windows 定期核验出口，核验失败会阻断受保护的连接。iPhone 需要手动复查。

> [!IMPORTANT]
> **先看使用资格。** 中国大陆目前不在 [Anthropic 支持地区](https://www.anthropic.com/legal/supported-regions)内。政策也看实际使用地点。固定 IP、网络检测结果或付费订阅都不能改变资格。本文只供获准的网络配置和诊断使用，不保证服务可用或账号安全。请遵守当地法规、网络管理要求和[服务条款](https://www.anthropic.com/legal/consumer-terms)。

## 开始使用

请先准备可用的中转节点、固定代理入口和可独立核对的预期出口 IPv4。先用一条中转跑通全程，再添加备用线路。中转测速成功不能证明最终出口正确。

| 设备 | 第一步 | 如何确认 |
|---|---|---|
| [Windows · Clash](docs/windows.md) | 点 **Code → Download ZIP**，全部解压，按教程备份后双击 `Start.cmd` | 等待新鲜的 `OPEN`，再核对实际出口 |
| [iPhone · 小火箭](docs/iphone.md) | 建立 HOME 节点，在「代理通过」中选择中转 | 分别用 Wi-Fi 和蜂窝网络检查 |

两端都要做[出口、DNS 和 WebRTC 验收](docs/verify.md)。出口不符或无法确认时，先退出相关应用，再看[排查与回退](docs/faq.md)。切换网络前先保存工作，避免同时开启两套 TUN。

Windows 还可选择[双模式与系统阻断](Network-Modes.md)或[退出后清理 Cowork](CoworkIdle.md)。系统阻断会影响整台电脑，请先了解恢复方法。

## 交给 Codex

把仓库链接和下面这段话发给 Codex。请勿把订阅、账号、密码、实际地址或配置文件发到聊天和公开问题区。

```text
请先读 README.md 和 AGENTS.md，确认适用地区及设备，检查现状并说明备份和回退方法。
保留当前网络，等我确认后再切换。凭据只在本机填写。
按设备教程完成配置，分别核验出口、DNS、WebRTC 和换网表现。
报告通过、未通过和未实测的项目，不输出真实地址。
```
