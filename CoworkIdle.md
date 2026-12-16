[返回首页](README.md)

# 可选功能 · 退出 Claude 后清理空闲的 Cowork 服务

适用于 64 位 Windows 上的 Claude 桌面版。关闭窗口后，Claude 可能仍在托盘中运行。即使完全退出，Windows 的 `CoworkVMService` 也可能继续运行。看到服务进程本身不能判断它正在联网。

此工具只针对这台电脑上的这个服务。它和网络配置相互独立，不参与 IP 检查。根据 [Claude 官方说明](https://support.claude.com/en/articles/15520349-use-claude-cowork-on-web-desktop-and-mobile)，云端任务可以在桌面应用关闭后继续。访问本机文件、浏览器或电脑的功能需要桌面应用保持在线。**还有需要本机的任务时，请保持 Claude 打开。** 工具不会访问账号，也无法查询云端任务清单。

## 先检查，再决定是否安装

完整解压仓库，在能看到 `CoworkIdle.cmd` 和 [CoworkIdle.cs](CoworkIdle.cs) 的文件夹地址栏输入 `powershell`，按回车。使用自己的普通 Windows 账户。双击 `CoworkIdle.cmd` 默认仅检查。

```powershell
.\CoworkIdle.cmd Check
.\CoworkIdle.cmd Test
```

第一条读取当前状态，第二条运行离线逻辑测试。入口用 Windows 自带的 64 位 .NET Framework 编译器在临时目录编译。若系统策略阻止运行，请停止，不要关闭防护。支持检查应显示 True。它要求匹配的 Claude 安装包路径、手动启动的服务以及已注册的按需启动触发器。版本不兼容时请保留原设置。

**常规安装**只需执行一次。会安装单独的隐藏监测程序，并添加当前用户的登录启动项。不会开启 Claude、修改服务启动类型或更改网络设置。

```powershell
.\CoworkIdle.cmd Install
```

**第一次安装时已有残留服务**，如果已确认 Claude 完全退出、本机任务已结束，可把上面的 Install 换成 `InstallCurrent`。两种方式选一个。后者仅在安装当次额外纳入当前服务实例，仍需通过完整的空闲检查。以后登录均按常规模式工作。

## 以后怎么用

1. 正常打开 Claude。监测程序需要在桌面应用和服务同时运行时观察到它们。仅关窗口、最小化或留在托盘时保留服务。
2. 本机任务结束后，从托盘菜单退出 Claude。观察到桌面进程退出时立即唤醒复查，另有 3 至 8 秒轮询。桌面端、可识别的命令行客户端、虚拟机、服务子进程、运行中的依赖服务、TCP 连接或 UDP 端点都会推迟清理。CPU 时间、读写计数、句柄或线程数量变化时重新计时。
3. 同一个服务实例连续安静至少 **15 秒** 后，再核对进程和服务状态，向 Windows 发送一次正常停止请求。重新打开应用、服务换了进程、检查中断或权限不足时，不强制结束。看到其他虚拟机进程也会保守地等待。
4. 下次按需启动仍由 Windows 和 Claude 负责。监测程序不会主动启动服务。只要没有使用本机功能，服务一直处于停止状态也属正常。

这是一组本机活动信号，无法证明所有任务都结束了。极短的打开和退出可能没有被观察到，最后复查和服务停止之间也存在很短的时间差。共用电脑、有无人值守的本机任务或依赖长时间运行的虚拟机时，建议保留手动管理。

## 退出复查

完全退出桌面端后运行 `.\CoworkIdle.cmd AfterExit`。监测程序在位时最多等待约 35 秒，只有服务停止且没有识别到的桌面端、命令行和 Cowork 进程才报告通过。它不会强制结束进程。状态 `client-remains` 表示停止后仍看到客户端，`stop-unconfirmed` 表示停止请求未及时确认。若检查失败，保持当前网络，查看 Check 并先完成本机任务。未知进程或极短会话可能无法识别。

## 如何确认和撤销

再次运行 `.\CoworkIdle.cmd Check`。当前检查反映这一刻的情况，最近状态是上次变化的时间。两者可能相差一个轮询周期。也可在 PowerShell 中运行 `Get-Service CoworkVMService` 查看 Windows 的实际服务状态。

| 最近状态 | 含义 |
|---|---|
| `desktop-active`、`client-or-vm`、`cli-active` | 客户端或虚拟机仍在，暂不清理 |
| `network`、`child-process`、`dependent` | 检测到连接、子进程或依赖 |
| `unobserved` | 未观察到桌面端与这个服务实例同时运行，保留服务 |
| `idle-grace` | 正在等待连续空闲，期间有活动就重新计时 |
| `stop-requested` | 已发送停止请求，等待系统确认 |
| `service-off`、`stopped-after-idle` | 服务已停止 |
| `unsupported`、`unknown`、`deferred`、`check-unavailable` | 环境不匹配、复查失败或无法确定，保持原状 |

监测程序和最近一条状态保存在 `%LOCALAPPDATA%\CoworkIdleMonitor`。状态仅含 UTC 时间和状态名。任务管理器中可看到 `CoworkIdleMonitor.exe`，这是本工具本身。检查程序不访问外部网站，不保存会话、进程参数、文件内容或网络地址。

要取消监测或升级版本时，先在原账户运行下列命令。它仅移除监测程序、状态和对应登录启动项。不会停止 Cowork 服务。升级时再运行新版 Install。

```powershell
.\CoworkIdle.cmd Remove
```
