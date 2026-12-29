# GnoixPair

零外部依赖、跨平台（macOS / Windows）的 **Gnoix 免 VPN 直连配对文件导出工具**，提供本地网页界面与命令行两种使用方式。

用于导出包含 `HostCertificate`、`HostPrivateKey`、`RootCertificate`、`RootPrivateKey`、`HostID`、`SystemBUID` 的标准 `.mobiledevicepairing`（XML plist），供 **Gnoix 宿主内置的免 VPN 本机直连**使用：

- **Wi-Fi / 个人热点**：Gnoix 自动通过 IPv4-mapped IPv6 直连本机 `lockdownd:62078`，经 CoreDeviceProxy / Lockdown 完成安装、续签与 JIT；
- **纯蜂窝且未开热点**：自动回退 `10.7.0.1` 回环 VPN。

> Gnoix 已内置该能力，导入 GnoixPair 导出的配对文件即可，**无需安装任何插件**。

## 下载预编译包

前往 [GitHub Releases](https://github.com/oilycn/GnoixPair/releases) 下载对应平台的二进制文件（Windows 必须使用 v1.0.2 或更高版本，推荐 v1.0.4 或更高版本）：

- macOS（通用版）：`GnoixPair-darwin-universal`
- macOS（Apple Silicon）：`GnoixPair-darwin-arm64`
- macOS（Intel）：`GnoixPair-darwin-amd64`
- Windows：`GnoixPair-windows-amd64.exe`

> macOS 首次运行如遇系统拦截可执行：`chmod +x GnoixPair-darwin-* && xattr -cr GnoixPair-darwin-*`

## 前置要求

- **macOS**：开箱即用（通过 `/var/run/usbmuxd` 通信，无需安装驱动或 root）。
- **Windows**：请先安装 **Apple Devices** 或 **iTunes**，确保 `Apple Mobile Device Service` 正在运行（监听 `127.0.0.1:27015`）。

## 快速使用（本地网页界面）

直接双击或终端运行对应平台二进制，工具仅监听 `127.0.0.1:18492` 并自动打开浏览器：

- **新建独立配对并导出（推荐，必须通过 USB 数据线连接）**：生成独立的 `HostID` 与 RSA-2048 证书，在手机上点一次「信任」即可；配对成功后会把新记录写入本机 usbmuxd，作为当前电脑的有效配对记录，替换这台电脑原先的 Lockdown 配对记录。这样拔掉数据线再重新连接电脑时，Apple 服务不会把旧记录重新套回设备，避免几分钟或几小时后出现 `InvalidHostID`；
- **读取本机已有配对**：直接导出系统 `usbmuxd` 已保存的配对记录，免重新点击信任；通过 Wi-Fi 出现在设备列表中的设备（连接类型显示 `Network`）请使用此项，工具会用系统已有记录建立会话来读取设备信息并校验导出。

导出后会自动执行一次 `StartSession + 双向 TLS` 在线校验（同时用配对记录中的 `RootCertificate` 校验证书链），随后把新记录写入本机 usbmuxd 的活动配对记录。**如果保存本机配对记录失败，本次不会导出文件**，以免给出一个重新连接电脑后就会失效的配对文件；如果配对已成功但在线校验暂时失败，仍会保存并导出文件并明确标注「未完成在线校验」，不会丢失已经生成的凭证。

- 配对过程中若数据线断开，会自动等待设备重新连接后继续（直到 90 秒超时），不会导致程序崩溃；
- 同一时间只允许一个配对 / 读取任务，网页端在任务进行中会禁用按钮并等待其完成。

> 如果你之前使用过 v1.0.1 或更早的 GnoixPair，请重新生成一份新文件。v1.0.1 生成的文件本身没有写坏，但它从未被登记到 Windows 的 usbmuxd；重新插入数据线时 Apple 服务会重新应用旧记录，导致手机端的 `HostID` 被替换。

## 导入 Gnoix

将导出的 `.mobiledevicepairing` 文件传到手机，在 Gnoix 中打开 **「设置 → AutoSign → 设备配对凭证」**（或配对向导中的「导入配对文件」），选择该文件即可。

- Gnoix 已内置免 VPN 本机直连，无需安装额外插件；
- 连接 Wi-Fi 或开启个人热点后自动启用免 VPN 本机直连，纯蜂窝未开热点时自动回退 `10.7.0.1` 回环 VPN。

## 命令行用法

```bash
# 查看已连接设备
./GnoixPair-darwin-arm64 list

# 新建独立配对并导出
./GnoixPair-darwin-arm64 pair

# 读取系统已有配对记录并导出
./GnoixPair-darwin-arm64 read

# 仅启动网页服务不自动打开浏览器
./GnoixPair-darwin-arm64 serve --port 18492 --no-browser
```

## 自行构建

需要 Go 1.22+（零第三方依赖）：

```bash
chmod +x scripts/build.sh
./scripts/build.sh
```

## 安全性说明

- 工具严格仅监听 `127.0.0.1`，并通过启动时生成的随机令牌保护所有 `/api/*` 接口；
- 令牌只通过 `X-Gnoix-Token` 请求头传递，不会出现在 URL、浏览器历史或访问日志中；
- 服务端校验 `Host` / `Origin` / `Sec-Fetch-Site`，只接受本机回环来源，防止 DNS Rebinding 与跨站请求窃取配对文件；
- 页面启用 CSP，设备信息全部转义后渲染并通过事件委托绑定按钮，避免设备返回值注入脚本；
- 同一时间只允许一个配对 / 读取任务；任务及其中的私钥材料会在过期或被挤出队列时清零释放；
- 配对证书与私钥仅在本地内存生成、校验与导出，不会向任何外部服务器上传；
- `Pair` 请求只发送公钥证书，私钥绝不离开本机；
- 在线校验同时验证设备接受新的 Host 证书，以及设备证书链由配对记录中的 Root CA 签发。

## 致谢

配对流程与交互参考了 [libimobiledevice/idevicepair](https://github.com/libimobiledevice/libimobiledevice) 与 [jkcoxson/idevice_pair](https://github.com/jkcoxson/idevice_pair)。

## Android 版（GnoixPair Android）

免电脑生成 Gnoix Classic Lockdown 配对文件（`.mobiledevicepairing`）的安卓版，手机与安卓电视（Android TV / Google TV）同一个 APK。安卓设备通过 USB OTG 连接 iPhone，扮演电脑的 usbmuxd 角色：App 内纯 Java 实现 usbmux 多路复用协议，直连 iPhone 的 lockdownd:62078，走与桌面版相同的配对流程（QueryType → 证书生成 → Pair 点「信任」→ StartSession + 双向 TLS 校验 → 导出配对文件）。

- 下载 APK：https://update.gnoix.com/tools/GnoixPair-android.apk
- 源码：本仓库 `android/` 目录，构建运行 `android/build.sh`（需 JDK 17 + Android SDK 34）
- 许可证：MIT；唯一第三方依赖 ZXing core（Apache-2.0，仅用于二维码）
- 注：`android/libs/zxing-core.jar` 与两个 PNG 资源为二进制文件，暂未随源码推送，构建前请自行补齐（ZXing core 可从 Maven Central 获取）
