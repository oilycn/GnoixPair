# GnoixPair Android

免电脑生成 Gnoix Classic Lockdown 配对文件（`.mobiledevicepairing`）的安卓版，
手机与安卓电视（Android TV / Google TV）同一个 APK。

## 原理

安卓设备通过 USB OTG 连接 iPhone，扮演电脑的 usbmuxd 角色：
App 内纯 Java 实现 usbmux 多路复用协议（版本握手 + SETUP + TCP 分段），
直连 iPhone 的 lockdownd:62078，走与桌面版 GnoixPair 相同的配对流程：
QueryType → 读取 DevicePublicKey → 生成 Root/Host/Device 证书 →
Pair（iPhone 点「信任」）→ StartSession + 双向 TLS 在线校验 → 导出配对文件。

不内嵌 C 版 usbmuxd 守护进程，无 GPL 代码；证书 DER 手工编码，无第三方加密库。
唯一第三方依赖是 ZXing core（Apache-2.0，仅用于二维码）。

## 使用

1. 安卓手机/电视安装 APK（电视需能侧载，USB 口需支持 Host 模式）。
2. 用 USB 线把 iPhone 连到安卓设备，解锁 iPhone，允许安卓端的 USB 权限。
3. 点「开始配对」，在 iPhone 上点「信任此电脑」并输入锁屏密码。
4. 配对成功后把文件发到 iPhone：分享、保存到下载目录，
   或点「局域网下载」让 iPhone 扫码（链接含一次性令牌，仅局域网）。
5. iPhone 上打开 Gnoix → 设置 → AutoSign → 设备配对凭证，导入该文件。

注意：配对文件含私钥，只发给自己的 iPhone。之后 iPhone 若连电脑重新配对过，
这份文件可能失效（InvalidHostID），重新生成即可。

## 构建

需要 JDK 17 与 Android SDK（platform 34 / build-tools 34.0.0），不用 Gradle：

```sh
./build.sh   # 产物 dist/GnoixPair-android-<version>.apk
```

环境变量 `TOOLS` / `JAVA_HOME` / `ANDROID_SDK_ROOT` 可覆盖默认路径
（默认 `~/workspace/tools/jdk17` 与 `~/workspace/tools/android-sdk`）。

## 状态

首版，未经真机验证：mux 协议行为按开源 usbmuxd 守护进程的设备层实现对照编写，
配对流程与桌面版 GnoixPair 一致。真机测试重点：USB 权限弹窗、信任弹窗、
TLS 校验、电视遥控器焦点、扫码下载。

## 下载

最新 APK：https://update.gnoix.com/tools/GnoixPair-android.apk

## 许可证

本项目以 [MIT License](LICENSE) 开源。

唯一第三方依赖为 [ZXing](https://github.com/zxing/zxing) core，仅用于二维码生成，
遵循 Apache License 2.0；`build.sh` 会在缺失时自动从 Maven Central 下载到
`libs/zxing-core.jar`，clone 后可直接构建。
