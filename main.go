package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"gnoixpair/internal/lockdown"
	"gnoixpair/internal/usbmux"
	"gnoixpair/internal/web"
)

const version = "1.0.5"

func main() {
	if len(os.Args) < 2 {
		runServe(nil)
		return
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "list":
		runList()
	case "pair":
		runPair(os.Args[2:])
	case "read":
		runRead(os.Args[2:])
	case "wifi-sync":
		runWifiSync(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("GnoixPair %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`GnoixPair %s — Gnoix 免 VPN 直连配对文件导出工具（macOS / Windows 通用）

用法:
  GnoixPair                         启动本地网页界面并自动打开浏览器（默认）
  GnoixPair serve [--port 18492] [--no-browser]
                                    启动本地网页界面（仅监听 127.0.0.1）
  GnoixPair list                    列出已通过 USB 连接的 iOS 设备
  GnoixPair pair [--udid <UDID>] [-o <输出路径>]
                                    新建独立 Classic 配对并导出 .mobiledevicepairing（需 USB 连接）
  GnoixPair read [--udid <UDID>] [-o <输出路径>]
                                    读取系统 usbmuxd 已保存的 Classic 配对并导出
  GnoixPair wifi-sync [--udid <UDID>]
                                    通过 USB 一键开启设备的 Wi-Fi 同步（EnableWifiConnections）
  GnoixPair version                 查看版本号
`, version)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 18492, "本地监听端口（占用时自动切换）")
	noBrowser := fs.Bool("no-browser", false, "不自动打开浏览器")
	_ = fs.Parse(args)

	srv, err := web.NewServer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "初始化服务失败：%v\n", err)
		os.Exit(1)
	}
	ln, url, err := web.Listen(*port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "监听本地端口失败：%v\n", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("GnoixPair %s 已启动（仅监听本机，零外部上传）\n", version)
	fmt.Printf("请在浏览器打开：%s\n", url)
	fmt.Printf("按 Ctrl+C 退出。\n")

	if !*noBrowser {
		go openBrowser(url)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "服务异常退出：%v\n", err)
		os.Exit(1)
	}
}

func runList() {
	devices, err := usbmux.ListDevices()
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
	if len(devices) == 0 {
		fmt.Println("未检测到通过 USB 连接的 iOS 设备。")
		return
	}
	for i, dev := range devices {
		info := lockdown.ProbeDeviceInfo(dev)
		pairedText := "无系统配对"
		if info.HasSystemPairing {
			pairedText = "系统已有 Classic 配对"
		}
		wifiText := "Wi-Fi 同步: 未知"
		if info.WifiSyncEnabled != nil {
			if *info.WifiSyncEnabled {
				wifiText = "Wi-Fi 同步: 已开启"
			} else {
				wifiText = "Wi-Fi 同步: 未开启"
			}
		}
		name := info.Name
		if name == "" {
			name = "（未读取到名称，请解锁屏幕）"
		}
		fmt.Printf("[%d] %s | %s | iOS %s | %s | %s | %s | %s\n",
			i+1, name, info.ProductType, info.ProductVersion, info.ConnectionType, pairedText, wifiText, info.UDID)
		if info.ProbeError != "" {
			fmt.Printf("    提示: %s\n", info.ProbeError)
		}
	}
}

// selectDevice picks the target device; when requireUSB is set (fresh pairing)
// only devices attached through a USB cable are eligible.
func selectDevice(targetUDID string, requireUSB bool) usbmux.Device {
	devices, err := usbmux.ListDevices()
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
	if len(devices) == 0 {
		fmt.Fprintln(os.Stderr, "未检测到已连接的 iOS 设备，请插线并解锁屏幕后重试。")
		os.Exit(1)
	}
	var chosen *usbmux.Device
	if targetUDID != "" {
		for i := range devices {
			if devices[i].UDID == targetUDID {
				chosen = &devices[i]
				break
			}
		}
		if chosen == nil {
			fmt.Fprintf(os.Stderr, "未找到 UDID=%s 的已连接设备。\n", targetUDID)
			os.Exit(1)
		}
		if requireUSB && chosen.ConnectionType != "USB" {
			fmt.Fprintf(os.Stderr, "设备 %s 当前为 %s 连接；新建配对需要通过 USB 数据线连接（Wi-Fi 设备请使用 read 读取已有配对）。\n", chosen.UDID, chosen.ConnectionType)
			os.Exit(1)
		}
		return *chosen
	}
	if requireUSB {
		for i := range devices {
			if devices[i].ConnectionType == "USB" {
				return devices[i]
			}
		}
		fmt.Fprintln(os.Stderr, "未检测到通过 USB 数据线连接的 iOS 设备，请插线并解锁屏幕后重试（Wi-Fi 连接的设备请使用 read 读取已有配对）。")
		os.Exit(1)
	}
	return devices[0]
}

func runPair(args []string) {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	udid := fs.String("udid", "", "目标设备 UDID（留空默认第一台）")
	outPath := fs.String("o", "", "输出文件路径（默认 <UDID>.mobiledevicepairing）")
	_ = fs.Parse(args)

	dev := selectDevice(*udid, true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	res, err := lockdown.PairAndExport(ctx, dev.DeviceID, func(stage, msg string) {
		fmt.Printf("[%s] %s\n", stage, msg)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "配对失败：%v\n", err)
		os.Exit(1)
	}
	writeResult(res, *outPath)
}

func runRead(args []string) {
	fs := flag.NewFlagSet("read", flag.ExitOnError)
	udid := fs.String("udid", "", "目标设备 UDID（留空默认第一台）")
	outPath := fs.String("o", "", "输出文件路径（默认 <UDID>.mobiledevicepairing）")
	_ = fs.Parse(args)

	dev := selectDevice(*udid, false)
	res, err := lockdown.ReadSystemPairRecord(dev.UDID, dev.DeviceID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取失败：%v\n", err)
		os.Exit(1)
	}
	writeResult(res, *outPath)
}

func runWifiSync(args []string) {
	fs := flag.NewFlagSet("wifi-sync", flag.ExitOnError)
	udid := fs.String("udid", "", "目标设备 UDID（留空默认第一台 USB 设备）")
	_ = fs.Parse(args)

	dev := selectDevice(*udid, true)
	enabled, detail, err := lockdown.EnableWifiSync(dev.DeviceID, dev.UDID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "开启 Wi-Fi 同步失败：%v\n", err)
		os.Exit(1)
	}
	if enabled {
		fmt.Printf("%s (%s)\n", detail, dev.UDID)
	} else {
		fmt.Fprintf(os.Stderr, "%s (%s)\n", detail, dev.UDID)
		os.Exit(1)
	}
}

func writeResult(res *lockdown.ExportResult, outPath string) {
	target := outPath
	if target == "" {
		target = res.FileName
	}
	if err := os.WriteFile(target, res.PlistXML, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "写入文件失败：%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("已导出：%s (%d 字节)\n", target, len(res.PlistXML))
	if res.VerifiedTLS {
		fmt.Printf("TLS 校验：通过 — %s\n", res.VerifyDetail)
	} else {
		fmt.Fprintf(os.Stderr, "警告：TLS 校验未通过 — %s\n", res.VerifyDetail)
	}
	if res.WifiSyncDetail != "" {
		fmt.Printf("%s\n", res.WifiSyncDetail)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
