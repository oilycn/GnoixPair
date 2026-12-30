package cn.oily.gnoixpair;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.qrcode.QRCodeWriter;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.NetworkInterface;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;

/**
 * GnoixPair for Android phones and Android TVs (single APK).
 * Plug an iPhone in over USB OTG, tap pair, trust on the iPhone,
 * then send the .mobiledevicepairing file to the iPhone.
 */
public class MainActivity extends Activity {
    private static final String ACTION_USB_PERMISSION = "cn.oily.gnoixpair.USB_PERMISSION";

    private UsbManager usbManager;
    private TextView statusView;
    private TextView deviceView;
    private TextView wifiSyncView;
    private Button pairButton;
    private Button wifiSyncButton;
    private Button shareButton;
    private Button saveButton;
    private Button lanButton;
    private ImageView qrView;
    private TextView lanUrlView;

    private UsbDevice pendingDevice;
    private volatile boolean pairing;
    private volatile boolean enablingWifiSync;
    private Lockdown.Result lastResult;
    private LanServer lanServer;

    private final BroadcastReceiver usbReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if (ACTION_USB_PERMISSION.equals(action)) {
                UsbDevice device = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
                boolean granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false);
                if (granted && device != null) {
                    pendingDevice = device;
                    onDeviceReady(device);
                } else if (granted) {
                    scanDevices();
                } else {
                    setStatus("USB 权限被拒绝，无法配对。请重新插拔后允许权限。");
                }
            } else if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(action)) {
                UsbDevice device = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
                if (device != null && UsbMux.isAppleDevice(device)) {
                    requestPermission(device);
                }
            } else if (UsbManager.ACTION_USB_DEVICE_DETACHED.equals(action)) {
                UsbDevice device = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
                if (device != null && pendingDevice != null
                        && device.getDeviceId() == pendingDevice.getDeviceId()) {
                    pendingDevice = null;
                    deviceView.setText("未检测到 iPhone");
                    setButtonEnabled(pairButton, false);
                    if (wifiSyncButton != null && wifiSyncButton.getVisibility() == View.VISIBLE) {
                        setButtonEnabled(wifiSyncButton, false);
                    }
                    if (!pairing) setStatus("iPhone 已断开。");
                }
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        usbManager = (UsbManager) getSystemService(Context.USB_SERVICE);
        buildUi();

        IntentFilter filter = new IntentFilter();
        filter.addAction(ACTION_USB_PERMISSION);
        filter.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        filter.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(usbReceiver, filter, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(usbReceiver, filter);
        }
        scanDevices();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(intent.getAction())) {
            UsbDevice device = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
            if (device != null && UsbMux.isAppleDevice(device)) {
                requestPermission(device);
                return;
            }
        }
        scanDevices();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        try { unregisterReceiver(usbReceiver); } catch (Exception ignored) {}
        stopLanServer();
        clearPairingCache();
    }

    // ---------- UI ----------

    private int dp(int value) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics());
    }

    private GradientDrawable roundedBg(int color, int strokeColor) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(14));
        if (strokeColor != 0) bg.setStroke(dp(2), strokeColor);
        return bg;
    }

    private void setButtonEnabled(Button button, boolean enabled) {
        button.setEnabled(enabled);
        if (enabled) {
            boolean hasFocus = button.hasFocus();
            button.setTextColor(Color.WHITE);
            button.setBackground(roundedBg(hasFocus ? 0xFF2F81F7 : 0xFF1F6FEB,
                    hasFocus ? 0xFFFFFFFF : 0));
        } else {
            button.setTextColor(0xFF8B949E);
            button.setBackground(roundedBg(0xFF30363D, 0));
        }
    }

    private Button makeButton(String text) {
        Button button = new Button(this);
        button.setText(text);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        button.setTextColor(Color.WHITE);
        button.setAllCaps(false);
        button.setFocusable(true);
        button.setBackground(roundedBg(0xFF1F6FEB, 0));
        button.setOnFocusChangeListener((v, hasFocus) -> {
            if (!v.isEnabled()) {
                v.setBackground(roundedBg(0xFF30363D, 0));
            } else {
                v.setBackground(roundedBg(hasFocus ? 0xFF2F81F7 : 0xFF1F6FEB,
                        hasFocus ? 0xFFFFFFFF : 0));
            }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(56));
        lp.topMargin = dp(12);
        button.setLayoutParams(lp);
        return button;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xFF0D1117);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(28), dp(28), dp(28), dp(28));
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("GnoixPair");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 34);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.WHITE);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("免电脑生成 Gnoix 配对文件（Classic Lockdown）\n"
                + "用 USB 线把 iPhone 连到这台安卓设备，点「开始配对」，在 iPhone 上点「信任」。");
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        subtitle.setTextColor(0xFF9FB3C8);
        subtitle.setPadding(0, dp(8), 0, 0);
        root.addView(subtitle);

        deviceView = new TextView(this);
        deviceView.setText("未检测到 iPhone");
        deviceView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        deviceView.setTextColor(0xFF7EE787);
        deviceView.setPadding(0, dp(20), 0, 0);
        root.addView(deviceView);

        wifiSyncView = new TextView(this);
        wifiSyncView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        wifiSyncView.setTypeface(Typeface.DEFAULT_BOLD);
        wifiSyncView.setPadding(dp(12), dp(8), dp(12), dp(8));
        LinearLayout.LayoutParams wifiLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        wifiLp.topMargin = dp(8);
        wifiSyncView.setLayoutParams(wifiLp);
        wifiSyncView.setVisibility(View.GONE);
        root.addView(wifiSyncView);

        statusView = new TextView(this);
        statusView.setText("等待连接 iPhone…");
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        statusView.setTextColor(0xFFE6EDF3);
        statusView.setPadding(0, dp(10), 0, 0);
        root.addView(statusView);

        Button rescanButton = makeButton("重新检测设备");
        rescanButton.setOnClickListener(v -> scanDevices());
        root.addView(rescanButton);

        pairButton = makeButton("开始配对");
        setButtonEnabled(pairButton, false);
        pairButton.setOnClickListener(v -> startPairing());
        root.addView(pairButton);

        wifiSyncButton = makeButton("一键开启 Wi-Fi 同步");
        wifiSyncButton.setVisibility(View.GONE);
        wifiSyncButton.setOnClickListener(v -> enableWifiSyncNow());
        root.addView(wifiSyncButton);

        shareButton = makeButton("分享配对文件");
        shareButton.setVisibility(View.GONE);
        shareButton.setOnClickListener(v -> shareResult());
        root.addView(shareButton);

        saveButton = makeButton("保存到下载目录");
        saveButton.setVisibility(View.GONE);
        saveButton.setOnClickListener(v -> saveResult());
        root.addView(saveButton);

        lanButton = makeButton("局域网下载（iPhone 扫码）");
        lanButton.setVisibility(View.GONE);
        lanButton.setOnClickListener(v -> toggleLanServer());
        root.addView(lanButton);

        qrView = new ImageView(this);
        qrView.setVisibility(View.GONE);
        LinearLayout.LayoutParams qrLp = new LinearLayout.LayoutParams(dp(260), dp(260));
        qrLp.gravity = Gravity.CENTER_HORIZONTAL;
        qrLp.topMargin = dp(16);
        qrView.setLayoutParams(qrLp);
        qrView.setBackgroundColor(Color.WHITE);
        root.addView(qrView);

        lanUrlView = new TextView(this);
        lanUrlView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        lanUrlView.setTextColor(0xFF9FB3C8);
        lanUrlView.setGravity(Gravity.CENTER);
        lanUrlView.setVisibility(View.GONE);
        root.addView(lanUrlView);

        TextView note = new TextView(this);
        note.setText("\n说明：配对成功后会自动检测并开启 iPhone Wi-Fi 同步（免 VPN 直连必需）。\n"
                + "配对文件含私钥，请只发给自己的 iPhone，不要公开分享。\n"
                + "导入路径：Gnoix → 设置 → AutoSign → 设备配对凭证。\n"
                + "之后 iPhone 若连电脑重新配对过，这份文件可能失效，重新生成即可。");
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        note.setTextColor(0xFF6E7F92);
        root.addView(note);

        setContentView(scroll);
        rescanButton.requestFocus();
    }

    private void setStatus(String text) {
        runOnUiThread(() -> statusView.setText(text));
    }

    // ---------- USB ----------

    private void scanDevices() {
        java.util.Map<String, UsbDevice> devices = usbManager.getDeviceList();
        for (UsbDevice device : devices.values()) {
            if (UsbMux.isAppleDevice(device)) {
                requestPermission(device);
                return;
            }
        }
        if (devices.isEmpty()) {
            setStatus("等待连接 iPhone…（未检测到任何 USB 设备，请确认线缆支持数据传输、"
                    + "安卓端已开启 OTG，并解锁 iPhone）");
        } else {
            StringBuilder sb = new StringBuilder("检测到 USB 设备但不是 iPhone：");
            for (UsbDevice device : devices.values()) {
                sb.append(String.format(" %04x:%04x", device.getVendorId(), device.getProductId()));
            }
            sb.append("。请确认连接的是 iPhone 并已解锁。");
            setStatus(sb.toString());
        }
    }

    private void requestPermission(UsbDevice device) {
        if (usbManager.hasPermission(device)) {
            pendingDevice = device;
            onDeviceReady(device);
            return;
        }
        setStatus("检测到 iPhone，请允许 USB 权限…");
        PendingIntent pi = PendingIntent.getBroadcast(this, 0,
                new Intent(ACTION_USB_PERMISSION).setPackage(getPackageName()),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
        usbManager.requestPermission(device, pi);
    }

    private void onDeviceReady(UsbDevice device) {
        String name = device.getProductName();
        deviceView.setText("已连接：" + (name != null ? name : "iPhone")
                + "（VID:PID " + Integer.toHexString(device.getVendorId())
                + ":" + Integer.toHexString(device.getProductId()) + "）");
        pairButton.setText("开始配对");
        setButtonEnabled(pairButton, !pairing);
        if (lastResult != null && !Boolean.TRUE.equals(lastResult.wifiSyncEnabled)
                && wifiSyncButton != null && wifiSyncButton.getVisibility() == View.VISIBLE) {
            setButtonEnabled(wifiSyncButton, !enablingWifiSync);
        }
        setStatus("就绪。确认 iPhone 已解锁，然后点「开始配对」。");
        pairButton.requestFocus();
    }

    // ---------- pairing ----------

    private String systemBUID() {
        SharedPreferences prefs = getSharedPreferences("gnoixpair", MODE_PRIVATE);
        String buid = prefs.getString("system_buid", null);
        if (buid == null) {
            buid = UUID.randomUUID().toString().toUpperCase();
            prefs.edit().putString("system_buid", buid).apply();
        }
        return buid;
    }

    private void updateWifiSyncBadge(Boolean enabled, String detail) {
        if (wifiSyncView == null) return;
        if (detail == null || detail.isEmpty()) {
            wifiSyncView.setVisibility(View.GONE);
            return;
        }
        wifiSyncView.setVisibility(View.VISIBLE);
        wifiSyncView.setText(detail);
        if (Boolean.TRUE.equals(enabled)) {
            wifiSyncView.setTextColor(0xFF7EE787);
            wifiSyncView.setBackground(roundedBg(0xFF12261E, 0xFF238636));
        } else {
            wifiSyncView.setTextColor(0xFFF0B429);
            wifiSyncView.setBackground(roundedBg(0xFF2D210B, 0xFF9E6A03));
        }
    }

    private void enableWifiSyncNow() {
        if (enablingWifiSync || pairing || lastResult == null || pendingDevice == null) return;
        enablingWifiSync = true;
        setButtonEnabled(wifiSyncButton, false);
        setStatus("正在通过 USB 开启 iPhone Wi-Fi 同步…");
        final UsbDevice device = pendingDevice;
        final Lockdown.Result targetResult = lastResult;
        new Thread(() -> {
            UsbMux mux = null;
            try {
                mux = UsbMux.open(usbManager, device);
                Lockdown.WifiSyncResult wifiRes = Lockdown.enableWifiSync(mux, targetResult);
                targetResult.wifiSyncEnabled = wifiRes.enabled;
                targetResult.wifiSyncAutoEnabled = wifiRes.autoEnabled;
                targetResult.wifiSyncDetail = wifiRes.detail;
                runOnUiThread(() -> {
                    enablingWifiSync = false;
                    updateWifiSyncBadge(wifiRes.enabled, wifiRes.detail);
                    wifiSyncButton.setVisibility(wifiRes.enabled ? View.GONE : View.VISIBLE);
                    setButtonEnabled(wifiSyncButton, !wifiRes.enabled && pendingDevice != null);
                    setStatus(wifiRes.detail + "\n现在可将配对文件发到 iPhone 并导入 Gnoix。");
                });
            } catch (Exception e) {
                final String message = e.getMessage() != null ? e.getMessage() : e.toString();
                runOnUiThread(() -> {
                    enablingWifiSync = false;
                    setButtonEnabled(wifiSyncButton, pendingDevice != null);
                    updateWifiSyncBadge(Boolean.FALSE, "Wi-Fi 同步：未开启（可重试）");
                    setStatus("一键开启 Wi-Fi 同步失败：" + message);
                });
            } finally {
                if (mux != null) mux.close();
            }
        }, "wifi-sync").start();
    }

    private void startPairing() {
        if (pairing || pendingDevice == null) return;
        pairing = true;
        setButtonEnabled(pairButton, false);
        wifiSyncView.setVisibility(View.GONE);
        wifiSyncButton.setVisibility(View.GONE);
        shareButton.setVisibility(View.GONE);
        saveButton.setVisibility(View.GONE);
        lanButton.setVisibility(View.GONE);
        qrView.setVisibility(View.GONE);
        lanUrlView.setVisibility(View.GONE);
        stopLanServer();
        clearPairingCache();

        final UsbDevice device = pendingDevice;
        new Thread(() -> {
            UsbMux mux = null;
            try {
                mux = UsbMux.open(usbManager, device);
                Lockdown.Result result = Lockdown.pairAndExport(mux, systemBUID(),
                        (stage, message) -> setStatus(message));
                lastResult = result;
                runOnUiThread(() -> {
                    pairing = false;
                    setButtonEnabled(pairButton, true);
                    deviceView.setText("配对成功：" + result.deviceName
                            + "（" + result.productType + "，iOS " + result.productVersion + "）");
                    String wifiBadgeText = result.wifiSyncDetail.isEmpty()
                            ? (Boolean.TRUE.equals(result.wifiSyncEnabled)
                                ? "Wi-Fi 同步：已开启（免 VPN 62078 就绪）"
                                : "Wi-Fi 同步：未检测（可点下方按钮一键开启）")
                            : result.wifiSyncDetail;
                    updateWifiSyncBadge(result.wifiSyncEnabled, wifiBadgeText);
                    if (Boolean.TRUE.equals(result.wifiSyncEnabled)) {
                        wifiSyncButton.setVisibility(View.GONE);
                    } else {
                        wifiSyncButton.setVisibility(View.VISIBLE);
                        setButtonEnabled(wifiSyncButton, pendingDevice != null);
                    }
                    setStatus("配对文件已生成：" + result.fileName
                            + (result.verifyDetail.isEmpty() ? "" : "\n" + result.verifyDetail)
                            + (result.wifiSyncDetail.isEmpty() ? "" : "\n" + result.wifiSyncDetail)
                            + "\n请选择下面的方式把文件发到 iPhone 并导入 Gnoix。");
                    shareButton.setVisibility(View.VISIBLE);
                    saveButton.setVisibility(View.VISIBLE);
                    lanButton.setVisibility(View.VISIBLE);
                    if (Boolean.TRUE.equals(result.wifiSyncEnabled)) {
                        shareButton.requestFocus();
                    } else {
                        wifiSyncButton.requestFocus();
                    }
                });
            } catch (Exception e) {
                final String message = e.getMessage() != null ? e.getMessage() : e.toString();
                runOnUiThread(() -> {
                    pairing = false;
                    setButtonEnabled(pairButton, pendingDevice != null);
                    setStatus("配对失败：" + message);
                });
            } finally {
                if (mux != null) mux.close();
            }
        }, "pairing").start();
    }

    // ---------- export ----------

    private void clearPairingCache() {
        File dir = new File(getCacheDir(), "pairing");
        if (!dir.exists()) return;
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) f.delete();
        }
    }

    private File writeResultToCache() throws Exception {
        File dir = new File(getCacheDir(), "pairing");
        if (!dir.exists()) dir.mkdirs();
        File file = new File(dir, lastResult.fileName);
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(lastResult.plistXml);
        }
        return file;
    }

    private void shareResult() {
        if (lastResult == null) return;
        try {
            File file = writeResultToCache();
            Uri uri = PairFileProvider.uriFor(file);
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("application/octet-stream");
            intent.putExtra(Intent.EXTRA_STREAM, uri);
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, "发送配对文件"));
        } catch (Exception e) {
            setStatus("分享失败：" + e.getMessage());
        }
    }

    private void saveResult() {
        if (lastResult == null) return;
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.Downloads.DISPLAY_NAME, lastResult.fileName);
                values.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
                values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new Exception("创建下载文件失败");
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) throw new Exception("无法打开输出流");
                    out.write(lastResult.plistXml);
                }
                String actualName = lastResult.fileName;
                try (android.database.Cursor c = getContentResolver().query(uri,
                        new String[]{MediaStore.Downloads.DISPLAY_NAME}, null, null, null)) {
                    if (c != null && c.moveToFirst()) {
                        String n = c.getString(0);
                        if (n != null && !n.isEmpty()) actualName = n;
                    }
                } catch (Exception ignored) {}
                setStatus("已保存到下载目录：" + actualName
                        + (actualName.equals(lastResult.fileName) ? ""
                           : "（同名文件已存在，系统自动改名，请认准这个新文件）"));
            } else {
                File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                if (dir == null) throw new Exception("无法访问应用下载目录");
                if (!dir.exists()) dir.mkdirs();
                File file = new File(dir, lastResult.fileName);
                try (FileOutputStream out = new FileOutputStream(file)) {
                    out.write(lastResult.plistXml);
                }
                setStatus("已保存到：" + file.getAbsolutePath());
            }
        } catch (Exception e) {
            setStatus("保存失败：" + e.getMessage());
        }
    }

    private void toggleLanServer() {
        if (lanServer != null) {
            stopLanServer();
            qrView.setVisibility(View.GONE);
            lanUrlView.setVisibility(View.GONE);
            return;
        }
        if (lastResult == null) return;
        try {
            String token = randomToken();
            final LanServer[] holder = new LanServer[1];
            holder[0] = new LanServer(lastResult.fileName, lastResult.plistXml, token, () ->
                    runOnUiThread(() -> {
                        if (lanServer == holder[0]) {
                            lanServer = null;
                            qrView.setVisibility(View.GONE);
                            lanUrlView.setVisibility(View.GONE);
                            lanButton.setText("局域网下载（iPhone 扫码）");
                            setStatus("配对文件已被下载，局域网服务已自动关闭。");
                        }
                    }));
            lanServer = holder[0];
            int port = lanServer.start();
            String ip = lanIpAddress();
            if (ip == null) {
                stopLanServer();
                setStatus("未找到局域网 IP，请确认这台设备已连接 Wi-Fi。");
                return;
            }
            String url = "http://" + ip + ":" + port + "/" + token + "/" + lastResult.fileName;
            qrView.setImageBitmap(makeQr(url));
            qrView.setVisibility(View.VISIBLE);
            lanUrlView.setText("iPhone 相机扫码下载，或在 Safari 打开：\n" + url
                    + "\n链接含一次性令牌，下载后将自动关闭。");
            lanUrlView.setVisibility(View.VISIBLE);
            lanButton.setText("关闭局域网下载");
        } catch (Exception e) {
            stopLanServer();
            setStatus("启动局域网下载失败：" + e.getMessage());
        }
    }

    private void stopLanServer() {
        if (lanServer != null) {
            lanServer.stop();
            lanServer = null;
        }
        if (lanButton != null) {
            lanButton.setText("局域网下载（iPhone 扫码）");
        }
    }

    private String randomToken() {
        byte[] bytes = new byte[12];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private String lanIpAddress() {
        String fallback = null;
        try {
            for (NetworkInterface iface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!iface.isUp() || iface.isLoopback()) continue;
                String name = iface.getName() != null ? iface.getName().toLowerCase() : "";
                if (name.startsWith("tun") || name.startsWith("tap") || name.startsWith("ppp")
                        || name.startsWith("docker") || name.startsWith("rmnet") || name.startsWith("v4-")) {
                    continue;
                }
                for (java.net.InetAddress addr : Collections.list(iface.getInetAddresses())) {
                    if (addr instanceof Inet4Address && addr.isSiteLocalAddress()) {
                        String ip = addr.getHostAddress();
                        if (name.startsWith("wlan") || name.startsWith("eth") || name.startsWith("en")) {
                            return ip;
                        }
                        if (fallback == null) fallback = ip;
                    }
                }
            }
        } catch (Exception ignored) {}
        return fallback;
    }

    private Bitmap makeQr(String text) throws Exception {
        int size = 640;
        com.google.zxing.common.BitMatrix matrix =
                new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size);
        Bitmap bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.RGB_565);
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                bitmap.setPixel(x, y, matrix.get(x, y) ? Color.BLACK : Color.WHITE);
            }
        }
        return bitmap;
    }
}
