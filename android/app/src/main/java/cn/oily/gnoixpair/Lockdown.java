package cn.oily.gnoixpair;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Lockdown pairing flow mirroring desktop GnoixPair's PairAndExport:
 * QueryType -> read device info + DevicePublicKey -> generate certs ->
 * Pair (wait for trust) -> verify with StartSession + mutual TLS.
 */
public final class Lockdown {
    private Lockdown() {}

    public interface Progress {
        void onStage(String stage, String message);
    }

    public static final String WIRELESS_LOCKDOWN_DOMAIN = "com.apple.mobile.wireless_lockdown";
    public static final String ENABLE_WIFI_CONNECTIONS_KEY = "EnableWifiConnections";

    public static final class WifiSyncResult {
        public boolean enabled;
        public boolean autoEnabled;
        public String detail = "";
    }

    private static final class VerifyOutcome {
        String detail = "";
        Boolean wifiSyncEnabled;
        boolean wifiSyncAutoEnabled;
        String wifiSyncDetail = "";
    }

    public static final class Result {
        public String udid = "";
        public String deviceName = "";
        public String productType = "";
        public String productVersion = "";
        public String fileName = "";
        public byte[] plistXml;
        public boolean hasEscrowBag;
        public String verifyDetail = "";
        public Boolean wifiSyncEnabled;
        public boolean wifiSyncAutoEnabled;
        public String wifiSyncDetail = "";

        // 仅保留在内存中，供配对完成后「一键开启 Wi-Fi 同步」复用当前凭证（不落盘）
        String hostID = "";
        String systemBUID = "";
        byte[] hostCertDer;
        PrivateKey hostPrivateKey;
    }

    private static final class Client {
        private final UsbMux.MuxConnection conn;
        private TlsStreams tls;
        private InputStream tlsIn;
        private OutputStream tlsOut;

        Client(UsbMux.MuxConnection conn) { this.conn = conn; }

        void sendPlist(Map<String, Object> msg) throws Exception {
            byte[] body = Plist.encode(msg);
            byte[] framed = new byte[4 + body.length];
            framed[0] = (byte) (body.length >> 24);
            framed[1] = (byte) (body.length >> 16);
            framed[2] = (byte) (body.length >> 8);
            framed[3] = (byte) body.length;
            System.arraycopy(body, 0, framed, 4, body.length);
            if (tlsOut != null) {
                tlsOut.write(framed);
                tlsOut.flush();
            } else {
                conn.write(framed);
            }
        }

        Map<String, Object> recvPlist(int timeoutMs) throws Exception {
            byte[] header = readExact(4, timeoutMs);
            int len = ((header[0] & 0xFF) << 24) | ((header[1] & 0xFF) << 16)
                    | ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
            if (len <= 0 || len > 16 * 1024 * 1024) throw new IOException("lockdownd 响应长度异常：" + len);
            byte[] body = readExact(len, timeoutMs);
            return Plist.asDict(Plist.decode(body));
        }

        private byte[] readExact(int len, int timeoutMs) throws Exception {
            if (tlsIn == null) return conn.readFully(len, timeoutMs);
            tls.setReadTimeout(timeoutMs);
            byte[] out = new byte[len];
            int pos = 0;
            while (pos < len) {
                int read = tlsIn.read(out, pos, len - pos);
                if (read < 0) throw new IOException("TLS 连接已关闭");
                pos += read;
            }
            return out;
        }

        Map<String, Object> request(Map<String, Object> msg, int timeoutMs) throws Exception {
            sendPlist(msg);
            return recvPlist(timeoutMs);
        }

        String queryType() throws Exception {
            Map<String, Object> resp = request(mapOf("Request", "QueryType"), 8000);
            String err = Plist.asString(resp.get("Error"));
            if (!err.isEmpty()) throw new IOException("QueryType 错误：" + err);
            String type = Plist.asString(resp.get("Type"));
            if (type.isEmpty()) throw new IOException("QueryType 未返回 Type");
            return type;
        }

        Object getValue(String key) throws Exception {
            return getValue("", key);
        }

        Object getValue(String domain, String key) throws Exception {
            Map<String, Object> req = mapOf("Request", "GetValue");
            if (domain != null && !domain.isEmpty()) req.put("Domain", domain);
            if (key != null && !key.isEmpty()) req.put("Key", key);
            Map<String, Object> resp = request(req, 8000);
            String err = Plist.asString(resp.get("Error"));
            if (!err.isEmpty()) throw new IOException("GetValue(" + key + ") 错误：" + err);
            return resp.get("Value");
        }

        void setValue(String domain, String key, Object value) throws Exception {
            Map<String, Object> req = mapOf("Request", "SetValue");
            if (domain != null && !domain.isEmpty()) req.put("Domain", domain);
            if (key != null && !key.isEmpty()) req.put("Key", key);
            req.put("Value", value);
            Map<String, Object> resp = request(req, 8000);
            String err = Plist.asString(resp.get("Error"));
            if (!err.isEmpty()) throw new IOException("SetValue(" + key + ") 错误：" + err);
        }

        Boolean getWifiSyncEnabled() throws Exception {
            try {
                Object v = getValue(WIRELESS_LOCKDOWN_DOMAIN, ENABLE_WIFI_CONNECTIONS_KEY);
                if (v instanceof Boolean) return (Boolean) v;
                if (v instanceof Number) return ((Number) v).intValue() != 0;
                return Boolean.FALSE;
            } catch (IOException e) {
                String msg = e.getMessage();
                if (msg != null && msg.contains("MissingValue")) {
                    return Boolean.FALSE;
                }
                throw e;
            }
        }

        boolean enableWifiSync() throws Exception {
            setValue(WIRELESS_LOCKDOWN_DOMAIN, ENABLE_WIFI_CONNECTIONS_KEY, Boolean.TRUE);
            return Boolean.TRUE.equals(getWifiSyncEnabled());
        }

        String getString(String key) throws Exception {
            // Timeout/IO errors propagate: the stream may be desynced and
            // must not be reused for the next request.
            try {
                Object v = getValue(key);
                return v instanceof String ? (String) v : "";
            } catch (IOException e) {
                if (e.getMessage() != null && e.getMessage().contains("错误：")) return "";
                throw e;
            }
        }

        String getStringQuiet(String key) {
            try { return getString(key); } catch (Exception e) { return ""; }
        }

        void upgradeTls(byte[] hostCertDer, PrivateKey hostKey) throws Exception {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate hostCert = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(hostCertDer));
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setKeyEntry("host", hostKey, new char[0], new java.security.cert.Certificate[]{hostCert});
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, new char[0]);
            SSLContext ctx = SSLContext.getInstance("TLSv1.2");
            ctx.init(kmf.getKeyManagers(), new TrustManager[]{new X509TrustManager() {
                @Override public void checkClientTrusted(X509Certificate[] chain, String auth) {}
                @Override public void checkServerTrusted(X509Certificate[] chain, String auth) {}
                @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            // SSLEngine over the mux stream: the Socket-adapter route trips
            // Conscrypt's underlying-socket checks ("socket is closed").
            javax.net.ssl.SSLEngine engine = ctx.createSSLEngine("lockdownd", 62078);
            engine.setUseClientMode(true);
            TlsStreams tls = new TlsStreams(engine, conn);
            tls.handshake();
            this.tls = tls;
            tlsIn = tls.inputStream();
            tlsOut = tls.outputStream();
        }

        void close() { conn.close(); }
    }

    private static Map<String, Object> mapOf(String key, Object value) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put(key, value);
        return map;
    }

    public static Result pairAndExport(UsbMux mux, String systemBUID, Progress progress) throws Exception {
        progress.onStage("connecting", "正在通过 USB 连接设备 lockdownd…");
        Client client = new Client(mux.connect(62078, 10000));
        try {
            client.queryType();
            String udid = client.getString("UniqueDeviceID");
            String name = client.getString("DeviceName");
            String productType = client.getString("ProductType");
            String productVersion = client.getString("ProductVersion");
            String wifiMac = client.getString("WiFiAddress");

            Object pubKeyVal;
            try {
                pubKeyVal = client.getValue("DevicePublicKey");
            } catch (Exception e) {
                throw new IOException("读取 DevicePublicKey 失败（请确认手机已解锁）：" + e.getMessage());
            }
            if (!(pubKeyVal instanceof byte[]) || ((byte[]) pubKeyVal).length == 0) {
                throw new IOException("设备返回的 DevicePublicKey 格式无效或为空");
            }
            byte[] devicePubKeyPem = (byte[]) pubKeyVal;

            String hostID = UUID.randomUUID().toString().toUpperCase();
            progress.onStage("generating", "正在生成独立 RSA-2048 根证书、主机证书与设备证书…");
            Certs.Bundle bundle = Certs.generate(devicePubKeyPem);

            Map<String, Object> pairRecord = new LinkedHashMap<>();
            pairRecord.put("DeviceCertificate", bundle.deviceCertPem);
            pairRecord.put("HostCertificate", bundle.hostCertPem);
            pairRecord.put("RootCertificate", bundle.rootCertPem);
            pairRecord.put("HostID", hostID);
            pairRecord.put("SystemBUID", systemBUID);

            Map<String, Object> pairReq = new LinkedHashMap<>();
            pairReq.put("Request", "Pair");
            pairReq.put("ProtocolVersion", "2");
            pairReq.put("PairingOptions", mapOf("ExtendedPairingErrors", Boolean.TRUE));
            pairReq.put("PairRecord", pairRecord);

            long deadline = System.currentTimeMillis() + 90000;
            byte[] escrowBag = null;
            boolean paired = false;
            while (true) {
                Map<String, Object> resp;
                try {
                    resp = client.request(pairReq, 15000);
                } catch (Exception e) {
                    if (System.currentTimeMillis() < deadline) {
                        progress.onStage("waiting_trust",
                                "等待设备响应（如 iPhone 弹出提示，请解锁并点击「信任此电脑」后输入锁屏密码）…");
                        Thread.sleep(1500);
                        client.close();
                        try {
                            client = new Client(mux.connect(62078, 10000));
                            client.queryType();
                        } catch (Exception reconnectError) {
                            // Bad stream: never send Pair on it; retry until deadline.
                            progress.onStage("waiting_trust",
                                    "重连设备失败，稍后重试（如弹出提示请点击「信任」）…");
                            Thread.sleep(1500);
                            if (client != null) client.close();
                            client = new Client(mux.connect(62078, 10000));
                            try { client.queryType(); } catch (Exception ignored2) {
                                client.close();
                                continue;
                            }
                        }
                        continue;
                    }
                    throw new IOException("Pair 请求失败：" + e.getMessage());
                }
                String errCode = Plist.asString(resp.get("Error"));
                if (errCode.isEmpty()) {
                    Object bag = resp.get("EscrowBag");
                    if (bag instanceof byte[] && ((byte[]) bag).length > 0) escrowBag = (byte[]) bag;
                    paired = true;
                    break;
                }
                switch (errCode) {
                    case "PairingDialogResponsePending":
                        progress.onStage("waiting_trust", "请在 iPhone 屏幕上点击「信任」，然后输入锁屏密码…");
                        break;
                    case "PasswordProtected":
                        progress.onStage("waiting_trust", "iPhone 当前处于锁屏状态，请先解锁屏幕并点击「信任」…");
                        break;
                    case "UserDeniedPairing":
                        throw new IOException("用户在 iPhone 上拒绝了信任请求（UserDeniedPairing）");
                    case "InvalidHostID":
                        throw new IOException("设备拒绝了 HostID（InvalidHostID）");
                    default:
                        throw new IOException("设备返回配对错误：" + errCode);
                }
                if (System.currentTimeMillis() > deadline) {
                    throw new IOException("等待用户在 iPhone 上点击「信任」超时（90 秒）");
                }
                Thread.sleep(1500);
            }
            if (!paired) throw new IOException("配对未完成");

            if (wifiMac.isEmpty()) wifiMac = client.getStringQuiet("WiFiAddress");
            if (name.isEmpty()) name = client.getStringQuiet("DeviceName");
            if (udid.isEmpty()) udid = client.getStringQuiet("UniqueDeviceID");
            client.close();
            client = null;

            Map<String, Object> record = new LinkedHashMap<>();
            record.put("DeviceCertificate", bundle.deviceCertPem);
            record.put("HostCertificate", bundle.hostCertPem);
            record.put("HostPrivateKey", bundle.hostKeyPem);
            record.put("RootCertificate", bundle.rootCertPem);
            record.put("RootPrivateKey", bundle.rootKeyPem);
            record.put("HostID", hostID);
            record.put("SystemBUID", systemBUID);
            if (!udid.isEmpty()) record.put("UDID", udid);
            if (!wifiMac.isEmpty()) record.put("WiFiMACAddress", wifiMac);
            if (escrowBag != null) record.put("EscrowBag", escrowBag);

            progress.onStage("verifying", "配对成功，正在用新生成的凭证验证 StartSession + 双向 TLS，并自动开启 Wi-Fi 同步…");
            VerifyOutcome outcome = new VerifyOutcome();
            try {
                outcome = verifySessionTls(mux, hostID, systemBUID, bundle, true);
            } catch (Exception verifyError) {
                // User already tapped Trust; never discard the credential.
                outcome.detail = "配对已完成，但 TLS 校验未通过（" + verifyError.getMessage()
                        + "）。配对文件仍已导出，可先导入 Gnoix 尝试使用";
                progress.onStage("verifying", outcome.detail);
            }

            Result result = new Result();
            result.udid = udid;
            result.deviceName = name;
            result.productType = productType;
            result.productVersion = productVersion;
            result.fileName = safeFileName(udid) + ".mobiledevicepairing";
            result.plistXml = Plist.encode(record);
            result.hasEscrowBag = escrowBag != null;
            result.verifyDetail = outcome.detail;
            result.wifiSyncEnabled = outcome.wifiSyncEnabled;
            result.wifiSyncAutoEnabled = outcome.wifiSyncAutoEnabled;
            result.wifiSyncDetail = outcome.wifiSyncDetail;
            result.hostID = hostID;
            result.systemBUID = systemBUID;
            result.hostCertDer = bundle.hostCertDer;
            result.hostPrivateKey = bundle.hostPrivateKey;
            progress.onStage("done", outcome.detail);
            return result;
        } finally {
            if (client != null) client.close();
        }
    }

    /** 复用配对完成后保留在内存中的凭证，通过 USB 单独检测并一键开启 Wi-Fi 同步 */
    public static WifiSyncResult enableWifiSync(UsbMux mux, Result res) throws Exception {
        if (res == null || res.hostID == null || res.hostID.isEmpty()
                || res.hostCertDer == null || res.hostPrivateKey == null) {
            throw new IOException("缺少当前会话配对凭证，请先完成配对");
        }
        Exception lastError = null;
        for (int attempt = 1; attempt <= 2; attempt++) {
            Client client = null;
            try {
                client = new Client(mux.connect(62078, 10000));
                client.queryType();
                Map<String, Object> req = new LinkedHashMap<>();
                req.put("Request", "StartSession");
                req.put("HostID", res.hostID);
                if (res.systemBUID != null && !res.systemBUID.isEmpty()) {
                    req.put("SystemBUID", res.systemBUID);
                }
                Map<String, Object> resp = client.request(req, 10000);
                String err = Plist.asString(resp.get("Error"));
                if (!err.isEmpty()) throw new IOException("StartSession 被拒：" + err);
                String sessionID = Plist.asString(resp.get("SessionID"));
                boolean enableSsl = true;
                Object sslVal = resp.get("EnableSessionSSL");
                if (sslVal instanceof Boolean) enableSsl = (Boolean) sslVal;
                if (enableSsl) {
                    client.upgradeTls(res.hostCertDer, res.hostPrivateKey);
                }
                WifiSyncResult wifiRes = checkOrEnableWifiSync(client, true);
                if (!sessionID.isEmpty()) {
                    try {
                        Map<String, Object> stop = new LinkedHashMap<>();
                        stop.put("Request", "StopSession");
                        stop.put("SessionID", sessionID);
                        client.request(stop, 4000);
                    } catch (Exception ignored) {}
                }
                if (!wifiRes.enabled) {
                    throw new IOException(wifiRes.detail.isEmpty() ? "开启后复核仍未生效" : wifiRes.detail);
                }
                return wifiRes;
            } catch (Exception e) {
                lastError = e;
                if (attempt < 2) Thread.sleep(800);
            } finally {
                if (client != null) client.close();
            }
        }
        throw new IOException("开启 Wi-Fi 同步失败：" + (lastError != null ? lastError.getMessage() : "未知"));
    }

    private static WifiSyncResult checkOrEnableWifiSync(Client client, boolean autoEnable) {
        WifiSyncResult r = new WifiSyncResult();
        try {
            Boolean current = client.getWifiSyncEnabled();
            if (Boolean.TRUE.equals(current)) {
                r.enabled = true;
                r.autoEnabled = false;
                r.detail = "Wi-Fi 同步：已开启（免 VPN 62078 就绪）";
                return r;
            }
            if (!autoEnable) {
                r.enabled = false;
                r.detail = "Wi-Fi 同步：未开启";
                return r;
            }
            boolean ok = client.enableWifiSync();
            r.enabled = ok;
            r.autoEnabled = ok;
            r.detail = ok
                    ? "Wi-Fi 同步：已自动开启（免 VPN 62078 就绪）"
                    : "Wi-Fi 同步：写入后复核仍为关闭，可点下方按钮重试或用电脑勾选";
            return r;
        } catch (Exception e) {
            r.enabled = false;
            String msg = e.getMessage() != null ? e.getMessage() : e.toString();
            r.detail = "Wi-Fi 同步：未自动开启（" + msg + "）";
            return r;
        }
    }

    private static VerifyOutcome verifySessionTls(UsbMux mux, String hostID, String systemBUID,
                                                  Certs.Bundle bundle, boolean autoEnableWifiSync) throws Exception {
        Exception lastError = null;
        for (int attempt = 1; attempt <= 3; attempt++) {
            try {
                return verifyOnce(mux, hostID, systemBUID, bundle, autoEnableWifiSync);
            } catch (Exception e) {
                lastError = e;
                Thread.sleep(1000);
            }
        }
        throw new IOException("校验失败（重试3次）：" + (lastError != null ? lastError.getMessage() : "未知"));
    }

    private static VerifyOutcome verifyOnce(UsbMux mux, String hostID, String systemBUID,
                                            Certs.Bundle bundle, boolean autoEnableWifiSync) throws Exception {
        String stage = "连接62078";
        Client client = null;
        try {
            client = new Client(mux.connect(62078, 10000));
            stage = "QueryType";
            client.queryType();
            stage = "StartSession";
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("Request", "StartSession");
            req.put("HostID", hostID);
            if (!systemBUID.isEmpty()) req.put("SystemBUID", systemBUID);
            Map<String, Object> resp = client.request(req, 10000);
            String err = Plist.asString(resp.get("Error"));
            if (!err.isEmpty()) throw new IOException("StartSession 被拒：" + err);
            String sessionID = Plist.asString(resp.get("SessionID"));
            boolean enableSsl = true;
            Object sslVal = resp.get("EnableSessionSSL");
            if (sslVal instanceof Boolean) enableSsl = (Boolean) sslVal;
            if (enableSsl) {
                stage = "TLS握手";
                client.upgradeTls(bundle.hostCertDer, bundle.hostPrivateKey);
            }
            stage = "TLS内读取DeviceName";
            Object devNameVal = client.getValue("DeviceName");
            String deviceName = devNameVal instanceof String ? (String) devNameVal : "";
            WifiSyncResult wifiRes = checkOrEnableWifiSync(client, autoEnableWifiSync);
            if (!sessionID.isEmpty()) {
                try {
                    Map<String, Object> stop = new LinkedHashMap<>();
                    stop.put("Request", "StopSession");
                    stop.put("SessionID", sessionID);
                    client.request(stop, 4000);
                } catch (Exception ignored) {}
            }
            VerifyOutcome outcome = new VerifyOutcome();
            outcome.detail = "StartSession + 双向 TLS 校验通过（设备：" + deviceName + "）";
            outcome.wifiSyncEnabled = wifiRes.enabled;
            outcome.wifiSyncAutoEnabled = wifiRes.autoEnabled;
            outcome.wifiSyncDetail = wifiRes.detail;
            return outcome;
        } catch (Exception e) {
            throw new IOException("[" + stage + "] " + e.getMessage());
        } finally {
            if (client != null) client.close();
        }
    }

    private static String safeFileName(String udid) {
        if (udid == null || udid.isEmpty()) return "pairing";
        String prefix = udid.length() > 8 ? udid.substring(0, 8) : udid;
        return "pairing-" + prefix.replaceAll("[^A-Za-z0-9-]", "");
    }

    /** TLS via SSLEngine pumped over a mux connection. */
    private static final class TlsStreams {
        private final javax.net.ssl.SSLEngine engine;
        private final UsbMux.MuxConnection conn;
        private final java.nio.ByteBuffer netIn;
        private java.nio.ByteBuffer appIn;
        private java.nio.ByteBuffer netOut;
        private volatile int readTimeoutMs = 15000;
        private boolean handshakeDone;
        private byte[] overflow;
        private long tlsSent;
        private long tlsReceived;

        TlsStreams(javax.net.ssl.SSLEngine engine, UsbMux.MuxConnection conn) {
            this.engine = engine;
            this.conn = conn;
            javax.net.ssl.SSLSession session = engine.getSession();
            netIn = java.nio.ByteBuffer.allocate(session.getPacketBufferSize() + 4096);
            appIn = java.nio.ByteBuffer.allocate(session.getApplicationBufferSize() + 4096);
            netOut = java.nio.ByteBuffer.allocate(session.getPacketBufferSize() + 4096);
            appIn.flip(); // empty, ready for reading
            netIn.flip(); // empty, read-mode invariant for fillNetInMore
        }

        void setReadTimeout(int timeoutMs) {
            this.readTimeoutMs = timeoutMs;
        }

        private static java.nio.ByteBuffer growBuffer(java.nio.ByteBuffer buf, int targetCap) {
            int newCap = Math.max(buf.capacity() * 2, targetCap);
            java.nio.ByteBuffer bigger = java.nio.ByteBuffer.allocate(newCap);
            bigger.put(buf);
            return bigger;
        }

        void handshake() throws Exception {
            engine.beginHandshake();
            java.nio.ByteBuffer empty = java.nio.ByteBuffer.allocate(0);
            while (!handshakeDone) {
                switch (engine.getHandshakeStatus()) {
                    case NEED_WRAP: {
                        netOut.clear();
                        javax.net.ssl.SSLEngineResult r = engine.wrap(empty, netOut);
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.BUFFER_OVERFLOW) {
                            netOut = java.nio.ByteBuffer.allocate(
                                    Math.max(netOut.capacity() * 2, engine.getSession().getPacketBufferSize() + 4096));
                            continue;
                        }
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.CLOSED) {
                            throw new IOException("TLS 握手被关闭");
                        }
                        netOut.flip();
                        byte[] bytes = new byte[netOut.remaining()];
                        netOut.get(bytes);
                        if (bytes.length > 0) { conn.write(bytes); tlsSent += bytes.length; }
                        if (r.getHandshakeStatus() == javax.net.ssl.SSLEngineResult.HandshakeStatus.FINISHED) {
                            handshakeDone = true;
                        }
                        break;
                    }
                    case NEED_UNWRAP: {
                        // Only read more when the buffer is empty: the server
                        // flight may already sit in netIn as several records.
                        if (!netIn.hasRemaining() && !fillNetIn()) {
                            throw new IOException("TLS 握手时连接断开");
                        }
                        appIn.compact();
                        javax.net.ssl.SSLEngineResult r = engine.unwrap(netIn, appIn);
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.BUFFER_OVERFLOW) {
                            appIn.flip();
                            appIn = growBuffer(appIn, engine.getSession().getApplicationBufferSize() + 4096);
                            appIn.flip();
                            continue;
                        }
                        appIn.flip();
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.CLOSED) {
                            throw new IOException("TLS 握手被设备拒绝或关闭");
                        }
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                            if (!fillNetInMore()) throw new IOException("TLS 握手时连接断开");
                        }
                        if (r.getHandshakeStatus() == javax.net.ssl.SSLEngineResult.HandshakeStatus.FINISHED) {
                            handshakeDone = true;
                        }
                        break;
                    }
                    case NEED_TASK: {
                        Runnable task;
                        while ((task = engine.getDelegatedTask()) != null) task.run();
                        break;
                    }
                    case FINISHED:
                        handshakeDone = true;
                        break;
                    case NOT_HANDSHAKING:
                        if (engine.isInboundDone() || engine.isOutboundDone()) {
                            throw new IOException("TLS 握手失败：连接已关闭");
                        }
                        handshakeDone = true;
                        break;
                    default:
                        break;
                }
            }
        }

        private boolean fillNetIn() throws IOException {
            return fillNetInMore();
        }

        private boolean fillNetInMore() throws IOException {
            netIn.compact(); // to write mode, keeping unconsumed bytes
            byte[] chunk;
            if (overflow != null) {
                chunk = overflow;
                overflow = null;
            } else {
                try {
                    chunk = conn.readSome(readTimeoutMs);
                } catch (IOException e) {
                    throw new IOException(e.getMessage() + "（TLS已发" + tlsSent
                            + "字节，已收" + tlsReceived + "字节，握手状态="
                            + engine.getHandshakeStatus() + "）");
                }
                tlsReceived += chunk.length;
            }
            int put = Math.min(chunk.length, netIn.remaining());
            netIn.put(chunk, 0, put);
            if (put < chunk.length) {
                overflow = new byte[chunk.length - put];
                System.arraycopy(chunk, put, overflow, 0, overflow.length);
            }
            netIn.flip(); // back to read mode
            return true;
        }

        InputStream inputStream() {
            return new InputStream() {
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    int n = read(one, 0, 1);
                    return n < 0 ? -1 : one[0] & 0xFF;
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    while (!appIn.hasRemaining()) {
                        try {
                            if (netIn.hasRemaining()) {
                                appIn.compact();
                                javax.net.ssl.SSLEngineResult r = engine.unwrap(netIn, appIn);
                                if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.BUFFER_OVERFLOW) {
                                    appIn.flip();
                                    appIn = growBuffer(appIn, engine.getSession().getApplicationBufferSize() + 4096);
                                    appIn.flip();
                                    continue;
                                }
                                appIn.flip();
                                if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.CLOSED) return -1;
                                if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                                    fillNetInMore();
                                }
                            } else {
                                fillNetInMore();
                            }
                        } catch (IOException e) {
                            throw e;
                        } catch (Exception e) {
                            throw new IOException("TLS 读取失败：" + e.getMessage());
                        }
                    }
                    int take = Math.min(len, appIn.remaining());
                    appIn.get(b, off, take);
                    return take;
                }
            };
        }

        OutputStream outputStream() {
            return new OutputStream() {
                @Override public void write(int b) throws IOException {
                    write(new byte[]{(byte) b}, 0, 1);
                }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    java.nio.ByteBuffer src = java.nio.ByteBuffer.wrap(b, off, len);
                    while (src.hasRemaining()) {
                        netOut.clear();
                        javax.net.ssl.SSLEngineResult r;
                        try {
                            r = engine.wrap(src, netOut);
                        } catch (Exception e) {
                            throw new IOException("TLS 写入失败：" + e.getMessage());
                        }
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.BUFFER_OVERFLOW) {
                            netOut = java.nio.ByteBuffer.allocate(
                                    Math.max(netOut.capacity() * 2, engine.getSession().getPacketBufferSize() + 4096));
                            continue;
                        }
                        if (r.getStatus() == javax.net.ssl.SSLEngineResult.Status.CLOSED) {
                            throw new IOException("TLS 连接已关闭");
                        }
                        netOut.flip();
                        byte[] bytes = new byte[netOut.remaining()];
                        netOut.get(bytes);
                        if (bytes.length > 0) conn.write(bytes);
                    }
                }
                @Override public void flush() {}
            };
        }
    }
}
