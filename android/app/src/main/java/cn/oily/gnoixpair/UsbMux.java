package cn.oily.gnoixpair;

import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Minimal usbmux (USB multiplexing) host implementation, enough to open
 * TCP-like streams to lockdownd:62078 on an iOS device over USB bulk endpoints.
 * Protocol behaviour mirrors the open-source usbmuxd daemon's device layer:
 * version handshake, SETUP packet, then TCP segments inside mux packets.
 */
public final class UsbMux implements Closeable {
    private static final String TAG = "GnoixPairMux";
    public static final int APPLE_VENDOR_ID = 0x05AC;
    private static final int INTERFACE_CLASS = 255;
    private static final int INTERFACE_SUBCLASS = 254;
    private static final int INTERFACE_PROTOCOL = 2;

    private static final int PROTO_VERSION = 0;
    private static final int PROTO_CONTROL = 1;
    private static final int PROTO_SETUP = 2;
    private static final int PROTO_TCP = 6;

    private static final int TH_FIN = 0x01;
    private static final int TH_SYN = 0x02;
    private static final int TH_RST = 0x04;
    private static final int TH_ACK = 0x10;

    private final UsbDeviceConnection connection;
    private final UsbInterface muxInterface;
    private final UsbEndpoint epIn;
    private final UsbEndpoint epOut;

    private volatile boolean closed;
    private int version;           // negotiated mux version (1 or 2)
    private int txSeq;             // v2 packet sequence (ours)
    private volatile int rxSeqField = 0xFFFF; // v2 rx_seq echoed back, per daemon behaviour
    private volatile IOException handshakeError;
    private int nextSport = 1;
    private volatile MuxConnection activeConnection;
    private final Object writeLock = new Object();
    private Thread readerThread;
    private volatile String lastControlMessage = "";

    private UsbMux(UsbDeviceConnection connection, UsbInterface iface, UsbEndpoint in, UsbEndpoint out) {
        this.connection = connection;
        this.muxInterface = iface;
        this.epIn = in;
        this.epOut = out;
    }

    public static boolean isAppleDevice(UsbDevice device) {
        return device.getVendorId() == APPLE_VENDOR_ID
                && device.getProductId() >= 0x1290 && device.getProductId() <= 0x12BF;
    }

    public static UsbMux open(UsbManager manager, UsbDevice device) throws IOException {
        UsbDeviceConnection conn = manager.openDevice(device);
        if (conn == null) throw new IOException("打开 USB 设备失败（权限未授予？）");

        StringBuilder diag = new StringBuilder();
        diag.append("配置数=").append(device.getConfigurationCount());
        // Walk every configuration; the mux interface may not be in the active one.
        for (int c = 0; c < device.getConfigurationCount(); c++) {
            android.hardware.usb.UsbConfiguration config = device.getConfiguration(c);
            diag.append(" [cfg").append(c).append(" id=").append(config.getId())
                    .append(" 接口数=").append(config.getInterfaceCount()).append("]");
            for (int i = 0; i < config.getInterfaceCount(); i++) {
                UsbInterface iface = config.getInterface(i);
                diag.append(String.format(" if%d(%d/%d/%d,ep%d)",
                        iface.getId(), iface.getInterfaceClass(),
                        iface.getInterfaceSubclass(), iface.getInterfaceProtocol(),
                        iface.getEndpointCount()));
                if (iface.getInterfaceClass() != INTERFACE_CLASS
                        || iface.getInterfaceSubclass() != INTERFACE_SUBCLASS
                        || iface.getInterfaceProtocol() != INTERFACE_PROTOCOL) {
                    continue;
                }
                UsbEndpoint in = null, out = null;
                for (int j = 0; j < iface.getEndpointCount(); j++) {
                    UsbEndpoint ep = iface.getEndpoint(j);
                    if (ep.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK) continue;
                    if (ep.getDirection() == UsbConstants.USB_DIR_IN) in = ep;
                    else out = ep;
                }
                if (in == null || out == null) continue;

                // Activate this configuration first; some hosts refuse to claim
                // interfaces of an inactive configuration.
                try { conn.setConfiguration(config); } catch (Exception ignored) {}

                for (int attempt = 0; attempt < 5; attempt++) {
                    if (conn.claimInterface(iface, true) || conn.claimInterface(iface, false)) {
                        UsbMux mux = new UsbMux(conn, iface, in, out);
                        try {
                            mux.startReader();
                            mux.handshake();
                            return mux;
                        } catch (IOException e) {
                            mux.close();
                            diag.append(" <- 握手失败:").append(e.getMessage());
                            break; // try next interface/configuration
                        }
                    }
                    try { Thread.sleep(400); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                diag.append(" <- 此接口占用失败");
            }
        }
        conn.close();
        throw new IOException("占用 usbmux 接口失败。诊断：" + diag
                + "。请确认 iPhone 已解锁、线缆支持数据传输，并关闭可能占用 USB 的其他 App 后重试");
    }

    // ---------- handshake ----------

    private void handshake() throws IOException {
        // Version request uses the short (8-byte) header before negotiation.
        ByteArrayOutputStream pkt = new ByteArrayOutputStream();
        writeU32(pkt, PROTO_VERSION);
        writeU32(pkt, 8 + 12);
        writeU32(pkt, 2); // major
        writeU32(pkt, 0); // minor
        writeU32(pkt, 0); // padding
        rawSend(pkt.toByteArray());

        long deadline = System.currentTimeMillis() + 8000;
        synchronized (this) {
            while (version == 0 && !closed) {
                long wait = deadline - System.currentTimeMillis();
                if (wait <= 0) throw new IOException("等待设备 mux 版本响应超时");
                try { wait(wait); } catch (InterruptedException e) { throw new IOException("已取消"); }
            }
        }
        if (handshakeError != null) throw handshakeError;
        if (closed) throw new IOException("USB 连接已断开");
        Log.i(TAG, "mux version negotiated: " + version);
    }

    private void onVersionPacket(byte[] packet, int headerSize) {
        if (packet.length < headerSize + 12) return;
        int major = readU32(packet, headerSize);
        boolean sendSetup = false;
        synchronized (this) {
            if (version != 0) return;
            version = major;
            if (version >= 2) {
                // SETUP packet: tx_seq resets to 0, rx_seq starts at 0xFFFF.
                txSeq = 0;
                rxSeqField = 0xFFFF;
                sendSetup = true;
            } else {
                notifyAll();
            }
        }
        if (sendSetup) {
            try {
                sendPacket(PROTO_SETUP, new byte[]{0x07});
            } catch (IOException e) {
                Log.w(TAG, "setup packet failed", e);
                handshakeError = e;
            }
            synchronized (this) {
                notifyAll();
            }
        }
    }

    // ---------- packet layer ----------

    private void sendPacket(int proto, byte[] payload) throws IOException {
        synchronized (writeLock) {
            sendPacketLocked(proto, payload);
        }
    }

    private void sendPacketLocked(int proto, byte[] payload) throws IOException {
        int headerSize = version >= 2 ? 16 : 8;
        ByteArrayOutputStream pkt = new ByteArrayOutputStream();
        writeU32(pkt, proto);
        writeU32(pkt, headerSize + payload.length);
        if (version >= 2) {
            writeU32(pkt, 0xFEEDFACE);
            writeU16(pkt, txSeq);
            writeU16(pkt, rxSeqField);
            txSeq = (txSeq + 1) & 0xFFFF;
        }
        pkt.write(payload, 0, payload.length);
        rawSend(pkt.toByteArray());
    }

    private void rawSend(byte[] data) throws IOException {
        int offset = 0;
        boolean clearedHalt = false;
        while (offset < data.length) {
            int sent = connection.bulkTransfer(epOut, data, offset, data.length - offset, 5000);
            if (sent > 0) {
                offset += sent;
                continue;
            }
            if (!clearedHalt) {
                clearedHalt = true;
                try { connection.controlTransfer(0x02, 1, 0, epOut.getAddress(), null, 0, 1000); }
                catch (Exception ignored) {}
                continue;
            }
            throw new IOException("USB 发送失败（" + offset + "/" + data.length + "）");
        }
    }

    private void startReader() {
        readerThread = new Thread(() -> {
            byte[] buffer = new byte[16384];
            ByteArrayOutputStream pending = new ByteArrayOutputStream();
            int fastFailures = 0;
            try {
            while (!closed) {
                long start = System.currentTimeMillis();
                int read = connection.bulkTransfer(epIn, buffer, buffer.length, 1000);
                if (read < 0) {
                    if (closed) break;
                    long elapsed = System.currentTimeMillis() - start;
                    if (elapsed < 100) {
                        fastFailures++;
                        if (fastFailures >= 5) {
                            Log.w(TAG, "USB read failed repeatedly (" + fastFailures + "), assuming disconnected");
                            closed = true;
                            MuxConnection conn = activeConnection;
                            if (conn != null) {
                                conn.closed = true;
                                conn.inbox.offer(new byte[0]);
                                synchronized (conn) { conn.notifyAll(); }
                            }
                            synchronized (UsbMux.this) { UsbMux.this.notifyAll(); }
                            break;
                        }
                    } else {
                        fastFailures = 0;
                    }
                    continue;
                }
                fastFailures = 0;
                if (read == 0) continue;
                pending.write(buffer, 0, read);
                // Drain complete mux packets from the accumulator.
                while (pending.size() >= 8) {
                    byte[] data = pending.toByteArray();
                    int totalLen = readU32(data, 4);
                    if (totalLen < 8 || totalLen > 65536) {
                        Log.w(TAG, "bad mux packet length " + totalLen + ", dropping buffer");
                        pending.reset();
                        break;
                    }
                    if (data.length < totalLen) break; // wait for more
                    byte[] packet = new byte[totalLen];
                    System.arraycopy(data, 0, packet, 0, totalLen);
                    pending.reset();
                    if (data.length > totalLen) {
                        pending.write(data, totalLen, data.length - totalLen);
                    }
                    dispatch(packet);
                }
            }
            } catch (Throwable t) {
                Log.w(TAG, "mux reader died", t);
                closed = true;
                MuxConnection conn = activeConnection;
                if (conn != null) {
                    conn.closed = true;
                    conn.inbox.offer(new byte[0]);
                    synchronized (conn) { conn.notifyAll(); }
                }
                synchronized (UsbMux.this) { UsbMux.this.notifyAll(); }
            }
        }, "mux-reader");
        readerThread.setDaemon(true);
        readerThread.start();
    }

    private void dispatch(byte[] packet) {
        int proto = readU32(packet, 0);
        int headerSize = version >= 2 ? 16 : 8;
        if (version >= 2 && packet.length >= 16) {
            rxSeqField = readU16(packet, 12);
        }
        switch (proto) {
            case PROTO_VERSION:
                onVersionPacket(packet, headerSize);
                break;
            case PROTO_CONTROL:
                if (packet.length > headerSize + 1) {
                    lastControlMessage = new String(packet, headerSize + 1,
                            packet.length - headerSize - 1, java.nio.charset.StandardCharsets.UTF_8);
                    Log.i(TAG, "device control: " + lastControlMessage);
                }
                break;
            case PROTO_TCP:
                if (packet.length >= headerSize + 20) {
                    onTcpPacket(packet, headerSize);
                }
                break;
            default:
                Log.w(TAG, "unknown mux proto " + proto);
        }
    }

    // ---------- TCP-like connection ----------

    public MuxConnection connect(int dport, int timeoutMs) throws IOException {
        MuxConnection conn = new MuxConnection(nextSport++, dport);
        synchronized (this) {
            if (activeConnection != null && !activeConnection.closed) {
                throw new IOException("已有活动连接");
            }
            activeConnection = conn;
        }
        conn.sendTcp(TH_SYN, null, 0, 0);
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (conn) {
            while (!conn.connected && !conn.closed) {
                long wait = deadline - System.currentTimeMillis();
                if (wait <= 0) {
                    conn.close();
                    throw new IOException("连接设备端口 " + dport + " 超时");
                }
                try { conn.wait(wait); } catch (InterruptedException e) { throw new IOException("已取消"); }
            }
        }
        if (!conn.connected) {
            throw new IOException("设备拒绝连接端口 " + dport
                    + (lastControlMessage.isEmpty() ? "" : "（" + lastControlMessage + "）"));
        }
        return conn;
    }

    private void onTcpPacket(byte[] packet, int headerSize) {
        int sport = readU16(packet, headerSize);       // device source = our dport
        int dport = readU16(packet, headerSize + 2);   // device dest = our sport
        int seq = readU32(packet, headerSize + 4);
        int ack = readU32(packet, headerSize + 8);
        int flags = packet[headerSize + 13] & 0xFF;
        int tcpHdrLen = ((packet[headerSize + 12] & 0xF0) >> 4) * 4;
        if (tcpHdrLen < 20 || headerSize + tcpHdrLen > packet.length) {
            Log.w(TAG, "invalid tcp header length: " + tcpHdrLen);
            return;
        }
        int payloadLen = packet.length - headerSize - tcpHdrLen;

        MuxConnection conn = activeConnection;
        if (conn == null || conn.sport != dport || conn.dport != sport) {
            if ((flags & TH_RST) == 0) {
                try { sendAnonRst(dport, sport, seq); } catch (IOException ignored) {}
            }
            return;
        }
        conn.onPacket(flags, seq, ack, packet, headerSize + tcpHdrLen, payloadLen);
    }

    private void sendAnonRst(int sport, int dport, int ack) throws IOException {
        ByteArrayOutputStream th = new ByteArrayOutputStream();
        writeU16(th, sport);
        writeU16(th, dport);
        writeU32(th, 0);
        writeU32(th, ack);
        th.write(5 << 4); // data offset
        th.write(TH_RST);
        writeU16(th, 0);
        writeU16(th, 0); // checksum (ignored by device)
        writeU16(th, 0); // urgent
        sendPacket(PROTO_TCP, th.toByteArray());
    }

    public final class MuxConnection implements Closeable {
        final int sport;
        final int dport;
        volatile boolean connected;
        volatile boolean closed;
        private int txSeqNum;   // bytes sent + 1 after SYN
        private int txAckNum;   // bytes received + 1 after SYNACK
        private int rxExpectedSeq = -1; // next expected device seq, -1 = unknown
        private final Object tcpLock = new Object();
        private final LinkedBlockingQueue<byte[]> inbox = new LinkedBlockingQueue<>();
        private byte[] current;
        private int currentPos;

        MuxConnection(int sport, int dport) {
            this.sport = sport;
            this.dport = dport;
        }

        void onPacket(int flags, int seq, int ack, byte[] packet, int offset, int len) {
            synchronized (tcpLock) {
                if (!connected) {
                    if (flags == (TH_SYN | TH_ACK)) {
                        txSeqNum = 1;
                        txAckNum = 1;
                        rxExpectedSeq = seq + 1;
                        connected = true;
                        try { sendTcp(TH_ACK, null, 0, 0); } catch (IOException ignored) {}
                        synchronized (this) { notifyAll(); }
                    } else {
                        closed = true;
                        synchronized (this) { notifyAll(); }
                    }
                    return;
                }
                if ((flags & TH_RST) != 0) {
                    closed = true;
                    inbox.offer(new byte[0]);
                    synchronized (this) { notifyAll(); }
                    return;
                }
                if ((flags & TH_ACK) == 0 && (flags & TH_FIN) == 0) {
                    return;
                }
                if (len > 0) {
                    int skip = 0;
                    if (rxExpectedSeq >= 0) {
                        int diff = seq - rxExpectedSeq;
                        if (diff < 0) skip = Math.min(len, -diff); // retransmit overlap
                        if (skip >= len) {
                            try { sendTcp(TH_ACK, null, 0, 0); } catch (IOException ignored) {}
                            return;
                        }
                    }
                    int effLen = len - skip;
                    byte[] payload = new byte[effLen];
                    System.arraycopy(packet, offset + skip, payload, 0, effLen);
                    rxExpectedSeq = seq + len;
                    inbox.offer(payload);
                    txAckNum += effLen;
                    try { sendTcp(TH_ACK, null, 0, 0); } catch (IOException ignored) {}
                }
                if ((flags & TH_FIN) != 0) {
                    closed = true;
                    inbox.offer(new byte[0]);
                    synchronized (this) { notifyAll(); }
                }
            }
        }

        void sendTcp(int flags, byte[] data, int offset, int len) throws IOException {
            ByteArrayOutputStream th = new ByteArrayOutputStream();
            writeU16(th, sport);
            writeU16(th, dport);
            writeU32(th, txSeqNum);
            writeU32(th, txAckNum);
            th.write(5 << 4);
            th.write(flags);
            writeU16(th, 512); // window 131072 >> 8
            writeU16(th, 0);
            writeU16(th, 0);
            if (data != null && len > 0) th.write(data, offset, len);
            sendPacket(PROTO_TCP, th.toByteArray());
        }

        public void write(byte[] data) throws IOException {
            int offset = 0;
            while (offset < data.length) {
                int chunk = Math.min(Math.max(512, epOut.getMaxPacketSize()) * 16, data.length - offset);
                synchronized (tcpLock) {
                    sendTcp(TH_ACK, data, offset, chunk);
                    txSeqNum += chunk;
                }
                offset += chunk;
            }
        }

        /** Reads exactly len bytes or throws on timeout/close. */
        public byte[] readFully(int len, int timeoutMs) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (out.size() < len) {
                if (current == null || currentPos >= current.length) {
                    long wait = deadline - System.currentTimeMillis();
                    if (wait <= 0) throw new IOException("读取超时");
                    try {
                        current = inbox.poll(wait, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException e) {
                        throw new IOException("已取消");
                    }
                    if (current == null) throw new IOException("读取超时");
                    if (current.length == 0) throw new IOException("设备已断开连接");
                    currentPos = 0;
                }
                int take = Math.min(len - out.size(), current.length - currentPos);
                out.write(current, currentPos, take);
                currentPos += take;
            }
            return out.toByteArray();
        }

        /** Returns the next available chunk (may be partial), or throws on timeout/close. */
        public byte[] readSome(int timeoutMs) throws IOException {
            if (current != null && currentPos < current.length) {
                byte[] rest = new byte[current.length - currentPos];
                System.arraycopy(current, currentPos, rest, 0, rest.length);
                current = null;
                currentPos = 0;
                return rest;
            }
            try {
                byte[] chunk = inbox.poll(timeoutMs, TimeUnit.MILLISECONDS);
                if (chunk == null) throw new IOException("读取超时");
                if (chunk.length == 0) throw new IOException("设备已断开连接");
                return chunk;
            } catch (InterruptedException e) {
                throw new IOException("已取消");
            }
        }

        @Override
        public void close() {
            if (closed) return;
            closed = true;
            try { sendTcp(TH_RST, null, 0, 0); } catch (IOException ignored) {}
            inbox.offer(new byte[0]);
            synchronized (this) { notifyAll(); }
            if (activeConnection == this) activeConnection = null;
        }
    }

    @Override
    public void close() {
        closed = true;
        if (activeConnection != null) activeConnection.close();
        try { connection.releaseInterface(muxInterface); } catch (Exception ignored) {}
        try { connection.close(); } catch (Exception ignored) {}
    }

    // ---------- binary helpers (big-endian) ----------

    private static void writeU32(ByteArrayOutputStream out, int v) {
        out.write(v >> 24); out.write(v >> 16); out.write(v >> 8); out.write(v);
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write(v >> 8); out.write(v);
    }

    private static int readU32(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 24) | ((buf[off + 1] & 0xFF) << 16)
                | ((buf[off + 2] & 0xFF) << 8) | (buf[off + 3] & 0xFF);
    }

    private static int readU16(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
    }
}
