package cn.oily.gnoixpair;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One-file LAN HTTP server for QR-code download to the iPhone.
 * URL must contain the random one-time token; anything else gets 404.
 */
public final class LanServer {
    private final String fileName;
    private final byte[] content;
    private final String token;
    private final Runnable onDownloaded;
    private final AtomicBoolean consumed = new AtomicBoolean(false);
    private ServerSocket serverSocket;
    private Thread thread;
    private volatile boolean running;
    private long expiresAtMs;

    public LanServer(String fileName, byte[] content, String token) {
        this(fileName, content, token, null);
    }

    public LanServer(String fileName, byte[] content, String token, Runnable onDownloaded) {
        this.fileName = fileName;
        this.content = content;
        this.token = token;
        this.onDownloaded = onDownloaded;
    }

    public int start() throws IOException {
        serverSocket = new ServerSocket(0);
        serverSocket.setSoTimeout(30000);
        expiresAtMs = System.currentTimeMillis() + 10 * 60 * 1000L; // 10 min expiry
        running = true;
        thread = new Thread(this::serveLoop, "lan-server");
        thread.setDaemon(true);
        thread.start();
        return serverSocket.getLocalPort();
    }

    public void stop() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (IOException ignored) {}
    }

    private void serveLoop() {
        while (running) {
            try {
                final Socket socket = serverSocket.accept();
                Thread worker = new Thread(() -> handle(socket), "lan-req");
                worker.setDaemon(true);
                worker.start();
            } catch (java.net.SocketTimeoutException e) {
                if (System.currentTimeMillis() > expiresAtMs) { stop(); return; }
            } catch (IOException e) {
                if (!running) return;
            }
        }
    }

    private void handle(Socket socket) {
        boolean delivered = false;
        try (Socket s = socket) {
            s.setSoTimeout(10000);
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
            String requestLine = reader.readLine();
            String method = "";
            String path = "";
            if (requestLine != null) {
                String[] parts = requestLine.split(" ");
                if (parts.length >= 2) {
                    method = parts[0];
                    path = parts[1];
                    int q = path.indexOf('?');
                    if (q >= 0) path = path.substring(0, q);
                }
            }
            // Drain headers
            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) { /* skip */ }

            OutputStream out = s.getOutputStream();
            if (System.currentTimeMillis() > expiresAtMs) {
                byte[] body = "410 Gone".getBytes(StandardCharsets.UTF_8);
                String header = "HTTP/1.1 410 Gone\r\nContent-Length: " + body.length
                        + "\r\nConnection: close\r\n\r\n";
                out.write(header.getBytes(StandardCharsets.UTF_8));
                out.write(body);
                out.flush();
                stop();
                return;
            }
            String expected = "/" + token + "/" + fileName;
            if (!expected.equals(path)) {
                byte[] body = "404 Not Found".getBytes(StandardCharsets.UTF_8);
                String header = "HTTP/1.1 404 Not Found\r\nContent-Length: " + body.length
                        + "\r\nConnection: close\r\n\r\n";
                out.write(header.getBytes(StandardCharsets.UTF_8));
                out.write(body);
            } else if ("HEAD".equalsIgnoreCase(method)) {
                if (consumed.get()) {
                    byte[] body = "410 Gone".getBytes(StandardCharsets.UTF_8);
                    String header = "HTTP/1.1 410 Gone\r\nContent-Length: " + body.length
                            + "\r\nConnection: close\r\n\r\n";
                    out.write(header.getBytes(StandardCharsets.UTF_8));
                } else {
                    String header = "HTTP/1.1 200 OK\r\n"
                            + "Content-Type: application/octet-stream\r\n"
                            + "Content-Disposition: attachment; filename=\"" + fileName + "\"\r\n"
                            + "Content-Length: " + content.length + "\r\n"
                            + "Cache-Control: no-store\r\n"
                            + "Connection: close\r\n\r\n";
                    out.write(header.getBytes(StandardCharsets.UTF_8));
                }
            } else if ("GET".equalsIgnoreCase(method)) {
                if (consumed.compareAndSet(false, true)) {
                    String header = "HTTP/1.1 200 OK\r\n"
                            + "Content-Type: application/octet-stream\r\n"
                            + "Content-Disposition: attachment; filename=\"" + fileName + "\"\r\n"
                            + "Content-Length: " + content.length + "\r\n"
                            + "Cache-Control: no-store\r\n"
                            + "Connection: close\r\n\r\n";
                    out.write(header.getBytes(StandardCharsets.UTF_8));
                    out.write(content);
                    delivered = true;
                } else {
                    byte[] body = "410 Gone".getBytes(StandardCharsets.UTF_8);
                    String header = "HTTP/1.1 410 Gone\r\nContent-Length: " + body.length
                            + "\r\nConnection: close\r\n\r\n";
                    out.write(header.getBytes(StandardCharsets.UTF_8));
                    out.write(body);
                }
            } else {
                byte[] body = "405 Method Not Allowed".getBytes(StandardCharsets.UTF_8);
                String header = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: " + body.length
                        + "\r\nConnection: close\r\n\r\n";
                out.write(header.getBytes(StandardCharsets.UTF_8));
                out.write(body);
            }
            out.flush();
        } catch (IOException ignored) {}
        if (delivered) {
            stop();
            if (onDownloaded != null) onDownloaded.run();
        }
    }
}
