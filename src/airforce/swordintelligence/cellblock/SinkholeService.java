package airforce.swordintelligence.cellblock;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class SinkholeService extends Service {

    public static final String ACTION_START = "airforce.swordintelligence.cellblock.SINKHOLE_START";
    public static final String ACTION_STOP  = "airforce.swordintelligence.cellblock.SINKHOLE_STOP";
    public static final String ACTION_EVENT = "airforce.swordintelligence.cellblock.SINKHOLE_EVENT";

    public static final String EXTRA_RUNNING    = "running";
    public static final String EXTRA_HTTP_HITS  = "http_hits";
    public static final String EXTRA_TLS_HITS   = "tls_hits";
    public static final String EXTRA_EVENT_LINE = "event_line";

    private static final String CHANNEL_ID = "cellblock_sinkhole";
    private static final int NOTIF_ID = 18080;
    private static final int SOCKET_TIMEOUT_MS = 1500;
    private static final int MAX_HEADER_BYTES = 16 * 1024;
    private static final int MAX_BODY_DRAIN_BYTES = 64 * 1024;
    private static final int MAX_TLS_RECORD_BYTES = 4096;
    private static final int MAX_RECENT_EVENTS = 100;

    // TLS 1.2 Fatal Alert: handshake_failure (0x28)
    private static final byte[] TLS_FATAL_HANDSHAKE_FAILURE = new byte[] {
        0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28
    };

    private static final AtomicBoolean RUNNING = new AtomicBoolean(false);
    private static final AtomicLong HTTP_HITS = new AtomicLong(0);
    private static final AtomicLong TLS_HITS  = new AtomicLong(0);
    private static final ArrayDeque<String> RECENT_EVENTS = new ArrayDeque<>(MAX_RECENT_EVENTS);

    private volatile ServerSocket httpServer;
    private volatile ServerSocket tlsServer;
    private ExecutorService workers;

    public static boolean isRunning() { return RUNNING.get(); }
    public static long getHttpHits()  { return HTTP_HITS.get(); }
    public static long getTlsHits()   { return TLS_HITS.get(); }

    public static List<String> getRecentEvents() {
        synchronized (RECENT_EVENTS) {
            return new ArrayList<>(RECENT_EVENTS);
        }
    }

    public static void broadcastExternalEvent(android.content.Context ctx, String line) {
        synchronized (RECENT_EVENTS) {
            if (RECENT_EVENTS.size() >= MAX_RECENT_EVENTS) RECENT_EVENTS.removeFirst();
            RECENT_EVENTS.addLast(line);
        }
        Intent i = new Intent(ACTION_EVENT);
        i.setPackage(ctx.getPackageName());
        i.putExtra(EXTRA_RUNNING, RUNNING.get());
        i.putExtra(EXTRA_HTTP_HITS, HTTP_HITS.get());
        i.putExtra(EXTRA_TLS_HITS, TLS_HITS.get());
        i.putExtra(EXTRA_EVENT_LINE, line);
        ctx.sendBroadcast(i);
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopSinkhole();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        startForegroundNotification();
        startSinkhole();
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        stopSinkhole();
        super.onDestroy();
    }

    private void startForegroundNotification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "Telemetry Sinkhole", NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
            this, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification notif = new Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("CELLBLOCK Sinkhole Active")
            .setContentText("127.0.0.1:" + GuardConfig.SINKHOLE_HTTP_PORT + " (HTTP) | :" + GuardConfig.SINKHOLE_TLS_PORT + " (TLS SNI)")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(pi)
            .build();

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notif);
        }
    }

    private synchronized void startSinkhole() {
        if (!RUNNING.compareAndSet(false, true)) return;

        workers = new ThreadPoolExecutor(
            2, 8, 30L, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(64),
            (r, exec) -> {
                if (r instanceof SocketTask) ((SocketTask) r).closeQuietly();
            }
        );

        try {
            InetAddress loopback = InetAddress.getByName("127.0.0.1");

            httpServer = new ServerSocket();
            httpServer.setReuseAddress(true);
            httpServer.bind(new InetSocketAddress(loopback, GuardConfig.SINKHOLE_HTTP_PORT), 64);

            tlsServer = new ServerSocket();
            tlsServer.setReuseAddress(true);
            tlsServer.bind(new InetSocketAddress(loopback, GuardConfig.SINKHOLE_TLS_PORT), 64);

            startAcceptThread("sinkhole-http", httpServer, false);
            startAcceptThread("sinkhole-tls", tlsServer, true);
            startFossPushPollerThread();
            recordAndBroadcast("[sinkhole] Listening on 127.0.0.1:" + GuardConfig.SINKHOLE_HTTP_PORT + " (HTTP) & :" + GuardConfig.SINKHOLE_TLS_PORT + " (TLS SNI)");
        } catch (IOException e) {
            recordAndBroadcast("[sinkhole][ERROR] Bind failed: " + e.getMessage());
            stopSinkhole();
            stopSelf();
        }
    }

    private void startFossPushPollerThread() {
        Thread t = new Thread(() -> {
            while (RUNNING.get()) {
                try {
                    Thread.sleep(GuardConfig.FOSS_POLL_INTERVAL_MS);
                } catch (InterruptedException e) {
                    break;
                }
                if (!RUNNING.get()) break;
                boolean killFcm = getSharedPreferences(GuardConfig.PREFS_NAME, MODE_PRIVATE)
                    .getBoolean(GuardConfig.PREF_KILL_FCM, false);
                if (killFcm) {
                    String res = PushReplacementEngine.pollAndNotify(getApplicationContext(), false);
                    recordAndBroadcast(ts() + " " + res);
                }
            }
        }, "foss-push-poller");
        t.setDaemon(true);
        t.start();
    }

    private void startAcceptThread(String name, ServerSocket server, boolean isTls) {
        Thread t = new Thread(() -> {
            while (RUNNING.get() && !server.isClosed()) {
                try {
                    Socket s = server.accept();
                    s.setSoTimeout(SOCKET_TIMEOUT_MS);
                    s.setTcpNoDelay(true);
                    ExecutorService pool = workers;
                    if (pool != null && !pool.isShutdown()) {
                        pool.execute(new SocketTask(s, isTls));
                    } else {
                        closeQuietly(s);
                    }
                } catch (IOException ignored) {
                    if (!RUNNING.get()) break;
                }
            }
        }, name);
        t.setDaemon(true);
        t.start();
    }

    private synchronized void stopSinkhole() {
        boolean wasRunning = RUNNING.getAndSet(false);
        closeQuietly(httpServer);
        closeQuietly(tlsServer);
        httpServer = null;
        tlsServer = null;
        if (workers != null) {
            workers.shutdownNow();
            workers = null;
        }
        if (wasRunning) {
            recordAndBroadcast("[sinkhole] Stopped (HTTP=" + HTTP_HITS.get() + ", TLS=" + TLS_HITS.get() + ")");
        }
    }

    private final class SocketTask implements Runnable {
        private final Socket socket;
        private final boolean isTls;

        SocketTask(Socket socket, boolean isTls) {
            this.socket = socket;
            this.isTls = isTls;
        }

        void closeQuietly() { SinkholeService.closeQuietly(socket); }

        @Override
        public void run() {
            try {
                if (isTls) handleTls(socket);
                else handleHttp(socket);
            } catch (IOException ignored) {
            } finally {
                closeQuietly();
            }
        }
    }

    private void handleHttp(Socket socket) throws IOException {
        BufferedInputStream in = new BufferedInputStream(socket.getInputStream(), 4096);
        String headerBlock = readHeaderBlock(in, MAX_HEADER_BYTES);
        if (headerBlock == null || headerBlock.isEmpty()) return;

        String[] lines = headerBlock.split("\r\n");
        String[] parts = lines[0].split(" ");
        String method = parts.length > 0 ? parts[0] : "?";
        String path   = parts.length > 1 ? parts[1] : "/";

        String host = "unknown";
        int contentLength = 0;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) continue;
            String k = lines[i].substring(0, colon).trim().toLowerCase(Locale.US);
            String v = lines[i].substring(colon + 1).trim();
            if ("host".equals(k)) {
                int portIdx = v.indexOf(':');
                host = (portIdx > 0 ? v.substring(0, portIdx) : v).toLowerCase(Locale.US);
            } else if ("content-length".equals(k)) {
                try { contentLength = Integer.parseInt(v); } catch (NumberFormatException ignored) {}
            }
        }

        if (contentLength > 0) {
            int toDrain = Math.min(contentLength, MAX_BODY_DRAIN_BYTES);
            byte[] scratch = new byte[4096];
            while (toDrain > 0) {
                int n = in.read(scratch, 0, Math.min(scratch.length, toDrain));
                if (n <= 0) break;
                toDrain -= n;
            }
        }

        String json = buildFakePayload(host, path);
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        String respHeaders =
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Content-Length: " + body.length + "\r\n" +
            "Cache-Control: max-age=86400\r\n" +
            "Connection: close\r\n\r\n";

        OutputStream out = socket.getOutputStream();
        out.write(respHeaders.getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();

        long count = HTTP_HITS.incrementAndGet();
        recordAndBroadcast(ts() + " [HTTP #" + count + "] " + method + " " + host + path + " -> 200 (" + body.length + "B)");
    }

    private void handleTls(Socket socket) throws IOException {
        String sni = extractTlsSni(socket.getInputStream());
        OutputStream out = socket.getOutputStream();
        out.write(TLS_FATAL_HANDSHAKE_FAILURE);
        out.flush();

        long count = TLS_HITS.incrementAndGet();
        String label = (sni != null && !sni.isEmpty()) ? sni : "(no-sni)";
        recordAndBroadcast(ts() + " [TLS  #" + count + "] SNI=" + label + " -> alert(40)+close");
    }

    static String buildFakePayload(String host, String path) {
        String h = host != null ? host.toLowerCase(Locale.US) : "";
        String p = path != null ? path.toLowerCase(Locale.US) : "";
        String noise = Long.toHexString(ThreadLocalRandom.current().nextLong());

        if (h.contains("bugfender")) {
            return "{\"status\":\"ok\",\"log_limit\":0,\"log_enabled\":false,\"issue_enabled\":false,\"crash_reporting_enabled\":false}";
        }
        if (h.contains("firebaseremoteconfig")) {
            return "{\"state\":\"NO_CHANGE\",\"entries\":{}}";
        }
        if (h.contains("crashlytics") && p.contains("settings")) {
            return "{\"settings_version\":3,\"cache_duration\":86400," +
                   "\"features\":{\"collect_reports\":false,\"collect_anrs\":false}," +
                   "\"app\":{\"status\":\"activated\"}," +
                   "\"session\":{\"max_custom_exception_events\":0,\"max_complete_sessions_count\":0}}";
        }
        if (h.contains("crashlytics") || h.contains("app-measurement") ||
            h.contains("google-analytics") || h.contains("analytics.google") ||
            h.contains("firebaselogging") || h.contains("firebase-sessions") ||
            h.contains("chime.aws")) {
            return "{\"status\":\"ok\",\"accepted\":0,\"nextRequestWaitMillis\":\"86400000\",\"noise\":\"" + noise + "\"}";
        }
        return "{\"status\":\"ok\",\"accepted\":0,\"noise\":\"" + noise + "\"}";
    }

    static String extractTlsSni(InputStream in) throws IOException {
        byte[] hdr = new byte[5];
        if (!readFully(in, hdr, 0, 5)) return null;
        if ((hdr[0] & 0xFF) != 0x16 || (hdr[1] & 0xFF) != 0x03) return null;

        int recordLen = u16(hdr, 3);
        if (recordLen < 42 || recordLen > MAX_TLS_RECORD_BYTES) return null;

        byte[] buf = new byte[recordLen];
        if (!readFully(in, buf, 0, recordLen)) return null;

        int pos = 0;
        if ((buf[pos] & 0xFF) != 0x01) return null;
        int hsLen = ((buf[pos + 1] & 0xFF) << 16) | ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
        pos += 4;
        int end = Math.min(recordLen, pos + hsLen);

        pos += 34;
        if (pos + 1 > end) return null;
        pos += 1 + (buf[pos] & 0xFF);
        if (pos + 2 > end) return null;
        pos += 2 + u16(buf, pos);
        if (pos + 1 > end) return null;
        pos += 1 + (buf[pos] & 0xFF);
        if (pos + 2 > end) return null;

        int extTotal = u16(buf, pos);
        pos += 2;
        int extEnd = Math.min(end, pos + extTotal);

        while (pos + 4 <= extEnd) {
            int extType = u16(buf, pos);
            int extLen  = u16(buf, pos + 2);
            pos += 4;
            if (pos + extLen > extEnd) break;

            if (extType == 0x0000 && extLen >= 5) {
                int listLen = u16(buf, pos);
                int p = pos + 2;
                int listEnd = Math.min(pos + extLen, p + listLen);
                while (p + 3 <= listEnd) {
                    int nameType = buf[p++] & 0xFF;
                    int nameLen  = u16(buf, p);
                    p += 2;
                    if (p + nameLen > listEnd) break;
                    if (nameType == 0x00 && nameLen > 0) {
                        return sanitizeAscii(buf, p, nameLen);
                    }
                    p += nameLen;
                }
            }
            pos += extLen;
        }
        return null;
    }

    private static String readHeaderBlock(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(512);
        int state = 0;
        for (int count = 0; count < maxBytes; count++) {
            int b = in.read();
            if (b == -1) break;
            bos.write(b);
            if (state == 0 && b == '\r') state = 1;
            else if (state == 1 && b == '\n') state = 2;
            else if (state == 2 && b == '\r') state = 3;
            else if (state == 3 && b == '\n') break;
            else state = (b == '\r') ? 1 : 0;
        }
        return bos.toString(StandardCharsets.ISO_8859_1);
    }

    private static boolean readFully(InputStream in, byte[] buf, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(buf, off + got, len - got);
            if (n <= 0) return false;
            got += n;
        }
        return true;
    }

    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static String sanitizeAscii(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            int c = b[off + i] & 0xFF;
            if (c >= 0x20 && c <= 0x7E) sb.append((char) c);
        }
        return sb.toString();
    }

    private void recordAndBroadcast(String line) {
        synchronized (RECENT_EVENTS) {
            if (RECENT_EVENTS.size() >= MAX_RECENT_EVENTS) RECENT_EVENTS.removeFirst();
            RECENT_EVENTS.addLast(line);
        }
        Intent i = new Intent(ACTION_EVENT);
        i.setPackage(getPackageName());
        i.putExtra(EXTRA_RUNNING, RUNNING.get());
        i.putExtra(EXTRA_HTTP_HITS, HTTP_HITS.get());
        i.putExtra(EXTRA_TLS_HITS, TLS_HITS.get());
        i.putExtra(EXTRA_EVENT_LINE, line);
        sendBroadcast(i);
    }

    private static String ts() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }

    private static void closeQuietly(AutoCloseable c) {
        if (c != null) {
            try { c.close(); } catch (Exception ignored) {}
        }
    }
}
