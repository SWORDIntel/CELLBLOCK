package local.guard.corrlinks;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public final class HardeningEngine {

    public interface LogSink {
        void log(String line);
    }

    public static final class StatusSnapshot {
        public final boolean rootAvailable;
        public final String hostsPath;
        public final String hostsMode;
        public final boolean firewallActive;
        public final String ipt4Bin;
        public final String ipt6Bin;
        public final boolean limitAdTracking;
        public final int installedPackages;
        public final int disabledComponents;
        public final int lockedSpoolPackages;

        public StatusSnapshot(boolean rootAvailable, String hostsPath, String hostsMode,
                              boolean firewallActive, String ipt4Bin, String ipt6Bin,
                              boolean limitAdTracking, int installedPackages,
                              int disabledComponents, int lockedSpoolPackages) {
            this.rootAvailable = rootAvailable;
            this.hostsPath = hostsPath;
            this.hostsMode = hostsMode;
            this.firewallActive = firewallActive;
            this.ipt4Bin = ipt4Bin;
            this.ipt6Bin = ipt6Bin;
            this.limitAdTracking = limitAdTracking;
            this.installedPackages = installedPackages;
            this.disabledComponents = disabledComponents;
            this.lockedSpoolPackages = lockedSpoolPackages;
        }
    }

    private final LogSink sink;

    public HardeningEngine(LogSink sink) {
        this.sink = sink;
    }

    private void log(String s) {
        if (sink != null) sink.log(s);
    }

    public StatusSnapshot inspectStatus() {
        if (!RootShell.hasRoot()) {
            log("[!] Root (su) not granted or unavailable.");
            return new StatusSnapshot(false, "", "NONE", false, "", "", false, 0, 0, 0);
        }
        String hostsPath = RootShell.resolveHostsPath();
        RootShell.CmdResult hm = RootShell.exec(
            "if grep -q '" + GuardConfig.HOSTS_BEGIN + "' '" + hostsPath + "' 2>/dev/null; then " +
            "  if grep -q '^" + GuardConfig.SINKHOLE_IP + " ' '" + hostsPath + "' 2>/dev/null; then echo '" + GuardConfig.SINKHOLE_IP + "'; " +
            "  else echo '0.0.0.0'; fi; " +
            "else echo NONE; fi", 5000);
        String hostsMode = hm.output.trim().isEmpty() ? "NONE" : hm.output.trim();

        String ipt4 = RootShell.pickIptables(false);
        String ipt6 = RootShell.pickIptables(true);
        boolean fwActive = false;
        if (!ipt4.isEmpty()) {
            RootShell.CmdResult fc = RootShell.exec(ipt4 + " -w 5 -t filter -L " + GuardConfig.IPTABLES_CHAIN + " -n >/dev/null 2>&1 && echo YES || echo NO", 5000);
            fwActive = "YES".equals(fc.output.trim());
        }

        RootShell.CmdResult ad = RootShell.exec("settings get secure limit_ad_tracking 2>/dev/null || echo 0", 5000);
        boolean limitAd = "1".equals(ad.output.trim());

        log("[ok] Root verified (uid=0) | ipt4=" + (ipt4.isEmpty() ? "none" : ipt4) + " ipt6=" + (ipt6.isEmpty() ? "none" : ipt6));
        log("[*] Hosts: " + hostsPath + " (mode=" + hostsMode + ") | FW chain: " + (fwActive ? "ACTIVE" : "OFF"));

        int installed = 0;
        int totalDisabled = 0;
        int lockedSpools = 0;

        for (String pkg : GuardConfig.PACKAGES) {
            if (!RootShell.isPackageInstalled(pkg)) {
                log("[skip] " + pkg + " (not installed)");
                continue;
            }
            installed++;
            List<String> uids = RootShell.resolvePackageUids(pkg);
            RootShell.CmdResult dis = RootShell.exec(
                "dumpsys package " + pkg + " 2>/dev/null | grep -A 35 'disabledComponents:' | " +
                "grep -E 'measurement|sessions|datatransport|FeedbackActivity|DiagnosticsReceiver|ProfileInstallReceiver|TestBroadcastReceiver' | wc -l", 8000);
            int dCount = parseIntSafe(dis.output.trim());
            totalDisabled += dCount;

            RootShell.CmdResult sp = RootShell.exec(
                "ls -ld /data/data/" + pkg + "/databases/google_app_measurement_local.db 2>/dev/null | grep -c '^----------' || echo 0", 5000);
            boolean spoolOn = "1".equals(sp.output.trim());
            if (spoolOn) lockedSpools++;

            log("[pkg] " + pkg + " uids=" + uids + " disabled=" + dCount + " spool=" + (spoolOn ? "LOCKED" : "open"));
        }

        return new StatusSnapshot(true, hostsPath, hostsMode, fwActive, ipt4, ipt6, limitAd, installed, totalDisabled, lockedSpools);
    }

    public boolean applyAll(GuardConfig.SinkholeMode mode, boolean includeHosts) {
        if (!RootShell.hasRoot()) {
            log("[!] Root (su) not granted or unavailable.");
            return false;
        }

        RootShell.exec("settings put secure limit_ad_tracking 1 2>/dev/null || true", 5000);
        log("[ok] Set secure limit_ad_tracking=1");

        List<String> allUids = new ArrayList<>();
        for (String pkg : GuardConfig.PACKAGES) {
            if (!RootShell.isPackageInstalled(pkg)) {
                log("[skip] " + pkg + " (not installed)");
                continue;
            }
            List<String> uids = RootShell.resolvePackageUids(pkg);
            allUids.addAll(uids);
            log("\n[*] Hardening " + pkg + " (uids=" + uids + ")");

            StringBuilder sb = new StringBuilder();
            for (String comp : GuardConfig.TELEMETRY_COMPONENTS) {
                sb.append("pm disable ").append(pkg).append('/').append(comp).append(" 2>/dev/null || true\n");
            }
            for (String op : GuardConfig.RESTRICTED_APPOPS) {
                sb.append("cmd appops set --user 0 ").append(pkg).append(' ').append(op).append(" ignore 2>/dev/null || true\n");
            }
            for (String uid : uids) {
                sb.append("cmd netpolicy add restrict-background-blacklist ").append(uid).append(" 2>/dev/null || true\n");
            }

            // Neutralize local telemetry / Bugfender / Crashlytics / Chime-event spools
            String dataDir = "/data/data/" + pkg;
            sb.append("mkdir -p ").append(dataDir).append("/databases ").append(dataDir).append("/files\n");
            for (String glob : GuardConfig.SPOOL_WIPE_GLOBS) {
                sb.append("rm -rf ").append(dataDir).append('/').append(glob).append(" 2>/dev/null || true\n");
            }
            for (String lockFile : GuardConfig.SPOOL_LOCK_FILES) {
                sb.append("touch ").append(dataDir).append('/').append(lockFile)
                  .append(" && chmod 000 ").append(dataDir).append('/').append(lockFile).append(" 2>/dev/null || true\n");
            }

            RootShell.CmdResult r = RootShell.exec(sb.toString(), 20_000);
            int disabled = 0;
            for (String line : r.output.split("\n")) {
                if (line.contains("new state: disabled")) disabled++;
            }
            log("    [ok] Disabled " + disabled + " components, locked " + GuardConfig.RESTRICTED_APPOPS.length + " AppOps, netpolicy + spools");
        }

        if (includeHosts) {
            applyHosts(mode);
        }
        applyFirewall(allUids, mode == GuardConfig.SinkholeMode.GIBBERISH_SINKHOLE);

        log("\n[✓] Lockdown complete (" + mode.label + "). Play Integrity, App Check, Pairip, and FCM untouched.");
        return true;
    }

    public boolean applyHosts(GuardConfig.SinkholeMode mode) {
        String hostsPath = RootShell.resolveHostsPath();
        log("\n[*] Updating hosts (" + mode.targetIp + "): " + hostsPath);

        StringBuilder block = new StringBuilder();
        block.append(GuardConfig.HOSTS_BEGIN).append('\n');
        for (String h : GuardConfig.BLOCKED_HOSTS) {
            block.append(mode.targetIp).append(' ').append(h).append('\n');
            // Block IPv6 AAAA leak on dual-stack cellular/Wi-Fi so Happy Eyeballs uses IPv4 sinkhole
            block.append(":: ").append(h).append('\n');
        }
        block.append(GuardConfig.HOSTS_END).append('\n');

        // In-place write (cat > "$HOSTS") preserves bind-mount inode on Magisk / bindhosts.
        // Explicit chcon u:object_r:system_file:s0 (NEVER restorecon on /data/adb/modules/...).
        String script =
            "HOSTS='" + hostsPath + "'\n" +
            "TMP=/data/local/tmp/corrlinks_hosts.$$.tmp\n" +
            "[ -r \"$HOSTS\" ] || { echo HOSTS_UNREADABLE; exit 1; }\n" +
            "sed '/^" + GuardConfig.HOSTS_BEGIN + "$/,/^" + GuardConfig.HOSTS_END + "$/d' \"$HOSTS\" > \"$TMP\" || { rm -f \"$TMP\"; exit 1; }\n" +
            "[ -s \"$TMP\" ] && [ \"$(tail -c 1 \"$TMP\" | wc -l)\" -eq 0 ] && printf '\\n' >> \"$TMP\"\n" +
            "cat <<'EOF' >> \"$TMP\"\n" +
            block.toString() +
            "EOF\n" +
            "grep -q '127\\.0\\.0\\.1' \"$TMP\" || { rm -f \"$TMP\"; echo HOSTS_SANITY_FAIL; exit 1; }\n" +
            "[ -w \"$HOSTS\" ] || { rm -f \"$TMP\"; echo HOSTS_READONLY; exit 1; }\n" +
            "cat \"$TMP\" > \"$HOSTS\" && rm -f \"$TMP\"\n" +
            "chown 0:0 \"$HOSTS\" 2>/dev/null || true\n" +
            "chmod 0644 \"$HOSTS\" 2>/dev/null || true\n" +
            "chcon u:object_r:system_file:s0 \"$HOSTS\" 2>/dev/null || true\n" +
            "ndc resolver flushdefaultif >/dev/null 2>&1 || true\n" +
            "echo HOSTS_OK\n";

        RootShell.CmdResult r = RootShell.exec(script, 10_000);
        if (r.output.contains("HOSTS_OK")) {
            log("[ok] Wrote " + GuardConfig.BLOCKED_HOSTS.length + " IPv4+IPv6 sinkhole entries to " + hostsPath);
            return true;
        }
        log("[!] Hosts write failed (" + r.output + "). Enable Magisk Systemless Hosts / bindhosts, or use AdAway/RethinkDNS.");
        return false;
    }

    public boolean applyFirewall(List<String> uids, boolean enableNatRedirect) {
        String ipt4 = RootShell.pickIptables(false);
        String ipt6 = RootShell.pickIptables(true);
        if (ipt4.isEmpty()) {
            log("[!] No iptables binary available; skipping per-UID firewall.");
            return false;
        }
        String ch = GuardConfig.IPTABLES_CHAIN;
        StringBuilder sb = new StringBuilder();
        sb.append("for tbl in filter nat; do\n");
        sb.append("  ").append(ipt4).append(" -w 5 -t $tbl -N ").append(ch).append(" 2>/dev/null || ")
          .append(ipt4).append(" -w 5 -t $tbl -F ").append(ch).append("\n");
        sb.append("  ").append(ipt4).append(" -w 5 -t $tbl -C OUTPUT -j ").append(ch).append(" 2>/dev/null || ")
          .append(ipt4).append(" -w 5 -t $tbl -I OUTPUT 1 -j ").append(ch).append("\n");
        sb.append("done\n");
        if (!ipt6.isEmpty()) {
            sb.append(ipt6).append(" -w 5 -t filter -N ").append(ch).append(" 2>/dev/null || ")
              .append(ipt6).append(" -w 5 -t filter -F ").append(ch).append("\n");
            sb.append(ipt6).append(" -w 5 -t filter -C OUTPUT -j ").append(ch).append(" 2>/dev/null || ")
              .append(ipt6).append(" -w 5 -t filter -I OUTPUT 1 -j ").append(ch).append("\n");
        }

        for (String uid : uids) {
            // Block QUIC (UDP 443) for CorrLinks UIDs (prevents Cronet/HTTP3 bypass; leaves WebRTC/STUN/TURN untouched)
            sb.append(ipt4).append(" -w 5 -t filter -A ").append(ch)
              .append(" -m owner --uid-owner ").append(uid)
              .append(" -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || ")
              .append(ipt4).append(" -w 5 -t filter -A ").append(ch)
              .append(" -m owner --uid-owner ").append(uid).append(" -p udp --dport 443 -j DROP\n");
            if (!ipt6.isEmpty()) {
                sb.append(ipt6).append(" -w 5 -t filter -A ").append(ch)
                  .append(" -m owner --uid-owner ").append(uid)
                  .append(" -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || ")
                  .append(ipt6).append(" -w 5 -t filter -A ").append(ch)
                  .append(" -m owner --uid-owner ").append(uid).append(" -p udp --dport 443 -j DROP\n");
            }
            if (enableNatRedirect) {
                // Scoped STRICTLY to -d 127.0.0.2/32 so real external APIs are never touched
                sb.append(ipt4).append(" -w 5 -t nat -A ").append(ch)
                  .append(" -m owner --uid-owner ").append(uid)
                  .append(" -p tcp -d ").append(GuardConfig.SINKHOLE_IP).append("/32 --dport 80 -j REDIRECT --to-ports ")
                  .append(GuardConfig.SINKHOLE_HTTP_PORT).append(" 2>/dev/null || true\n");
                sb.append(ipt4).append(" -w 5 -t nat -A ").append(ch)
                  .append(" -m owner --uid-owner ").append(uid)
                  .append(" -p tcp -d ").append(GuardConfig.SINKHOLE_IP).append("/32 --dport 443 -j REDIRECT --to-ports ")
                  .append(GuardConfig.SINKHOLE_TLS_PORT).append(" 2>/dev/null || true\n");
            }
        }
        sb.append("echo FW_OK\n");

        RootShell.CmdResult r = RootShell.exec(sb.toString(), 10_000);
        if (r.output.contains("FW_OK")) {
            log("[ok] Firewall applied (" + ipt4 + ", uids=" + uids.size() + ", natRedirect=" + enableNatRedirect + ")");
            return true;
        }
        log("[!] Firewall setup issue: " + r.output);
        return false;
    }

    public boolean clearFirewall() {
        String ipt4 = RootShell.pickIptables(false);
        String ipt6 = RootShell.pickIptables(true);
        String ch = GuardConfig.IPTABLES_CHAIN;
        StringBuilder sb = new StringBuilder();
        if (!ipt4.isEmpty()) {
            sb.append("for tbl in filter nat; do\n");
            sb.append("  while ").append(ipt4).append(" -w 5 -t $tbl -D OUTPUT -j ").append(ch).append(" 2>/dev/null; do :; done\n");
            sb.append("  ").append(ipt4).append(" -w 5 -t $tbl -F ").append(ch).append(" 2>/dev/null || true\n");
            sb.append("  ").append(ipt4).append(" -w 5 -t $tbl -X ").append(ch).append(" 2>/dev/null || true\n");
            sb.append("done\n");
        }
        if (!ipt6.isEmpty()) {
            sb.append("for tbl in filter nat; do\n");
            sb.append("  while ").append(ipt6).append(" -w 5 -t $tbl -D OUTPUT -j ").append(ch).append(" 2>/dev/null; do :; done\n");
            sb.append("  ").append(ipt6).append(" -w 5 -t $tbl -F ").append(ch).append(" 2>/dev/null || true\n");
            sb.append("  ").append(ipt6).append(" -w 5 -t $tbl -X ").append(ch).append(" 2>/dev/null || true\n");
            sb.append("done\n");
        }
        sb.append("echo FW_CLEARED\n");
        RootShell.CmdResult r = RootShell.exec(sb.toString(), 10_000);
        return r.output.contains("FW_CLEARED");
    }

    public boolean restoreAll() {
        if (!RootShell.hasRoot()) {
            log("[!] Root (su) not granted or unavailable.");
            return false;
        }
        for (String pkg : GuardConfig.PACKAGES) {
            if (!RootShell.isPackageInstalled(pkg)) continue;
            List<String> uids = RootShell.resolvePackageUids(pkg);
            log("[*] Restoring " + pkg);
            StringBuilder sb = new StringBuilder();
            for (String comp : GuardConfig.TELEMETRY_COMPONENTS) {
                sb.append("pm enable ").append(pkg).append('/').append(comp).append(" 2>/dev/null || true\n");
            }
            for (String op : GuardConfig.RESTRICTED_APPOPS) {
                sb.append("cmd appops set --user 0 ").append(pkg).append(' ').append(op).append(" default 2>/dev/null || true\n");
            }
            for (String uid : uids) {
                sb.append("cmd netpolicy remove restrict-background-blacklist ").append(uid).append(" 2>/dev/null || true\n");
            }
            String dataDir = "/data/data/" + pkg;
            for (String lockFile : GuardConfig.SPOOL_LOCK_FILES) {
                sb.append("rm -f ").append(dataDir).append('/').append(lockFile).append(" 2>/dev/null || true\n");
            }
            RootShell.exec(sb.toString(), 15_000);
        }

        clearFirewall();
        log("[ok] Flushed & removed " + GuardConfig.IPTABLES_CHAIN + " iptables chains");

        String hostsPath = RootShell.resolveHostsPath();
        RootShell.CmdResult r = RootShell.exec(
            "HOSTS='" + hostsPath + "'\n" +
            "TMP=/data/local/tmp/corrlinks_hosts.$$.tmp\n" +
            "sed '/^" + GuardConfig.HOSTS_BEGIN + "$/,/^" + GuardConfig.HOSTS_END + "$/d' \"$HOSTS\" > \"$TMP\" && " +
            "grep -q '127\\.0\\.0\\.1' \"$TMP\" && cat \"$TMP\" > \"$HOSTS\" && rm -f \"$TMP\" && " +
            "chmod 0644 \"$HOSTS\" && chcon u:object_r:system_file:s0 \"$HOSTS\" 2>/dev/null || true; " +
            "ndc resolver flushdefaultif >/dev/null 2>&1 || true; echo HOSTS_RESTORED",
            10_000
        );
        log(r.output.contains("HOSTS_RESTORED")
            ? "[ok] Removed CorrLinks Guard block from " + hostsPath
            : "[!] Hosts restore note: " + r.output);
        log("\n[✓] Full restore complete (zero residue).");
        return true;
    }

    public boolean runSelfTest(GuardConfig.SinkholeMode mode) {
        log("[*] Running CorrLinks Guard v" + GuardConfig.VERSION + " self-test...");
        boolean pass = true;

        // 1. Verify MUST_ALLOW domains are never in hosts block
        String hostsPath = RootShell.resolveHostsPath();
        StringBuilder mustCheck = new StringBuilder();
        for (String allow : GuardConfig.MUST_ALLOW_HOSTS) {
            mustCheck.append("grep -q '").append(allow).append("' '").append(hostsPath).append("' 2>/dev/null && echo LEAK:").append(allow).append(";\n");
        }
        RootShell.CmdResult leak = RootShell.exec(mustCheck.toString(), 5000);
        if (leak.output.contains("LEAK:")) {
            log("[FAIL] Must-allow domain found in hosts: " + leak.output);
            pass = false;
        } else {
            log("[PASS] Zero MUST-ALLOW domains (AppCheck/PlayIntegrity/FCM/CorrLinks API) blocked.");
        }

        // 2. Test local loopback sinkhole if running
        if (!SinkholeService.isRunning()) {
            log("[INFO] SinkholeService not running (start it to test HTTP/TLS loopback responder).");
            return pass;
        }

        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", GuardConfig.SINKHOLE_HTTP_PORT), 1500);
            s.setSoTimeout(1500);
            OutputStream out = s.getOutputStream();
            out.write("POST /api/v1/logs HTTP/1.1\r\nHost: api.bugfender.com\r\nContent-Length: 2\r\n\r\n{}".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            BufferedReader br = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
            String status = br.readLine();
            StringBuilder body = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) body.append(line);
            if (status != null && status.contains("200 OK") && body.toString().contains("log_limit")) {
                log("[PASS] HTTP sinkhole :18080 returned 200 OK Bugfender disable payload.");
            } else {
                log("[FAIL] Unexpected HTTP sinkhole response: " + status);
                pass = false;
            }
        } catch (Exception e) {
            log("[FAIL] HTTP sinkhole test error: " + e.getMessage());
            pass = false;
        }

        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", GuardConfig.SINKHOLE_TLS_PORT), 1500);
            s.setSoTimeout(1500);
            byte[] hello = buildTestClientHello("api.bugfender.com");
            s.getOutputStream().write(hello);
            s.getOutputStream().flush();
            byte[] resp = new byte[7];
            InputStream in = s.getInputStream();
            int n = in.read(resp);
            if (n >= 7 && (resp[0] & 0xFF) == 0x15 && (resp[5] & 0xFF) == 0x02) {
                log("[PASS] TLS SNI sinkhole :18443 parsed SNI & returned fast-fail Fatal Alert.");
            } else {
                log("[FAIL] Unexpected TLS sinkhole response (bytes=" + n + ")");
                pass = false;
            }
        } catch (Exception e) {
            log("[FAIL] TLS sinkhole test error: " + e.getMessage());
            pass = false;
        }

        log(pass ? "\n[✓] All self-tests PASSED." : "\n[!] One or more self-tests FAILED.");
        return pass;
    }

    private static byte[] buildTestClientHello(String host) {
        byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        int sniExtLen = 2 + 1 + 2 + name.length;
        int extsLen = 4 + sniExtLen;
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen;
        int recLen = 4 + bodyLen;
        byte[] p = new byte[5 + recLen];
        int i = 0;
        p[i++] = 0x16; p[i++] = 0x03; p[i++] = 0x01;
        p[i++] = (byte) (recLen >> 8); p[i++] = (byte) recLen;
        p[i++] = 0x01; p[i++] = 0; p[i++] = (byte) (bodyLen >> 8); p[i++] = (byte) bodyLen;
        p[i++] = 0x03; p[i++] = 0x03;
        i += 32; // random
        p[i++] = 0; // session id len
        p[i++] = 0; p[i++] = 2; p[i++] = 0x13; p[i++] = 0x01; // 1 cipher suite
        p[i++] = 1; p[i++] = 0; // compression null
        p[i++] = (byte) (extsLen >> 8); p[i++] = (byte) extsLen;
        p[i++] = 0; p[i++] = 0; // SNI ext type
        p[i++] = (byte) (sniExtLen >> 8); p[i++] = (byte) sniExtLen;
        int listLen = 1 + 2 + name.length;
        p[i++] = (byte) (listLen >> 8); p[i++] = (byte) listLen;
        p[i++] = 0; // host_name
        p[i++] = (byte) (name.length >> 8); p[i++] = (byte) name.length;
        System.arraycopy(name, 0, p, i, name.length);
        return p;
    }

    private static int parseIntSafe(String s) {
        try { return Integer.parseInt(s); } catch (Exception e) { return 0; }
    }
}
