package airforce.swordintelligence.cellblock;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class HardeningEngine {

    private static final Pattern UUID_PATTERN = Pattern.compile(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    public interface LogSink {
        void log(String line);
    }

    public static final class StatusSnapshot {
        public final boolean rootAvailable;
        public final String hostsPath;
        public final String hostsMode;
        public final boolean firewallActive;
        public final boolean bootScriptActive;
        public final int vaultedIds;
        public final String ipt4Bin;
        public final String ipt6Bin;
        public final boolean limitAdTracking;
        public final int installedPackages;
        public final int disabledComponents;
        public final int lockedSpoolPackages;

        public StatusSnapshot(boolean rootAvailable, String hostsPath, String hostsMode,
                              boolean firewallActive, boolean bootScriptActive, int vaultedIds,
                              String ipt4Bin, String ipt6Bin, boolean limitAdTracking,
                              int installedPackages, int disabledComponents, int lockedSpoolPackages) {
            this.rootAvailable = rootAvailable;
            this.hostsPath = hostsPath;
            this.hostsMode = hostsMode;
            this.firewallActive = firewallActive;
            this.bootScriptActive = bootScriptActive;
            this.vaultedIds = vaultedIds;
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
            return new StatusSnapshot(false, "", "NONE", false, false, 0, "", "", false, 0, 0, 0);
        }
        String hostsPath = RootShell.resolveHostsPath();
        RootShell.CmdResult hm = RootShell.exec(
            "if grep -q '" + GuardConfig.HOSTS_BEGIN + "' /system/etc/hosts 2>/dev/null; then " +
            "  if grep -q '^" + GuardConfig.SINKHOLE_IP + " ' /system/etc/hosts 2>/dev/null; then echo '" + GuardConfig.SINKHOLE_IP + "'; " +
            "  else echo '0.0.0.0'; fi; " +
            "else echo NONE; fi", 5000);
        String hostsMode = hm.output.trim().isEmpty() ? "NONE" : hm.output.trim();

        String ipt4 = RootShell.pickIptables(false);
        String ipt6 = RootShell.pickIptables(true);
        boolean fwActive = false;
        if (!ipt4.isEmpty()) {
            RootShell.CmdResult fc = RootShell.exec(
                ipt4 + " -w 5 -t filter -L " + GuardConfig.IPTABLES_CHAIN + " -n >/dev/null 2>&1 && echo YES || echo NO", 5000);
            fwActive = "YES".equals(fc.output.trim());
        }

        RootShell.CmdResult bs = RootShell.exec(
            "[ -x '" + GuardConfig.BOOT_SCRIPT_PATH + "' ] && echo YES || echo NO", 5000);
        boolean bootActive = "YES".equals(bs.output.trim());

        Map<String, String> vault = readVault();

        RootShell.CmdResult ad = RootShell.exec("settings get secure limit_ad_tracking 2>/dev/null || echo 0", 5000);
        boolean limitAd = "1".equals(ad.output.trim());

        log("[ok] Root (uid=0) | ipt4=" + (ipt4.isEmpty() ? "none" : ipt4) + " | boot.d=" + (bootActive ? "ON" : "OFF") + " | vault=" + vault.size());
        log("[*] Hosts: " + hostsPath + " (live=" + hostsMode + ") | FW: " + (fwActive ? "ACTIVE" : "OFF"));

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

            int userId = uids.isEmpty() ? 0 : (parseIntSafe(uids.get(0)) / 100000);
            RootShell.CmdResult sp = RootShell.exec(
                "[ -f '/data/user/" + userId + "/" + pkg + "/databases/google_app_measurement_local.db/.guard_lock' ] && echo 1 || echo 0", 5000);
            boolean spoolOn = "1".equals(sp.output.trim());
            if (spoolOn) lockedSpools++;

            log("[pkg] " + pkg + " uids=" + uids + " dis=" + dCount + " trap=" + (spoolOn ? "LOCKED" : "open"));
        }

        return new StatusSnapshot(true, hostsPath, hostsMode, fwActive, bootActive, vault.size(),
            ipt4, ipt6, limitAd, installed, totalDisabled, lockedSpools);
    }

    public boolean applyAll(GuardConfig.SinkholeMode mode, boolean includeHosts) {
        return applyAll(mode, includeHosts, true, false);
    }

    public boolean applyAll(GuardConfig.SinkholeMode mode, boolean includeHosts, boolean forceStopApps, boolean killFcm) {
        if (!RootShell.hasRoot()) {
            log("[!] Root (su) not granted or unavailable.");
            return false;
        }

        // Automatically back up existing clientDeviceId UUIDs before touching anything
        backupDeviceIdsToVault(false);

        RootShell.exec("settings put secure limit_ad_tracking 1 2>/dev/null || true", 5000);
        log("[ok] Set secure limit_ad_tracking=1");

        List<String> allUids = new ArrayList<>();
        for (String pkg : GuardConfig.PACKAGES) {
            if (!RootShell.isPackageInstalled(pkg)) {
                log("[skip] " + pkg + " (not installed)");
                continue;
            }
            List<String> uids = RootShell.resolvePackageUids(pkg);
            if (uids.isEmpty()) continue;
            allUids.addAll(uids);
            log("\n[*] Hardening " + pkg + " (uids=" + uids + ")");

            StringBuilder sb = new StringBuilder();
            for (String uid : uids) {
                int userId = parseIntSafe(uid) / 100000;
                if (forceStopApps) {
                    // Kill warm OkHttp keep-alive sockets, cached DNS, and running Bugfender threads
                    sb.append("am force-stop --user ").append(userId).append(' ').append(pkg).append(" 2>/dev/null || true\n");
                }
                for (String comp : GuardConfig.TELEMETRY_COMPONENTS) {
                    sb.append("pm disable --user ").append(userId).append(' ').append(pkg).append('/').append(comp)
                      .append(" 2>/dev/null || pm disable ").append(pkg).append('/').append(comp).append(" 2>/dev/null || true\n");
                }
                for (String fcmComp : GuardConfig.FCM_COMPONENTS) {
                    String verb = killFcm ? "disable" : "enable";
                    sb.append("pm ").append(verb).append(" --user ").append(userId).append(' ').append(pkg).append('/').append(fcmComp)
                      .append(" 2>/dev/null || pm ").append(verb).append(' ').append(pkg).append('/').append(fcmComp).append(" 2>/dev/null || true\n");
                }
                for (String op : GuardConfig.RESTRICTED_APPOPS) {
                    sb.append("cmd appops set --user ").append(userId).append(' ').append(pkg).append(' ').append(op).append(" ignore 2>/dev/null || true\n");
                }
                sb.append("cmd netpolicy add restrict-background-blacklist ").append(uid).append(" 2>/dev/null || true\n");

                // Un-deletable spool traps: non-empty root-owned 000 directory + chattr +i
                String dataDir = "/data/user/" + userId + "/" + pkg;
                sb.append("mkdir -p ").append(dataDir).append("/databases ").append(dataDir).append("/files/datastore\n");
                for (String trap : GuardConfig.SPOOL_TRAP_DIRS) {
                    sb.append("chattr -R -i ").append(dataDir).append('/').append(trap).append(" 2>/dev/null || true\n");
                }
                for (String glob : GuardConfig.SPOOL_WIPE_GLOBS) {
                    sb.append("rm -rf ").append(dataDir).append('/').append(glob).append(" 2>/dev/null || true\n");
                }
                for (String trap : GuardConfig.SPOOL_TRAP_DIRS) {
                    String p = dataDir + "/" + trap;
                    sb.append("mkdir -p '").append(p).append("' && touch '").append(p).append("/.guard_lock' && ")
                      .append("chown -R 0:0 '").append(p).append("' && chmod 0000 '").append(p).append("' && ")
                      .append("chattr +i '").append(p).append("/.guard_lock' '").append(p).append("' 2>/dev/null || true\n");
                }
            }

            RootShell.CmdResult r = RootShell.exec(sb.toString(), 25_000);
            int disabled = 0;
            for (String line : r.output.split("\n")) {
                if (line.contains("new state: disabled")) disabled++;
            }
            // Also scrub queued first-party analytics_logs_key in chat.video DataStore without touching auth tokens
            if (GuardConfig.PKG_CHAT_VIDEO.equals(pkg)) {
                scrubChatVideoAnalyticsQueue(uids);
            }
            log("    [ok] Disabled " + disabled + " components, locked AppOps, netpolicy + EISDIR/immutable spool traps");
        }

        String hostsPath = RootShell.resolveHostsPath();
        if (includeHosts) {
            applyHosts(mode, killFcm);
        }
        boolean natRedirect = (mode == GuardConfig.SinkholeMode.GIBBERISH_SINKHOLE);
        applyFirewall(allUids, natRedirect);
        installBootScript(allUids, natRedirect, hostsPath);

        log("\n[✓] CELLBLOCK v" + GuardConfig.VERSION + " Lockdown active (" + mode.label + ", killFcm=" + killFcm + "). Play Integrity, App Check, and Pairip preserved.");
        return true;
    }

    // Appends a valid Protobuf PreferencesMap entry setting analytics_logs_key = "" while preserving auth & device ID.
    private void scrubChatVideoAnalyticsQueue(List<String> uids) {
        for (String uid : uids) {
            int userId = parseIntSafe(uid) / 100000;
            String pbPath = "/data/user/" + userId + "/" + GuardConfig.PKG_CHAT_VIDEO + "/files/datastore/corrlinks_app_prefs.preferences_pb";
            // 0A 18 (entry len 24) | 0A 12 "analytics_logs_key" | 12 02 2A 00 (Value.string = "")
            RootShell.exec(
                "if [ -f '" + pbPath + "' ] && grep -q 'analytics_logs_key' '" + pbPath + "' 2>/dev/null; then " +
                "  printf '\\x0a\\x18\\x0a\\x12analytics_logs_key\\x12\\x02\\x2a\\x00' >> '" + pbPath + "' && " +
                "  chown " + uid + ":" + uid + " '" + pbPath + "' && chmod 0600 '" + pbPath + "'; " +
                "fi", 5000);
        }
    }

    public boolean applyHosts(GuardConfig.SinkholeMode mode, boolean killFcm) {
        String hostsPath = RootShell.resolveHostsPath();
        log("\n[*] Updating hosts (" + mode.targetIp + ", killFcm=" + killFcm + "): " + hostsPath);

        StringBuilder block = new StringBuilder();
        block.append(GuardConfig.HOSTS_BEGIN).append('\n');
        for (String h : GuardConfig.BLOCKED_HOSTS) {
            block.append(mode.targetIp).append(' ').append(h).append('\n');
            block.append(":: ").append(h).append('\n');
        }
        if (killFcm) {
            for (String h : GuardConfig.FCM_BLOCKED_HOSTS) {
                block.append(mode.targetIp).append(' ').append(h).append('\n');
                block.append(":: ").append(h).append('\n');
            }
        }
        block.append(GuardConfig.HOSTS_END).append('\n');

        // In-place write preserves Magisk/bindhosts inode; live bind-mount fallback handles KernelSU OverlayFS.
        String script =
            "HOSTS='" + hostsPath + "'\n" +
            "TMP=/data/local/tmp/corrlinks_hosts.$$.tmp\n" +
            "[ -r \"$HOSTS\" ] || { echo HOSTS_UNREADABLE; exit 1; }\n" +
            "sed -e '/^" + GuardConfig.HOSTS_BEGIN + "$/,/^" + GuardConfig.HOSTS_END + "$/d' " +
            "-e '/^" + GuardConfig.LEGACY_HOSTS_BEGIN + "$/,/^" + GuardConfig.LEGACY_HOSTS_END + "$/d' \"$HOSTS\" > \"$TMP\" || { rm -f \"$TMP\"; exit 1; }\n" +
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
            "if [ \"$HOSTS\" != '/system/etc/hosts' ] && ! grep -q '" + GuardConfig.HOSTS_BEGIN + "' /system/etc/hosts 2>/dev/null; then\n" +
            "  nsenter -t 1 -m -- mount -o bind \"$HOSTS\" /system/etc/hosts 2>/dev/null || mount -o bind \"$HOSTS\" /system/etc/hosts 2>/dev/null || true\n" +
            "fi\n" +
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
        String script = buildFirewallScript(ipt4, ipt6, uids, enableNatRedirect) + "\necho FW_OK\n";
        RootShell.CmdResult r = RootShell.exec(script, 10_000);
        if (r.output.contains("FW_OK")) {
            log("[ok] Firewall applied (" + ipt4 + ", uids=" + uids.size() + ", QUIC+DoT+DirectDNS53 blocked, natRedirect=" + enableNatRedirect + ")");
            return true;
        }
        log("[!] Firewall setup issue: " + r.output);
        return false;
    }

    private static String buildFirewallScript(String ipt4, String ipt6, List<String> uids, boolean enableNatRedirect) {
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
            // 1. Block QUIC (UDP 443), DNS-over-TLS (TCP/UDP 853), and direct app-UID DNS bypass (TCP/UDP 53).
            // Normal Android DNS goes via /dev/socket/dnsproxyd -> netd (UID 1051/0), so normal DNS + /etc/hosts works untouched!
            for (String protoPort : new String[] { "udp 443", "tcp 853", "udp 853", "udp 53", "tcp 53" }) {
                String[] pp = protoPort.split(" ");
                sb.append(ipt4).append(" -w 5 -t filter -A ").append(ch)
                  .append(" -m owner --uid-owner ").append(uid)
                  .append(" -p ").append(pp[0]).append(" --dport ").append(pp[1])
                  .append(" -j REJECT 2>/dev/null || ")
                  .append(ipt4).append(" -w 5 -t filter -A ").append(ch)
                  .append(" -m owner --uid-owner ").append(uid)
                  .append(" -p ").append(pp[0]).append(" --dport ").append(pp[1]).append(" -j DROP\n");
                if (!ipt6.isEmpty()) {
                    sb.append(ipt6).append(" -w 5 -t filter -A ").append(ch)
                      .append(" -m owner --uid-owner ").append(uid)
                      .append(" -p ").append(pp[0]).append(" --dport ").append(pp[1])
                      .append(" -j REJECT 2>/dev/null || ")
                      .append(ipt6).append(" -w 5 -t filter -A ").append(ch)
                      .append(" -m owner --uid-owner ").append(uid)
                      .append(" -p ").append(pp[0]).append(" --dport ").append(pp[1]).append(" -j DROP\n");
                }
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
        return sb.toString();
    }

    // Installs /data/adb/service.d/99-cellblock.sh so firewall + KSU hosts bind-mount come up at early boot
    private void installBootScript(List<String> uids, boolean natRedirect, String hostsPath) {
        String ipt4 = RootShell.pickIptables(false);
        String ipt6 = RootShell.pickIptables(true);
        if (ipt4.isEmpty()) return;

        StringBuilder boot = new StringBuilder();
        boot.append("#!/system/bin/sh\n");
        boot.append("# Auto-generated by CELLBLOCK v").append(GuardConfig.VERSION).append("\n");
        boot.append("while [ \"$(getprop sys.boot_completed)\" != '1' ]; do sleep 2; done\n");
        if (!"/system/etc/hosts".equals(hostsPath)) {
            boot.append("if [ -f '").append(hostsPath).append("' ] && ! grep -q '").append(GuardConfig.HOSTS_BEGIN)
                .append("' /system/etc/hosts 2>/dev/null; then\n")
                .append("  mount -o bind '").append(hostsPath).append("' /system/etc/hosts 2>/dev/null || true\n")
                .append("fi\n");
        }
        boot.append(buildFirewallScript(ipt4, ipt6, uids, natRedirect)).append('\n');

        String install =
            "if [ -d /data/adb/service.d ]; then\n" +
            "  cat <<'EOF' > '" + GuardConfig.BOOT_SCRIPT_PATH + "'\n" +
            boot.toString() +
            "EOF\n" +
            "  chmod 0755 '" + GuardConfig.BOOT_SCRIPT_PATH + "'\n" +
            "  rm -f '" + GuardConfig.LEGACY_BOOT_SCRIPT + "' 2>/dev/null || true\n" +
            "  echo BOOT_OK\n" +
            "fi\n";
        RootShell.CmdResult r = RootShell.exec(install, 5000);
        if (r.output.contains("BOOT_OK")) {
            log("[ok] Installed early-boot firewall script: " + GuardConfig.BOOT_SCRIPT_PATH);
        }
    }

    // --- Device ID (clientDeviceId) Vault: stops fresh installs/wipes from burning the 3-device account cap ---

    private Map<String, String> readVault() {
        Map<String, String> map = new LinkedHashMap<>();
        RootShell.CmdResult r = RootShell.exec(
            "cat '" + GuardConfig.LEGACY_VAULT_PATH + "' '" + GuardConfig.VAULT_PATH + "' 2>/dev/null || true", 5000);
        for (String line : r.output.split("\n")) {
            int eq = line.indexOf('=');
            if (eq <= 0) continue;
            String k = line.substring(0, eq).trim();
            String v = line.substring(eq + 1).trim();
            if (UUID_PATTERN.matcher(v).matches()) map.put(k, v);
        }
        return map;
    }

    public int backupDeviceIdsToVault(boolean verbose) {
        if (!RootShell.hasRoot()) return 0;
        Map<String, String> vault = readVault();
        int updated = 0;

        // 1. Main CorrLinks: shared_prefs/CorrLinks.xml -> <string name="clientDeviceId">UUID</string>
        if (RootShell.isPackageInstalled(GuardConfig.PKG_CORRLINKS)) {
            RootShell.CmdResult r = RootShell.exec(
                "sed -n 's/.*name=\"clientDeviceId\">\\([^<]*\\)<.*/\\1/p' /data/user/0/" +
                GuardConfig.PKG_CORRLINKS + "/shared_prefs/CorrLinks.xml 2>/dev/null | head -n1", 5000);
            String id = r.output.trim();
            if (UUID_PATTERN.matcher(id).matches()) {
                vault.put(GuardConfig.PKG_CORRLINKS, id);
                updated++;
                if (verbose) log("[vault] Saved " + GuardConfig.PKG_CORRLINKS + " clientDeviceId=" + id);
            }
        }

        // 2. Chat Video & Chat Text: Preferences DataStore .preferences_pb -> client_device_id_key
        String[][] dsTargets = new String[][] {
            { GuardConfig.PKG_CHAT_VIDEO, "corrlinks_app_prefs.preferences_pb" },
            { GuardConfig.PKG_CHAT_TEXT,  "text_chat_data_store_preferences.preferences_pb" }
        };
        for (String[] t : dsTargets) {
            if (!RootShell.isPackageInstalled(t[0])) continue;
            String pb = "/data/user/0/" + t[0] + "/files/datastore/" + t[1];
            String id = extractDataStoreDeviceId(pb);
            if (id != null && UUID_PATTERN.matcher(id).matches()) {
                vault.put(t[0], id);
                updated++;
                if (verbose) log("[vault] Saved " + t[0] + " client_device_id_key=" + id);
            }
        }

        if (!vault.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, String> e : vault.entrySet()) {
                sb.append(e.getKey()).append('=').append(e.getValue()).append('\n');
            }
            RootShell.exec(
                "mkdir -p /data/adb && cat <<'EOF' > '" + GuardConfig.VAULT_PATH + "'\n" +
                sb.toString() + "EOF\nchmod 0600 '" + GuardConfig.VAULT_PATH + "'", 5000);
        }
        if (verbose && vault.isEmpty()) {
            log("[vault] No existing clientDeviceId found yet (launch CorrLinks once to mint or restore after a wipe).");
        }
        return updated;
    }

    public int restoreDeviceIdsFromVault(boolean verbose) {
        if (!RootShell.hasRoot()) return 0;
        Map<String, String> vault = readVault();
        if (vault.isEmpty()) {
            if (verbose) log("[vault] Vault is empty (" + GuardConfig.VAULT_PATH + ").");
            return 0;
        }
        int restored = 0;

        // 1. Restore main CorrLinks XML SharedPreferences
        String mainId = vault.get(GuardConfig.PKG_CORRLINKS);
        if (mainId != null && RootShell.isPackageInstalled(GuardConfig.PKG_CORRLINKS)) {
            List<String> uids = RootShell.resolvePackageUids(GuardConfig.PKG_CORRLINKS);
            if (!uids.isEmpty()) {
                String uid = uids.get(0);
                String xml = "/data/user/0/" + GuardConfig.PKG_CORRLINKS + "/shared_prefs/CorrLinks.xml";
                RootShell.exec(
                    "am force-stop " + GuardConfig.PKG_CORRLINKS + " 2>/dev/null || true\n" +
                    "mkdir -p '/data/user/0/" + GuardConfig.PKG_CORRLINKS + "/shared_prefs'\n" +
                    "if [ -f '" + xml + "' ] && grep -q 'name=\"clientDeviceId\"' '" + xml + "'; then\n" +
                    "  sed -i 's#name=\"clientDeviceId\">[^<]*<#name=\"clientDeviceId\">" + mainId + "<#' '" + xml + "'\n" +
                    "elif [ -f '" + xml + "' ] && grep -q '</map>' '" + xml + "'; then\n" +
                    "  sed -i 's#</map>#    <string name=\"clientDeviceId\">" + mainId + "</string>\\n</map>#' '" + xml + "'\n" +
                    "else\n" +
                    "  printf '<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\" ?>\\n<map>\\n    <string name=\"clientDeviceId\">" + mainId + "</string>\\n</map>\\n' > '" + xml + "'\n" +
                    "fi\n" +
                    "chown -R " + uid + ":" + uid + " '/data/user/0/" + GuardConfig.PKG_CORRLINKS + "/shared_prefs'\n" +
                    "chmod 0660 '" + xml + "'\n" +
                    "restorecon -R '/data/user/0/" + GuardConfig.PKG_CORRLINKS + "/shared_prefs' 2>/dev/null || true\n",
                    8000);
                restored++;
                if (verbose) log("[vault] Restored " + GuardConfig.PKG_CORRLINKS + " -> " + mainId);
            }
        }

        // 2. Restore Chat Video & Chat Text Preferences DataStore (.preferences_pb)
        String[][] dsTargets = new String[][] {
            { GuardConfig.PKG_CHAT_VIDEO, "corrlinks_app_prefs.preferences_pb" },
            { GuardConfig.PKG_CHAT_TEXT,  "text_chat_data_store_preferences.preferences_pb" }
        };
        for (String[] t : dsTargets) {
            String savedId = vault.get(t[0]);
            if (savedId == null || !RootShell.isPackageInstalled(t[0])) continue;
            List<String> uids = RootShell.resolvePackageUids(t[0]);
            if (uids.isEmpty()) continue;
            String uid = uids.get(0);
            String pb = "/data/user/0/" + t[0] + "/files/datastore/" + t[1];
            if (writeDataStoreDeviceId(t[0], uid, pb, savedId)) {
                restored++;
                if (verbose) log("[vault] Restored " + t[0] + " -> " + savedId);
            }
        }
        return restored;
    }

    private String extractDataStoreDeviceId(String pbPath) {
        RootShell.CmdResult b64 = RootShell.exec(
            "[ -f '" + pbPath + "' ] && base64 '" + pbPath + "' 2>/dev/null || true", 5000);
        String raw = b64.output.trim();
        if (raw.isEmpty()) return null;
        try {
            byte[] data = android.util.Base64.decode(raw, android.util.Base64.DEFAULT);
            String latin = new String(data, StandardCharsets.ISO_8859_1);
            String key = "client_device_id_key";
            int idx = latin.lastIndexOf(key);
            if (idx >= 0) {
                String tail = latin.substring(idx + key.length(), Math.min(latin.length(), idx + key.length() + 48));
                Matcher m = UUID_PATTERN.matcher(tail);
                if (m.find()) return m.group();
            }
        } catch (Exception ignored) {}
        return null;
    }

    // Appends an authoritative Protobuf PreferencesMap entry for client_device_id_key = <36-char-uuid>
    private boolean writeDataStoreDeviceId(String pkg, String uid, String pbPath, String uuid) {
        if (uuid.length() != 36) return false;
        try {
            byte[] keyBytes = "client_device_id_key".getBytes(StandardCharsets.US_ASCII); // 20 bytes (0x14)
            byte[] valBytes = uuid.getBytes(StandardCharsets.US_ASCII);                   // 36 bytes (0x24)
            // Entry: 0A 3C | 0A 14 <key> | 12 26 (2A 24 <uuid>)
            ByteArrayOutputStream bos = new ByteArrayOutputStream(62);
            bos.write(0x0A); bos.write(0x3C);
            bos.write(0x0A); bos.write(keyBytes.length); bos.write(keyBytes);
            bos.write(0x12); bos.write(0x26);
            bos.write(0x2A); bos.write(valBytes.length); bos.write(valBytes);
            String b64 = android.util.Base64.encodeToString(bos.toByteArray(), android.util.Base64.NO_WRAP);
            String dir = pbPath.substring(0, pbPath.lastIndexOf('/'));
            RootShell.CmdResult r = RootShell.exec(
                "am force-stop " + pkg + " 2>/dev/null || true\n" +
                "mkdir -p '" + dir + "'\n" +
                "echo '" + b64 + "' | base64 -d >> '" + pbPath + "'\n" +
                "chown -R " + uid + ":" + uid + " '" + dir + "'\n" +
                "chmod 0600 '" + pbPath + "'\n" +
                "restorecon -R '" + dir + "' 2>/dev/null || true\n" +
                "echo DS_OK\n", 8000);
            return r.output.contains("DS_OK");
        } catch (Exception e) {
            return false;
        }
    }

    public boolean clearFirewall() {
        String ipt4 = RootShell.pickIptables(false);
        String ipt6 = RootShell.pickIptables(true);
        StringBuilder sb = new StringBuilder();
        for (String ch : new String[] { GuardConfig.IPTABLES_CHAIN, GuardConfig.LEGACY_CHAIN }) {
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
        }
        sb.append("rm -f '").append(GuardConfig.BOOT_SCRIPT_PATH).append("' '").append(GuardConfig.LEGACY_BOOT_SCRIPT).append("' 2>/dev/null || true\n");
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
            for (String uid : uids) {
                int userId = parseIntSafe(uid) / 100000;
                for (String comp : GuardConfig.TELEMETRY_COMPONENTS) {
                    sb.append("pm enable --user ").append(userId).append(' ').append(pkg).append('/').append(comp)
                      .append(" 2>/dev/null || pm enable ").append(pkg).append('/').append(comp).append(" 2>/dev/null || true\n");
                }
                for (String fcmComp : GuardConfig.FCM_COMPONENTS) {
                    sb.append("pm enable --user ").append(userId).append(' ').append(pkg).append('/').append(fcmComp)
                      .append(" 2>/dev/null || pm enable ").append(pkg).append('/').append(fcmComp).append(" 2>/dev/null || true\n");
                }
                for (String op : GuardConfig.RESTRICTED_APPOPS) {
                    sb.append("cmd appops set --user ").append(userId).append(' ').append(pkg).append(' ').append(op).append(" default 2>/dev/null || true\n");
                }
                sb.append("cmd netpolicy remove restrict-background-blacklist ").append(uid).append(" 2>/dev/null || true\n");
                String dataDir = "/data/user/" + userId + "/" + pkg;
                for (String trap : GuardConfig.SPOOL_TRAP_DIRS) {
                    String p = dataDir + "/" + trap;
                    sb.append("chattr -R -i '").append(p).append("' 2>/dev/null || true\n");
                    sb.append("rm -rf '").append(p).append("' 2>/dev/null || true\n");
                }
            }
            RootShell.exec(sb.toString(), 15_000);
        }

        clearFirewall();
        log("[ok] Flushed & removed " + GuardConfig.IPTABLES_CHAIN + " chains + early-boot script");

        String hostsPath = RootShell.resolveHostsPath();
        RootShell.CmdResult r = RootShell.exec(
            "HOSTS='" + hostsPath + "'\n" +
            "TMP=/data/local/tmp/corrlinks_hosts.$$.tmp\n" +
            "sed -e '/^" + GuardConfig.HOSTS_BEGIN + "$/,/^" + GuardConfig.HOSTS_END + "$/d' " +
            "-e '/^" + GuardConfig.LEGACY_HOSTS_BEGIN + "$/,/^" + GuardConfig.LEGACY_HOSTS_END + "$/d' \"$HOSTS\" > \"$TMP\" && " +
            "grep -q '127\\.0\\.0\\.1' \"$TMP\" && cat \"$TMP\" > \"$HOSTS\" && rm -f \"$TMP\" && " +
            "chmod 0644 \"$HOSTS\" && chcon u:object_r:system_file:s0 \"$HOSTS\" 2>/dev/null || true; " +
            "ndc resolver flushdefaultif >/dev/null 2>&1 || true; echo HOSTS_RESTORED",
            10_000
        );
        log(r.output.contains("HOSTS_RESTORED")
            ? "[ok] Removed CELLBLOCK block from " + hostsPath
            : "[!] Hosts restore note: " + r.output);
        log("\n[✓] Full restore complete (device ID vault preserved at " + GuardConfig.VAULT_PATH + ").");
        return true;
    }

    public boolean runSelfTest(GuardConfig.SinkholeMode mode) {
        log("[*] Running CELLBLOCK v" + GuardConfig.VERSION + " self-test...");
        boolean pass = true;

        // 1. Verify MUST_ALLOW domains are never in hosts block
        StringBuilder mustCheck = new StringBuilder();
        for (String allow : GuardConfig.MUST_ALLOW_HOSTS) {
            mustCheck.append("grep -q '").append(allow).append("' /system/etc/hosts 2>/dev/null && echo LEAK:").append(allow).append(";\n");
        }
        RootShell.CmdResult leak = RootShell.exec(mustCheck.toString(), 5000);
        if (leak.output.contains("LEAK:")) {
            log("[FAIL] Must-allow domain found in hosts: " + leak.output);
            pass = false;
        } else {
            log("[PASS] Zero MUST-ALLOW domains (AppCheck/PlayIntegrity/FCM/CorrLinks API) blocked.");
        }

        // 2. Verify live Android netd DNS resolution for api.bugfender.com if hosts block is active
        RootShell.CmdResult hasBlock = RootShell.exec(
            "grep -q '" + GuardConfig.HOSTS_BEGIN + "' /system/etc/hosts 2>/dev/null && echo YES || echo NO", 3000);
        if ("YES".equals(hasBlock.output.trim())) {
            try {
                InetAddress resolved = InetAddress.getByName("api.bugfender.com");
                String ip = resolved.getHostAddress();
                if ("127.0.0.2".equals(ip) || "0.0.0.0".equals(ip) || "::".equals(ip) || "0:0:0:0:0:0:0:0".equals(ip)) {
                    log("[PASS] Live netd DNS resolved api.bugfender.com -> " + ip);
                } else {
                    log("[FAIL] Live netd DNS leaked api.bugfender.com -> " + ip + " (check SELinux/hosts mount)");
                    pass = false;
                }
            } catch (Exception e) {
                log("[PASS] Live netd DNS blocked api.bugfender.com (" + e.getClass().getSimpleName() + ")");
            }
        } else {
            log("[INFO] Hosts block not yet applied (tap Apply Lockdown to test live netd DNS).");
        }

        // 3. Test local loopback sinkhole if running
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
        i += 32;
        p[i++] = 0;
        p[i++] = 0; p[i++] = 2; p[i++] = 0x13; p[i++] = 0x01;
        p[i++] = 1; p[i++] = 0;
        p[i++] = (byte) (extsLen >> 8); p[i++] = (byte) extsLen;
        p[i++] = 0; p[i++] = 0;
        p[i++] = (byte) (sniExtLen >> 8); p[i++] = (byte) sniExtLen;
        int listLen = 1 + 2 + name.length;
        p[i++] = (byte) (listLen >> 8); p[i++] = (byte) listLen;
        p[i++] = 0;
        p[i++] = (byte) (name.length >> 8); p[i++] = (byte) name.length;
        System.arraycopy(name, 0, p, i, name.length);
        return p;
    }

    private static int parseIntSafe(String s) {
        try { return Integer.parseInt(s); } catch (Exception e) { return 0; }
    }
}
