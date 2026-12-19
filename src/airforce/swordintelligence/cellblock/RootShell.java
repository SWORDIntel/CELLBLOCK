package airforce.swordintelligence.cellblock;

import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public final class RootShell {
    public static final long DEFAULT_TIMEOUT_MS = 15_000L;

    public static final class CmdResult {
        public final int exitCode;
        public final String output;
        public final boolean timedOut;

        public CmdResult(int exitCode, String output, boolean timedOut) {
            this.exitCode = exitCode;
            this.output = output;
            this.timedOut = timedOut;
        }

        public boolean ok() {
            return !timedOut && exitCode == 0;
        }
    }

    private RootShell() {}

    public static CmdResult exec(String script) {
        return exec(script, DEFAULT_TIMEOUT_MS);
    }

    public static CmdResult exec(String script, long timeoutMs) {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder("su");
            pb.redirectErrorStream(true);
            p = pb.start();

            try (DataOutputStream os = new DataOutputStream(p.getOutputStream())) {
                os.write((script + "\nexit\n").getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            final Process proc = p;
            final StringBuilder sb = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        sb.append(line).append('\n');
                    }
                } catch (Exception ignored) {}
            }, "su-reader");
            reader.setDaemon(true);
            reader.start();

            boolean finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                p.destroyForcibly();
                reader.join(500);
                return new CmdResult(-1, sb.toString().trim(), true);
            }
            reader.join(1000);
            return new CmdResult(p.exitValue(), sb.toString().trim(), false);
        } catch (Exception e) {
            if (p != null) p.destroyForcibly();
            return new CmdResult(-1, "su exec error: " + e.getMessage(), false);
        }
    }

    public static boolean hasRoot() {
        CmdResult r = exec("id", 5000);
        return r.ok() && r.output.contains("uid=0");
    }

    // Galaxy A12 / Magisk / KernelSU / bindhosts systemless hosts resolver.
    public static String resolveHostsPath() {
        CmdResult r = exec(
            "for p in /data/adb/modules/hosts/system/etc/hosts " +
            "/data/adb/modules/bindhosts/system/etc/hosts " +
            "/data/adb/bindhosts/hosts; do " +
            "  if [ -f \"$p\" ]; then " +
            "    moddir=\"${p%/system/etc/hosts}\"; " +
            "    if [ \"$moddir\" != \"$p\" ] && { [ -e \"$moddir/disable\" ] || [ -e \"$moddir/remove\" ]; }; then continue; fi; " +
            "    echo \"$p\"; exit 0; " +
            "  fi; " +
            "done; " +
            "for d in /data/adb/modules/*; do " +
            "  [ -d \"$d\" ] || continue; " +
            "  [ -e \"$d/disable\" ] || [ -e \"$d/remove\" ] && continue; " +
            "  if [ -f \"$d/system/etc/hosts\" ]; then echo \"$d/system/etc/hosts\"; exit 0; fi; " +
            "done; " +
            "echo /system/etc/hosts",
            5000
        );
        String out = r.output.trim();
        return out.isEmpty() ? "/system/etc/hosts" : out;
    }

    public static boolean isPackageInstalled(String pkg) {
        CmdResult r = exec("pm path " + pkg + " 2>/dev/null", 5000);
        return r.ok() && r.output.contains("package:");
    }

    // Fast multi-user / Samsung Secure Folder aware UID lookup.
    public static List<String> resolvePackageUids(String pkg) {
        CmdResult r = exec(
            "found=''; " +
            "for d in /data/user/*/" + pkg + "; do " +
            "  [ -d \"$d\" ] || continue; " +
            "  u=$(stat -c %u \"$d\" 2>/dev/null); " +
            "  case \"$u\" in ''|*[!0-9]*) ;; *) found=\"$found $u\" ;; esac; " +
            "done; " +
            "if [ -z \"$found\" ]; then " +
            "  u=$(pm list packages -U --user 0 " + pkg + " 2>/dev/null | sed -n 's/^package:" + pkg + " uid:\\([0-9][0-9]*\\).*/\\1/p' | head -n 1); " +
            "  [ -n \"$u\" ] && found=\"$u\"; " +
            "fi; " +
            "if [ -z \"$found\" ]; then " +
            "  u=$(dumpsys package " + pkg + " 2>/dev/null | grep -m1 -E 'userId=|appId=' | sed 's/.*\\(userId\\|appId\\)=\\([0-9]*\\).*/\\2/'); " +
            "  [ -n \"$u\" ] && found=\"$u\"; " +
            "fi; " +
            "echo \"$found\"",
            8000
        );
        Set<String> set = new LinkedHashSet<>();
        for (String tok : r.output.trim().split("\\s+")) {
            if (tok.matches("[0-9]+")) set.add(tok);
        }
        return new ArrayList<>(set);
    }

    // Auto-detect iptables-legacy vs iptables vs iptables-nft (Galaxy A12 kernel 4.19 uses iptables-legacy).
    public static String pickIptables(boolean ipv6) {
        String cands = ipv6
            ? "ip6tables-legacy ip6tables ip6tables-nft"
            : "iptables-legacy iptables iptables-nft";
        CmdResult r = exec(
            "for b in " + cands + "; do " +
            "  command -v \"$b\" >/dev/null 2>&1 || continue; " +
            "  if \"$b\" -w 5 -t filter -L OUTPUT -n 2>/dev/null | grep -Eq 'bw_OUTPUT|oem_out|fw_OUTPUT'; then echo \"$b\"; exit 0; fi; " +
            "done; " +
            "for b in " + cands + "; do " +
            "  command -v \"$b\" >/dev/null 2>&1 || continue; " +
            "  if \"$b\" -w 5 -t filter -L OUTPUT -n >/dev/null 2>&1; then echo \"$b\"; exit 0; fi; " +
            "done",
            5000
        );
        return r.output.trim();
    }
}
