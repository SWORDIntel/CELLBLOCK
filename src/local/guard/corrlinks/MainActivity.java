package local.guard.corrlinks;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.ArrayDeque;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    private static final int MAX_LOG_LINES = 400;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ArrayDeque<String> logLines = new ArrayDeque<>(MAX_LOG_LINES);

    private TextView summaryView;
    private TextView logView;
    private ScrollView scrollView;
    private Button btnApply;
    private Button btnRestore;
    private Button btnSinkhole;
    private Button btnSelfTest;
    private Button btnRefresh;
    private Button btnClear;
    private RadioButton rbSinkhole;
    private RadioButton rbHardBlock;

    private volatile HardeningEngine.StatusSnapshot lastStatus;
    private GuardConfig.SinkholeMode currentMode = GuardConfig.SinkholeMode.GIBBERISH_SINKHOLE;

    private final BroadcastReceiver sinkholeReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!SinkholeService.ACTION_EVENT.equals(intent.getAction())) return;
            String line = intent.getStringExtra(SinkholeService.EXTRA_EVENT_LINE);
            if (line != null && !line.isEmpty()) appendLog(line);
            updateSummaryCard();
            updateSinkholeButton();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        SharedPreferences prefs = getSharedPreferences(GuardConfig.PREFS_NAME, MODE_PRIVATE);
        currentMode = GuardConfig.SinkholeMode.fromName(prefs.getString(GuardConfig.PREF_MODE, null));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#111318"));
        int pad = dp(14);
        root.setPadding(pad, dp(32), pad, pad);

        TextView title = new TextView(this);
        title.setText("CorrLinks Guard v" + GuardConfig.VERSION);
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 19);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        summaryView = new TextView(this);
        summaryView.setBackgroundColor(Color.parseColor("#181C24"));
        summaryView.setTextColor(Color.parseColor("#B8C4D4"));
        summaryView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        summaryView.setTypeface(Typeface.MONOSPACE);
        summaryView.setPadding(dp(10), dp(8), dp(10), dp(8));
        LinearLayout.LayoutParams sumLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sumLp.topMargin = dp(8);
        sumLp.bottomMargin = dp(8);
        summaryView.setLayoutParams(sumLp);
        root.addView(summaryView);

        RadioGroup modeGroup = new RadioGroup(this);
        modeGroup.setOrientation(LinearLayout.HORIZONTAL);
        rbSinkhole = new RadioButton(this);
        rbSinkhole.setText("127.0.0.2 Sinkhole");
        rbSinkhole.setTextColor(Color.WHITE);
        rbSinkhole.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        rbHardBlock = new RadioButton(this);
        rbHardBlock.setText("0.0.0.0 Hard Block");
        rbHardBlock.setTextColor(Color.WHITE);
        rbHardBlock.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        modeGroup.addView(rbSinkhole);
        modeGroup.addView(rbHardBlock);
        if (currentMode == GuardConfig.SinkholeMode.HARD_BLOCK) rbHardBlock.setChecked(true);
        else rbSinkhole.setChecked(true);
        modeGroup.setOnCheckedChangeListener((g, id) -> {
            currentMode = (id == rbHardBlock.getId())
                ? GuardConfig.SinkholeMode.HARD_BLOCK
                : GuardConfig.SinkholeMode.GIBBERISH_SINKHOLE;
            prefs.edit().putString(GuardConfig.PREF_MODE, currentMode.name()).apply();
            updateSummaryCard();
        });
        root.addView(modeGroup);

        btnApply = makeButton("Apply Lockdown", "#1F6FEB");
        btnRestore = makeButton("Restore Defaults", "#8B2635");
        btnSinkhole = makeButton("Start Sinkhole", "#1B7F5C");
        btnSelfTest = makeButton("Self-Test", "#3B4252");
        btnRefresh = makeButton("Refresh Status", "#232A36");
        btnClear = makeButton("Clear Log", "#232A36");

        root.addView(makeRow(btnApply, btnRestore));
        root.addView(makeRow(btnSinkhole, btnSelfTest));
        root.addView(makeRow(btnRefresh, btnClear));

        scrollView = new ScrollView(this);
        scrollView.setBackgroundColor(Color.parseColor("#0B0D11"));
        LinearLayout.LayoutParams svParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1.0f);
        svParams.topMargin = dp(8);
        scrollView.setLayoutParams(svParams);

        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#D1E7DD"));
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setPadding(dp(8), dp(8), dp(8), dp(8));
        scrollView.addView(logView);
        root.addView(scrollView);

        setContentView(root);

        btnApply.setOnClickListener(v -> runTask(() -> {
            if (currentMode == GuardConfig.SinkholeMode.GIBBERISH_SINKHOLE && !SinkholeService.isRunning()) {
                startSinkholeService();
            }
            HardeningEngine eng = new HardeningEngine(this::appendLog);
            eng.applyAll(currentMode, true);
            lastStatus = eng.inspectStatus();
            mainHandler.post(this::updateSummaryCard);
        }));

        btnRestore.setOnClickListener(v -> runTask(() -> {
            stopSinkholeService();
            HardeningEngine eng = new HardeningEngine(this::appendLog);
            eng.restoreAll();
            lastStatus = eng.inspectStatus();
            mainHandler.post(this::updateSummaryCard);
        }));

        btnSinkhole.setOnClickListener(v -> {
            if (SinkholeService.isRunning()) stopSinkholeService();
            else startSinkholeService();
            mainHandler.postDelayed(() -> {
                updateSinkholeButton();
                updateSummaryCard();
            }, 300);
        });

        btnSelfTest.setOnClickListener(v -> runTask(() -> {
            HardeningEngine eng = new HardeningEngine(this::appendLog);
            eng.runSelfTest(currentMode);
            mainHandler.post(this::updateSummaryCard);
        }));

        btnRefresh.setOnClickListener(v -> runTask(() -> {
            HardeningEngine eng = new HardeningEngine(this::appendLog);
            lastStatus = eng.inspectStatus();
            mainHandler.post(this::updateSummaryCard);
        }));

        btnClear.setOnClickListener(v -> clearLog());

        updateSinkholeButton();
        updateSummaryCard();
        runTask(() -> {
            HardeningEngine eng = new HardeningEngine(this::appendLog);
            lastStatus = eng.inspectStatus();
            mainHandler.post(this::updateSummaryCard);
        });
    }

    @Override
    protected void onStart() {
        super.onStart();
        IntentFilter filter = new IntentFilter(SinkholeService.ACTION_EVENT);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(sinkholeReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(sinkholeReceiver, filter);
        }
        updateSinkholeButton();
        updateSummaryCard();
    }

    @Override
    protected void onStop() {
        super.onStop();
        try { unregisterReceiver(sinkholeReceiver); } catch (Exception ignored) {}
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private void startSinkholeService() {
        Intent i = new Intent(this, SinkholeService.class);
        i.setAction(SinkholeService.ACTION_START);
        startForegroundService(i);
    }

    private void stopSinkholeService() {
        Intent i = new Intent(this, SinkholeService.class);
        i.setAction(SinkholeService.ACTION_STOP);
        startService(i);
    }

    private LinearLayout makeRow(Button left, Button right) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = dp(6);
        row.setLayoutParams(rowLp);

        LinearLayout.LayoutParams lLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lLp.rightMargin = dp(4);
        left.setLayoutParams(lLp);

        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rLp.leftMargin = dp(4);
        right.setLayoutParams(rLp);

        row.addView(left);
        row.addView(right);
        return row;
    }

    private Button makeButton(String label, String hexBg) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setBackgroundColor(Color.parseColor(hexBg));
        return b;
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private void setBusy(boolean busy) {
        mainHandler.post(() -> {
            btnApply.setEnabled(!busy);
            btnRestore.setEnabled(!busy);
            btnSelfTest.setEnabled(!busy);
            btnRefresh.setEnabled(!busy);
        });
    }

    private void updateSinkholeButton() {
        boolean running = SinkholeService.isRunning();
        btnSinkhole.setText(running ? "Stop Sinkhole" : "Start Sinkhole");
        btnSinkhole.setBackgroundColor(Color.parseColor(running ? "#9A6700" : "#1B7F5C"));
    }

    private void updateSummaryCard() {
        HardeningEngine.StatusSnapshot s = lastStatus;
        String rootStr = s == null ? "..." : (s.rootAvailable ? "OK" : "NO");
        String hostsStr = s == null ? "..." : s.hostsMode;
        String fwStr = s == null ? "..." : (s.firewallActive ? "ON" : "OFF");
        String pkgsStr = s == null ? "..." : (s.installedPackages + " (dis=" + s.disabledComponents + ", spool=" + s.lockedSpoolPackages + ")");
        String sinkStr = SinkholeService.isRunning()
            ? "RUNNING (HTTP:" + SinkholeService.getHttpHits() + " TLS:" + SinkholeService.getTlsHits() + ")"
            : "STOPPED (HTTP:" + SinkholeService.getHttpHits() + " TLS:" + SinkholeService.getTlsHits() + ")";
        summaryView.setText(
            "Root: " + rootStr + " | Hosts: " + hostsStr + " | FW: " + fwStr + "\n" +
            "Sinkhole: " + sinkStr + "\n" +
            "CorrLinks Pkgs: " + pkgsStr + " | Mode: " + currentMode.targetIp
        );
    }

    private void clearLog() {
        mainHandler.post(() -> {
            logLines.clear();
            logView.setText("");
        });
    }

    private void appendLog(String line) {
        mainHandler.post(() -> {
            for (String part : line.split("\n")) {
                if (logLines.size() >= MAX_LOG_LINES) logLines.removeFirst();
                logLines.addLast(part);
            }
            StringBuilder sb = new StringBuilder();
            for (String l : logLines) sb.append(l).append('\n');
            logView.setText(sb.toString());
            scrollView.post(() -> scrollView.fullScroll(ScrollView.FOCUS_DOWN));
        });
    }

    private void runTask(Runnable task) {
        setBusy(true);
        executor.execute(() -> {
            try {
                task.run();
            } catch (Exception e) {
                appendLog("[ERROR] " + e.getMessage());
            } finally {
                setBusy(false);
            }
        });
    }
}
