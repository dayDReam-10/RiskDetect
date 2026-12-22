package com.example.riskdetect;

import android.os.Handler;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;

final class ReportReader implements Runnable {
    interface Listener {
        void onReport(ReportItem item);
    }

    private static final String Tag = "RiskDetectReportReader";
    private final Handler mainHandler;
    private final Listener listener;
    private volatile Process process;
    private volatile boolean running;

    ReportReader(Handler mainHandler, Listener listener) {
        this.mainHandler = mainHandler;
        this.listener = listener;
    }

    boolean isRunning() {
        return running;
    }

    void start(ExecutorService executor) {
        if (running) {
            return;
        }
        running = true;
        executor.execute(this);
    }

    void stop() {
        running = false;
        Process current = process;
        if (current != null) {
            current.destroy();
        }
    }

    @Override
    public void run() {
        try {
            String since = new SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)
                    .format(new Date());
            ProcessBuilder builder = new ProcessBuilder(
                    "su", "-c",
                    "exec logcat -v raw -s RiskDetectEvent:V -T '" + since + "'");
            builder.redirectErrorStream(true);
            Process current = builder.start();
            process = current;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    current.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while (running && (line = reader.readLine()) != null) {
                    int start = line.indexOf('{');
                    if (start < 0) {
                        continue;
                    }
                    try {
                        JSONObject json = new JSONObject(line.substring(start));
                        ReportItem item = new ReportItem(
                                json.optString("type", "Unknown"),
                                json.optString("layer", "Native"),
                                json.optString("status", "Observed"),
                                json.optString("location", "unavailable"),
                                json.optString("path", "unavailable"),
                                json.optString("operation", "unknown"),
                                json.optLong("times", 1),
                                json.optLong("pid", 0),
                                json.optLong("tid", 0));
                        JSONArray stack = json.optJSONArray("stack");
                        if (stack != null) {
                            for (int i = 0; i < stack.length(); ++i) {
                                item.stack.add(stack.optString(i));
                            }
                        }
                        mainHandler.post(() -> {
                            if (running) {
                                listener.onReport(item);
                            }
                        });
                    } catch (Exception e) {
                        Log.w(Tag, "Bad event: " + line, e);
                    }
                }
            }
        } catch (Exception e) {
            if (running) {
                Log.w(Tag, "Report reader stopped", e);
            }
        } finally {
            running = false;
            process = null;
        }
    }
}
