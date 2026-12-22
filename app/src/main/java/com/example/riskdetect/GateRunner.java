package com.example.riskdetect;

import android.os.Handler;
import android.util.Log;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;

// Runs spawn_gate as root, reads its progress lines and notifies the UI on the
// main thread. One instance represents one injection attempt.
final class GateRunner implements Runnable {
    interface Listener {
        void onArmed();

        void onTarget();

        void onSvcActive();

        void onFinished(boolean success, String detail);
    }

    private static final String Tag = "RiskDetectGate";
    private final String packageName;
    private final int uid;
    private final String processName;
    private final String helperPath;
    private final String agentPath;
    private final boolean svc;
    private final boolean bypass;
    private final Handler mainHandler;
    private final Listener listener;
    private final AtomicBoolean finished = new AtomicBoolean(false);
    private volatile Process process;
    private volatile boolean cancelled;

    GateRunner(String packageName, int uid, String processName, String helperPath,
               String agentPath, boolean svc, boolean bypass,
               Handler mainHandler, Listener listener) {
        this.packageName = packageName;
        this.uid = uid;
        this.processName = processName;
        this.helperPath = helperPath;
        this.agentPath = agentPath;
        this.svc = svc;
        this.bypass = bypass;
        this.mainHandler = mainHandler;
        this.listener = listener;
    }

    void start(ExecutorService executor) {
        executor.execute(this);
    }

    // Called when the target cannot be launched after ARMED. Ends the attempt
    // immediately so the helper does not keep zygote traced until its timeout.
    void abort(String detail) {
        if (finishOnce(false, detail)) {
            Process current = process;
            if (current != null) {
                current.destroy();
            }
        }
    }

    void cancel() {
        cancelled = true;
        finished.set(true);
        Process current = process;
        if (current != null) {
            current.destroy();
        }
    }

    @Override
    public void run() {
        if (cancelled || finished.get()) {
            return;
        }

        captureMapsBaseline();
        Process helper = null;
        try {
            String command = "am force-stop " + quote(packageName)
                    + " && exec " + quote(helperPath)
                    + " " + uid
                    + " " + quote(processName)
                    + " " + quote(agentPath)
                    + (svc ? " --svc" : "");
            Log.i(Tag, "Starting gate for " + packageName);
            ProcessBuilder builder = new ProcessBuilder("su", "-c", command);
            builder.redirectErrorStream(true);
            helper = builder.start();
            process = helper;
            if (cancelled || finished.get()) {
                helper.destroy();
                return;
            }

            String resultLine = null;
            String failureLine = null;
            boolean armed = false;
            boolean svcActive = false;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    helper.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Log.i(Tag, line);
                    if (!armed && line.contains("] ARMED ")) {
                        armed = true;
                        mainHandler.post(() -> {
                            if (!cancelled && !finished.get()) {
                                listener.onArmed();
                            }
                        });
                    } else if (line.contains("] TARGET ")) {
                        mainHandler.post(() -> {
                            if (!cancelled && !finished.get()) {
                                listener.onTarget();
                            }
                        });
                    } else if (line.contains("SVC_ACTIVE") && !svcActive) {
                        svcActive = true;
                        mainHandler.post(() -> {
                            if (!cancelled && !finished.get()) {
                                listener.onSvcActive();
                            }
                        });
                    } else if (line.contains("] INJECT_FAIL ")) {
                        failureLine = line;
                    } else if (line.startsWith("RESULT=")) {
                        resultLine = line;
                    }
                }
            }

            int exitCode = helper.waitFor();
            if (cancelled || finished.get()) {
                return;
            }
            boolean success = exitCode == 0 && resultLine != null
                    && resultLine.startsWith("RESULT=TARGET_FOUND");
            finishOnce(success, success ? "ok" : explainFailure(resultLine, failureLine, exitCode));
        } catch (IOException e) {
            if (!cancelled && !finished.get()) {
                String message = e.getMessage();
                finishOnce(false, message == null ? "root helper I/O error" : message);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            if (!cancelled && !finished.get()) {
                finishOnce(false, "root helper interrupted");
            }
        } finally {
            if (helper != null && helper.isAlive()) {
                helper.destroy();
            }
        }
    }

    private void captureMapsBaseline() {
        String baseline = "/data/local/tmp/riskdetect_maps.txt";
        if (!bypass) {
            try {
                new ProcessBuilder("su", "-c", "rm -f " + quote(baseline))
                        .start().waitFor();
            } catch (Exception e) {
                Log.w(Tag, "Maps baseline cleanup error", e);
            }
            return;
        }
        String command = "am force-stop " + quote(packageName)
                + " && rm -f " + quote(baseline)
                + " && monkey -p " + quote(packageName)
                + " -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1"
                + " && sleep 2"
                + " && for p in $(pidof " + quote(processName) + "); do "
                + "cat /proc/$p/maps > " + quote(baseline) + "; break; done"
                + " && chmod 644 " + quote(baseline)
                + " && [ -s " + quote(baseline) + " ]";
        try {
            ProcessBuilder builder = new ProcessBuilder("su", "-c", command);
            builder.redirectErrorStream(true);
            Process baselineProcess = builder.start();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    baselineProcess.getInputStream(), StandardCharsets.UTF_8))) {
                while (reader.readLine() != null) {
                    // Drain output so the root shell cannot block.
                }
            }
            int exit = baselineProcess.waitFor();
            if (exit != 0) {
                Log.w(Tag, "Maps baseline capture failed, continuing without spoof: " + exit);
            }
        } catch (Exception e) {
            Log.w(Tag, "Maps baseline capture error", e);
        }
    }

    private boolean finishOnce(boolean success, String detail) {
        if (!finished.compareAndSet(false, true)) {
            return false;
        }
        mainHandler.post(() -> {
            if (!cancelled) {
                listener.onFinished(success, detail);
            }
        });
        return true;
    }

    private static String explainFailure(String resultLine, String failureLine, int exitCode) {
        if (failureLine != null) {
            int index = failureLine.indexOf("detail=");
            if (index >= 0) {
                return failureLine.substring(index + "detail=".length());
            }
            return failureLine.substring(failureLine.indexOf("] ") + 2);
        }
        if (resultLine != null) {
            return resultLine;
        }
        return "exit code " + exitCode;
    }

    // POSIX single-quote escaping for values embedded in the su command string.
    private static String quote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }
}
