package com.example.riskdetect;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

// Stages ABI-matching helpers extracted from the application APK.
final class AbiSupport {
    static final class Paths {
        final String helperPath;
        final String agentPath;
        final String cleanupPath;
        final String error;

        Paths(String helperPath, String agentPath, String cleanupPath, String error) {
            this.helperPath = helperPath;
            this.agentPath = agentPath;
            this.cleanupPath = cleanupPath;
            this.error = error;
        }
    }

    private AbiSupport() {
    }

    static Paths prepare(Context context, String packageName) {
        try {
            PackageManager manager = context.getPackageManager();
            ApplicationInfo target = manager.getApplicationInfo(packageName, 0);
            String nativeDir = target.nativeLibraryDir;
            File nativeLibrary = nativeDir == null ? null : new File(nativeDir);
            boolean target32 = nativeLibrary != null &&
                    ("arm".equals(nativeLibrary.getName()) ||
                     "armeabi-v7a".equals(nativeLibrary.getName()) ||
                     new File(nativeLibrary, "arm").isDirectory());
            ApplicationInfo self = context.getApplicationInfo();
            if (!target32) {
                File libDir = new File(self.nativeLibraryDir);
                return new Paths(new File(libDir, "libspawn_gate.so").getAbsolutePath(),
                        new File(libDir, "libagent.so").getAbsolutePath(), null, null);
            }
            if (nativeDir == null || nativeDir.isEmpty()) {
                return new Paths(null, null, null, "target has no nativeLibraryDir");
            }
            File cache = new File(context.getCacheDir(), "v7a");
            if (!cache.isDirectory() && !cache.mkdirs()) {
                return new Paths(null, null, null, "cannot create v7a cache");
            }
            File helper = new File(cache, "libspawn_gate.so");
            File agent = new File(cache, "libagent.so");
            if (!extract(self.sourceDir, "lib/armeabi-v7a/libspawn_gate.so", helper) ||
                !extract(self.sourceDir, "lib/armeabi-v7a/libagent.so", agent)) {
                return new Paths(null, null, null, "v7a native libraries missing from APK");
            }
            String helperDir = "/data/local/tmp/riskdetect/v7a";
            String helperPath = helperDir + "/libspawn_gate.so";
            String targetLibDir = new File(nativeLibrary, "arm").isDirectory()
                    ? new File(nativeLibrary, "arm").getAbsolutePath() : nativeDir;
            String agentPath = targetLibDir + "/libriskagent.so";
            String command = "mkdir -p " + quote(helperDir)
                    + " && cp " + quote(helper.getAbsolutePath()) + " " + quote(helperPath)
                    + " && chmod 755 " + quote(helperPath)
                    + " && cp " + quote(agent.getAbsolutePath()) + " " + quote(agentPath)
                    + " && chmod 755 " + quote(agentPath);
            if (!runRoot(command)) {
                return new Paths(null, null, null, "cannot stage v7a helpers");
            }
            return new Paths(helperPath, agentPath, agentPath, null);
        } catch (PackageManager.NameNotFoundException | IOException e) {
            return new Paths(null, null, null, e.getMessage() == null ? "package lookup failed" : e.getMessage());
        }
    }

    static void cleanup(String path) {
        if (path == null) {
            return;
        }
        try {
            runRoot("rm -f " + quote(path));
        } catch (IOException ignored) {
        }
    }

    private static boolean extract(String apkPath, String entryName, File output)
            throws IOException {
        try (ZipFile zip = new ZipFile(apkPath)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) {
                return false;
            }
            try (InputStream input = new BufferedInputStream(zip.getInputStream(entry));
                 FileOutputStream out = new FileOutputStream(output)) {
                byte[] buffer = new byte[8192];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    out.write(buffer, 0, count);
                }
            }
        }
        return output.isFile() && output.length() > 0;
    }

    private static boolean runRoot(String command) throws IOException {
        Process process = new ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream()))) {
            while (reader.readLine() != null) {
            }
        }
        try {
            return process.waitFor() == 0;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static String quote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }
}
