#include "PathRule.h"

#include <cstring>

namespace {

// A path is matched by substring, so longer / more specific entries should come
// before generic fallback markers such as "frida", "magisk" and "busybox".
const char* const PathTable[][2] = {
        // Frida: generic /proc observations.
        {"/proc/self/maps", "Frida"},
        {"/proc/self/task/", "Frida"},
        {"/proc/self/fd/", "Frida"},
        {"/proc/self/status", "Frida"},
        {"/proc/self/net/unix", "Frida/Root"},

        // Frida: known file names and directories.
        {"/data/local/tmp/re.frida.server/frida-agent-32.so", "Frida"},
        {"/data/local/tmp/re.frida.server/frida-agent-64.so", "Frida"},
        {"re.frida.server", "Frida"},
        {"frida-agent-32.so", "Frida"},
        {"frida-agent-64.so", "Frida"},
        {"frida", "Frida"},

        // Magisk / Magisk Delta.
        {"/sbin/magisk", "Root"},
        {"/data/adb/magisk", "Root"},
        {"/sbin/.magisk", "Root"},
        {"/cache/.disable_magisk", "Root"},
        {"/dev/.magisk.unblock", "Root"},
        {"/cache/magisk.log", "Root"},
        {"/data/adb/magisk.img", "Root"},
        {"/data/adb/magisk.db", "Root"},
        {"/data/adb/.boot_count", "Root"},
        {"/data/adb/magisk_simple", "Root"},
        {"/init.magisk.rc", "Root"},
        {"/data/dalvik-cache/profiles/com.topjohn", "Root"},
        {"/data/local/magisk", "Root"},
        {"/data/local/bin/magisk", "Root"},
        {"/data/local/xbin/magisk", "Root"},
        {"/su/bin/magisk", "Root"},
        {"/system/bin/magisk", "Root"},
        {"/system/bin/.ext/magisk", "Root"},
        {"/system/bin/failsafe/magisk", "Root"},
        {"/system/sd/xbin/magisk", "Root"},
        {"/system/usr/we-need-root/magisk", "Root"},
        {"/system/xbin/magisk", "Root"},
        {"/system/sbin/magisk", "Root"},
        {"/vendor/bin/magisk", "Root"},
        {"/cache/magisk", "Root"},
        {"/data/magisk", "Root"},
        {"/dev/magisk", "Root"},
        {"/proc/net/unix", "Root"},
        {"magisk", "Root"},

        // KingRoot.
        {"/system/xbin/ku.sud", "Root"},

        // su and Superuser across common root installations.
        {"/system/bin/su", "Root"},
        {"/system/xbin/su", "Root"},
        {"/system/sbin/su", "Root"},
        {"/sbin/su", "Root"},
        {"/su/bin/su", "Root"},
        {"/vendor/bin/su", "Root"},
        {"/data/local/su", "Root"},
        {"/data/local/bin/su", "Root"},
        {"/data/local/xbin/su", "Root"},
        {"/cache/su", "Root"},
        {"/data/su", "Root"},
        {"/dev/su", "Root"},
        {"/system/bin/.ext/su", "Root"},
        {"/system/bin/failsafe/su", "Root"},
        {"/system/sd/xbin/su", "Root"},
        {"/system/usr/we-need-root/su", "Root"},
        {"/system/app/Superuser.apk", "Root"},

        // Root-related proc files.
        {"/proc/self/mountinfo", "Root"},
        {"/proc/self/attr/prev", "Root"},

        // BusyBox binaries.
        {"/data/local/busybox", "Root"},
        {"/data/local/bin/busybox", "Root"},
        {"/data/local/xbin/busybox", "Root"},
        {"/sbin/busybox", "Root"},
        {"/su/bin/busybox", "Root"},
        {"/system/bin/busybox", "Root"},
        {"/system/bin/.ext/busybox", "Root"},
        {"/system/bin/failsafe/busybox", "Root"},
        {"/system/sd/xbin/busybox", "Root"},
        {"/system/usr/we-need-root/busybox", "Root"},
        {"/system/xbin/busybox", "Root"},
        {"/system/sbin/busybox", "Root"},
        {"/vendor/bin/busybox", "Root"},
        {"/cache/busybox", "Root"},
        {"/data/busybox", "Root"},
        {"/dev/busybox", "Root"},
        {"busybox", "Root"},
};

}  // namespace

const char* Classify(const char* path) {
    if (path == nullptr) {
        return nullptr;
    }
    for (const auto& row : PathTable) {
        if (std::strstr(path, row[0]) != nullptr) {
            return row[1];
        }
    }
    return nullptr;
}

bool IsObservationPath(const char* path) {
    if (path == nullptr) {
        return false;
    }
    static const char* const Observations[] = {
            "/proc/self/maps",
            "/proc/self/task/",
            "/proc/self/fd/",
            "/proc/self/status",
            "/proc/self/net/unix",
            "/proc/net/unix",
            "/proc/self/mountinfo",
            "/proc/self/attr/prev",
    };
    for (const char* observation : Observations) {
        if (std::strstr(path, observation) != nullptr) {
            return true;
        }
    }
    return false;
}
