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
        {"/proc/self/mounts", "Root"},
        {"/proc/mounts", "Root"},
        {"/proc/self/comm", "Frida"},
        {"/proc/self/cmdline", "Frida"},
        {"/proc/cpuinfo", "Emulator"},
        {"/proc/sys/kernel/random/boot_id", "Fingerprint"},
        {"/proc/net/tcp", "Network"},
        {"/proc/net/tcp6", "Network"},
        {"/etc/hosts", "Network"},
        {"/proc/version", "Environment"},
        {"/proc/self/cgroup", "CloudPhone"},
        {"/devices/system/cpu/possible", "Environment"},
        {"/devices/system/cpu/present", "Environment"},
        {"/system/bin/app_process", "Environment"},
        {"/system/framework/arm64/boot-framework.oat", "Environment"},
        {"/system/lib64/libart.so", "Environment"},
        {"/system/lib64/libc.so", "Environment"},
        {"/system/lib64/libhwui.so", "Environment"},
        {"/system/lib64/libskia.so", "Environment"},
        {"/system/lib64/libLLVM.so", "Environment"},
        {"/vendor/lib64/libllvm-glnext.so", "Environment"},
        {"/proc/self/attr/prev", "Root"},
        {"/debug_ramdisk", "Root"},
        {"/sbin/.core/img", "Root"},
        {"/sbin/.core/mirror", "Root"},
        {"/sbin/.core/db-0/magisk.db", "Root"},
        {"/data/adb/modules", "Root"},
        {"/data/adb/service.d", "Root"},
        {"/data/adb/post-fs-data.d", "Root"},
        {"/data/adb/ksu", "Root"},
        {"/data/adb/ap", "Root"},
        {"/system/framework/XposedBridge.jar", "Root"},
        {"/system/framework/edxposed.jar", "Root"},
        {"/system/framework/lspd.dex", "Root"},
        {"/data/adb/lspd", "Root"},
        {"/sbin/.magisk/modules/riru_lsposed", "Root"},
        {"/sbin/.magisk/modules/riru_edxposed", "Root"},
        {"/system/lib/libxposed_art.so", "Root"},
        {"/system/lib64/libxposed_art.so", "Root"},
        {"/system/lib/libsubstrate.so", "Root"},
        {"/system/lib64/libsubstrate.so", "Root"},
        {"/system/lib/libsubstrate-dvm.so", "Root"},
        {"/system/lib/libSubstrateJNI.so", "Root"},
        {"/system/lib/libSubstrateRun.so", "Root"},
        {"/system/app/XposedInstaller.apk", "Root"},
        {"/system/bin/app_process32_xposed.so", "Root"},
        {"app_process32_xposed.so", "Root"},
        {"/data/local/nhsystem", "Root"},
        {"/sdcard/nh_files", "Root"},
        {"/dev/qemu_pipe", "Emulator"},
        {"/dev/socket/qemud", "Emulator"},
        {"/dev/socket/genyd", "Emulator"},
        {"/dev/socket/baseband_genyd", "Emulator"},
        {"/system/bin/elflinker32", "Emulator"},
        {"/system/bin/elflinker64", "Emulator"},
        {"/system/bin/windroyed", "Emulator"},
        {"/system/etc/init.dundi.sh", "Emulator"},
        {"/storage/emulated/0/.bluestacks.prop", "Emulator"},
        {"/system/bin/elfflinker32", "Emulator"},
        {"/system/bin/elfflinker64", "Emulator"},
        {"/.RiskStub/", "MultiOpen"},
        {".doubleOpen", "MultiOpen"},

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

const char* ClassifyProperty(const char* name) {
    if (name == nullptr) {
        return nullptr;
    }
    static const char* const RootProperties[] = {
            "ro.debuggable",
            "ro.secure",
            "ro.build.tags",
            "ro.build.type",
            "ro.adb.secure",
            "service.adb.root",
            "ro.boot.verifiedbootstate",
            "ro.boot.flash.locked",
            "ro.build.selinux",
    };
    for (const char* property : RootProperties) {
        if (std::strcmp(name, property) == 0) {
            return "Root";
        }
    }
    static const char* const EmulatorProperties[] = {
            "init.svc.qemud",
            "init.svc.qemu-props",
            "qemu.hw.mainkeys",
            "qemu.sf.fake_camera",
            "qemu.sf.lcd_density",
            "ro.kernel.qemu",
            "ro.kernel.android.qemud",
            "ro.kernel.qemu.gles",
            "ro.hardware",
            "ro.product.device",
            "ro.product.model",
            "ro.product.name",
            "ro.bootloader",
            "ro.bootmode",
            "ro.serialno",
    };
    for (const char* property : EmulatorProperties) {
        if (std::strcmp(name, property) == 0) {
            return "Emulator";
        }
    }
    static const char* const EnvironmentProperties[] = {
            "ro.product.brand",
            "ro.product.model",
            "ro.product.board",
            "ro.product.device",
            "ro.product.manufacturer",
            "ro.product.cpu.abi",
            "ro.product.cpu.abi2",
            "ro.build.changelist",
            "ro.build.date.utc",
            "ro.build.date",
            "ril.serialnumber",
            "ro.boot.bootloader",
            "ro.build.display.id",
            "ro.build.host",
            "ro.build.id",
            "ro.build.hidden_ver",
            "ro.build.fingerprint",
    };
    for (const char* property : EnvironmentProperties) {
        if (std::strcmp(name, property) == 0) {
            return "Environment";
        }
    }
    if (std::strcmp(name, "service.adb.tcp.port") == 0) {
        return "SystemConfig";
    }
    if (std::strcmp(name, "ro.hm.device.type") == 0 ||
        std::strcmp(name, "ro.build.product") == 0 ||
        std::strcmp(name, "ro.cloud.rentable") == 0) {
        return "CloudPhone";
    }
    static const char* const NetworkProperties[] = {
            "http.proxyHost",
            "http.proxyPort",
            "https.proxyHost",
            "https.proxyPort",
            "socks.proxyHost",
            "socks.proxyPort",
            "net.dns1",
            "net.dns2",
            "net.dns3",
            "net.dns4",
    };
    for (const char* property : NetworkProperties) {
        if (std::strcmp(name, property) == 0) {
            return "Network";
        }
    }
    return nullptr;
}

const char* ClassifyCommand(const char* command) {
    if (command == nullptr) {
        return nullptr;
    }
    static const char* const RootCommands[] = {
            "which su",
            "which magisk",
            "which busybox",
            "getprop ro.debuggable",
            "getprop ro.secure",
            "getprop ro.build.tags",
            "mount",
    };
    for (const char* candidate : RootCommands) {
        if (std::strstr(command, candidate) != nullptr) {
            return "Root";
        }
    }
    return nullptr;
}

const char* ClassifyPort(int port) {
    static const int MultiOpenPorts[] = {
            47250, 57486, 17870, 25983, 10827,
            54278, 12463, 49364, 52857, 18529,
    };
    for (int candidate : MultiOpenPorts) {
        if (candidate == port) {
            return "MultiOpen";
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
            "/proc/self/mounts",
            "/proc/mounts",
            "/proc/self/comm",
            "/proc/self/cmdline",
            "/proc/cpuinfo",
            "/proc/sys/kernel/random/boot_id",
            "/proc/net/tcp",
            "/proc/net/tcp6",
            "/etc/hosts",
            "/proc/version",
            "/proc/self/cgroup",
            "/devices/system/cpu/possible",
            "/devices/system/cpu/present",
            "/system/bin/app_process",
            "/system/framework/arm64/boot-framework.oat",
            "/system/lib64/libart.so",
            "/system/lib64/libc.so",
            "/system/lib64/libhwui.so",
            "/system/lib64/libskia.so",
            "/system/lib64/libLLVM.so",
            "/vendor/lib64/libllvm-glnext.so",
            "/proc/self/attr/prev",
    };
    for (const char* observation : Observations) {
        if (std::strstr(path, observation) != nullptr) {
            return true;
        }
    }
    return false;
}
