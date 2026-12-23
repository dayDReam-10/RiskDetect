#include "agent/engine/common/InlineHook.h"
#include "report/Report.h"

#include <dlfcn.h>
#include <jni.h>
#include <unwind.h>

#include <cstdint>
#include <cstring>
#include <string>

bool LayerEnabled(const char* layer);

namespace {

using PrettyMethodFn = std::string (*)(void*, bool);
using InstallStubsFn = void (*)(void*, void*);
using GetVmsFn = jint (*)(JavaVM**, jsize, jsize*);

void* (*OldArtEntryFromCode)(void*, void*, void*, void*) = nullptr;
PrettyMethodFn PrettyMethod = nullptr;
thread_local bool InJavaHook = false;

struct FrameSearch {
    bool found = false;
};

bool IsJavaModule(const char* name) {
    static const char* const Modules[] = {
            "libjavacore.so",
            "libopenjdk.so",
            "libopenjdkjvm.so",
            "libart.so",
            "libnativehelper.so",
            "libandroid_runtime.so",
    };
    for (const char* module : Modules) {
        if (std::strcmp(name, module) == 0) {
            return true;
        }
    }
    return false;
}

_Unwind_Reason_Code FindJavaFrame(_Unwind_Context* context, void* argument) {
    FrameSearch* search = static_cast<FrameSearch*>(argument);
    const uintptr_t address = static_cast<uintptr_t>(_Unwind_GetIP(context));
    Dl_info info{};
    if (address != 0 && dladdr(reinterpret_cast<void*>(address), &info) != 0 &&
        info.dli_fname != nullptr) {
        const char* slash = std::strrchr(info.dli_fname, '/');
        const char* name = slash == nullptr ? info.dli_fname : slash + 1;
        if (IsJavaModule(name)) {
            search->found = true;
            return _URC_END_OF_STACK;
        }
    }
    return _URC_NO_REASON;
}

const char* ClassifyJavaMethod(const std::string& name) {
    // ================= Frida detection: package and process queries =================
    if (name.find("android.content.pm.") != std::string::npos ||
        name.find("android.app.ApplicationPackageManager") != std::string::npos ||
        name.find("android.app.ActivityManager") != std::string::npos) {
        return "PackageCheck";
    }
    // ================= Root detection: system settings =================
    if (name.find("android.provider.Settings") != std::string::npos) {
        return "SystemConfig";
    }
    // ================= Frida detection: accessibility services =================
    if (name.find("android.view.accessibility.") != std::string::npos ||
        name.find("android.accessibilityservice.") != std::string::npos) {
        return "Accessibility";
    }
    // ================= Risk detection: screen and media fingerprint =================
    if (name.find("android.media.") != std::string::npos ||
        name.find("android.hardware.display.") != std::string::npos ||
        name.find("android.hardware.SensorManager") != std::string::npos ||
        name.find("android.view.Display") != std::string::npos) {
        return "ScreenMedia";
    }
    // ================= Risk detection: network fingerprint =================
    if (name.find("android.net.") != std::string::npos ||
        name.find("java.net.NetworkInterface") != std::string::npos ||
        name.find("javax.net.ssl.") != std::string::npos) {
        return "Network";
    }
    if (name.find("java.security.KeyStore") != std::string::npos) {
        return "Network";
    }
    // ================= Root detection / device fingerprint: system properties and build info =================
    if (name.find("android.os.Build") != std::string::npos ||
        name.find("android.os.SystemProperties") != std::string::npos ||
        name.find("android.telephony.") != std::string::npos) {
        return "Fingerprint";
    }
    return nullptr;
}

void* HookArtEntryFromCode(void* method, void* arg1, void* arg2, void* arg3) {
    // Keep the original ART entry path; only observe selected Java methods.
    if (!InJavaHook && method != nullptr && PrettyMethod != nullptr) {
        InJavaHook = true;
        const std::string name = PrettyMethod(method, true);
        const char* type = ClassifyJavaMethod(name);
        if (type != nullptr && LayerEnabled("Java")) {
            ReportHook(type, "Java", "Observed", name.c_str(), "java");
        }
        InJavaHook = false;
    }
    return OldArtEntryFromCode(method, arg1, arg2, arg3);
}

struct TargetMethod {
    const char* className;
    const char* name;
    const char* signature;
};

// Only listed methods receive instrumentation stubs; the rest of ART is untouched.
const TargetMethod Targets[] = {
        // ================= Frida detection: package and process queries =================
        {"android/content/pm/PackageManager", "getInstalledPackages",
         "(I)Ljava/util/List;"},
        {"android/content/pm/PackageManager", "getInstalledApplications",
         "(I)Ljava/util/List;"},
        {"android/content/pm/PackageManager", "getPackageInfo",
         "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;"},
        {"android/content/pm/PackageManager", "queryIntentActivities",
         "(Landroid/content/Intent;I)Ljava/util/List;"},
        {"android/content/pm/PackageManager", "getPackageUid",
         "(Ljava/lang/String;I)I"},
        {"android/app/ActivityManager", "getRunningAppProcesses",
         "()Ljava/util/List;"},
        {"android/app/ActivityManager", "getRunningTasks", "(I)Ljava/util/List;"},
        {"android/app/ActivityManager", "getRunningServices",
         "(I)Ljava/util/List;"},
        // ================= Root detection: system settings =================
        {"android/provider/Settings$Secure", "getString",
         "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"},
        {"android/provider/Settings$Secure", "getInt",
         "(Landroid/content/ContentResolver;Ljava/lang/String;I)I"},
        {"android/provider/Settings$Secure", "getLong",
         "(Landroid/content/ContentResolver;Ljava/lang/String;J)J"},
        {"android/provider/Settings$Global", "getString",
         "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"},
        {"android/provider/Settings$Global", "getInt",
         "(Landroid/content/ContentResolver;Ljava/lang/String;I)I"},
        {"android/provider/Settings$System", "getInt",
         "(Landroid/content/ContentResolver;Ljava/lang/String;I)I"},
        {"android/provider/Settings$System", "getString",
         "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"},
        // ================= Frida detection: accessibility services =================
        {"android/view/accessibility/AccessibilityManager", "isEnabled", "()Z"},
        {"android/view/accessibility/AccessibilityManager",
         "isTouchExplorationEnabled", "()Z"},
        {"android/view/accessibility/AccessibilityManager",
         "getEnabledAccessibilityServiceList", "(I)Ljava/util/List;"},
        {"android/view/accessibility/AccessibilityManager",
         "getInstalledAccessibilityServiceList", "()Ljava/util/List;"},
        // ================= Root detection: system properties =================
        {"android/os/SystemProperties", "native_get",
         "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"},
        {"android/os/SystemProperties", "native_get_int",
         "(Ljava/lang/String;I)I"},
        {"android/os/SystemProperties", "native_get_boolean",
         "(Ljava/lang/String;Z)Z"},
        // ================= Risk detection: media and screen fingerprint =================
        {"android/media/MediaCodecList", "getCodecInfos",
         "()[Landroid/media/MediaCodecInfo;"},
        {"android/media/MediaCodecList", "getCodecCount", "()I"},
        {"android/media/MediaCodecList", "getCodecInfoAt",
         "(I)Landroid/media/MediaCodecInfo;"},
        {"android/media/AudioManager", "getDevices",
         "(I)[Landroid/media/AudioDeviceInfo;"},
        {"android/media/AudioRecord", "getSampleRate", "()I"},
        {"android/media/AudioRecord", "getChannelCount", "()I"},
        {"android/media/MediaDrm", "isCryptoSchemeSupported",
         "(Ljava/util/UUID;)Z"},
        {"android/media/MediaCodec", "createDecoderByType",
         "(Ljava/lang/String;)Landroid/media/MediaCodec;"},
        {"android/media/MediaCodec", "createEncoderByType",
         "(Ljava/lang/String;)Landroid/media/MediaCodec;"},
        {"android/hardware/display/DisplayManager", "getDisplays",
         "()[Landroid/view/Display;"},
        {"android/view/Display", "getRefreshRate", "()F"},
        // ================= Risk detection: device and build fingerprint =================
        {"android/telephony/TelephonyManager", "getImei",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getSubscriberId",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getSimSerialNumber",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getDeviceId",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getMeid",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getSimCountryIso",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getNetworkOperator",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getNetworkOperatorName",
         "()Ljava/lang/String;"},
        {"android/telephony/TelephonyManager", "getPhoneType", "()I"},
        {"android/os/Build", "getSerial", "()Ljava/lang/String;"},
        {"android/os/Build", "getRadioVersion", "()Ljava/lang/String;"},
        // ================= Risk detection: network / sensor / keystore fingerprint =================
        {"android/net/ConnectivityManager", "getActiveNetworkInfo",
         "()Landroid/net/NetworkInfo;"},
        {"android/net/ConnectivityManager", "getAllNetworks",
         "()[Landroid/net/Network;"},
        {"android/net/wifi/WifiManager", "getConnectionInfo",
         "()Landroid/net/wifi/WifiInfo;"},
        {"android/net/wifi/WifiManager", "getScanResults", "()Ljava/util/List;"},
        {"android/net/wifi/WifiManager", "getConfiguredNetworks",
         "()Ljava/util/List;"},
        {"java/net/NetworkInterface", "getHardwareAddress", "()[B"},
        {"android/hardware/SensorManager", "getSensorList",
         "(I)Ljava/util/List;"},
        {"android/hardware/SensorManager", "getDefaultSensor",
         "(I)Landroid/hardware/Sensor;"},
        {"java/net/NetworkInterface", "getNetworkInterfaces",
         "()Ljava/util/Enumeration;"},
        {"java/security/KeyStore", "getInstance",
         "(Ljava/lang/String;)Ljava/security/KeyStore;"},
};

}  // namespace


bool IsJavaRuntimeCall() {
    if (!LayerEnabled("Java")) {
        return false;
    }
    FrameSearch search;
    _Unwind_Backtrace(FindJavaFrame, &search);
    return search.found;
}

bool InstallJavaHooks() {
    PrettyMethod = reinterpret_cast<PrettyMethodFn>(
            ResolveArtSymbol("_ZN3art9ArtMethod12PrettyMethodEPS0_b"));
    void* entry = reinterpret_cast<void*>(
            ResolveArtSymbol("artInstrumentationMethodEntryFromCode"));
    if (entry == nullptr || PrettyMethod == nullptr ||
        !InstallInlineHook(entry, reinterpret_cast<void*>(HookArtEntryFromCode),
                           reinterpret_cast<void**>(&OldArtEntryFromCode))) {
        return false;
    }
    void** runtimeSlot = reinterpret_cast<void**>(
            ResolveArtSymbol("_ZN3art7Runtime9instance_E"));
    auto installStubs = reinterpret_cast<InstallStubsFn>(
            ResolveArtSymbol("_ZN3art15instrumentation15Instrumentation21InstallStubsForMethodEPNS_9ArtMethodE"));
    if (runtimeSlot == nullptr || *runtimeSlot == nullptr || installStubs == nullptr) {
        return false;
    }
    auto getVms = reinterpret_cast<GetVmsFn>(ResolveArtSymbol("JNI_GetCreatedJavaVMs"));
    if (getVms == nullptr) {
        return false;
    }
    JavaVM* vm = nullptr;
    jsize vmCount = 0;
    if (getVms(&vm, 1, &vmCount) != JNI_OK || vm == nullptr || vmCount == 0) {
        return false;
    }
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return false;
    }
    // Android 13 Runtime layout differs by ABI: +0x320 on arm64, +0x1d8 on armv7.
    constexpr uintptr_t InstrumentationOffset =
#if defined(__aarch64__)
            0x320;
#else
            0x1d8;
#endif
    char* instrumentation = reinterpret_cast<char*>(*runtimeSlot) + InstrumentationOffset;
    *reinterpret_cast<int*>(instrumentation + 0xc) = 2;
    int installed = 0;
    for (const TargetMethod& target : Targets) {
        jclass clazz = env->FindClass(target.className);
        if (clazz == nullptr) {
            env->ExceptionClear();
            continue;
        }
        jmethodID method = env->GetMethodID(clazz, target.name, target.signature);
        if (method == nullptr) {
            env->ExceptionClear();
            continue;
        }
        installStubs(instrumentation, reinterpret_cast<void*>(method));
        ++installed;
    }
    return installed > 0;
}
