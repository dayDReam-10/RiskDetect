#include "Report.h"
#include "../../common/ReportEvent.h"

#include <android/log.h>
#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>
#include <unwind.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

constexpr int MaxFrames = 12;
constexpr int MaxShownFrames = 8;
constexpr int MaxEntries = 64;

struct TraceState {
    uintptr_t addresses[MaxFrames];
    int count = 0;
};

struct Frame {
    char module[64];
    uintptr_t offset;
};

struct CountEntry {
    char type[16];
    char layer[16];
    char status[16];
    char path[192];
    char operation[16];
    uintptr_t location;
    unsigned int times;
};

CountEntry Counts[MaxEntries];
int CountSize = 0;
pthread_mutex_t CountLock = PTHREAD_MUTEX_INITIALIZER;
thread_local bool Reporting = false;

_Unwind_Reason_Code CollectFrame(_Unwind_Context* context, void* argument) {
    TraceState* trace = static_cast<TraceState*>(argument);
    const uintptr_t address = static_cast<uintptr_t>(_Unwind_GetIP(context));
    if (address != 0) {
        trace->addresses[trace->count++] = address;
    }
    return trace->count >= MaxFrames ? _URC_END_OF_STACK : _URC_NO_REASON;
}

bool ResolveFrame(uintptr_t address, Frame* frame) {
    Dl_info info{};
    if (dladdr(reinterpret_cast<void*>(address), &info) == 0 || info.dli_fname == nullptr) {
        return false;
    }
    const char* slash = std::strrchr(info.dli_fname, '/');
    const char* name = slash == nullptr ? info.dli_fname : slash + 1;
    std::snprintf(frame->module, sizeof(frame->module), "%s", name);
    frame->offset = address - reinterpret_cast<uintptr_t>(info.dli_fbase);
    return true;
}

unsigned int CountHit(const char* type, const char* layer, const char* status,
                      const char* path, const char* operation, uintptr_t location) {
    pthread_mutex_lock(&CountLock);
    for (int i = 0; i < CountSize; ++i) {
        CountEntry& entry = Counts[i];
        if (entry.location == location &&
            std::strcmp(entry.type, type) == 0 &&
            std::strcmp(entry.layer, layer) == 0 &&
            std::strcmp(entry.status, status) == 0 &&
            std::strcmp(entry.path, path) == 0 &&
            std::strcmp(entry.operation, operation) == 0) {
            const unsigned int times = ++entry.times;
            pthread_mutex_unlock(&CountLock);
            return times;
        }
    }

    unsigned int times = 1;
    if (CountSize < MaxEntries) {
        CountEntry& entry = Counts[CountSize++];
        std::snprintf(entry.type, sizeof(entry.type), "%s", type);
        std::snprintf(entry.layer, sizeof(entry.layer), "%s", layer);
        std::snprintf(entry.status, sizeof(entry.status), "%s", status);
        std::snprintf(entry.path, sizeof(entry.path), "%s", path);
        std::snprintf(entry.operation, sizeof(entry.operation), "%s", operation);
        entry.location = location;
        entry.times = times;
    }
    pthread_mutex_unlock(&CountLock);
    return times;
}

void Append(char* output, size_t capacity, int* length, const char* format, ...) {
    if (*length < 0 || static_cast<size_t>(*length) >= capacity) {
        return;
    }
    va_list args;
    va_start(args, format);
    const int written = std::vsnprintf(output + *length, capacity - *length, format, args);
    va_end(args);
    if (written < 0) {
        return;
    }
    const size_t remaining = capacity - *length;
    *length += static_cast<size_t>(written) < remaining
            ? written : static_cast<int>(remaining - 1);
}

}  // namespace

void ReportHook(const char* type, const char* layer, const char* status,
                const char* path, const char* operation) {
    if (type == nullptr || layer == nullptr || status == nullptr ||
        path == nullptr || operation == nullptr || Reporting) {
        return;
    }
    Reporting = true;

    TraceState trace;
    _Unwind_Backtrace(CollectFrame, &trace);

    Frame frames[MaxShownFrames];
    int shown = 0;
    uintptr_t location = 0;
    for (int i = 0; i < trace.count && shown < MaxShownFrames; ++i) {
        Frame frame{};
        if (!ResolveFrame(trace.addresses[i], &frame) ||
            std::strcmp(frame.module, "libagent.so") == 0) {
            continue;
        }
        if (shown == 0) {
            location = trace.addresses[i];
        }
        frames[shown++] = frame;
    }

    char location_text[96];
    if (shown > 0) {
        std::snprintf(location_text, sizeof(location_text), "%s+0x%04lX",
                      frames[0].module, static_cast<unsigned long>(frames[0].offset));
    } else {
        std::snprintf(location_text, sizeof(location_text), "unavailable");
    }

    const unsigned int times = CountHit(type, layer, status, path, operation, location);
    // Human-readable log stays throttled to power-of-two milestones, while the
    // structured event is emitted on every update so UI counts stay exact.
    const bool verbose = times == 1 || (times & (times - 1)) == 0;
    if (verbose) {
        char output[2048];
        int length = std::snprintf(output, sizeof(output),
                                   "[%s] {location: %s} %s times: %u\n",
                                   type, location_text, status, times);
        Append(output, sizeof(output), &length, "check: %s %s\n", operation, path);
        if (shown == 0) {
            Append(output, sizeof(output), &length, "backtrace:\n  unavailable");
        } else {
            Append(output, sizeof(output), &length, "backtrace:\n");
            for (int i = 0; i < shown; ++i) {
                Append(output, sizeof(output), &length, "  #%d %s+0x%04lX\n",
                       i, frames[i].module, static_cast<unsigned long>(frames[i].offset));
            }
        }
        __android_log_print(ANDROID_LOG_INFO, "RiskDetectReport", "%s", output);
    }

    char frameText[MaxShownFrames][96];
    const char* stack[MaxShownFrames] = {};
    for (int i = 0; i < shown; ++i) {
        std::snprintf(frameText[i], sizeof(frameText[i]), "%s+0x%04lX",
                      frames[i].module, static_cast<unsigned long>(frames[i].offset));
        stack[i] = frameText[i];
    }
    ReportEvent reportEvent{};
    reportEvent.type = type;
    reportEvent.layer = layer;
    reportEvent.status = status;
    reportEvent.times = times;
    reportEvent.pid = static_cast<int>(getpid());
    reportEvent.tid = static_cast<int>(gettid());
    reportEvent.location = location_text;
    reportEvent.path = path;
    reportEvent.operation = operation;
    reportEvent.stack = stack;
    reportEvent.stackCount = static_cast<size_t>(shown);
    char event[2048];
    FormatReportEvent(event, sizeof(event), reportEvent);
    __android_log_print(ANDROID_LOG_INFO, "RiskDetectEvent", "%s", event);
    Reporting = false;
}
