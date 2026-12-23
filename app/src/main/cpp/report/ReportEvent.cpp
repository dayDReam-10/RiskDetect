#include "report/Report.h"

#include <cstdarg>
#include <cstdio>

namespace {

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

void PutChar(char* output, size_t capacity, int* length, char value) {
    if (*length >= 0 && static_cast<size_t>(*length) + 1 < capacity) {
        output[(*length)++] = value;
        output[*length] = '\0';
    }
}

void AppendJsonString(char* output, size_t capacity, int* length, const char* value) {
    PutChar(output, capacity, length, '"');
    if (value != nullptr) {
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(value); *p; ++p) {
            switch (*p) {
                case '"':
                    Append(output, capacity, length, "\\\"");
                    break;
                case '\\':
                    Append(output, capacity, length, "\\\\");
                    break;
                case '\n':
                    Append(output, capacity, length, "\\n");
                    break;
                case '\r':
                    Append(output, capacity, length, "\\r");
                    break;
                case '\t':
                    Append(output, capacity, length, "\\t");
                    break;
                default:
                    if (*p < 0x20) {
                        Append(output, capacity, length, "\\u%04x", *p);
                    } else {
                        PutChar(output, capacity, length, static_cast<char>(*p));
                    }
                    break;
            }
        }
    }
    PutChar(output, capacity, length, '"');
}

}  // namespace

int FormatReportEvent(char* output, size_t capacity, const ReportEvent& event) {
    int length = 0;
    if (capacity > 0) {
        output[0] = '\0';
    }
    Append(output, capacity, &length, "{\"type\":");
    AppendJsonString(output, capacity, &length, event.type);
    Append(output, capacity, &length, ",\"layer\":");
    AppendJsonString(output, capacity, &length, event.layer);
    Append(output, capacity, &length, ",\"status\":");
    AppendJsonString(output, capacity, &length, event.status);
    Append(output, capacity, &length, ",\"times\":%u,\"pid\":%d,\"tid\":%d,\"location\":",
           event.times, event.pid, event.tid);
    AppendJsonString(output, capacity, &length, event.location);
    Append(output, capacity, &length, ",\"path\":");
    AppendJsonString(output, capacity, &length, event.path);
    Append(output, capacity, &length, ",\"operation\":");
    AppendJsonString(output, capacity, &length, event.operation);
    Append(output, capacity, &length, ",\"stack\":[");
    for (size_t i = 0; i < event.stackCount; ++i) {
        if (i > 0) {
            PutChar(output, capacity, &length, ',');
        }
        AppendJsonString(output, capacity, &length, event.stack[i]);
    }
    Append(output, capacity, &length, "]}");
    return length;
}
