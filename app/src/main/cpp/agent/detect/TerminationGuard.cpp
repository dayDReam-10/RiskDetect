#include "TerminationGuard.h"

#include "../report/Report.h"

#include <csignal>
#include <cstring>
#include <cstdio>
#include <unistd.h>

bool IsFatalSignal(int signal) {
    switch (signal) {
        case SIGABRT:
        case SIGALRM:
        case SIGBUS:
        case SIGFPE:
        case SIGHUP:
        case SIGILL:
        case SIGINT:
        case SIGKILL:
        case SIGPIPE:
        case SIGQUIT:
        case SIGSEGV:
        case SIGSYS:
        case SIGTERM:
        case SIGTRAP:
        case SIGUSR1:
        case SIGUSR2:
        case SIGXCPU:
        case SIGXFSZ:
            return true;
        default:
            return false;
    }
}

bool ShouldBlockKill(int pid, int signal) {
    if (!IsFatalSignal(signal)) {
        return false;
    }
    return pid == 0 || pid == -1 || pid == static_cast<int>(getpid()) ||
           pid == -static_cast<int>(getpgrp());
}

void ReportBlockedExit(const char* operation, int detail) {
    char context[32];
    if (operation != nullptr &&
        (std::strcmp(operation, "kill") == 0 ||
         std::strcmp(operation, "raise") == 0 ||
         std::strcmp(operation, "tgkill") == 0 ||
         std::strcmp(operation, "tkill") == 0 ||
         std::strcmp(operation, "pthread_kill") == 0 ||
         std::strcmp(operation, "sigqueue") == 0)) {
        std::snprintf(context, sizeof(context), "%s(%d)", operation, detail);
    } else {
        std::snprintf(context, sizeof(context), "%s", operation == nullptr ? "exit" : operation);
    }
    ReportHook("Exit", "Native", "Detected", context, "exit");
}
