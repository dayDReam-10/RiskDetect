#include <linux/filter.h>
#include <linux/seccomp.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>

namespace {

long RawSyscall(long number, long a0 = 0, long a1 = 0, long a2 = 0,
                long a3 = 0, long a4 = 0, long a5 = 0) {
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    register long x3 asm("x3") = a3;
    register long x4 asm("x4") = a4;
    register long x5 asm("x5") = a5;
    register long x8 asm("x8") = number;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                 : "memory");
    return x0;
}

}  // namespace

int main() {
    int pipeFds[2];
    if (pipe(pipeFds) != 0) {
        std::perror("pipe");
        return 1;
    }

    const pid_t child = fork();
    if (child == 0) {
        close(pipeFds[0]);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            std::perror("no_new_privs");
            _exit(2);
        }
        sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                         offsetof(seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        sock_fprog program{};
        program.len = sizeof(filter) / sizeof(filter[0]);
        program.filter = filter;
        const int listener = static_cast<int>(syscall(
                __NR_seccomp, SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER, &program));
        if (listener < 0) {
            std::perror("seccomp NEW_LISTENER");
            _exit(3);
        }
        if (write(pipeFds[1], &listener, sizeof(listener)) != sizeof(listener)) {
            _exit(4);
        }
        close(pipeFds[1]);
        usleep(300000);
        static const char path[] = "/proc/self/maps";
        const long fd = RawSyscall(__NR_openat, AT_FDCWD,
                                   reinterpret_cast<long>(path), O_RDONLY);
        std::printf("child raw SVC openat fd=%ld\n", fd);
        std::fflush(stdout);
        if (fd >= 0) {
            char buffer[16];
            const long count = RawSyscall(__NR_read, fd,
                                          reinterpret_cast<long>(buffer),
                                          sizeof(buffer));
            std::printf("child read bytes=%ld\n", count);
            std::fflush(stdout);
            RawSyscall(__NR_close, fd);
        }
        _exit(0);
    }

    close(pipeFds[1]);
    int childListener = -1;
    if (read(pipeFds[0], &childListener, sizeof(childListener)) != sizeof(childListener)) {
        std::fprintf(stderr, "no listener fd from child\n");
        kill(child, SIGKILL);
        return 1;
    }
    close(pipeFds[0]);
    std::printf("child listener fd=%d\n", childListener);

    const int pidfd = static_cast<int>(syscall(__NR_pidfd_open, child, 0));
    std::printf("pidfd_open=%d errno=%d\n", pidfd, errno);
    errno = 0;
    const int listener = pidfd >= 0
            ? static_cast<int>(syscall(__NR_pidfd_getfd, pidfd, childListener, 0))
            : -1;
    std::printf("pidfd_getfd=%d errno=%d\n", listener, errno);

    if (listener >= 0) {
        char memPath[64];
        std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", child);
        const int memFd = open(memPath, O_RDONLY | O_CLOEXEC);
        std::printf("target mem fd=%d errno=%d\n", memFd, errno);
        pollfd pollFd{listener, POLLIN, 0};
        const int ready = poll(&pollFd, 1, 3000);
        std::printf("poll=%d revents=0x%x\n", ready, pollFd.revents);
        if (ready > 0) {
            seccomp_notif request{};
            if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &request) == 0) {
                std::printf("notification nr=%d pid=%d ip=0x%llx\n",
                            request.data.nr, request.pid,
                            static_cast<unsigned long long>(request.data.instruction_pointer));
                if (request.data.nr == __NR_openat && memFd >= 0) {
                    char path[256] = {};
                    const ssize_t count = pread(memFd, path, sizeof(path) - 1,
                                                static_cast<off_t>(request.data.args[1]));
                    std::printf("target pathname bytes=%zd path=%s\n", count,
                                count > 0 ? path : "(unavailable)");
                }
                seccomp_notif_resp response{};
                response.id = request.id;
                response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &response) != 0) {
                    std::perror("NOTIF_SEND");
                }
            } else {
                std::perror("NOTIF_RECV");
            }
        }
        if (memFd >= 0) {
            close(memFd);
        }
        close(listener);
    }
    if (pidfd >= 0) {
        close(pidfd);
    }

    int status = 0;
    waitpid(child, &status, 0);
    std::printf("child status=0x%x\n", status);
    return listener >= 0 ? 0 : 2;
}
