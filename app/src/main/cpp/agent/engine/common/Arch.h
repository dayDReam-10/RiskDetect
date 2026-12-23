    #pragma once

#include <asm/ptrace.h>
#include <elf.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/types.h>

#include <cstdint>

#if defined(__aarch64__)
using NativeRegs = user_pt_regs;

inline bool ReadNativeRegs(pid_t tid, NativeRegs* registers) {
    iovec view{registers, sizeof(*registers)};
    return ptrace(PTRACE_GETREGSET, tid,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(NT_PRSTATUS)),
                  &view) == 0 && view.iov_len == sizeof(*registers);
}

inline bool WriteNativeRegs(pid_t tid, const NativeRegs& registers) {
    iovec view{const_cast<NativeRegs*>(&registers), sizeof(registers)};
    return ptrace(PTRACE_SETREGSET, tid,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(NT_PRSTATUS)),
                  &view) == 0;
}

inline uintptr_t RegArg(const NativeRegs& registers, int index) {
    return registers.regs[index];
}

inline void SetRegArg(NativeRegs& registers, int index, uintptr_t value) {
    registers.regs[index] = value;
}

inline uintptr_t RegSyscall(const NativeRegs& registers) {
    return registers.regs[8];
}

inline void SetRegSyscall(NativeRegs& registers, uintptr_t number) {
    registers.regs[8] = number;
}

inline uintptr_t RegPc(const NativeRegs& registers) {
    return registers.pc;
}

inline uintptr_t RegSp(const NativeRegs& registers) {
    return registers.sp;
}

inline uintptr_t RegLr(const NativeRegs& registers) {
    return registers.regs[30];
}

inline void SetRegPc(NativeRegs& registers, uintptr_t value) {
    registers.pc = value;
}

inline void SetRegSp(NativeRegs& registers, uintptr_t value) {
    registers.sp = value;
}

inline void SetRegLr(NativeRegs& registers, uintptr_t value) {
    registers.regs[30] = value;
}

#else
using NativeRegs = struct pt_regs;

inline bool ReadNativeRegs(pid_t tid, NativeRegs* registers) {
    return ptrace(PTRACE_GETREGS, tid, nullptr, registers) == 0;
}

inline bool WriteNativeRegs(pid_t tid, const NativeRegs& registers) {
    return ptrace(PTRACE_SETREGS, tid, nullptr,
                  const_cast<NativeRegs*>(&registers)) == 0;
}

inline uintptr_t RegArg(const NativeRegs& registers, int index) {
    return registers.uregs[index];
}

inline void SetRegArg(NativeRegs& registers, int index, uintptr_t value) {
    registers.uregs[index] = value;
}

inline uintptr_t RegSyscall(const NativeRegs& registers) {
    return registers.uregs[7];
}

inline void SetRegSyscall(NativeRegs& registers, uintptr_t number) {
    registers.uregs[7] = number;
}

inline uintptr_t RegPc(const NativeRegs& registers) {
    return registers.ARM_pc;
}

inline uintptr_t RegSp(const NativeRegs& registers) {
    return registers.ARM_sp;
}

inline uintptr_t RegLr(const NativeRegs& registers) {
    return registers.ARM_lr;
}

inline void SetRegPc(NativeRegs& registers, uintptr_t value) {
    registers.ARM_pc = value;
}

inline void SetRegSp(NativeRegs& registers, uintptr_t value) {
    registers.ARM_sp = value;
}

inline void SetRegLr(NativeRegs& registers, uintptr_t value) {
    registers.ARM_lr = value;
}
#endif
