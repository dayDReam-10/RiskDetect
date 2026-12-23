#pragma once

#include <cstdint>

// Minimal arm64 inline-hook installer.
//
// It patches the first 16 bytes of target with an absolute jump to replacement:
//
//   target + 0x00 : LDR x16, [PC, #8]
//   target + 0x04 : BR  x16
//   target + 0x08 : .quad replacement
//
// The 16 bytes overwritten at target are copied into an executable trampoline,
// followed by another absolute jump back to target + 16:
//
//   trampoline + 0x00 : first four original instructions
//   trampoline + 0x10 : LDR x16, [PC, #8]
//   trampoline + 0x14 : BR  x16
//   trampoline + 0x18 : .quad target + 16
//
// *original receives the trampoline address. A wrapper can call it like the real
// function: the stolen prologue runs first, then execution continues in target.
//
// This is the same basic "entry jump + trampoline" idea used by interceptor
// engines such as Frida's, but deliberately only a small single-threaded subset:
//   - target must be arm64;
//   - the first four instructions must not be PC-relative (they are rejected,
//     not relocated);
//   - only one hook per address, no unhook, and no thread suspension;
//   - install during the early single-threaded startup window.
bool InstallInlineHook(void* target, void* replacement, void** original);
uintptr_t ResolveArtSymbol(const char* wanted);
