# dx3 — WinSparkle DLL Proxy / Loader (DLL, x64)

A Windows x64 DLL that masquerades as `WinSparkle.dll` by transparently proxying all 32 of its exports to a renamed original (`winsparkle_orig.dll`), while loading and executing an AES-256-CBC encrypted shellcode payload embedded as a Windows resource. No CRT, no plaintext strings, no standard API imports.

> **For authorized security testing and research only.**

---

## Architecture overview

On `DLL_PROCESS_ATTACH`, the loader spawns a background thread that runs through a sequence of evasion and setup stages before decrypting and executing the payload. The main thread returns immediately so the host application starts normally.

The full execution flow inside `OnModuleLoad`:

1. **IAT camouflage** — calls a benign API to seed the import table.
2. **win32u.dll import** — loads `win32u.dll` into the process to make it available for the syscall source.
3. **Indirect syscall init** — resolves NT function SSNs from NTDLL; borrows the `syscall` instruction from a random win32u export.
4. **VEH registration** — registers a vectored exception handler for lazy unhooking.
5. **Delay** — sleeps briefly via `NtDelayExecution`.
6. **Unhook (SyncModuleState)** — iterates the first 3 loaded DLLs, maps a clean copy from `\KnownDlls\`, and patches their `.text` sections in-process. The VEH catches any access violations during this phase and re-applies the patch.
7. **VEH removal**.
8. **ETW bypass** — locates `EtwEventWrite` in NTDLL and sets a hardware breakpoint (DR0) on it via a VEH handler that zeroes RAX and returns when the breakpoint fires. No memory writes.
9. **PE header stomp** — zeroes the first 4 KB of the DLL's own mapped image to erase its PE headers from memory.
10. **Payload processing** — extracts the AES key and IV from the tail of the resource blob, decrypts the payload, and maps it into executable memory page-by-page via `NtAllocateVirtualMemory`.
11. **Execution** — schedules the payload entry point via a threadpool timer, then waits indefinitely.

---

## Files

### `dllmain.c`
Entry point and orchestration. Contains:

- `DllMain` — handles `DLL_PROCESS_ATTACH`: extracts the resource payload, spawns the `OnModuleLoad` thread.
- `OnModuleLoad` — the main thread function that runs the full evasion + execution pipeline (see overview above).
- `DelayExecution` — thin wrapper around the `NtDelayExecution` indirect syscall.
- `AddWin32uToIat` — calls `LoadLibraryW("win32u.dll")` through the hash-based resolver to get win32u into the process loader list (needed by the syscall engine).
- All 32 `win_sparkle_*` proxy exports, implemented via macros (`FWD_VOID`, `FWD_STR`, `FWD_CB`, etc.). Each export dynamically loads `winsparkle_orig.dll` and forwards the call by hash. No export name strings appear as literals in the binary.

---

### `Inject.c`
Payload decryption and memory mapping:

- **`FetchAesConfAndDecrypt`** — reads the AES-256 key (32 bytes) and IV (16 bytes) appended to the end of the encrypted resource blob, decrypts the payload with AES-256-CBC, and frees the original resource buffer.
- **`ProcessData`** — takes the decrypted payload and maps it into executable memory page-by-page: first reserves a large region with `NtAllocateVirtualMemory` (RESERVE), then commits and sets each 4 KB page to `PAGE_EXECUTE_READWRITE` one at a time to avoid committing a large RWX region all at once.
- **`RunModule`** — schedules the payload's entry point via `CreateThreadpoolTimer`/`SetThreadpoolTimer` with a short delay, then calls `WaitForSingleObject(-1, INFINITE)` to keep the thread alive. Using a timer instead of `CreateThread` avoids `StartAddress` patterns monitored by some EDRs.

---

### `Unhook.c`
Evasion primitives:

- **`MapDllFromKnownDllDir`** — opens a section from `\KnownDlls\<name>` via `NtOpenSection` and maps it read-only with `NtMapViewOfSection`. Returns a pointer to a clean, unhooked DLL image.
- **`SyncModuleState`** — iterates the PEB module list (first 3 entries), maps a clean copy of each DLL from `\KnownDlls\`, locates the `.text` section by SDBM hash, changes protection to `PAGE_EXECUTE_READWRITE`, overwrites with the clean bytes, then restores the original protection. Unmaps the clean copy after each DLL.
- **`VectoredExceptionHandler`** — a VEH registered during the unhook phase. If an access violation occurs inside the `.text` section of a DLL being patched, it re-runs the unhook for that range and continues execution.
- **`StompPeHeader`** — changes the protection of the first 4 KB of the DLL's own image to `PAGE_READWRITE` and zeroes it, erasing the PE headers from memory to hinder in-memory scanning.
- **`PatchEtw`** — resolves `EtwEventWrite` in NTDLL by hash and stores its address.
- **`HbpApply`** — sets a hardware breakpoint on `EtwEventWrite` (DR0) on the current thread via `GetThreadContext`/`SetThreadContext`, combined with a VEH (`HbpVehHandler`) that intercepts the single-step exception, zeroes RAX (the return value), and skips over the function by adjusting RIP and RSP. ETW events are silently dropped with zero memory writes.

---

### `HellsH.c`
Indirect syscall engine (win32u variant of Hell's Hall):

- **`InitDllsConfigStructs`** — caches the export table of a module (NTDLL or win32u) for fast repeated lookups.
- **`FetchWin32uSyscallInst`** — picks a random win32u export and scans its stub for a `syscall; ret` sequence (`0F 05 C3`), storing that address for use as the indirect jump target. The syscall opcode is XOR-obfuscated in a `volatile` variable to avoid static pattern matching.
- **`FetchNtSyscall`** — resolves an NT function's SSN from NTDLL by SDBM hash, with the same hook-bypass neighbor-scan logic as Hell's Hall (checks for `E9` or offset-3 jumps and infers the SSN from adjacent clean stubs). Then calls `FetchWin32uSyscallInst` to get a random syscall gadget from win32u.

The key difference from standard Hell's Hall: the `syscall` instruction is borrowed from `win32u.dll` instead of NTDLL itself, so the return address seen by kernel callbacks points inside win32u rather than the loader.

---

### `HellsHall.asm`
Identical assembly trampoline to the S project:
- **`SetSSn`** — stores the SSN and syscall instruction address into global variables.
- **`RunSyscall`** — sets `r10 = rcx` and `eax = SSN`, then jumps to the stored syscall instruction address.

---

### `ApiHashing.c`
Custom `GetModuleHandle` and `GetProcAddress` replacements:

- **`GetModuleHandleH`** — walks the PEB `InMemoryOrderModuleList` and matches DLL names (lowercased) against an SDBM hash.
- **`GetProcAddressH`** — parses the PE export directory in memory and matches function names against an SDBM hash. Handles forwarded exports recursively (resolves the forwarded module + function).

---

### `Common.c`
Utility layer and syscall initialization:

- **`InitIndirectSyscalls`** — resolves all NT function structs (`NtOpenSection`, `NtMapViewOfSection`, `NtProtectVirtualMemory`, `NtUnmapViewOfSection`, `NtAllocateVirtualMemory`, `NtCreateThreadEx`, `NtClose`, `NtDelayExecution`) by calling `FetchNtSyscall` for each.
- Custom string/memory helpers (`StrlenA`, `WcslenW`, `Wcscat`, `Memcpy`, `Memset`) to avoid CRT linkage.
- `SDBMHashCI` — case-insensitive SDBM hash function XOR'd with a key (`HASH_KEY = 0xCAFEBABE`) to obfuscate precomputed constants.
- `GenerateRandomInt` — xorshift PRNG used to pick a random syscall gadget.
- Custom `memset` and `strrchr` intrinsic overrides.

---

### `Common.h`
Central header. Defines:

- `PAYLOAD_EXEC_DELAY`, `KEY_SIZE` (32), `IV_SIZE` (16).
- All precomputed SDBM hashes for NT functions, DLL names, and Win32 API names.
- The `NT_SYSCALL`, `MODULE_CONFIG`, and `NT_API` structs.
- The `SET_SYSCALL` macro.
- All function prototypes for the project.

---

### `Aes.c` / `Aes.h`
A bitsliced AES-256-CBC implementation (ctaes, CRT-free):

- Implements SubBytes, ShiftRows, MixColumns, AddRoundKey using 16-bit bitsliced state (processes two AES blocks simultaneously).
- Exposes `AES256_CBC_init` and `AES256_CBC_decrypt`. The encrypt path is compiled out (commented).
- No dependency on any system crypto library — the entire cipher is self-contained.

---

### `RsrcPayload.c`
Resource extraction:

- **`GetResourceData`** — manually walks the PE resource directory tree of a given module to find a resource by numeric ID, returning a pointer into the mapped image (no heap allocation).
- **`GetResourcePayload`** — wraps `GetResourceData`, copies the resource bytes onto the heap, and returns the buffer. The heap copy is freed by `FetchAesConfAndDecrypt` after decryption.

---

### `IatCamo.h`
Defines `IatCamouflage`, which calls `GetSystemTimeAsFileTime` — a completely benign API — to add one legitimate import into the IAT so the DLL does not appear import-less.

---

### `Structs.h`
Internal Windows structure definitions: `PEB`, `PEB_LDR_DATA`, `LDR_DATA_TABLE_ENTRY`, `OBJECT_ATTRIBUTES`, `UNICODE_STRING`, `TEB`, and related types.

---

### `typedef.h`
Function pointer typedefs for all dynamically resolved APIs: `fnLoadLibraryA`, `fnLoadLibraryW`, `fnAddVectoredExceptionHandler`, `fnCreateThreadpoolTimer`, `fnSetThreadpoolTimer`, `fnWaitForSingleObject`, etc.

---

### `Payload.ctaes`
The encrypted shellcode payload, stored as a Windows RCDATA resource. The last 48 bytes of the blob are the AES-256 key (32 bytes) and IV (16 bytes); the rest is AES-256-CBC ciphertext.

---

### `dxfull32screen.rc`
Windows resource script that embeds `Payload.ctaes` as `IDR_RCDATA1`.

---

### `dxfull32screen.def` / `winsparkle.def`
Module definition files listing the 32 exported function names that must match WinSparkle's public interface.

---

## Build

Visual Studio 2022 / MSVC, x64. Requires MASM for `HellsHall.asm`. The output DLL must be renamed `WinSparkle.dll`; the original must be present as `winsparkle_orig.dll` in the same directory.
