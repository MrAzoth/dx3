#include <Windows.h>
#include "Structs.h"
#include "Common.h"

#define	SYSCALL_STUB_SIZE		0x20		

#define UP                      ( -1 * SYSCALL_STUB_SIZE )
#define DOWN                    SYSCALL_STUB_SIZE
#define SEARCH_RANGE            0xFF

#define MOV1_SYSCALL_OPCODE     0x4C
#define R10_SYSCALL_OPCODE      0x8B
#define RCX_SYSCALL_OPCODE      0xD1
#define MOV2_SYSCALL_OPCODE     0xB8
#define JMP_SYSCALL_OPCODE      0xE9

#define RET_SYSCALL_OPCODE      0xC3


volatile unsigned short g_SYSCALL_OPCODE = 0x0561;



MODULE_CONFIG   g_NtdllConf = { 0 };
MODULE_CONFIG   g_Win32uConf = { 0 };
//-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

BOOL InitDllsConfigStructs(OUT PMODULE_CONFIG pModuleConf, IN ULONG_PTR uBaseAddress) {

	if ((pModuleConf->uModule = uBaseAddress) == NULL)
		return FALSE;

	PIMAGE_NT_HEADERS pImgNtHdrs = (PIMAGE_NT_HEADERS)(pModuleConf->uModule + ((PIMAGE_DOS_HEADER)pModuleConf->uModule)->e_lfanew);
	if (pImgNtHdrs->Signature != IMAGE_NT_SIGNATURE)
		return FALSE;

	PIMAGE_EXPORT_DIRECTORY pImgExpDir = (PIMAGE_EXPORT_DIRECTORY)(pModuleConf->uModule + pImgNtHdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

	
	pModuleConf->dwNumberOfNames = pImgExpDir->NumberOfNames;
	pModuleConf->pdwArrayOfNames = (PDWORD)(pModuleConf->uModule + pImgExpDir->AddressOfNames);
	pModuleConf->pdwArrayOfAddresses = (PDWORD)(pModuleConf->uModule + pImgExpDir->AddressOfFunctions);
	pModuleConf->pwArrayOfOrdinals = (PWORD)(pModuleConf->uModule + pImgExpDir->AddressOfNameOrdinals);

	if (!pModuleConf->dwNumberOfNames || !pModuleConf->pdwArrayOfNames || !pModuleConf->pdwArrayOfAddresses || !pModuleConf->pwArrayOfOrdinals)
		return FALSE;

	pModuleConf->bInitialized = TRUE;

	return TRUE;
}


BOOL FetchWin32uSyscallInst(OUT PVOID* ppSyscallInstAddress) {

	INT     iSeed = GenerateRandomInt() % 0x10,
		iCounter = 0x00;

	if (!g_Win32uConf.bInitialized) {
		if (!InitDllsConfigStructs(&g_Win32uConf, (ULONG_PTR)GetModuleHandleH(win32udll)))
			return FALSE;
	}

	for (DWORD i = 0; i < g_Win32uConf.dwNumberOfNames; i++) {

		PCHAR pcFuncName = (PCHAR)(g_Win32uConf.uModule + g_Win32uConf.pdwArrayOfNames[i]);
		PVOID pFuncAddress = (PVOID)(g_Win32uConf.uModule + g_Win32uConf.pdwArrayOfAddresses[g_Win32uConf.pwArrayOfOrdinals[i]]);

		for (DWORD ii = 0; ii < SYSCALL_STUB_SIZE; ii++) {

			
			if (*(unsigned short*)((ULONG_PTR)pFuncAddress + ii) == (g_SYSCALL_OPCODE ^ 0x6E) && *(BYTE*)((ULONG_PTR)pFuncAddress + ii + sizeof(unsigned short)) == RET_SYSCALL_OPCODE) {
				if (iCounter == iSeed) {
					*ppSyscallInstAddress = (PVOID)((ULONG_PTR)pFuncAddress + ii);  
					break; 
				}

				iCounter++;
			}
		}
		if (*ppSyscallInstAddress)
			return TRUE;
	}

	return FALSE;
}



BOOL FetchNtSyscall(IN DWORD dwSysHash, OUT PNT_SYSCALL pNtSys) {

	
	if (!g_NtdllConf.bInitialized) {
		if (!InitDllsConfigStructs(&g_NtdllConf,(ULONG_PTR) GetModuleHandleH(ntdlldll)))
			return FALSE;
	}

	if ((pNtSys->dwSyscallHash = dwSysHash) == NULL)
		return FALSE;


	for (DWORD i = 0; i < g_NtdllConf.dwNumberOfNames; i++) {

		PCHAR pcFuncName = (PCHAR)(g_NtdllConf.uModule + g_NtdllConf.pdwArrayOfNames[i]);
		PVOID pFuncAddress = (PVOID)(g_NtdllConf.uModule + g_NtdllConf.pdwArrayOfAddresses[g_NtdllConf.pwArrayOfOrdinals[i]]);

		if (SDBMHASH(pcFuncName) == dwSysHash) {

			if (*((PBYTE)pFuncAddress) == MOV1_SYSCALL_OPCODE
				&& *((PBYTE)pFuncAddress + 1) == R10_SYSCALL_OPCODE
				&& *((PBYTE)pFuncAddress + 2) == RCX_SYSCALL_OPCODE
				&& *((PBYTE)pFuncAddress + 3) == MOV2_SYSCALL_OPCODE
				&& *((PBYTE)pFuncAddress + 6) == 0x00
				&& *((PBYTE)pFuncAddress + 7) == 0x00) {

				BYTE    high = *((PBYTE)pFuncAddress + 5);
				BYTE    low = *((PBYTE)pFuncAddress + 4);
				pNtSys->dwSSn = (high << 8) | low;
				break; // break for-loop [i]
			}

			if (*((PBYTE)pFuncAddress) == JMP_SYSCALL_OPCODE) {

				for (WORD idx = 1; idx <= SEARCH_RANGE; idx++) {
					if (*((PBYTE)pFuncAddress + idx * DOWN) == MOV1_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 1 + idx * DOWN) == R10_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 2 + idx * DOWN) == RCX_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 3 + idx * DOWN) == MOV2_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 6 + idx * DOWN) == 0x00
						&& *((PBYTE)pFuncAddress + 7 + idx * DOWN) == 0x00) {

						BYTE    high = *((PBYTE)pFuncAddress + 5 + idx * DOWN);
						BYTE    low = *((PBYTE)pFuncAddress + 4 + idx * DOWN);
						pNtSys->dwSSn = (high << 8) | low - idx;
						break; 
					}
					if (*((PBYTE)pFuncAddress + idx * UP) == MOV1_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 1 + idx * UP) == R10_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 2 + idx * UP) == RCX_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 3 + idx * UP) == MOV2_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 6 + idx * UP) == 0x00
						&& *((PBYTE)pFuncAddress + 7 + idx * UP) == 0x00) {

						BYTE    high = *((PBYTE)pFuncAddress + 5 + idx * UP);
						BYTE    low = *((PBYTE)pFuncAddress + 4 + idx * UP);
						pNtSys->dwSSn = (high << 8) | low + idx;
						break; 
					}
				}
			}

			if (*((PBYTE)pFuncAddress + 3) == JMP_SYSCALL_OPCODE) {

				for (WORD idx = 1; idx <= SEARCH_RANGE; idx++) {
					if (*((PBYTE)pFuncAddress + idx * DOWN) == MOV1_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 1 + idx * DOWN) == R10_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 2 + idx * DOWN) == RCX_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 3 + idx * DOWN) == MOV2_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 6 + idx * DOWN) == 0x00
						&& *((PBYTE)pFuncAddress + 7 + idx * DOWN) == 0x00) {

						BYTE    high = *((PBYTE)pFuncAddress + 5 + idx * DOWN);
						BYTE    low = *((PBYTE)pFuncAddress + 4 + idx * DOWN);
						pNtSys->dwSSn = (high << 8) | low - idx;
						break; 
					}
					if (*((PBYTE)pFuncAddress + idx * UP) == MOV1_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 1 + idx * UP) == R10_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 2 + idx * UP) == RCX_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 3 + idx * UP) == MOV2_SYSCALL_OPCODE
						&& *((PBYTE)pFuncAddress + 6 + idx * UP) == 0x00
						&& *((PBYTE)pFuncAddress + 7 + idx * UP) == 0x00) {

						BYTE    high = *((PBYTE)pFuncAddress + 5 + idx * UP);
						BYTE    low = *((PBYTE)pFuncAddress + 4 + idx * UP);
						pNtSys->dwSSn = (high << 8) | low + idx;
						break; 
					}
				}
			}

			break; 
		}

	}

	if (pNtSys->dwSSn == NULL) {


		return FALSE;
	}

	return FetchWin32uSyscallInst(&pNtSys->pSyscallInstAddress);
}


