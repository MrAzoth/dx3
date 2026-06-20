#include <Windows.h>
#include "Structs.h"
#include "typedef.h"
#include "Common.h"

FARPROC GetProcAddressH(IN HMODULE hModule, IN UINT32 uApiHash) {

	PBYTE pBase = (PBYTE)hModule;

	PIMAGE_NT_HEADERS pImgNtHdrs = (PIMAGE_NT_HEADERS)(pBase + ((PIMAGE_DOS_HEADER)pBase)->e_lfanew);
	PIMAGE_EXPORT_DIRECTORY pImgExpDir = (PIMAGE_EXPORT_DIRECTORY)(pBase + pImgNtHdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
	DWORD dwImgExportDirSize = pImgNtHdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

	PDWORD  pdwFunctionNameArray = (PDWORD)(pBase + pImgExpDir->AddressOfNames);
	PDWORD  pdwFunctionAddressArray = (PDWORD)(pBase + pImgExpDir->AddressOfFunctions);
	PWORD   pwFunctionOrdinalArray = (PWORD)(pBase + pImgExpDir->AddressOfNameOrdinals);

	for (DWORD i = 0; i < pImgExpDir->NumberOfNames; i++) {

		CHAR* pFuncName = (CHAR*)(pBase + pdwFunctionNameArray[i]);
		PVOID pAddrFunc = (PVOID)(pBase + pdwFunctionAddressArray[pwFunctionOrdinalArray[i]]);

		if (SDBMHASH(pFuncName) == uApiHash) {

			if ((ULONG_PTR)pAddrFunc >= (ULONG_PTR)pImgExpDir &&
				(ULONG_PTR)pAddrFunc < (ULONG_PTR)pImgExpDir + dwImgExportDirSize) {

				CHAR    cForwarderName[MAX_PATH] = { 0 };
				DWORD   dwDotOffset = 0x00;
				PCHAR   pcFunctionMod = NULL;
				PCHAR   pcFunctionName = NULL;

				Memcpy((PVOID)cForwarderName, (PVOID)pAddrFunc, StrlenA((PCHAR)pAddrFunc));

				for (int j = 0; j < (int)StrlenA(cForwarderName); j++) {
					if (cForwarderName[j] == '.') {
						dwDotOffset = j;
						cForwarderName[j] = '\0';
						break;
					}
				}  

				pcFunctionMod = cForwarderName;
				pcFunctionName = cForwarderName + dwDotOffset + 1;

				fnLoadLibraryA pLoadLibraryA = (fnLoadLibraryA)GetProcAddressH(
					GetModuleHandleH(kernel32dll), LoadLibraryASDBM);

				if (pLoadLibraryA)
					return GetProcAddressH(pLoadLibraryA(pcFunctionMod), SDBMHASH(pcFunctionName));

			}  

			return (FARPROC)pAddrFunc;

		}  

	}  

	return NULL;

}  

HMODULE GetModuleHandleH(IN UINT32 uModuleHash) {


	PPEB					pPeb = NULL;
	PPEB_LDR_DATA			pLdr = NULL;
	PLDR_DATA_TABLE_ENTRY	pDte = NULL;

	pPeb = (PPEB)__readgsqword(0x60);
	pLdr = (PPEB_LDR_DATA)(pPeb->LoaderData);
	pDte = (PLDR_DATA_TABLE_ENTRY)(pLdr->InMemoryOrderModuleList.Flink);

	if (!uModuleHash)
		return (HMODULE)(pDte->InInitializationOrderLinks.Flink);

	while (pDte) {

		if (pDte->FullDllName.Buffer && pDte->FullDllName.Length < MAX_PATH) {

			CHAR	cLDllName[MAX_PATH] = { 0 };
			DWORD	x = 0x00;

			while (pDte->FullDllName.Buffer[x]) {

				CHAR	wC = pDte->FullDllName.Buffer[x];

				// Convert to lowercase
				if (wC >= 'A' && wC <= 'Z')
					cLDllName[x] = wC - 'A' + 'a';
				// Copy other characters (numbers, special characters ...)
				else
					cLDllName[x] = wC;

				x++;
			}

			cLDllName[x] = '\0';

			if (SDBMHASH(cLDllName) == uModuleHash)
				return (HMODULE)(pDte->InInitializationOrderLinks.Flink);
		}

		// Move to the next node in the linked list
		pDte = *(PLDR_DATA_TABLE_ENTRY*)(pDte);


	}

	return NULL;

}


