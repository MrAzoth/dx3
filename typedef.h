typedef
enum D3D_DRIVER_TYPE
{
	D3D_DRIVER_TYPE_UNKNOWN = 0,
	D3D_DRIVER_TYPE_HARDWARE = (D3D_DRIVER_TYPE_UNKNOWN + 1),
	D3D_DRIVER_TYPE_REFERENCE = (D3D_DRIVER_TYPE_HARDWARE + 1),
	D3D_DRIVER_TYPE_NULL = (D3D_DRIVER_TYPE_REFERENCE + 1),
	D3D_DRIVER_TYPE_SOFTWARE = (D3D_DRIVER_TYPE_NULL + 1),
	D3D_DRIVER_TYPE_WARP = (D3D_DRIVER_TYPE_SOFTWARE + 1)
} 	D3D_DRIVER_TYPE;


typedef HRESULT(WINAPI* pD3D11CreateDevice)(
	LPVOID, DWORD, HMODULE, DWORD,
	LPVOID, DWORD, DWORD,
	LPVOID, LPVOID, LPVOID
	);

typedef HMODULE(WINAPI* fnLoadLibraryW)(IN LPCWSTR lpLibFileName);
typedef HMODULE(WINAPI* fnLoadLibraryA)(IN LPCSTR lpLibFileName);


typedef PVOID(WINAPI* fnAddVectoredExceptionHandler)(ULONG, PVECTORED_EXCEPTION_HANDLER);
typedef ULONG(WINAPI* fnRemoveVectoredExceptionHandler)(PVOID);



// https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-createthreadpooltimer
typedef PTP_TIMER(WINAPI* fnCreateThreadpoolTimer)(IN PTP_TIMER_CALLBACK pfnti, IN OUT OPTIONAL PVOID pv, IN OPTIONAL PTP_CALLBACK_ENVIRON pcbe);



// https://learn.microsoft.com/en-us/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-setthreadpooltimer
typedef void (WINAPI* fnSetThreadpoolTimer)(IN OUT PTP_TIMER pti, IN OPTIONAL PFILETIME pftDueTime, IN DWORD msPeriod, IN DWORD msWindowLength);



// https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject
typedef DWORD(WINAPI* fnWaitForSingleObject)(IN HANDLE hHandle, IN DWORD dwMilliseconds);



typedef void  (WINAPI* fn_ws_init)(void);
typedef void  (WINAPI* fn_ws_cleanup)(void);
typedef void  (WINAPI* fn_ws_set_appcast_url)(const char*);
typedef void  (WINAPI* fn_ws_set_registry_path)(const char*);
typedef void  (WINAPI* fn_ws_set_lang)(const char*);
typedef void  (WINAPI* fn_ws_set_langid)(unsigned short);
typedef int   (WINAPI* fn_ws_get_automatic)(void);
typedef void  (WINAPI* fn_ws_set_automatic)(int);
typedef void  (WINAPI* fn_ws_check_update_ui)(void);
typedef void  (WINAPI* fn_ws_check_update_no_ui)(void);