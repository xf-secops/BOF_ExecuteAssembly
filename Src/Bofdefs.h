DECLSPEC_IMPORT	PRUNTIME_FUNCTION WINAPI	KERNEL32$RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase,PUNWIND_HISTORY_TABLE HistoryTable);
DECLSPEC_IMPORT	HMODULE WINAPI	            KERNEL32$GetModuleHandleA(LPCSTR lpModuleName);
DECLSPEC_IMPORT FARPROC WINAPI 	            KERNEL32$GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
DECLSPEC_IMPORT HMODULE WINAPI 	            KERNEL32$LoadLibraryA(LPCSTR lpLibFileName);

DECLSPEC_IMPORT	DWORD   WINAPI	            KERNEL32$GetLastError();
DECLSPEC_IMPORT ULONG NTAPI 	            NTDLL$RtlCaptureContext(PCONTEXT ContextRecord);

DECLSPEC_IMPORT PCHAR __cdecl 	            MSVCRT$strcmp(const char* str1, const char* str2);
DECLSPEC_IMPORT VOID __cdecl 	            MSVCRT$free(void* memblock);
DECLSPEC_IMPORT LPWSTR __cdecl 	            MSVCRT$_wcsdup(const wchar_t *strSource);
DECLSPEC_IMPORT wchar_t** __cdecl 	        MSVCRT$wcstok_s(wchar_t* str, const wchar_t* delimiters, wchar_t** context);
DECLSPEC_IMPORT SIZE_T __cdecl 	            MSVCRT$wcslen(const wchar_t *str);
DECLSPEC_IMPORT void* __cdecl 	            MSVCRT$malloc(size_t size);

#define RtlLookupFunctionEntry  KERNEL32$RtlLookupFunctionEntry
#define GetModuleHandleA        KERNEL32$GetModuleHandleA
#define GetProcAddress          KERNEL32$GetProcAddress
#define LoadLibraryA            KERNEL32$LoadLibraryA
#define GetLastError            KERNEL32$GetLastError

#define RtlCaptureContext       NTDLL$RtlCaptureContext

#define strcmp                  MSVCRT$strcmp
#define free                    MSVCRT$free
#define _wcsdup                 MSVCRT$_wcsdup
#define wcstok_s                MSVCRT$wcstok_s
#define wcslen                  MSVCRT$wcslen
#define malloc                  MSVCRT$malloc
