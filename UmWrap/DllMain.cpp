#include <windows.h>
#include <TlHelp32.h>

typedef VOID(WINAPI* SERVICEMAIN)(DWORD, LPTSTR*);
typedef VOID(WINAPI* SVCHOSTPUSHSERVICEGLOBALS)(VOID*);

HMODULE hMod;
SERVICEMAIN _ServiceMain;
SVCHOSTPUSHSERVICEGLOBALS _SvchostPushServiceGlobals;

extern void patch(HMODULE hMod);
// The event log report (Patch.cpp)
extern void logReport(HMODULE target, bool exception);

static bool patchFault;

void SetThreadsState(bool Resume)
{
	auto CurrTh = GetCurrentThreadId();
	auto CurrPr = GetCurrentProcessId();
	THREADENTRY32 Thread;

	auto h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (h != INVALID_HANDLE_VALUE)
	{
		Thread.dwSize = sizeof(THREADENTRY32);
		Thread32First(h, &Thread);
		do
		{
			if (Thread.th32ThreadID != CurrTh && Thread.th32OwnerProcessID == CurrPr)
			{
				auto hThread = OpenThread(THREAD_SUSPEND_RESUME, false, Thread.th32ThreadID);
				if (hThread)
				{
					if (Resume) ResumeThread(hThread);
					else SuspendThread(hThread);
					CloseHandle(hThread);
				}
			}
		} while (Thread32Next(h, &Thread));
		CloseHandle(h);
	}
}

void WINAPI ServiceMain(DWORD dwArgc, LPTSTR* lpszArgv)
{
	// Report here, not in DllMain: writing to the event log under the loader lock could deadlock
	logReport(hMod, patchFault);
	_ServiceMain(dwArgc, lpszArgv);
}

void WINAPI SvchostPushServiceGlobals(void* lpGlobalData)
{
	_SvchostPushServiceGlobals(lpGlobalData);
}

// A fault while searching umrdp.dll must not take UmRdpService down:
// log it and carry on with whatever was patched before the fault.
// Not in the default x86 build: it links msvcrt.dll without the static CRT, so it has no
// _except_handler4. The static build (Static.props) has one and defines TERMWRAP_STATIC_CRT.
static void safePatch(HMODULE h)
{
#if defined(_WIN64) || defined(TERMWRAP_STATIC_CRT)
	__try {
		patch(h);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		patchFault = true;
		OutputDebugStringA("Exception while patching umrdp.dll, remaining patches skipped\n");
	}
#else
	patch(h);
#endif
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)
{
	if (fdwReason == DLL_PROCESS_ATTACH) {
		hMod = LoadLibraryExW(L"umrdp.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
		if (!hMod) return false;

		_ServiceMain = (SERVICEMAIN)GetProcAddress(hMod, "ServiceMain");
		_SvchostPushServiceGlobals = (SVCHOSTPUSHSERVICEGLOBALS)GetProcAddress(hMod, "SvchostPushServiceGlobals");

		SetThreadsState(false);
		safePatch(hMod);
		SetThreadsState(true);
	}
	else if (fdwReason == DLL_PROCESS_DETACH)
		FreeLibrary(hMod);
	return true;
}