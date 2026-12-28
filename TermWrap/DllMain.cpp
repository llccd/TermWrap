#include <windows.h>
#include <TlHelp32.h>

typedef VOID(WINAPI* SERVICEMAIN)(DWORD, LPTSTR*);
typedef VOID(WINAPI* SVCHOSTPUSHSERVICEGLOBALS)(VOID*);

HMODULE hMod;
SERVICEMAIN _ServiceMain;
SVCHOSTPUSHSERVICEGLOBALS _SvchostPushServiceGlobals;

extern void patch(HMODULE hMod);

// The event log report (Report.cpp). TermWrapARM64 shares this file but has no report yet.
#ifndef _M_ARM64
extern void logPatchReport();
extern void notePatchException();
#endif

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
#ifndef _M_ARM64
	logPatchReport();
#endif
	_ServiceMain(dwArgc, lpszArgv);
}

void WINAPI SvchostPushServiceGlobals(void* lpGlobalData)
{
	_SvchostPushServiceGlobals(lpGlobalData);
}

// A fault while searching termsrv.dll must not take TermService (and RDP) down.
// The search does not write, so after a fault termsrv.dll is simply left unpatched.
// Not in the default x86 build: it links msvcrt.dll without the static CRT, so it has no
// _except_handler4. The static build (Static.props) has one and defines TERMWRAP_STATIC_CRT.
static void safePatch(HMODULE h)
{
#if defined(_WIN64) || defined(TERMWRAP_STATIC_CRT)
	__try {
		patch(h);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		OutputDebugStringA("Exception while patching termsrv.dll, nothing patched\n");
#ifndef _M_ARM64
		notePatchException();
#endif
	}
#else
	patch(h);
#endif
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)
{
	if (fdwReason == DLL_PROCESS_ATTACH) {
		hMod = LoadLibraryExW(L"termsrv.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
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