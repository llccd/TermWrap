#include <windows.h>
#include <mmdeviceapi.h>

typedef HRESULT(* GETTSAUDIOENDPOINTENUMERATORFORSESSION)(_In_ DWORD SessionId, _Out_ IMMDeviceEnumerator** ppEndpointEnumerator);

HMODULE hMod;
GETTSAUDIOENDPOINTENUMERATORFORSESSION _GetTSAudioEndpointEnumeratorForSession;
LPFNGETCLASSOBJECT _DllGetClassObject;
LPFNCANUNLOADNOW _DllCanUnloadNow;

extern void patch(HMODULE hMod);
// The event log report (Patch.cpp). It only writes when the patch failed.
extern void logReport(HMODULE target, bool exception);

static bool patchFault;
static LONG reported;

// From the first call into the dll, not from DllMain: writing to the event log under the loader
// lock could deadlock.
static void reportOnce()
{
	if (!InterlockedExchange(&reported, 1)) logReport(hMod, patchFault);
}

HRESULT GetTSAudioEndpointEnumeratorForSession(_In_ DWORD SessionId, _Out_ IMMDeviceEnumerator** ppEndpointEnumerator)
{
	reportOnce();
	return _GetTSAudioEndpointEnumeratorForSession(SessionId, ppEndpointEnumerator);
}

HRESULT CALLBACK DllGetClassObject(_In_ REFCLSID rclsid, _In_ REFIID riid, _Outptr_ LPVOID FAR* ppv) {
	reportOnce();
	return _DllGetClassObject(rclsid, riid, ppv);
}

HRESULT CALLBACK DllCanUnloadNow() {
	return _DllCanUnloadNow();
}

// EndpWrap is loaded by every application that plays or records remote audio.
// A fault while searching rdpendp.dll must not crash that application:
// log it and carry on unpatched.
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
		OutputDebugStringA("Exception while patching rdpendp.dll, patch skipped\n");
	}
#else
	patch(h);
#endif
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)
{
	if (fdwReason == DLL_PROCESS_ATTACH) {
		hMod = LoadLibraryExW(L"rdpendp.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
		if (!hMod) return false;

		_GetTSAudioEndpointEnumeratorForSession = (GETTSAUDIOENDPOINTENUMERATORFORSESSION)GetProcAddress(hMod, "GetTSAudioEndpointEnumeratorForSession");
		_DllGetClassObject = (LPFNGETCLASSOBJECT)GetProcAddress(hMod, "DllGetClassObject");
		_DllCanUnloadNow = (LPFNCANUNLOADNOW)GetProcAddress(hMod, "DllCanUnloadNow");

		safePatch(hMod);
	}
	else if (fdwReason == DLL_PROCESS_DETACH)
		FreeLibrary(hMod);
	return true;
}