// Writes what patch() did to the Windows Application event log, once per service start.
//
// Event IDs (source "TermWrap"):
//   1  Information  every patch was applied (or turned off by a setting, or not available on
//                   this architecture)
//   2  Warning      at least one patch was not found or could not be written
//   3  Warning      the search raised an exception; termsrv.dll was left unpatched
//
// The text needs no message DLL: setup can register the source with Windows' own
// %SystemRoot%\System32\EventCreate.exe as the message file, which shows the text as it is.
// Without that registration the event is still written, with a notice in front of the text.
#include <windows.h>
#include "Report.h"

#ifndef TERMWRAP_EVENT_SOURCE
#define TERMWRAP_EVENT_SOURCE "TermWrap"
#endif

extern HMODULE hMod;    // termsrv.dll, loaded in DllMain.cpp

static bool patchException;

void notePatchException()
{
	patchException = true;
}

// No C runtime formatting here: the Release build links msvcrt.dll only
struct Text {
	char buf[1536];
	size_t len;
};

static void add(Text* t, const char* s)
{
	while (*s && t->len < sizeof(t->buf) - 1) t->buf[t->len++] = *s++;
	t->buf[t->len] = 0;
}

static void addNumber(Text* t, unsigned value, unsigned radix, int minDigits)
{
	char digits[16];
	int n = 0;
	do {
		unsigned d = value % radix;
		digits[n++] = (char)(d < 10 ? '0' + d : 'A' + d - 10);
		value /= radix;
	} while (value && n < 15);
	while (n < minDigits && n < 15) digits[n++] = '0';
	while (n) {
		char c[2] = { digits[--n], 0 };
		add(t, c);
	}
}

// The debug messages end with a line break; the event text adds its own
static void addLine(Text* t, const char* s)
{
	while (*s && *s != '\r' && *s != '\n') {
		char c[2] = { *s++, 0 };
		add(t, c);
	}
}

// File version from the module's version resource (kernel32 only, no version.dll)
static bool moduleVersion(HMODULE h, WORD v[4])
{
	auto res = FindResourceW(h, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16));
	if (!res) return false;
	auto size = SizeofResource(h, res);
	auto block = LoadResource(h, res);
	auto data = block ? (const BYTE*)LockResource(block) : NULL;
	if (!data) return false;
	for (DWORD i = 0; i + sizeof(VS_FIXEDFILEINFO) <= size; i += 4) {
		auto info = (const VS_FIXEDFILEINFO*)(data + i);
		if (info->dwSignature == 0xFEEF04BD) {
			v[0] = HIWORD(info->dwFileVersionMS);
			v[1] = LOWORD(info->dwFileVersionMS);
			v[2] = HIWORD(info->dwFileVersionLS);
			v[3] = LOWORD(info->dwFileVersionLS);
			return true;
		}
	}
	return false;
}

void logPatchReport()
{
	auto report = getPatchReport();
	Text t;
	t.len = 0;
	t.buf[0] = 0;

	int problems = 0;
	for (int i = 0; i < PATCH_COUNT; i++)
		if (report->patch[i].status == PATCH_NOT_FOUND || report->patch[i].status == PATCH_WRITE_FAILED) problems++;

	add(&t, "termsrv.dll ");
	WORD v[4];
	if (moduleVersion(hMod, v)) {
		for (int i = 0; i < 4; i++) {
			if (i) add(&t, ".");
			addNumber(&t, v[i], 10, 1);
		}
	}
	else add(&t, "(version unknown)");

	DWORD id = 1;
	WORD type = EVENTLOG_INFORMATION_TYPE;
	if (patchException) {
		id = 3;
		type = EVENTLOG_WARNING_TYPE;
		add(&t, ": the patch search raised an exception. termsrv.dll was left unpatched, so Remote Desktop works as it does without TermWrap.");
	}
	else if (problems) {
		id = 2;
		type = EVENTLOG_WARNING_TYPE;
		add(&t, ": ");
		addNumber(&t, (unsigned)problems, 10, 1);
		add(&t, " of ");
		addNumber(&t, PATCH_COUNT, 10, 1);
		add(&t, " patches were not applied. Some Remote Desktop features of TermWrap will not work.");
	}
	else add(&t, ": all patches applied.");

	for (int i = 0; i < PATCH_COUNT; i++) {
		auto r = report->patch + i;
		add(&t, "\r\n");
		add(&t, patchName((PatchId)i));
		add(&t, ": ");
		add(&t, patchStatusName(r->status));
		if (r->writes) {
			add(&t, ", ");
			addNumber(&t, r->writes, 10, 1);
			add(&t, r->writes == 1 ? " change at 0x" : " changes, first at 0x");
			addNumber(&t, r->firstRva, 16, 5);
		}
		if (r->reason != MISS_NONE) {
			add(&t, " (");
			add(&t, missReasonName(r->reason));
			if (r->detail) {
				add(&t, ": ");
				addLine(&t, r->detail);
			}
			add(&t, ")");
		}
	}

	auto source = RegisterEventSourceA(NULL, TERMWRAP_EVENT_SOURCE);
	if (!source) return;
	const char* strings[1] = { t.buf };
	ReportEventA(source, type, 0, id, NULL, 1, 0, strings, NULL);
	DeregisterEventSource(source);
}
