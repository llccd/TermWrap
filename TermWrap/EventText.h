#pragma once
// Text building and event log writing shared by the three wrappers.
//
// No C runtime formatting here: the Release build links msvcrt.dll only.
// The text needs no message DLL: setup can register the source with Windows' own
// %SystemRoot%\System32\EventCreate.exe as the message file, which shows the text as it is.
// Without that registration the event is still written, with a notice in front of the text.
#include <windows.h>

#ifndef TERMWRAP_EVENT_SOURCE
#define TERMWRAP_EVENT_SOURCE "TermWrap"
#endif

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

// "<name> <file version>", for example "termsrv.dll 10.0.26100.10248"
static void addModule(Text* t, const char* name, HMODULE h)
{
	add(t, name);
	add(t, " ");
	WORD v[4];
	if (h && moduleVersion(h, v)) {
		for (int i = 0; i < 4; i++) {
			if (i) add(t, ".");
			addNumber(t, v[i], 10, 1);
		}
	}
	else add(t, "(version unknown)");
}

static void writeEvent(WORD type, DWORD id, const Text* t)
{
	auto source = RegisterEventSourceA(NULL, TERMWRAP_EVENT_SOURCE);
	if (!source) return;
	const char* strings[1] = { t->buf };
	ReportEventA(source, type, 0, id, NULL, 1, 0, strings, NULL);
	DeregisterEventSource(source);
}
