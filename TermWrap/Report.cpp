// Writes what patch() did to the Windows Application event log, once per service start.
//
// Event IDs (source "TermWrap"):
//   1  Information  every patch was applied (or turned off by a setting, or not available on
//                   this architecture)
//   2  Warning      at least one patch was not found or could not be written
//   3  Warning      the search raised an exception; termsrv.dll was left unpatched
//
// UmWrap and EndpWrap write their own events, 11 to 13 and 22 to 23 (WrapReport.h).
#include <windows.h>
#include "Report.h"
#include "EventText.h"

extern HMODULE hMod;    // termsrv.dll, loaded in DllMain.cpp

static bool patchException;

void notePatchException()
{
	patchException = true;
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

	addModule(&t, "termsrv.dll", hMod);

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

	writeEvent(type, id, &t);
}
