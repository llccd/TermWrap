#pragma once
// What UmWrap and EndpWrap did, and their event log entry (source "TermWrap", like the engine).
//
// Each of them makes one or two changes, so a short list is enough: the patch file fills a
// WrapPatch per change and calls logWrapReport() once it is safe to (never from DllMain).
//
// Event IDs:
//   UmWrap    11  Information  every change was made
//             12  Warning      a change was not found or could not be written
//             13  Warning      the search raised an exception
//   EndpWrap  22, 23           the same two warnings. There is no "all applied" event: EndpWrap
//                              is loaded into every application that uses remote audio, so it
//                              only speaks up when something is wrong, once per logon session.
#include "EventText.h"

enum WrapStatus {
	WRAP_NOT_FOUND,         // nothing was changed; see detail
	WRAP_APPLIED,           // the change was written and read back
	WRAP_WRITE_FAILED,      // found, but the write or its read-back failed
	WRAP_NOT_PRESENT        // this build of the target does not have the check
};

struct WrapPatch {
	const char* name;
	WrapStatus status;
	const char* detail;     // the debug message that goes with a miss, or NULL
};

static void wrapMiss(WrapPatch* p, const char* detail)
{
	p->status = WRAP_NOT_FOUND;
	p->detail = detail;
	OutputDebugStringA(detail);
}

static void wrapWrote(WrapPatch* p, bool ok)
{
	p->status = ok ? WRAP_APPLIED : WRAP_WRITE_FAILED;
	p->detail = NULL;
}

// idBase: 10 for UmWrap, 20 for EndpWrap. onlyProblems: write nothing when every change was made.
// oncePerSession: an atom name; when given, only the first process of a logon session writes.
static void logWrapReport(HMODULE target, const char* targetName, const char* wrapperName, DWORD idBase,
	const WrapPatch* patches, int count, bool exception, bool onlyProblems, const char* oncePerSession)
{
	int problems = 0;
	for (int i = 0; i < count; i++)
		if (patches[i].status == WRAP_NOT_FOUND || patches[i].status == WRAP_WRITE_FAILED) problems++;
	if (onlyProblems && !problems && !exception) return;
	if (oncePerSession) {
		if (GlobalFindAtomA(oncePerSession) || !GlobalAddAtomA(oncePerSession)) return;
	}

	Text t;
	t.len = 0;
	t.buf[0] = 0;
	addModule(&t, targetName, target);

	DWORD id = idBase + 1;
	WORD type = EVENTLOG_INFORMATION_TYPE;
	if (exception) {
		id = idBase + 3;
		type = EVENTLOG_WARNING_TYPE;
		add(&t, ": the patch search of ");
		add(&t, wrapperName);
		add(&t, " raised an exception. Changes made before it stay; the rest was skipped.");
	}
	else if (problems) {
		id = idBase + 2;
		type = EVENTLOG_WARNING_TYPE;
		add(&t, ": ");
		addNumber(&t, (unsigned)problems, 10, 1);
		add(&t, " of ");
		addNumber(&t, (unsigned)count, 10, 1);
		add(&t, " changes of ");
		add(&t, wrapperName);
		add(&t, " were not made. The redirection it enables will not work.");
	}
	else {
		add(&t, ": all changes of ");
		add(&t, wrapperName);
		add(&t, " made.");
	}

	static const char* const names[] = { "not found", "applied", "write failed", "not in this build" };
	for (int i = 0; i < count; i++) {
		add(&t, "\r\n");
		add(&t, patches[i].name);
		add(&t, ": ");
		add(&t, names[patches[i].status]);
		if (patches[i].detail) {
			add(&t, " (");
			addLine(&t, patches[i].detail);
			add(&t, ")");
		}
	}

	writeEvent(type, id, &t);
}
