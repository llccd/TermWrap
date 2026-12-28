#pragma once
// Find first, then apply: the part of patch() that every architecture shares.
// Included once, by the file that holds the search (Patch.cpp, or PatchARM64.cpp). That file
// provides findPatches(); patch() and getPatchReport() are defined at the end of this header.
#include "Report.h"

static void findPatches(HMODULE hMod);

// ---- find first, then apply -----------------------------------------------------------------
// The search functions below never write to termsrv.dll. planWrite() queues a change and
// planMiss() records why a patch could not be found; applyPlan() then writes every queued
// change, reads it back, and fills in the report.

#define PLAN_MAX_WRITES 32
#define PLAN_MAX_BYTES 24

struct PlannedWrite {
	PatchId id;
	void* addr;
	size_t len;
	BYTE bytes[PLAN_MAX_BYTES];
};

static PlannedWrite planWrites[PLAN_MAX_WRITES];
static unsigned planCount;
static PatchId planCurrent;
static size_t planBase, planSize;
static PatchReport report;

static void planReset(HMODULE hMod)
{
	planBase = (size_t)hMod;
	planSize = ((PIMAGE_NT_HEADERS)(planBase + ((PIMAGE_DOS_HEADER)planBase)->e_lfanew))->OptionalHeader.SizeOfImage;
	planCount = 0;
	planCurrent = PATCH_SINGLE_USER;
	memset(&report, 0, sizeof(report));
}

// The patch that the following planWrite/planMiss calls belong to
static void planBegin(PatchId id)
{
	planCurrent = id;
}

// Keeps the first reason for each patch: it is the one closest to the cause
static void planMiss(MissReason reason, const char* text)
{
	auto r = report.patch + planCurrent;
	if (r->reason == MISS_NONE) {
		r->reason = reason;
		r->detail = text;
	}
	OutputDebugStringA(text);
}

// Something every patch needs is missing
static void planMissAll(MissReason reason, const char* text)
{
	for (int i = 0; i < PATCH_COUNT; i++)
		if (report.patch[i].reason == MISS_NONE) {
			report.patch[i].reason = reason;
			report.patch[i].detail = text;
		}
	OutputDebugStringA(text);
}

static void planSkip()
{
	report.patch[planCurrent].status = PATCH_SKIPPED;
}

// A patch this architecture's search does not have
static void planUnsupported(PatchId id)
{
	report.patch[id].status = PATCH_UNSUPPORTED;
}

static void planWrite(void* addr, const void* bytes, size_t len)
{
	if (planCount >= PLAN_MAX_WRITES || len > PLAN_MAX_BYTES) {
		planMiss(MISS_WRITE, "Patch plan is full\n");
		return;
	}
	auto w = planWrites + planCount++;
	w->id = planCurrent;
	w->addr = addr;
	w->len = len;
	memcpy(w->bytes, bytes, len);
}

static bool planHasWrites(PatchId id)
{
	for (unsigned i = 0; i < planCount; i++)
		if (planWrites[i].id == id) return true;
	return false;
}

// A missing name string and a string that nothing refers to are different problems
static MissReason whyNoFunction(size_t stringRva)
{
	return stringRva == (size_t)-1 ? MISS_NAME_STRING : MISS_FUNCTION;
}

static void applyPlan()
{
	for (unsigned i = 0; i < planCount; i++) {
		auto w = planWrites + i;
		auto r = report.patch + w->id;
		auto addr = (size_t)w->addr;
		SIZE_T written = 0;
		// Only inside the image, and only what reads back as written
		if (addr >= planBase && addr - planBase <= planSize - w->len &&
			WriteProcessMemory(GetCurrentProcess(), w->addr, w->bytes, w->len, &written) &&
			written == w->len && !memcmp(w->addr, w->bytes, w->len)) {
			if (!r->writes) r->firstRva = (unsigned)(addr - planBase);
			r->writes++;
		}
		else {
			r->status = PATCH_WRITE_FAILED;
			r->reason = MISS_WRITE;
			r->detail = "A change could not be written\n";
			OutputDebugStringA(r->detail);
		}
	}
	for (int i = 0; i < PATCH_COUNT; i++) {
		auto r = report.patch + i;
		if (r->status == PATCH_WRITE_FAILED) continue;
		if (r->writes) r->status = PATCH_APPLIED;
		else if (r->status != PATCH_SKIPPED && r->status != PATCH_UNSUPPORTED) {
			r->status = PATCH_NOT_FOUND;
			if (r->reason == MISS_NONE) r->reason = MISS_NOT_ATTEMPTED;
		}
	}
}

void patch(HMODULE hMod)
{
	planReset(hMod);
	findPatches(hMod);
	applyPlan();
}

const PatchReport* getPatchReport()
{
	return &report;
}
