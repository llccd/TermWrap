#pragma once
// What patch() found and did, one entry per patch.
//
// patch() works in two steps. The search functions never write to termsrv.dll: they queue each
// change and record why a patch could not be found. Then every queued change is written, read
// back and compared. getPatchReport() returns the outcome.

enum PatchId {
	PATCH_SINGLE_USER,      // one session per user becomes a setting instead of a fixed rule
	PATCH_DEF_POLICY,       // CDefPolicy::Query: more than one connection
	PATCH_LOCAL_ONLY,       // the "local only" licence type check
	PATCH_NON_RDP,          // IsAllowNonRDPStack
	PATCH_PROPERTY_DEVICE,  // device redirection properties
	PATCH_SL_POLICY,        // CSLQuery::Initialize policy flags
	PATCH_COUNT
};

enum PatchStatus {
	PATCH_NOT_FOUND,        // nothing was changed for this patch; see reason
	PATCH_APPLIED,          // every queued change was written and read back
	PATCH_WRITE_FAILED,     // found, but a write or its read-back failed
	PATCH_SKIPPED,          // turned off by a setting (fDisablePNPRedir)
	PATCH_UNSUPPORTED       // this architecture's search does not have the patch (ARM64: NonRDP, PropertyDevice)
};

enum MissReason {
	MISS_NONE,
	MISS_NOT_ATTEMPTED,     // the search stopped before it reached this patch
	MISS_IMAGE,             // a section, import or table the search needs is missing
	MISS_NAME_STRING,       // the string that identifies the function is not in the DLL
	MISS_FUNCTION,          // the string is there, but no code refers to it
	MISS_CODE_SHAPE,        // the function was found, but not the instructions to change
	MISS_REGISTER,          // the instructions were found, but use a register that is not handled
	MISS_WRITE              // the change could not be written or did not read back
};

struct PatchResult {
	PatchStatus status;
	MissReason reason;      // can be set on an applied patch too, when only part of it was found
	unsigned writes;        // changes written
	unsigned firstRva;      // RVA of the first change, 0 if none
	const char* detail;     // the debug message that goes with reason, or NULL
};

struct PatchReport {
	PatchResult patch[PATCH_COUNT];
};

const PatchReport* getPatchReport();

inline const char* patchName(PatchId id) {
	static const char* const names[PATCH_COUNT] = { "SingleUser", "DefPolicy", "LocalOnly", "NonRDP", "PropertyDevice", "SLPolicy" };
	return id < PATCH_COUNT ? names[id] : "?";
}

inline const char* patchStatusName(PatchStatus s) {
	static const char* const names[] = { "not found", "applied", "write failed", "skipped by setting", "not available on this architecture" };
	return s <= PATCH_UNSUPPORTED ? names[s] : "?";
}

inline const char* missReasonName(MissReason r) {
	static const char* const names[] = { "", "not attempted", "image layout", "name string missing", "function not found",
		"code shape not recognised", "unknown register", "write failed" };
	return r <= MISS_WRITE ? names[r] : "?";
}
