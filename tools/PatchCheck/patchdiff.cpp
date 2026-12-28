// patchdiff: show exactly which bytes a wrapper's patch() changes in a DLL.
//
// It maps the DLL without running it (DONT_RESOLVE_DLL_REFERENCES), takes a snapshot, calls the
// same patch() the wrapper uses, and prints every changed region with the old and new bytes.
// Nothing outside this process is touched, so it is safe on a live server.
//
// Build one exe per wrapper by compiling this file together with that wrapper's Patch.cpp
// (tests\Patch-Regression.ps1 does it). Usage: patchdiff_TermWrap.exe C:\path\to\termsrv.dll
//
// Options after the dll:
//   --readonly  make the mapped dll read-only first, so that every write fails. Shows what the
//               wrapper does with a change it found but could not make.
//   --log       (UmWrap, EndpWrap) also write the wrapper's event log entry
//
// This is the seed of the PatchCheck tool.
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void patch(HMODULE hMod);

// TermWrap keeps a per-patch report; UmWrap and EndpWrap do not. Build with /DHAS_REPORT to print it.
#ifdef HAS_REPORT
#include "../../TermWrap/Report.h"
#endif

// UmWrap and EndpWrap have a short report of their own. Build with /DHAS_WRAP_REPORT and pass
// "--log" after the dll to also write their event log entry, as the real dll does when it starts.
#ifdef HAS_WRAP_REPORT
extern void logReport(HMODULE target, bool exception);
#endif

// patch() reports through OutputDebugStringA; print those messages
static LONG NTAPI Veh(PEXCEPTION_POINTERS e)
{
	auto r = e->ExceptionRecord;
	if (r->ExceptionCode == DBG_PRINTEXCEPTION_C && r->NumberParameters >= 2) {
		fprintf(stderr, "  [dbg] %s", (char*)r->ExceptionInformation[1]);
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

#ifdef MAP_BY_HAND
// For a dll of another architecture (the ARM64 searches run on an x64 machine): Windows will not
// load it, so its sections are laid out by hand, as the loader does, in private memory. No
// relocations are applied; the searches work on offsets from the image base, so they do not
// need them.
static HMODULE mapByHand(const char* path)
{
	HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (f == INVALID_HANDLE_VALUE) return NULL;
	DWORD fileSize = GetFileSize(f, NULL), got = 0;
	BYTE* file = (BYTE*)malloc(fileSize);
	bool read = file && ReadFile(f, file, fileSize, &got, NULL) && got == fileSize;
	CloseHandle(f);
	if (!read || fileSize < 0x400) return NULL;

	auto dos = (PIMAGE_DOS_HEADER)file;
	if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew > fileSize - sizeof(IMAGE_NT_HEADERS)) return NULL;
	auto nt = (PIMAGE_NT_HEADERS)(file + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC) return NULL;
	DWORD imageSize = nt->OptionalHeader.SizeOfImage;
	BYTE* image = (BYTE*)VirtualAlloc(NULL, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!image) return NULL;

	DWORD headers = nt->OptionalHeader.SizeOfHeaders;
	if (headers > fileSize || headers > imageSize) return NULL;
	memcpy(image, file, headers);
	auto section = IMAGE_FIRST_SECTION(nt);
	for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, section++) {
		DWORD n = section->SizeOfRawData;
		if (section->PointerToRawData > fileSize || section->VirtualAddress > imageSize) continue;
		if (n > fileSize - section->PointerToRawData) n = fileSize - section->PointerToRawData;
		if (n > imageSize - section->VirtualAddress) n = imageSize - section->VirtualAddress;
		memcpy(image + section->VirtualAddress, file + section->PointerToRawData, n);
	}
	free(file);
	return (HMODULE)image;
}
#endif

int main(int argc, char** argv)
{
	if (argc < 2) {
		printf("usage: %s <dll>\n", argv[0]);
		return 2;
	}
#ifdef MAP_BY_HAND
	HMODULE h = mapByHand(argv[1]);
#else
	HMODULE h = LoadLibraryExA(argv[1], NULL, DONT_RESOLVE_DLL_REFERENCES);
#endif
	if (!h) {
		printf("load failed %lu\n", GetLastError());
		return 1;
	}
	bool readOnly = false, log = false;
	for (int i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "--readonly")) readOnly = true;
		else if (!strcmp(argv[i], "--log")) log = true;
	}
	size_t base = (size_t)h;
	auto nt = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)h)->e_lfanew);
	size_t size = nt->OptionalHeader.SizeOfImage;
	unsigned char* snap = (unsigned char*)calloc(size, 1);
	unsigned char* ok = (unsigned char*)calloc(size, 1);
	if (!snap || !ok) return 1;
	for (size_t p = 0; p < size;) {
		MEMORY_BASIC_INFORMATION mbi;
		if (!VirtualQuery((void*)(base + p), &mbi, sizeof mbi)) break;
		size_t n = mbi.RegionSize;
		if (p + n > size) n = size - p;
		if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
			memcpy(snap + p, (void*)(base + p), n);
			memset(ok + p, 1, n);
			DWORD old;
			if (readOnly && !VirtualProtect((void*)(base + p), n, PAGE_READONLY, &old)) {
				printf("could not make the dll read-only: %lu\n", GetLastError());
				return 1;
			}
		}
		p += n;
	}

	AddVectoredExceptionHandler(TRUE, Veh);
	patch(h);

	int changes = 0;
	for (size_t i = 0; i < size;) {
		if (ok[i] && snap[i] != ((unsigned char*)base)[i]) {
			size_t j = i;
			while (j < size && ok[j] && snap[j] != ((unsigned char*)base)[j]) j++;
			printf("  RVA 0x%05zX len %2zu  old:", i, j - i);
			for (size_t k = i; k < j; k++) printf(" %02X", snap[k]);
			printf("  new:");
			for (size_t k = i; k < j; k++) printf(" %02X", ((unsigned char*)base)[k]);
			printf("\n");
			changes++;
			i = j;
		}
		else i++;
	}
	printf("  %d patched region(s)\n", changes);
#ifdef HAS_WRAP_REPORT
	if (log) {
		logReport(h, false);
		printf("  event log entry requested\n");
	}
#endif
#ifdef HAS_REPORT
	auto report = getPatchReport();
	for (int i = 0; i < PATCH_COUNT; i++) {
		auto r = report->patch + i;
		printf("  report: %-14s %-18s", patchName((PatchId)i), patchStatusName(r->status));
		if (r->writes) printf(" %u change(s), first at 0x%05X", r->writes, r->firstRva);
		if (r->reason != MISS_NONE) printf(" [%s]", missReasonName(r->reason));
		printf("\n");
	}
#endif
	return 0;
}
