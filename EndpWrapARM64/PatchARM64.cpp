#include "../TermWrap/Utils.cpp"
#include "../TermWrap/WrapReport.h"
#include "../TermWrapARM64/aarch64_ic.h"

constexpr const WCHAR AllowAudioCapture[] = L"TerminalServices-DeviceRedirection-Licenses-TSAudioCaptureAllowed";

static WrapPatch results[1] = { { "AudioCapture" } };

void logReport(HMODULE target, bool exception)
{
	// only problems, and only once per logon session: this dll is in every application that uses audio
	logWrapReport(target, "rdpendp.dll", "EndpWrap", 20, results, 1, exception, true, "TermWrap.EndpWrap.Reported");
}

// On ARM64 Windows rdpendp.dll is an ARM64X file. It holds the license check twice: as native
// ARM64 code, and as ARM64EC code for x64 applications. Both are ARM64 instructions and both
// return in w0, so both get the same change. This dll is built as ARM64X too, because it is
// loaded into both kinds of process.

// The table of the ARM64 functions. In an ARM64 process it is the exception directory. In an x64
// process the loader swaps it with the "extra" table of the hybrid metadata, and the directory
// lists the x64 thunks only.
static PIMAGE_ARM64_RUNTIME_FUNCTION_ENTRY arm64Functions(size_t base, PIMAGE_NT_HEADERS pNT, DWORD* count)
{
	DWORD rva = 0, size = 0;
	DWORD imageSize = pNT->OptionalHeader.SizeOfImage;

	if (pNT->FileHeader.Machine == IMAGE_FILE_MACHINE_ARM64) {
		auto dir = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_EXCEPTION;
		rva = dir->VirtualAddress;
		size = dir->Size;
	}
	else {
		auto dir = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG;
		if (!dir->VirtualAddress || dir->VirtualAddress > imageSize - sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)) return NULL;
		auto config = (PIMAGE_LOAD_CONFIG_DIRECTORY64)(base + dir->VirtualAddress);
		if (config->Size < offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer) + sizeof(ULONGLONG)) return NULL;
		// IMAGE_ARM64EC_METADATA: ExtraRFETable at 0x40, ExtraRFETableSize at 0x44
		size_t metadata = (size_t)config->CHPEMetadataPointer;
		if (metadata < base || metadata - base > imageSize - 0x48) return NULL;
		rva = *((DWORD*)(metadata + 0x40));
		size = *((DWORD*)(metadata + 0x44));
	}

	if (!rva || size < sizeof(IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY) || rva > imageSize || size > imageSize - rva) return NULL;
	*count = size / (DWORD)sizeof(IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY);
	return (PIMAGE_ARM64_RUNTIME_FUNCTION_ENTRY)(base + rva);
}

// The function that RVA lies in, or NULL when RVA is outside every listed function (a leaf
// function has no entry) or in the tail of a split function.
static PIMAGE_ARM64_RUNTIME_FUNCTION_ENTRY functionOf(size_t base, PIMAGE_ARM64_RUNTIME_FUNCTION_ENTRY FunctionTable, DWORD FunctionTableSize, DWORD RVA)
{
	DWORD low = 0, high = FunctionTableSize;
	while (low < high) {
		DWORD mid = (low + high) / 2;
		if ((FunctionTable + mid)->BeginAddress <= RVA)
			low = mid + 1;
		else
			high = mid;
	}
	if (!low) return NULL;

	auto func = FunctionTable + low - 1;
	DWORD length;
	if (func->Flag == PdataRefToFullXdata) {
		auto xdata = (IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY_XDATA*)(base + (func->UnwindData & ~3));
		if (!(xdata->HeaderData & 0x7E00000)) return NULL;
		length = (xdata->HeaderData & 0x3FFFF) << 2;
	}
	else if (func->Flag == PdataPackedUnwindFunction)
		length = func->UnwindData & 0x1FFC;
	else return NULL;

	return RVA - func->BeginAddress < length ? func : NULL;
}

void patch(HMODULE hMod)
{
	auto base = (size_t)hMod;
	auto pDos = (PIMAGE_DOS_HEADER)base;
	auto pNT = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
	auto text = findSection(pNT, ".text");
	auto rdata = findSection(pNT, ".rdata");
	if (!text) {
		wrapMiss(results, ".text section not found, nothing patched\n");
		return;
	}
	if (!rdata) rdata = text;

	auto AudioCaptureAllowed = pattenMatch(base, rdata, AllowAudioCapture, sizeof(AllowAudioCapture));
	if (AudioCaptureAllowed == -1) {
		wrapMiss(results, "AllowAudioCapture not found\n");
		return;
	}

	DWORD FunctionTableSize = 0;
	auto FunctionTable = arm64Functions(base, pNT, &FunctionTableSize);
	if (!FunctionTable) {
		wrapMiss(results, "ARM64 function table not found, nothing patched\n");
		return;
	}

	// mov w0, #1
	// ret
	static const uint32_t allowed[2] = { 0x52800020, 0xD65F03C0 };
	bool patched = false, failed = false;
	size_t start = base + text->VirtualAddress;
	size_t end = start + (text->SizeOfRawData & ~(size_t)3);

	for (size_t IP = start; IP + 12 <= end; IP += 4) {
		uint32_t ic = *((uint32_t*)IP);
		if (!is_arm64_adrp(ic)) continue;
		size_t addr = ((int64_t)(ic & 0xFFFFE0)) << 40 >> 31 | (ic & 0x60000000) >> 17;
		addr += (IP - base) & ~(size_t)0xFFF;
		uint32_t add = *((uint32_t*)(IP + 4));
		if (!is_arm64_add64(add) || get_shift(add) || get_rt_rd(ic) != get_rn(add)) continue;
		if (addr + (get_imm12(add) >> 10) != AudioCaptureAllowed) continue;

		// The license check passes the name to a call. Other code that only reads the name
		// (a specialized StringCchLengthW in the ARM64EC half) must be left alone.
		if (get_rt_rd(add) > 7) continue;
		bool call = false;
		for (size_t p = IP + 8; p <= IP + 28 && p + 4 <= end; p += 4)
			if (is_arm64_bl(*((uint32_t*)p))) {
				call = true;
				break;
			}
		if (!call) continue;

		auto func = functionOf(base, FunctionTable, FunctionTableSize, (DWORD)(IP - base));
		if (!func) continue;
		auto IsAudioCaptureEnabled_addr = (void*)(base + func->BeginAddress);
		if (!memcmp(IsAudioCaptureEnabled_addr, allowed, sizeof(allowed)) || writeChecked(IsAudioCaptureEnabled_addr, allowed, sizeof(allowed)))
			patched = true;
		else failed = true;
	}

	if (patched || failed) wrapWrote(results, !failed);
	else wrapMiss(results, "AllowAudioCapture patch not found\n");
}
