#include "../TermWrap/Utils.cpp"
#include "../TermWrap/WrapReport.h"
#include "../TermWrapARM64/aarch64_ic.h"

constexpr const WCHAR AllowPnp[] = L"TerminalServices-DeviceRedirection-Licenses-PnpRedirectionAllowed";
constexpr const WCHAR AllowCamera[] = L"TerminalServices-DeviceRedirection-Licenses-CameraRedirectionAllowed";

static WrapPatch results[2] = { { "PnpRedirection" }, { "CameraRedirection" } };

void logReport(HMODULE target, bool exception)
{
	logWrapReport(target, "umrdp.dll", "UmWrap", 10, results, 2, exception, false, NULL);
}

// umrdp.dll asks the licensing policy whether a kind of redirection is allowed:
//
//   adrp x8, <page of the policy name>
//   add  x0, x8, #<offset>
//   bl   <query>                 ->  mov w0, #1
//   cbz  w0, <not allowed>
//
// This is the x64 patch's "lea rcx, <name> / call <query>" -> "mov eax, 1".
static void allowPolicy(size_t base, PIMAGE_SECTION_HEADER text, size_t name, WrapPatch* result, const char* notFound)
{
	if (name != (size_t)-1) {
		size_t start = base + text->VirtualAddress;
		size_t end = start + (text->SizeOfRawData & ~(size_t)3);

		for (size_t IP = start; IP + 12 <= end; IP += 4) {
			uint32_t ic = *((uint32_t*)IP);
			if (!is_arm64_adrp(ic)) continue;
			size_t addr = ((int64_t)(ic & 0xFFFFE0)) << 40 >> 31 | (ic & 0x60000000) >> 17;
			uint32_t rd = get_rt_rd(ic);
			addr += (IP - base) & ~(size_t)0xFFF;
			uint32_t add = *((uint32_t*)(IP + 4));
			if (!is_arm64_add64(add) || get_shift(add) || rd != get_rn(add)) continue;
			if (addr + (get_imm12(add) >> 10) != name) continue;

			// the call follows the name within a few instructions
			for (size_t p = IP + 8; p <= IP + 16 && p + 4 <= end; p += 4)
				if (is_arm64_bl(*((uint32_t*)p))) {
					uint32_t allowed = 0x52800020;      // mov w0, #1
					wrapWrote(result, writeChecked((void*)p, &allowed, 4));
					return;
				}
			break;
		}
	}
	wrapMiss(result, notFound);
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
		results[1].detail = results[0].detail;
		return;
	}
	if (!rdata) rdata = text;

	allowPolicy(base, text, pattenMatch(base, rdata, AllowPnp, sizeof(AllowPnp)), results, "PnpRedirection patch not found\n");
	allowPolicy(base, text, pattenMatch(base, rdata, AllowCamera, sizeof(AllowCamera)), results + 1, "CameraRedirection patch not found\n");
}
