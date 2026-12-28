#include "../TermWrap/Utils.cpp"
#include "../TermWrap/WrapReport.h"

constexpr const WCHAR AllowPnp[] = L"TerminalServices-DeviceRedirection-Licenses-PnpRedirectionAllowed";
constexpr const WCHAR AllowCamera[] = L"TerminalServices-DeviceRedirection-Licenses-CameraRedirectionAllowed";

static WrapPatch results[2] = { { "PnpRedirection" }, { "CameraRedirection" } };
#define PNP (results + 0)
#define CAMERA (results + 1)

static void missAll(const char* detail)
{
	wrapMiss(PNP, detail);
	CAMERA->status = WRAP_NOT_FOUND;
	CAMERA->detail = detail;
}

void logReport(HMODULE target, bool exception)
{
	logWrapReport(target, "umrdp.dll", "UmWrap", 10, results, 2, exception, false, NULL);
}

#ifndef _WIN64
// 32-bit umrdp.dll (Windows 10 1809 and later). The policy name goes into ecx and the query takes
// nothing on the stack, so the call can be replaced the same way as on x64:
//
//   mov  ecx, offset <name>
//   call <query>                 ->  mov eax, 1
//   test eax, eax
static void allowPolicy(size_t base, PIMAGE_SECTION_HEADER text, size_t name, WrapPatch* result, const char* notFound)
{
	if (name != (size_t)-1 && text->SizeOfRawData >= 12) {
		BYTE ref[5] = { 0xB9 };
		DWORD addr = (DWORD)(base + name);
		memcpy(ref + 1, &addr, 4);

		auto p = (BYTE*)(base + text->VirtualAddress);
		auto end = p + text->SizeOfRawData - 12;
		for (; p <= end; p++)
			if (!memcmp(p, ref, 5) && p[5] == 0xE8 && p[10] == 0x85 && p[11] == 0xC0) {
				// mov eax, 1
				wrapWrote(result, writeChecked(p + 5, "\xB8\x01\x00\x00\x00", 5));
				return;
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
		missAll(".text section not found, nothing patched\n");
		return;
	}
	if (!rdata) rdata = text;

	allowPolicy(base, text, pattenMatch(base, rdata, AllowPnp, sizeof(AllowPnp)), PNP, "PnpRedirection patch not found\n");
	allowPolicy(base, text, pattenMatch(base, rdata, AllowCamera, sizeof(AllowCamera)), CAMERA, "CameraRedirection patch not found\n");
}
#else
static void searchPatch(ZydisDecoder* decoder, DWORD64 base, PRUNTIME_FUNCTION func, DWORD64 target)
{
	if (target == -1) {
		// umrdp.dll before camera redirection existed
		CAMERA->status = WRAP_NOT_PRESENT;
		return;
	}

	auto IP = base + func->BeginAddress;
	auto length = (ZyanUSize)func->EndAddress - func->BeginAddress;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
		if (instruction.mnemonic == ZYDIS_MNEMONIC_LEA &&
			operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			operands[1].mem.base == ZYDIS_REGISTER_RIP &&
			operands[1].mem.disp.value + IP == target + base &&
			operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
		{
			length = 16;
			while (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, (ZydisDecoderContext*)0, (void*)IP, length, &instruction))) {
				if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL && instruction.length == 5) {
					// mov eax, 1
					wrapWrote(CAMERA, writeChecked((void*)IP, "\xB8\x01\x00\x00\x00", 5));
					return;
				}
				IP += instruction.length;
				length -= instruction.length;
			}
			break;
		}
	}

	wrapMiss(CAMERA, "CameraRedirection patch not found\n");
}


void patch(HMODULE hMod)
{
	auto base = (size_t)hMod;
	auto pDos = (PIMAGE_DOS_HEADER)base;
	auto pNT = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
	auto rdata = findSection(pNT, ".rdata");
	if (!rdata) rdata = findSection(pNT, ".text");
	if (!rdata) {
		missAll(".rdata section not found, nothing patched\n");
		return;
	}

	auto PnpRedirectionAllowed = pattenMatch(base, rdata, AllowPnp, sizeof(AllowPnp));
	if (PnpRedirectionAllowed == -1) {
		missAll("PnpRedirectionAllowed not found\n");
		return;
	}
	auto CameraRedirectionAllowed = pattenMatch(base, rdata, AllowCamera, sizeof(AllowCamera));

	auto pExceptionDirectory = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_EXCEPTION;
	auto FunctionTable = (PRUNTIME_FUNCTION)(base + pExceptionDirectory->VirtualAddress);
	auto FunctionTableSize = pExceptionDirectory->Size / (DWORD)sizeof(RUNTIME_FUNCTION);
	if (!FunctionTableSize) {
		missAll("Exception directory not found, nothing patched\n");
		return;
	}

	auto legacy = false;
	auto pImportDirectory = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_IMPORT;
	auto pImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(base + pImportDirectory->VirtualAddress);
	if (findImportImage(pImportDescriptor, base, "slc.dll"))
		legacy = true;

	ZydisDecoder decoder;
	ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

	for (DWORD i = 0; i < FunctionTableSize; i++) {
		auto IP = base + (FunctionTable + i)->BeginAddress;
		auto length = (ZyanUSize)(FunctionTable + i)->EndAddress - (FunctionTable + i)->BeginAddress;
		ZydisDecodedInstruction instruction;
		ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

		while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, (void*)IP, length, &instruction, operands)))
		{
			IP += instruction.length;
			length -= instruction.length;
			if (instruction.mnemonic == ZYDIS_MNEMONIC_LEA &&
				operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[1].mem.base == ZYDIS_REGISTER_RIP &&
				operands[1].mem.disp.value + IP == PnpRedirectionAllowed + base &&
				operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
			{
				if (length > 0x1000 && CameraRedirectionAllowed == -1 && !legacy) {
					// xor eax, eax
					// inc eax
					// retn
					wrapWrote(PNP, writeChecked((void*)(base + backtrace(base, FunctionTable + i)->BeginAddress), "\x31\xC0\xFF\xC0\xC3", 5));
					CAMERA->status = WRAP_NOT_PRESENT;
					return;
				}
				length = 16;
				while (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, (ZydisDecoderContext*)0, (void*)IP, length, &instruction))) {
					if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL && instruction.length == 5) {
						if (!legacy) {
							// mov eax, 1
							wrapWrote(PNP, writeChecked((void*)IP, "\xB8\x01\x00\x00\x00", 5));
							searchPatch(&decoder, base, FunctionTable + i, CameraRedirectionAllowed);
							return;
						}
						else {
							// (a call that is not followed by "test" is skipped; decoding into
							// "instruction" here and continuing used to read the same call forever)
							ZydisDecodedInstruction next;
							if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, (ZydisDecoderContext*)0, (void*)(IP + instruction.length), length, &next)) &&
								next.mnemonic == ZYDIS_MNEMONIC_TEST && next.length == 2) {
								// or dword ptr [rsp+0x40], 1
								// xor eax, eax
								wrapWrote(PNP, writeChecked((void*)IP, "\x83\x4C\x24\x40\x01\x31\xC0", 7));
								CAMERA->status = WRAP_NOT_PRESENT;
								return;
							}
						}
					}
					IP += instruction.length;
					length -= instruction.length;
				}
				missAll("PnpRedirection patch not found\n");
				return;
			}
		}
	}
	missAll("Found nothing to patch\n");
}
#endif
