#include "../TermWrap/Utils.cpp"

constexpr const WCHAR AllowPnp[] = L"TerminalServices-DeviceRedirection-Licenses-PnpRedirectionAllowed";
constexpr const WCHAR AllowCamera[] = L"TerminalServices-DeviceRedirection-Licenses-CameraRedirectionAllowed";

#ifndef _WIN64
// 32-bit umrdp.dll (Windows 10 1809 and later). The policy name goes into ecx and the query takes
// nothing on the stack, so the call can be replaced the same way as on x64:
//
//   mov  ecx, offset <name>
//   call <query>                 ->  mov eax, 1
//   test eax, eax
static bool allowPolicy(size_t base, PIMAGE_SECTION_HEADER text, size_t name, const char* notFound)
{
	if (name != (size_t)-1 && text->SizeOfRawData >= 12) {
		BYTE ref[5] = { 0xB9 };
		DWORD addr = (DWORD)(base + name);
		memcpy(ref + 1, &addr, 4);

		auto p = (BYTE*)(base + text->VirtualAddress);
		auto end = p + text->SizeOfRawData - 12;
		for (; p <= end; p++)
			if (!memcmp(p, ref, 5) && p[5] == 0xE8 && p[10] == 0x85 && p[11] == 0xC0)
				// mov eax, 1
				return writeChecked(p + 5, "\xB8\x01\x00\x00\x00", 5);
	}
	OutputDebugStringA(notFound);
	return false;
}

void patch(HMODULE hMod)
{
	auto base = (size_t)hMod;
	auto pDos = (PIMAGE_DOS_HEADER)base;
	auto pNT = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
	auto text = findSection(pNT, ".text");
	auto rdata = findSection(pNT, ".rdata");
	if (!text) {
		OutputDebugStringA(".text section not found, nothing patched\n");
		return;
	}
	if (!rdata) rdata = text;

	allowPolicy(base, text, pattenMatch(base, rdata, AllowPnp, sizeof(AllowPnp)), "PnpRedirection patch not found\n");
	allowPolicy(base, text, pattenMatch(base, rdata, AllowCamera, sizeof(AllowCamera)), "CameraRedirection patch not found\n");
}
#else
static bool searchPatch(ZydisDecoder* decoder, DWORD64 base, PRUNTIME_FUNCTION func, DWORD64 target)
{
	if (target == -1) return false;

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
					writeChecked((void*)IP, "\xB8\x01\x00\x00\x00", 5);
					return true;
				}
				IP += instruction.length;
				length -= instruction.length;
			}
			return false;
		}
	}

	return false;
}


void patch(HMODULE hMod)
{
	auto base = (size_t)hMod;
	auto pDos = (PIMAGE_DOS_HEADER)base;
	auto pNT = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
	auto rdata = findSection(pNT, ".rdata");
	if (!rdata) rdata = findSection(pNT, ".text");
	if (!rdata) {
		OutputDebugStringA(".rdata section not found, nothing patched\n");
		return;
	}

	auto PnpRedirectionAllowed = pattenMatch(base, rdata, AllowPnp, sizeof(AllowPnp));
	if (PnpRedirectionAllowed == -1) {
		OutputDebugStringA("PnpRedirectionAllowed not found\n");
		return;
	}
	auto CameraRedirectionAllowed = pattenMatch(base, rdata, AllowCamera, sizeof(AllowCamera));

	auto pExceptionDirectory = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_EXCEPTION;
	auto FunctionTable = (PRUNTIME_FUNCTION)(base + pExceptionDirectory->VirtualAddress);
	auto FunctionTableSize = pExceptionDirectory->Size / (DWORD)sizeof(RUNTIME_FUNCTION);
	if (!FunctionTableSize) {
		OutputDebugStringA("Exception directory not found, nothing patched\n");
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
					writeChecked((void*)(base + backtrace(base, FunctionTable + i)->BeginAddress), "\x31\xC0\xFF\xC0\xC3", 5);
					return;
				}
				length = 16;
				while (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, (ZydisDecoderContext*)0, (void*)IP, length, &instruction))) {
					if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL && instruction.length == 5) {
						if (!legacy) {
							// mov eax, 1
							writeChecked((void*)IP, "\xB8\x01\x00\x00\x00", 5);
							if (!searchPatch(&decoder, base, FunctionTable + i, CameraRedirectionAllowed))
								OutputDebugStringA("CameraRedirection patch not found\n");
							return;
						}
						else {
							if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, (ZydisDecoderContext*)0, (void*)(IP + instruction.length), length, &instruction)) ||
								instruction.mnemonic != ZYDIS_MNEMONIC_TEST || instruction.length != 2) continue;
							// or dword ptr [rsp+0x40], 1
							// xor eax, eax
							writeChecked((void*)IP, "\x83\x4C\x24\x40\x01\x31\xC0", 7);
							return;
						}
					}
					IP += instruction.length;
					length -= instruction.length;
				}
				OutputDebugStringA("PnpRedirection patch not found\n");
				return;
			}
		}
	}
	OutputDebugStringA("Found nothing to patch\n");
}
#endif
