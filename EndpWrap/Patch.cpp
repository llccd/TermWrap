#include "../TermWrap/Utils.cpp"
#include "../TermWrap/WrapReport.h"

constexpr const WCHAR AllowAudioCapture[] = L"TerminalServices-DeviceRedirection-Licenses-TSAudioCaptureAllowed";

static WrapPatch results[1] = { { "AudioCapture" } };

void logReport(HMODULE target, bool exception)
{
	// only problems, and only once per logon session: this dll is in every application that uses audio
	logWrapReport(target, "rdpendp.dll", "EndpWrap", 20, results, 1, exception, true, "TermWrap.EndpWrap.Reported");
}

void patch(HMODULE hMod)
{
	auto base = (size_t)hMod;
	auto pDos = (PIMAGE_DOS_HEADER)base;
	auto pNT = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
	auto rdata = findSection(pNT, ".rdata");
	if (!rdata) rdata = findSection(pNT, ".text");
	if (!rdata) {
		wrapMiss(results, ".rdata section not found, nothing patched\n");
		return;
	}

	auto AudioCaptureAllowed = pattenMatch(base, rdata, AllowAudioCapture, sizeof(AllowAudioCapture));
	if (AudioCaptureAllowed == -1) {
		wrapMiss(results, "AllowAudioCapture not found\n");
		return;
	}

	ZydisDecoder decoder;
#ifndef _WIN64
	ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);
	range visited = NULL;
	min_heap jmpAddr = {};

	auto text = findSection(pNT, ".text");
	if (!text) {
		wrapMiss(results, ".text section not found, nothing patched\n");
		return;
	}
	size_t IP = base + text->VirtualAddress;
	size_t length = text->SizeOfRawData;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

	while (length >= 5)
		if (!memcmp((void*)IP, "\x8B\xFF\x55\x8B\xEC", 5)) {
			if (!min_heap_push(&jmpAddr, IP)) goto fin;

			while (jmpAddr.size) {
				auto addr = jmpAddr.data[0];
				min_heap_pop(&jmpAddr);
				if (range_in_range(visited, addr)) continue;

				auto j = addr;
				ZyanUSize l = base + text->VirtualAddress + text->SizeOfRawData - j;   // up to the end of .text
				while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, (void*)j, l, &instruction, operands))) {
					j += instruction.length;
					l -= instruction.length;

					size_t target;
					if (instruction.length == 5 && instruction.mnemonic == ZYDIS_MNEMONIC_PUSH && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
						target = (size_t)operands[0].imm.value.u - base;
					else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV && operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
						(operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction.length == 5 ||
							operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY && instruction.length >= 7 && 
							(operands[0].mem.base == ZYDIS_REGISTER_EBP || operands[0].mem.base == ZYDIS_REGISTER_ESP)))
						target = (size_t)operands[1].imm.value.u - base;
					else goto nxt;

					if (target == AudioCaptureAllowed) {
						wrapWrote(results, writeChecked((void*)IP, "\xB8\x01\x00\x00\x00\xC3", 6));
						min_heap_free(&jmpAddr);
						range_clear(visited);
						return;
					}

				nxt:
					if (instruction.mnemonic >= ZYDIS_MNEMONIC_JB && instruction.mnemonic <= ZYDIS_MNEMONIC_JZ &&
						instruction.operand_count >= 2 &&
						operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
						operands[0].imm.is_relative == ZYAN_TRUE &&
						operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
						operands[1].reg.value == ZYDIS_REGISTER_EIP) {
						size_t offset = j + (size_t)operands[0].imm.value.u;
						if ((offset < addr || offset > j) && !range_in_range(visited, offset) &&
							!min_heap_push(&jmpAddr, offset)) goto fin;
					}
					if (instruction.mnemonic == ZYDIS_MNEMONIC_RET || instruction.mnemonic == ZYDIS_MNEMONIC_JMP) {
						if (!range_add(visited, addr, j)) goto fin;
						break;
					}
				}
			}
			auto nxt = range_next_val(visited, IP);
			range_clear(visited);
			length -= nxt - IP;
			IP = nxt;
		}
		else {
			IP++;
			length--;
		}
fin:
	min_heap_free(&jmpAddr);
	range_clear(visited);
#else
	auto pExceptionDirectory = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_EXCEPTION;
	auto FunctionTable = (PRUNTIME_FUNCTION)(base + pExceptionDirectory->VirtualAddress);
	auto FunctionTableSize = pExceptionDirectory->Size / (DWORD)sizeof(RUNTIME_FUNCTION);
	if (!FunctionTableSize) {
		wrapMiss(results, "Exception directory not found, nothing patched\n");
		return;
	}

	ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

	for (DWORD i = 0; i < FunctionTableSize; i++) {
		if (searchXref(&decoder, base, FunctionTable + i, AudioCaptureAllowed)) {
			DWORD64 IsAudioCaptureEnabled_addr = backtrace(base, FunctionTable + i)->BeginAddress;
			// mov eax, 1
			// retn
			wrapWrote(results, writeChecked((void*)(base + IsAudioCaptureEnabled_addr), "\xB8\x01\x00\x00\x00\xC3", 6));
			return;
		}
	}
#endif
	wrapMiss(results, "AllowAudioCapture patch not found\n");
}