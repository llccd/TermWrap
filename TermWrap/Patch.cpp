#include "Utils.cpp"
#include "Report.h"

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
		else if (r->status != PATCH_SKIPPED) {
			r->status = PATCH_NOT_FOUND;
			if (r->reason == MISS_NONE) r->reason = MISS_NOT_ATTEMPTED;
		}
	}
}
// ---------------------------------------------------------------------------------------------

constexpr const char Query[] = "CDefPolicy::Query";
constexpr const char LocalOnly[] = "CSLQuery::IsTerminalTypeLocalOnly";
constexpr const char AppServer[] = "CSLQuery::IsAppServerInstalled";
constexpr const char NonRDP[] = "CRemoteConnectionManager::IsAllowNonRDPStack";
constexpr const char SingleSessionEnabled[] = "CSessionArbitrationHelper::IsSingleSessionPerUserEnabled";
constexpr const char InstanceOfLicense[] = "CEnforcementCore::GetInstanceOfTSLicense ";
constexpr const char ConnectionProperty[] = "CConnectionEx::GetConnectionProperty";

constexpr const GUID IS_PNP_DISABLED = { 0x93D359D5, 0x831F, 0x47B4, {0x90, 0xBE, 0x83, 0x83, 0xAF, 0x8F, 0x1B, 0x0E} };

constexpr const WCHAR AllowRemote[] = L"TerminalServices-RemoteConnectionManager-AllowRemoteConnections";
constexpr const WCHAR AllowMultipleSessions[] = L"TerminalServices-RemoteConnectionManager-AllowMultipleSessions";
constexpr const WCHAR AllowAppServer[] = L"TerminalServices-RemoteConnectionManager-AllowAppServerMode";
constexpr const WCHAR AllowMultimon[] = L"TerminalServices-RemoteConnectionManager-AllowMultimon";

// ---- patches for registers the fixed byte strings below do not cover --------------------------
// The compiler is free to pick other registers in a new build of termsrv.dll. The fixed strings
// stay for the combinations seen so far (so known builds are patched exactly as before); these
// helpers build the same change for any other register and are used where the code used to give
// up with "Unknown reg".

// mov reg, value for any 32-bit register, padded with nops to 'room' bytes
static bool PropertyGeneric(void* addr, ZydisRegister reg, DWORD value, size_t room)
{
	BYTE buf[8];
	if (ZydisRegisterGetClass(reg) != ZYDIS_REGCLASS_GPR32) return false;
	auto id = ZydisRegisterGetId(reg);
	size_t n = 0;
	if (id >= 8) buf[n++] = 0x41;           // r8d..r15d (x64 only)
	if (room < n + 5 || room > sizeof(buf)) return false;
	buf[n++] = (BYTE)(0xB8 + (id & 7));
	memcpy(buf + n, &value, 4);
	n += 4;
	memset(buf + n, 0x90, room - n);
	planWrite(addr, buf, room);
	return true;
}

#ifdef _WIN64
// mov r32, imm32
static size_t encMovR32Imm32(BYTE* p, ZydisRegister r32, DWORD imm)
{
	auto id = ZydisRegisterGetId(r32);
	size_t n = 0;
	if (id >= 8) p[n++] = 0x41;
	p[n++] = (BYTE)(0xB8 + (id & 7));
	memcpy(p + n, &imm, 4);
	return n + 4;
}

// ModRM (+SIB) for [base64 + disp32] with 'reg' in the reg field
static size_t encMemDisp32(BYTE* p, int reg, int base, DWORD disp)
{
	size_t n = 0;
	p[n++] = (BYTE)(0x80 | ((reg & 7) << 3) | (base & 7));
	if ((base & 7) == 4) p[n++] = 0x24;     // rsp and r12 need a SIB byte
	memcpy(p + n, &disp, 4);
	return n + 4;
}

// mov [base64 + disp32], r32
static size_t encMovMemR32(BYTE* p, ZydisRegister base64, DWORD disp, ZydisRegister r32)
{
	auto b = ZydisRegisterGetId(base64), r = ZydisRegisterGetId(r32);
	size_t n = 0;
	BYTE rex = (BYTE)(0x40 | (r >= 8 ? 4 : 0) | (b >= 8 ? 1 : 0));
	if (rex != 0x40) p[n++] = rex;
	p[n++] = 0x89;
	return n + encMemDisp32(p + n, r, b, disp);
}

// mov dword ptr [base64 + disp32], imm32
static size_t encMovMemImm32(BYTE* p, ZydisRegister base64, DWORD disp, DWORD imm)
{
	auto b = ZydisRegisterGetId(base64);
	size_t n = 0;
	if (b >= 8) p[n++] = 0x41;
	p[n++] = 0xC7;
	n += encMemDisp32(p + n, 0, b, disp);
	memcpy(p + n, &imm, 4);
	return n + 4;
}

// DefPolicy for any registers.
//
// The code compares the connection count at [base+63Ch] with the limit at [base+638h] and
// branches. The patch stores 100h as the limit and makes the "not equal" outcome permanent.
//
//   start, avail   the instructions that may be replaced; the conditional jump follows them
//   jcc            that jump: jnz becomes jmp, jz is removed
//   value          the register that holds the limit
//   startIsLoad    the region begins with "mov value, [base+638h]" (checked here)
//
// Preferred: mov value, 100h / mov [base+638h], value, which leaves 'value' as a real load would.
// If that does not fit and the region starts with the load: mov dword ptr [base+638h], 100h.
// What was built is decoded again before it is queued.
static bool DefPolicyGeneric(ZydisDecoder* decoder, size_t start, size_t avail, const ZydisDecodedInstruction* jcc,
	ZydisRegister base, ZydisRegister value, bool startIsLoad)
{
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

	if (ZydisRegisterGetClass(base) != ZYDIS_REGCLASS_GPR64 || ZydisRegisterGetClass(value) != ZYDIS_REGCLASS_GPR32 ||
		ZydisRegisterGetId(base) == ZydisRegisterGetId(value)) return false;

	if (startIsLoad && (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)start, avail, &instruction, operands)) ||
		instruction.mnemonic != ZYDIS_MNEMONIC_MOV ||
		operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER || operands[0].reg.value != value ||
		operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY || operands[1].mem.base != base ||
		operands[1].mem.index != ZYDIS_REGISTER_NONE || operands[1].mem.disp.value != 0x638)) return false;

	auto jz = jcc->mnemonic == ZYDIS_MNEMONIC_JZ;
	if (!jz && jcc->mnemonic != ZYDIS_MNEMONIC_JNZ) return false;
	if (jcc->length != 2 && jcc->length != 6) return false;
	// A jz must never be taken, so it is replaced too. A jnz stays, as a jmp.
	size_t room = avail + (jz ? jcc->length : 0);

	BYTE buf[PLAN_MAX_BYTES];
	if (room > sizeof(buf)) return false;
	auto setsValue = true;
	size_t n = encMovR32Imm32(buf, value, 0x100);
	n += encMovMemR32(buf + n, base, 0x638, value);
	if (n > room) {
		if (!startIsLoad) return false;
		setsValue = false;
		n = encMovMemImm32(buf, base, 0x638, 0x100);
		if (n > room) return false;
	}
	memset(buf + n, 0x90, room - n);

	// Decode what was built: it must be exactly the intended instructions, then only nops
	size_t off = 0;
	if (setsValue) {
		if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, buf, room, &instruction, operands)) ||
			instruction.mnemonic != ZYDIS_MNEMONIC_MOV ||
			operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER || operands[0].reg.value != value ||
			operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || operands[1].imm.value.u != 0x100) return false;
		off = instruction.length;
	}
	if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, buf + off, room - off, &instruction, operands)) ||
		instruction.mnemonic != ZYDIS_MNEMONIC_MOV ||
		operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY || operands[0].mem.base != base ||
		operands[0].mem.index != ZYDIS_REGISTER_NONE || operands[0].mem.disp.value != 0x638 || operands[0].size != 32) return false;
	if (setsValue ? (operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER || operands[1].reg.value != value) :
		(operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || operands[1].imm.value.u != 0x100)) return false;
	if (off + instruction.length != n) return false;

	planWrite((void*)start, buf, room);
	if (!jz) {
		if (jcc->length == 2) planWrite((void*)(start + avail), "\xEB", 1);         // jnz short -> jmp short
		else planWrite((void*)(start + avail), "\x90\xE9", 2);                       // jnz near -> nop; jmp near
	}
	return true;
}
#endif
// ---------------------------------------------------------------------------------------------

static void LocalOnlyPatch(ZydisDecoder* decoder, size_t RVA, size_t base, size_t target) {
	planBegin(PATCH_LOCAL_ONLY);
	ZyanUSize length = 256;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
	auto IP = RVA + base;
	target += base;

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
		if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
			operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
			operands[0].imm.is_relative == ZYAN_TRUE &&
			operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].reg.value == REG_IP &&
			target == IP + operands[0].imm.value.u)
		{   
			while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)) && instruction.mnemonic == ZYDIS_MNEMONIC_MOV) {
				IP += instruction.length;
				length -= instruction.length;
			}
			if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, (ZydisDecoderContext*)0, (void*)IP, length, &instruction)) ||
				instruction.mnemonic != ZYDIS_MNEMONIC_TEST) break;

			IP += instruction.length;
			length -= instruction.length;
			if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)) ||
				instruction.operand_count != 3 ||
				operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
				operands[0].imm.is_relative != ZYAN_TRUE ||
				operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER ||
				operands[1].reg.value != REG_IP) break;

			if (instruction.mnemonic == ZYDIS_MNEMONIC_JNS)
			{
				target = IP + instruction.length;
				IP = target + (size_t)operands[0].imm.value.u;
			}
			else if (instruction.mnemonic != ZYDIS_MNEMONIC_JS) break;
			else
			{
				IP += instruction.length;
				target = IP + (size_t)operands[0].imm.value.u;
			}

			length -= instruction.length;
			if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, (ZydisDecoderContext*)0, (void*)IP, length, &instruction)) ||
				instruction.mnemonic != ZYDIS_MNEMONIC_CMP) break;

			IP += instruction.length;
			length -= instruction.length;
			if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)) ||
				instruction.mnemonic != ZYDIS_MNEMONIC_JZ ||
				operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
				operands[0].imm.is_relative != ZYAN_TRUE ||
				operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER ||
				operands[1].reg.value != REG_IP ||
				target != IP + operands[0].imm.value.u + instruction.length) break;

			if (instruction.raw.imm[0].offset == 2) planWrite((void*)IP, "\x90\xE9", 2);
			else planWrite((void*)IP, "\xEB", 1);

			return;
		}
	}
	planMiss(MISS_CODE_SHAPE, "LocalOnlyPatch not found\n");
}

static void DefPolicyPatch(ZydisDecoder* decoder, size_t RVA, size_t base) {
	planBegin(PATCH_DEF_POLICY);
	ZyanUSize length = 128;
	ZyanUSize lastLength = 0;
	ZyanUSize instLength;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
	auto IP = RVA + base;
	auto mov_base = ZYDIS_REGISTER_NONE;
	auto mov_target = ZYDIS_REGISTER_NONE;
	auto mov_base2 = ZYDIS_REGISTER_NONE;
	auto mov_target2 = ZYDIS_REGISTER_NONE;

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		instLength = instruction.length;
		if (instruction.mnemonic == ZYDIS_MNEMONIC_CMP) {
#ifdef _WIN64
			if (mov_base && mov_base == mov_base2 &&
				operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				(operands[0].reg.value == mov_target && operands[1].reg.value == mov_target2 ||
				operands[0].reg.value == mov_target2 && operands[1].reg.value == mov_target))
			{
				if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, (ZydisDecoderContext*)0, (void*)(IP + instLength), length - instLength, &instruction)))
					break;

				if (instruction.mnemonic == ZYDIS_MNEMONIC_JNZ)
				{
					// The fixed string turns a short jnz into a jmp; a near jnz needs the general code
					if (lastLength == 7 && mov_base == ZYDIS_REGISTER_RDI && instruction.length == 2)
						planWrite((void*)(IP - lastLength), "\xC7\x87\x38\x06\x00\x00\x00\x01\x00\x00\xEB", 11);
					else if (!DefPolicyGeneric(decoder, IP - lastLength, lastLength + instLength, &instruction, mov_base, mov_target2, true))
						planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg2\n");
					return;
				}
				else if (instruction.mnemonic != ZYDIS_MNEMONIC_JZ && instruction.mnemonic != ZYDIS_MNEMONIC_POP)
					break;

				// The fixed string replaces a near jz (6 bytes) as well; a short one needs the general code
				if (mov_target2 == ZYDIS_REGISTER_EDI && mov_base == ZYDIS_REGISTER_RCX &&
					(instruction.mnemonic == ZYDIS_MNEMONIC_POP || instruction.length == 6))
					planWrite((void*)(IP - lastLength), "\xBF\x00\x01\x00\x00\x89\xB9\x38\x06\x00\x00\x90\x90\x90", 14);
				else if (instruction.mnemonic != ZYDIS_MNEMONIC_JZ ||
					!DefPolicyGeneric(decoder, IP - lastLength, lastLength + instLength, &instruction, mov_base, mov_target2, true))
					planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg1\n");

				return;
			}
			if (operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY ||
				operands[0].mem.disp.value != 0x63c ||
				operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER) goto out;
			auto reg1 = operands[1].reg.value;
			auto reg2 = operands[0].mem.base;
#else
			if (operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY ||
				operands[1].mem.disp.value != 0x320 ||
				operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) goto out;
			auto reg1 = operands[0].reg.value;
			auto reg2 = operands[1].mem.base;
#endif

			if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)(IP + instLength), length - instLength, &instruction, operands)))
				break;

			if (instruction.mnemonic == ZYDIS_MNEMONIC_JNZ)
			{
#ifdef _WIN64
				// Registers the fixed strings below do not cover, or a near jnz (they assume a short one)
				if (reg1 != ZYDIS_REGISTER_EAX || (reg2 != ZYDIS_REGISTER_RCX && reg2 != ZYDIS_REGISTER_RDI) || instruction.length != 2) {
					if (!DefPolicyGeneric(decoder, IP - lastLength, lastLength + instLength, &instruction, reg2, reg1, true))
						planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg1\n");
					return;
				}
#endif
				IP -= lastLength;

				if (reg1 != ZYDIS_REGISTER_EAX) {
					planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg1\n");
					return;
				}

				switch (reg2) {
				case ZYDIS_REGISTER_ECX:
					planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x81\x20\x03\x00\x00\xEB\x0E", 13);
					break;
#ifdef _WIN64
				case ZYDIS_REGISTER_RCX:
					planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x81\x38\x06\x00\x00\x90\xEB", 13);
					break;
				case ZYDIS_REGISTER_RDI:
					planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x87\x38\x06\x00\x00\x90\xEB", 13);
					break;
#endif
				default:
					planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg2\n");
					break;
				}
				return;
			}
			else if (instruction.mnemonic != ZYDIS_MNEMONIC_JZ && instruction.mnemonic != ZYDIS_MNEMONIC_POP)
				break;

#ifdef _WIN64
			// Registers the fixed strings below do not cover, or a short jz (they assume a near one).
			// Here the limit is already in reg1.
			if (instruction.mnemonic == ZYDIS_MNEMONIC_JZ &&
				(reg1 != ZYDIS_REGISTER_EAX || (reg2 != ZYDIS_REGISTER_RCX && reg2 != ZYDIS_REGISTER_RDI) || instruction.length != 6)) {
				if (!DefPolicyGeneric(decoder, IP, instLength, &instruction, reg2, reg1, false))
					planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg1\n");
				return;
			}
#endif
			if (reg1 == ZYDIS_REGISTER_EDX) {
				if (operands[0].mem.base != ZYDIS_REGISTER_ECX) {
					planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg2\n");
					return;
				}
				planWrite((void*)IP, "\xBA\x00\x01\x00\x00\x89\x91\x20\x03\x00\x00\x5E\x90", 13);
				return;
			}
			else if (reg1 != ZYDIS_REGISTER_EAX) {
				planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg1\n");
				return;
			}

			switch (reg2) {
			case ZYDIS_REGISTER_ECX:
				planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x81\x24\x03\x00\x00\x90", 12);
				break;
			case ZYDIS_REGISTER_ESI:
				planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x86\x20\x03\x00\x00\x90", 12);
				break;
#ifdef _WIN64
			case ZYDIS_REGISTER_RCX:
				planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x81\x38\x06\x00\x00\x90", 12);
				break;
			case ZYDIS_REGISTER_RDI:
				planWrite((void*)IP, "\xB8\x00\x01\x00\x00\x89\x87\x38\x06\x00\x00\x90", 12);
				break;
#endif
			default:
				planMiss(MISS_REGISTER, "DefPolicyPatch: Unknown reg2\n");
				break;
			}
			return;
		}
#ifdef _WIN64
		else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
			operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			operands[1].mem.disp.value == 0x63c)
		{
			mov_base = operands[1].mem.base;
			mov_target = operands[0].reg.value;
		}
		else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
			operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			operands[1].mem.disp.value == 0x638)
		{
			mov_base2 = operands[1].mem.base;
			mov_target2 = operands[0].reg.value;
		}
#endif
	out:
		IP += instLength;
		length -= instLength;
		lastLength = instLength;
	}
	planMiss(MISS_CODE_SHAPE, "DefPolicyPatch not found\n");
}

static int SingleUserPatch(ZydisDecoder* decoder, size_t RVA, size_t base, size_t target, size_t target2) {
	planBegin(PATCH_SINGLE_USER);
	ZyanUSize length = 256;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
	auto IP = RVA + base;
	target += base;
	target2 += base;

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
		if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
			operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
			operands[0].imm.is_relative == ZYAN_TRUE &&
			operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].reg.value == REG_IP)
		{
			auto jmp_addr = IP + operands[0].imm.value.u;
			if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)jmp_addr, length, &instruction, operands)) ||
				instruction.mnemonic != ZYDIS_MNEMONIC_JMP ||
				operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY ||
				operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER)
				continue;
#ifndef _WIN64
			if (operands[0].mem.segment != ZYDIS_REGISTER_DS ||
				operands[1].reg.value != ZYDIS_REGISTER_EIP ||
				operands[0].mem.disp.value != target)
				continue;
#else
			if (operands[0].mem.base != ZYDIS_REGISTER_RIP ||
				operands[1].reg.value != ZYDIS_REGISTER_RIP ||
				operands[0].mem.disp.value + jmp_addr + instruction.length != target)
				continue;
#endif

			while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
			{
#ifndef _WIN64
				if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
					instruction.length >= 5 && instruction.length <= 7 &&
					operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
					operands[0].mem.segment == ZYDIS_REGISTER_DS &&
					operands[0].mem.disp.value == target2) {
					// call VerifyVersionInfoW -> pop eax; add esp, 12
					planWrite((void*)IP, "\x58\x83\xC4\x0C\x90\x90\x90", instruction.length);
					return 1;
				}
				if (instruction.mnemonic == ZYDIS_MNEMONIC_CMP && instruction.length <= 8 &&
					operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY && operands[0].mem.base == ZYDIS_REGISTER_EBP &&
					operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[1].imm.value.u == 1) {
					// cmp [ebp+XX], 1 -> nop
					planWrite((void*)IP, "\x90\x90\x90\x90\x90\x90\x90\x90", instruction.length);
					return 1;
				}
#else
				if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
					instruction.length >= 5 && instruction.length <= 7 &&
					operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
					operands[0].mem.base == ZYDIS_REGISTER_RIP &&
					operands[0].mem.disp.value + IP + instruction.length == target2) {
					// call VerifyVersionInfoW -> mov eax, 1
					planWrite((void*)IP, "\xB8\x01\x00\x00\x00\x90\x90", instruction.length);
					return 1;
				}
				if (instruction.mnemonic == ZYDIS_MNEMONIC_CMP &&
					instruction.length <= 8 && operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
					(operands[0].mem.base == ZYDIS_REGISTER_RBP || operands[0].mem.base == ZYDIS_REGISTER_RSP) &&
					(operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[1].imm.value.u == 1 ||
						operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER)) {
					// cmp [rbp/rsp+XX], 1 -> nop
					planWrite((void*)IP, "\x90\x90\x90\x90\x90\x90\x90\x90", instruction.length);
					return 1;
				}
#endif
				IP += instruction.length;
				length -= instruction.length;
			}
			break;
		}
	}
	return 0;
}

static int NonRDPPatch(ZydisDecoder* decoder, size_t RVA, size_t base, size_t target) {
	planBegin(PATCH_NON_RDP);
	ZyanUSize length = 256;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
	auto IP = RVA + base;
	target += base;

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
		if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
			operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
			operands[0].imm.is_relative == ZYAN_TRUE &&
			operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].reg.value == REG_IP &&
			target == IP + operands[0].imm.value.u)
		{

			if (instruction.length != 5) break;
			// inc dword ptr [ecx/rcx]
			// xor eax, eax
			// nop
			planWrite((void*)(IP - instruction.length), "\xFF\x01\x31\xC0\x90", 5);
			return 1;
		}
	}
	return 0;
}

static size_t PropertyDeviceAddr(ZydisDecoder* decoder, size_t RVA, size_t base, size_t target) {
	ZyanUSize length = 256;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
	auto IP = RVA + base;
	target += base;

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
#ifdef _WIN64
		if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
			operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			(operands[1].mem.base == ZYDIS_REGISTER_RIP && target == IP + operands[1].mem.disp.value ||
			operands[1].mem.segment == ZYDIS_REGISTER_DS && target == base + operands[1].mem.disp.value))
		{
			while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
			{
				IP += instruction.length;
				length -= instruction.length;

				if (instruction.mnemonic == ZYDIS_MNEMONIC_JZ || instruction.mnemonic == ZYDIS_MNEMONIC_JMP)
					IP += (size_t)operands[0].imm.value.u;

				else if (instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
					operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
					operands[0].imm.is_relative == ZYAN_TRUE &&
					operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					operands[1].reg.value == ZYDIS_REGISTER_RIP)
					return IP + (size_t)operands[0].imm.value.u - base;
			}
			return -1;
		}
		if (instruction.mnemonic == ZYDIS_MNEMONIC_LEA &&
			operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[0].reg.value == ZYDIS_REGISTER_RCX &&
			operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			(operands[1].mem.base == ZYDIS_REGISTER_RIP && target == IP + operands[1].mem.disp.value ||
				operands[1].mem.segment == ZYDIS_REGISTER_DS && target == base + operands[1].mem.disp.value))
#else
		if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
			operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
			target == operands[1].imm.value.u)
#endif
		{
			bool foundJNZ = false;
			while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
			{
				IP += instruction.length;
				length -= instruction.length;

				if (!foundJNZ && instruction.mnemonic == ZYDIS_MNEMONIC_JNZ) {
					IP += (size_t)operands[0].imm.value.u;
					foundJNZ = true;
				}
				
				if (foundJNZ && instruction.mnemonic == ZYDIS_MNEMONIC_CALL &&
					operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
					operands[0].imm.is_relative == ZYAN_TRUE &&
					operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					operands[1].reg.value == REG_IP)
					return IP + (size_t)operands[0].imm.value.u - base;
			}
			return -1;
		}
	}
	return -1;
}

static void PropertyDevicePatch(ZydisDecoder* decoder, size_t RVA, size_t base) {
	planBegin(PATCH_PROPERTY_DEVICE);
	ZyanUSize length = 256;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
	auto IP = RVA + base;

	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
		if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV && operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			operands[0].size == 32 && operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			operands[1].mem.base != ZYDIS_REGISTER_RIP && (operands[1].mem.disp.value == 0x1f00 || operands[1].mem.disp.value == 0x1f28))
		{
			auto reg = operands[0].reg.value;
			while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)IP, length, &instruction, operands)))
			{
				if (instruction.mnemonic == ZYDIS_MNEMONIC_SHR && operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
					operands[0].reg.value == reg && operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
					operands[1].imm.value.u == 0x0b)
				{
					// r8d..r15d need one more byte for both instructions
					auto shrLength = instruction.length;
					ZyanU8 maxAnd = ZydisRegisterGetId(reg) >= 8 ? 4 : 3;
					if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)(IP + shrLength), length, &instruction, operands)) ||
						instruction.mnemonic != ZYDIS_MNEMONIC_AND || operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
						operands[0].reg.value != reg || instruction.length > maxAnd) break;

					if (readSetting("fDisablePNPRedir", 0) == 1) {
						planSkip();
						return;
					}
					switch (reg) {
					case ZYDIS_REGISTER_EAX:
						planWrite((void*)IP, "\xB8\x00\x00\x00\x00\x90", 3 + instruction.length);
						break;
					case ZYDIS_REGISTER_ECX:
						planWrite((void*)IP, "\xB9\x00\x00\x00\x00\x90", 3 + instruction.length);
						break;
					case ZYDIS_REGISTER_ESI:
						planWrite((void*)IP, "\xBE\x00\x00\x00\x00\x90", 3 + instruction.length);
						break;
					default:
						if (!PropertyGeneric((void*)IP, reg, 0, shrLength + instruction.length))
							planMiss(MISS_REGISTER, "PropertyPatch: Unknown reg\n");
						break;
					}
					return;
				}
				IP += instruction.length;
				length -= instruction.length;
				if (instruction.mnemonic == ZYDIS_MNEMONIC_JNZ || instruction.mnemonic == ZYDIS_MNEMONIC_JZ)
				{
					auto target = IP + (size_t)operands[0].imm.value.u;
					if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)target, length, &instruction, operands)) ||
						instruction.mnemonic != ZYDIS_MNEMONIC_SHR || operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
						operands[0].reg.value != reg || operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
						operands[1].imm.value.u != 0x0c) continue;
					auto shrLength2 = instruction.length;
					if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(decoder, (void*)(target + shrLength2), length, &instruction, operands)) ||
						instruction.mnemonic != ZYDIS_MNEMONIC_AND || operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
						operands[0].reg.value != reg || operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
						operands[1].imm.value.u != 7) break;

					char buf[] = "\xB8\x03\x00\x00\x00\x90";
					if (readSetting("UseUniversalPrinterDriverFirst", 3) == 4) buf[1] = 4;
					switch (reg) {
					case ZYDIS_REGISTER_EAX:
						planWrite((void*)target, buf, 3 + instruction.length);
						break;
					case ZYDIS_REGISTER_ECX:
						buf[0] = (char)0xb9;
						planWrite((void*)target, buf, 3 + instruction.length);
						break;
					case ZYDIS_REGISTER_ESI:
						buf[0] = (char)0xbe;
						planWrite((void*)target, buf, 3 + instruction.length);
						break;
					default:
						if (!PropertyGeneric((void*)target, reg, (DWORD)buf[1], shrLength2 + instruction.length))
							planMiss(MISS_REGISTER, "PropertyPatch: Unknown reg\n");
						break;
					}
				}
			}
			break;
		}
	}
	planMiss(MISS_CODE_SHAPE, "PropertyPatch not found\n");
}

// The search. It only reads termsrv.dll: changes are queued with planWrite(), misses recorded with planMiss().
static void findPatches(HMODULE hMod)
{
	auto base = (size_t)hMod;
	auto pDos = (PIMAGE_DOS_HEADER)base;
	auto pNT = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
	auto text = findSection(pNT, ".text");
	auto rdata = findSection(pNT, ".rdata");
	if (!text) {
		planMissAll(MISS_IMAGE, ".text section not found, nothing patched\n");
		return;
	}
	if (!rdata) rdata = text;

	auto CDefPolicy_Query = pattenMatch(base, rdata, Query, sizeof(Query) - 1);
	auto GetInstanceOfTSLicense = pattenMatch(base, rdata, InstanceOfLicense, sizeof(InstanceOfLicense) - 1);
	auto IsAppServerInstalled = pattenMatch(base, rdata, AppServer, sizeof(AppServer));
	auto IsAllowNonRDPStack = pattenMatch(base, rdata, NonRDP, sizeof(NonRDP));
	auto IsSingleSessionPerUserEnabled = pattenMatch(base, rdata, SingleSessionEnabled, sizeof(SingleSessionEnabled) - 1);
	auto IsSingleSessionPerUser = pattenMatch(base, rdata, "IsSingleSessionPerUser", sizeof("IsSingleSessionPerUser"));
	// pattenMatch returns (size_t)-1 when the string is missing; only look back for the "CUtils::" prefix on a real hit
	if (IsSingleSessionPerUser != (size_t)-1 && IsSingleSessionPerUser >= rdata->VirtualAddress + 8 &&
		!memcmp((void*)(base + IsSingleSessionPerUser - 8), "CUtils::", 8)) IsSingleSessionPerUser -= 8;
	auto IsLicenseTypeLocalOnly = pattenMatch(base, rdata, LocalOnly, sizeof(LocalOnly) - 1);
	auto bRemoteConnAllowed = pattenMatch(base, rdata, AllowRemote, sizeof(AllowRemote));
	auto GetConnectionProperty = pattenMatch(base, rdata, ConnectionProperty, sizeof(ConnectionProperty));

	auto pImportDirectory = pNT->OptionalHeader.DataDirectory + IMAGE_DIRECTORY_ENTRY_IMPORT;
	auto pImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(base + pImportDirectory->VirtualAddress);
	auto pImportImage = findImportImage(pImportDescriptor, base, "api-ms-win-crt-string-l1-1-0.dll");
	if (!pImportImage) pImportImage = findImportImage(pImportDescriptor, base, "msvcrt.dll");
	if (!pImportImage) {
		planMissAll(MISS_IMAGE, "CRT string import (memset) not found, nothing patched\n");
		return;
	}
	auto memset_addr = findImportFunction(pImportImage, base, "memset");

	size_t VerifyVersion_addr = -1;
	pImportImage = findImportImage(pImportDescriptor, base, "api-ms-win-core-kernel32-legacy-l1-1-1.dll");
	if (!pImportImage) pImportImage = findImportImage(pImportDescriptor, base, "KERNEL32.dll");
	if (pImportImage) VerifyVersion_addr = findImportFunction(pImportImage, base, "VerifyVersionInfoW");

	size_t CDefPolicy_Query_addr = 0, GetInstanceOfTSLicense_addr = 0, IsSingleSessionPerUserEnabled_addr = 0, IsAllowNonRDPStack_addr = 0,
		IsSingleSessionPerUser_addr = 0, IsLicenseTypeLocalOnly_addr = 0, IsAppServerInstalled_addr = 0, GetConnectionProperty_addr = 0, bRemoteConnAllowed_xref;
	size_t CSLQuery_Initialize_addr = 0, CSLQuery_Initialize_len = 0x11000;

	ZydisDecoder decoder;
	DWORD IsAppServerInstalled_idx = 0;
	size_t IP, length;
	ZydisDecodedInstruction instruction;
	ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

#ifndef _WIN64
	ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);
	range visited = NULL;
	min_heap jmpAddr = {};

	IP = base + text->VirtualAddress;
	length = text->SizeOfRawData;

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

					if (!CDefPolicy_Query_addr && target == CDefPolicy_Query)
						CDefPolicy_Query_addr = IP - base;
					else if (!GetInstanceOfTSLicense_addr && target == GetInstanceOfTSLicense)
						GetInstanceOfTSLicense_addr = IP - base;
					else if (!IsSingleSessionPerUserEnabled_addr && target == IsSingleSessionPerUserEnabled)
						IsSingleSessionPerUserEnabled_addr = IP - base;
					else if (!IsAllowNonRDPStack_addr && target == IsAllowNonRDPStack)
						IsAllowNonRDPStack_addr = IP - base;
					else if (!IsSingleSessionPerUser_addr && target == IsSingleSessionPerUser)
						IsSingleSessionPerUser_addr = IP - base;
					else if (!IsLicenseTypeLocalOnly_addr && target == IsLicenseTypeLocalOnly)
						IsLicenseTypeLocalOnly_addr = IP - base;
					else if (!IsAppServerInstalled_addr && target == IsAppServerInstalled) {
						IsAppServerInstalled_addr = IP - base;
						IsAppServerInstalled_idx = range_next_val(visited, IP);
					}
					else if (!GetConnectionProperty_addr && target == GetConnectionProperty)
						GetConnectionProperty_addr = IP - base;
					else if (!CSLQuery_Initialize_addr && target == bRemoteConnAllowed) {
						bRemoteConnAllowed_xref = j - base;
						CSLQuery_Initialize_addr = IP - base;
					}
					else goto nxt;
					if (!visited && !range_add(visited, addr, j)) goto fin;
					jmpAddr.size = 0;
					if (CDefPolicy_Query_addr && GetInstanceOfTSLicense_addr && IsSingleSessionPerUserEnabled_addr && (IsAllowNonRDPStack_addr || IsAllowNonRDPStack == -1) &&
						IsSingleSessionPerUser_addr && IsLicenseTypeLocalOnly_addr && CSLQuery_Initialize_addr && GetConnectionProperty_addr) goto fin;
					goto out;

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
		out:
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
		planMissAll(MISS_IMAGE, "Exception directory not found, nothing patched\n");
		return;
	}

	ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
	for (DWORD i = 0; i < FunctionTableSize; i++) {
		if (!CDefPolicy_Query_addr && searchXref(&decoder, base, FunctionTable + i, CDefPolicy_Query))
			CDefPolicy_Query_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!GetInstanceOfTSLicense_addr && searchXref(&decoder, base, FunctionTable + i, GetInstanceOfTSLicense))
			GetInstanceOfTSLicense_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!IsSingleSessionPerUserEnabled_addr && searchXref(&decoder, base, FunctionTable + i, IsSingleSessionPerUserEnabled))
			IsSingleSessionPerUserEnabled_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!IsAllowNonRDPStack_addr && IsAllowNonRDPStack != -1 && searchXref(&decoder, base, FunctionTable + i, IsAllowNonRDPStack))
			IsAllowNonRDPStack_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!IsSingleSessionPerUser_addr && searchXref(&decoder, base, FunctionTable + i, IsSingleSessionPerUser))
			IsSingleSessionPerUser_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!IsLicenseTypeLocalOnly_addr && searchXref(&decoder, base, FunctionTable + i, IsLicenseTypeLocalOnly))
			IsLicenseTypeLocalOnly_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!IsAppServerInstalled_addr && searchXref(&decoder, base, FunctionTable + i, IsAppServerInstalled)) {
			IsAppServerInstalled_addr = backtrace(base, FunctionTable + i)->BeginAddress;
			IsAppServerInstalled_idx = i;
		}
		else if (!GetConnectionProperty_addr && searchXref(&decoder, base, FunctionTable + i, GetConnectionProperty))
			GetConnectionProperty_addr = backtrace(base, FunctionTable + i)->BeginAddress;
		else if (!CSLQuery_Initialize_addr && (bRemoteConnAllowed_xref = searchXref(&decoder, base, FunctionTable + i, bRemoteConnAllowed))) {
			auto CSLQuery_Initialize_func = backtrace(base, FunctionTable + i);
			CSLQuery_Initialize_addr = CSLQuery_Initialize_func->BeginAddress;
			CSLQuery_Initialize_len = CSLQuery_Initialize_func->EndAddress - CSLQuery_Initialize_func->BeginAddress;
		}
		if (CDefPolicy_Query_addr && GetInstanceOfTSLicense_addr && IsSingleSessionPerUserEnabled_addr && (IsAllowNonRDPStack_addr || IsAllowNonRDPStack == -1) &&
			IsSingleSessionPerUser_addr && IsLicenseTypeLocalOnly_addr && CSLQuery_Initialize_addr && GetConnectionProperty_addr && IsAppServerInstalled_addr) break;
	}
#endif

	planBegin(PATCH_SINGLE_USER);
	if (memset_addr)
	{
		bool patched = false;
		if (IsSingleSessionPerUserEnabled_addr && SingleUserPatch(&decoder, IsSingleSessionPerUserEnabled_addr, base, memset_addr, VerifyVersion_addr))
			patched = true;
		if (IsSingleSessionPerUser_addr && SingleUserPatch(&decoder, IsSingleSessionPerUser_addr, base, memset_addr, VerifyVersion_addr))
			patched = true;
		if (!patched)
			planMiss(IsSingleSessionPerUserEnabled_addr || IsSingleSessionPerUser_addr ? MISS_CODE_SHAPE :
				whyNoFunction(IsSingleSessionPerUserEnabled & IsSingleSessionPerUser), "SingleUserPatch not found\n");
	}
	else planMiss(MISS_IMAGE, "memset import not found\n");

	planBegin(PATCH_DEF_POLICY);
	if (CDefPolicy_Query_addr)
		DefPolicyPatch(&decoder, CDefPolicy_Query_addr, base);
	else planMiss(whyNoFunction(CDefPolicy_Query), "CDefPolicy_Query not found\n");

	planBegin(PATCH_SL_POLICY);
	if (!CSLQuery_Initialize_addr) {
		planMiss(whyNoFunction(bRemoteConnAllowed), "CSLQuery_Initialize not found\n");
		return;
	}

	IP = base + CSLQuery_Initialize_addr;
	length = CSLQuery_Initialize_len;

	planBegin(PATCH_LOCAL_ONLY);
	if (GetInstanceOfTSLicense_addr)
	{
		if (IsLicenseTypeLocalOnly_addr)
			LocalOnlyPatch(&decoder, GetInstanceOfTSLicense_addr, base, IsLicenseTypeLocalOnly_addr);
		else planMiss(whyNoFunction(IsLicenseTypeLocalOnly), "IsLicenseTypeLocalOnly not found\n");
	}
	else planMiss(whyNoFunction(GetInstanceOfTSLicense), "GetInstanceOfTSLicense not found\n");

	planBegin(PATCH_NON_RDP);
	if (IsAllowNonRDPStack_addr)
	{
		if (IsAppServerInstalled_addr) {
			if (!NonRDPPatch(&decoder, IsAllowNonRDPStack_addr, base, IsAppServerInstalled_addr)) {
				// CSLQuery::IsAppServerInstalled may be inlined, search all occurrence
#ifndef _WIN64
			// On x86 IsAppServerInstalled_idx is an address (see range_next_val above), not an RVA
			IP = IsAppServerInstalled_idx;
			length = base + text->VirtualAddress + text->SizeOfRawData - IP;

			while (length >= 5)
				if (!memcmp((void*)IP, "\x8B\xFF\x55\x8B\xEC", 5)) {
					if (!min_heap_push(&jmpAddr, IP)) goto fin2;

					while (jmpAddr.size) {
						auto addr = jmpAddr.data[0];
						min_heap_pop(&jmpAddr);
						if (range_in_range(visited, addr)) continue;

						auto j = addr;
						ZyanUSize l = base + text->VirtualAddress + text->SizeOfRawData - j;   // up to the end of .text
						while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, (void*)j, l, &instruction, operands))) {
							j += instruction.length;
							l -= instruction.length;

							if (instruction.length == 5 && instruction.mnemonic == ZYDIS_MNEMONIC_PUSH && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
								IsAppServerInstalled == (size_t)operands[0].imm.value.u - base ||
								instruction.mnemonic == ZYDIS_MNEMONIC_MOV && operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
								(operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction.length == 5 ||
									operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY && instruction.length >= 7 &&
									(operands[0].mem.base == ZYDIS_REGISTER_EBP || operands[0].mem.base == ZYDIS_REGISTER_ESP)) &&
								IsAppServerInstalled == (size_t)operands[1].imm.value.u - base)
								if (NonRDPPatch(&decoder, IsAllowNonRDPStack_addr, base, IP - base)) goto fin2;

							if (instruction.mnemonic >= ZYDIS_MNEMONIC_JB && instruction.mnemonic <= ZYDIS_MNEMONIC_JZ &&
								instruction.operand_count >= 2 &&
								operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
								operands[0].imm.is_relative == ZYAN_TRUE &&
								operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
								operands[1].reg.value == ZYDIS_REGISTER_EIP) {
								size_t offset = j + (size_t)operands[0].imm.value.u;
								if ((offset < addr || offset > j) && !range_in_range(visited, offset) &&
									!min_heap_push(&jmpAddr, offset)) goto fin2;
							}
							if (instruction.mnemonic == ZYDIS_MNEMONIC_RET || instruction.mnemonic == ZYDIS_MNEMONIC_JMP) {
								if (!range_add(visited, addr, j)) goto fin2;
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
fin2:
			min_heap_free(&jmpAddr);
			range_clear(visited);
			if (!planHasWrites(PATCH_NON_RDP)) planMiss(MISS_CODE_SHAPE, "NonRDPPatch not found\n");
#else
				DWORD i = IsAppServerInstalled_idx;
				for (; i < FunctionTableSize; i++) {
					if (searchXref(&decoder, base, FunctionTable + i, IsAppServerInstalled) &&
						NonRDPPatch(&decoder, IsAllowNonRDPStack_addr, base, backtrace(base, FunctionTable + i)->BeginAddress))
						break;
				}
				if (i == FunctionTableSize)
					planMiss(MISS_CODE_SHAPE, "NonRDPPatch not found\n");
#endif
			}
		}
		else planMiss(whyNoFunction(IsAppServerInstalled), "IsAppServerInstalled not found\n");
	}
	else planMiss(whyNoFunction(IsAllowNonRDPStack), "IsAllowNonRDPStack not found\n");

	planBegin(PATCH_PROPERTY_DEVICE);
	if (GetConnectionProperty_addr)
	{
		auto pnpDisabled = pattenMatch(base, rdata, &IS_PNP_DISABLED, sizeof(IS_PNP_DISABLED));
		if (pnpDisabled != -1) {
			auto PropertyDevice_addr = PropertyDeviceAddr(&decoder, GetConnectionProperty_addr, base, pnpDisabled);
			if (PropertyDevice_addr != -1) PropertyDevicePatch(&decoder, PropertyDevice_addr, base);
			else planMiss(MISS_CODE_SHAPE, "PropertyAddr not found\n");
		}
		else planMiss(MISS_NAME_STRING, "IS_PNP_DISABLED not found\n");
	}
	else planMiss(whyNoFunction(GetConnectionProperty), "GetConnectionProperty not found\n");

	planBegin(PATCH_SL_POLICY);
	auto bFUSEnabled = pattenMatch(base, rdata, AllowMultipleSessions, sizeof(AllowMultipleSessions));
	auto bAppServerAllowed = pattenMatch(base, rdata, AllowAppServer, sizeof(AllowAppServer));
	auto bMultimonAllowed = pattenMatch(base, rdata, AllowMultimon, sizeof(AllowMultimon));

	auto found = false;
	size_t bInitialized_addr = 0;

#ifndef _WIN64
	while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, (void*)IP, length, &instruction, operands)))
	{
		IP += instruction.length;
		length -= instruction.length;
		if (!found && instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
			operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			operands[0].mem.segment == ZYDIS_REGISTER_DS &&
			operands[0].mem.base == ZYDIS_REGISTER_NONE &&
			operands[0].mem.disp.size != 0 &&
			operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
			(operands[1].reg.value == ZYDIS_REGISTER_EAX ||
				operands[1].reg.value == ZYDIS_REGISTER_EDI ||
				operands[1].reg.value == ZYDIS_REGISTER_ESI))
		{
			found = true;
			planWrite((void*)(operands[0].mem.disp.value), "\x01\x00\x00\x00", 4);
		}
		else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
			operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			operands[0].mem.segment == ZYDIS_REGISTER_DS &&
			operands[0].mem.base == ZYDIS_REGISTER_NONE &&
			operands[0].mem.disp.size != 0 &&
			operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
			operands[1].imm.value.u == 1) {
			bInitialized_addr = (size_t)operands[0].mem.disp.value;
			break;
		}
		else if (instruction.length == 5)
		{
			size_t target;
			if (instruction.mnemonic == ZYDIS_MNEMONIC_PUSH && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
				target = (size_t)operands[0].imm.value.u - base;
			else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV && operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) target = (size_t)operands[1].imm.value.u - base;
			else continue;

			if (target == bRemoteConnAllowed || target == bFUSEnabled || target == bAppServerAllowed || target == bMultimonAllowed)
				found = false;
		}
	}
#else
	if (length > 0x100)
		while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, (void*)IP, length, &instruction, operands)))
		{
			IP += instruction.length;
			length -= instruction.length;
			if (!found && instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
				operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[0].mem.base == ZYDIS_REGISTER_RIP &&
				operands[0].mem.disp.size != 0 &&
				operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				operands[1].reg.value == ZYDIS_REGISTER_EAX)
			{
				found = true;
				planWrite((void*)(operands[0].mem.disp.value + IP), "\x01\x00\x00\x00", 4);
			}
			else if (instruction.mnemonic == ZYDIS_MNEMONIC_LEA &&
				operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[1].mem.base == ZYDIS_REGISTER_RIP &&
				operands[1].mem.disp.size != 0 &&
				operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				operands[0].reg.value == ZYDIS_REGISTER_RCX)
			{
				DWORD64 target = operands[1].mem.disp.value + IP - base;
				if (target == bRemoteConnAllowed || target == bFUSEnabled || target == bAppServerAllowed || target == bMultimonAllowed)
					found = false;
			}
			else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
				operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[0].mem.base == ZYDIS_REGISTER_RIP &&
				operands[0].mem.disp.size != 0 &&
				operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
				operands[1].imm.value.u == 1) {
				bInitialized_addr = operands[0].mem.disp.value + IP;
				break;
			}
		}
	else {
		length = 0x11000;
		while (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, (void*)IP, length, &instruction, operands)))
		{
			IP += instruction.length;
			length -= instruction.length;
			if (instruction.mnemonic == ZYDIS_MNEMONIC_JMP &&
				operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
				operands[0].imm.is_relative == ZYAN_TRUE &&
				operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				operands[1].reg.value == ZYDIS_REGISTER_RIP)
				IP += operands[0].imm.value.u;
			else if (!found && instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
				operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[0].mem.base == ZYDIS_REGISTER_RIP &&
				operands[0].mem.disp.size != 0 &&
				operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER)
			{
				found = true;
				planWrite((void*)(operands[0].mem.disp.value + IP), "\x01\x00\x00\x00", 4);
			}
			else if (instruction.mnemonic == ZYDIS_MNEMONIC_LEA &&
				operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[1].mem.base == ZYDIS_REGISTER_RIP &&
				operands[1].mem.disp.size != 0 &&
				operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				operands[0].reg.value == ZYDIS_REGISTER_RDX)
			{
				DWORD64 target = operands[1].mem.disp.value + IP - base;
				if (target == bRemoteConnAllowed || target == bFUSEnabled || target == bAppServerAllowed || target == bMultimonAllowed)
					found = false;
			}
			else if (instruction.mnemonic == ZYDIS_MNEMONIC_MOV &&
				operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
				operands[0].mem.base == ZYDIS_REGISTER_RIP &&
				operands[0].mem.disp.size != 0 &&
				operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
				(operands[1].reg.value == ZYDIS_REGISTER_EAX ||
					operands[1].reg.value == ZYDIS_REGISTER_ECX))
				bInitialized_addr = operands[0].mem.disp.value + IP;
			else if (instruction.mnemonic == ZYDIS_MNEMONIC_RET)
				break;
		}
	}
#endif
	if (bInitialized_addr) planWrite((void*)bInitialized_addr, "\x01\x00\x00\x00", 4);
	else planMiss(MISS_CODE_SHAPE, "bInitialized not found\n");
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
