/**
  Based on https://github.com/SamuelTulach/rainbow

  Copyright (c) 2021 Samuel Tulach
  Copyright (c) 2022-2023 DuoWoA authors
  Copyright (c) 2026 Project Silicium

  SPDX-License-Identifier: MIT
**/

#include <Library/DebugLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/AssemblyUtilsLib.h>
#include <Library/BaseLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/GraphicsOutput.h>

#include "Winload.h"

//
// Winload Memory
//
EFI_PHYSICAL_ADDRESS mWinloadBase = 0;
EFI_PHYSICAL_ADDRESS mWinloadEnd  = 0;

STATIC
EFI_STATUS
GetTextMemory (
  IN EFI_PHYSICAL_ADDRESS    Base,
  IN EFI_IMAGE_NT_HEADERS64 *NtHeader)
{
  // Get PE Section Headers
  EFI_IMAGE_SECTION_HEADER *SectionHeader = (EFI_IMAGE_SECTION_HEADER *)((UINTN)&NtHeader->OptionalHeader + NtHeader->FileHeader.SizeOfOptionalHeader);

  // Go thru each Section
  for (UINT16 i = 0; i < NtHeader->FileHeader.NumberOfSections; i++) {
    // Verify Section Name
    if (AsciiStrnCmp ((CHAR8 *)SectionHeader[i].Name, ".text", EFI_IMAGE_SIZEOF_SHORT_NAME) != 0) {
      continue;
    }

    // Save .text Memory Range
    mWinloadBase = Base + SectionHeader[i].VirtualAddress;
    mWinloadEnd  = mWinloadBase + SectionHeader[i].SizeOfRawData;

    return EFI_SUCCESS;
  }

  return EFI_NOT_FOUND;
}

STATIC
BOOLEAN
IsValidString (
  IN CONST CHAR8 *String,
  IN CONST VOID  *End)
{
  BOOLEAN ValidString = FALSE;

  // Go thru each Character
  for (UINT8 i = 0; i < 32; i++) {
    // Check for Memory End
    if ((CONST VOID *)(String + i) >= End) {
      return FALSE;
    }

    // Check for Null-Termination
    if (String[i] == '\0') {
      ValidString = TRUE;
      break;
    }

    // Check for Invalid Characters
    if (String[i] < 0x20 || String[i] > 0x7E) {
      break;
    }
  }

  return ValidString;
}

BOOLEAN
IsWinloadMemory (
  IN EFI_PHYSICAL_ADDRESS Base,
  IN EFI_PHYSICAL_ADDRESS End)
{
  // Verify Parameter
  if (Base == 0) {
    return FALSE;
  }

  // Verify Memory Size
  if (sizeof (EFI_IMAGE_DOS_HEADER) > (End - Base)) {
    return FALSE;
  }

  // Populate DOS Header
  EFI_IMAGE_DOS_HEADER *DosHeader = (EFI_IMAGE_DOS_HEADER *)Base;

  // Verify DOS Signature
  if (DosHeader->e_magic != EFI_IMAGE_DOS_SIGNATURE) {
    return FALSE;
  }

  // Verify Memory Size
  if ((DosHeader->e_lfanew + sizeof (EFI_IMAGE_NT_HEADERS64)) > (End - Base)) {
    return FALSE;
  }

  // Populate NT Header
  EFI_IMAGE_NT_HEADERS64 *NtHeader = (EFI_IMAGE_NT_HEADERS64 *)(Base + DosHeader->e_lfanew);

  // Verify NT Signature
  if (NtHeader->Signature != EFI_IMAGE_NT_SIGNATURE) {
    return FALSE;
  }

  // Verify Optional Header Magic
  if (NtHeader->OptionalHeader.Magic != EFI_IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return FALSE;
  }

  // Verify Data Directory Presense
  if (NtHeader->OptionalHeader.NumberOfRvaAndSizes == 0) {
    return FALSE;
  }

  // Get Export Directory
  UINT32 ExportDirRva  = NtHeader->OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
  UINT32 ExportDirSize = NtHeader->OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

  // Verify Export Directory Presense
  if (ExportDirRva == 0 || ExportDirSize == 0) {
    return FALSE;
  }

  // Verify Memory Size
  if ((ExportDirRva + ExportDirSize) > (End - Base)) {
    return FALSE;
  }

  // Populate Export Directory
  EFI_IMAGE_EXPORT_DIRECTORY *ImgDirExport = (EFI_IMAGE_EXPORT_DIRECTORY *)(Base + ExportDirRva);

  // Verify Name Presense
  if (ImgDirExport->Name == 0) {
    return FALSE;
  }

  // Verify Memory Size
  if (ImgDirExport->Name > (End - Base)) {
    return FALSE;
  }

  // Get Export Directory Name
  CHAR8 *EntryExportName = (CHAR8 *)(Base + ImgDirExport->Name);

  // Verify Entry Export Name
  if (!IsValidString (EntryExportName, (CONST VOID *)End)) {
    return FALSE;
  }

  // Compare Export Directory Name
  if (AsciiStriCmp (EntryExportName, "winload.sys") == 0) {
    // Get Winload .text Memory
    return GetTextMemory (Base, NtHeader) == EFI_SUCCESS ? TRUE : FALSE;
  }

  return FALSE;
}

//
// Targeted 26100.10248 KEP payload (v38j): installs GIC x10 stub at N+0x688800,
// permanent EfiRuntimeServicesCode 4-entry dumper at N+0x688900 hooking
// KeBugCheck2 (tag 1), KeBugCheckEx (tag 2), PSCI SYSTEM_RESET (tag 3), and
// PSCI SYSTEM_OFF (tag 4) with proper ISB barriers and atomic count gating (5 vs 9),
// patches 5 KEP sites + 4 diag sites, syncs I-cache, and branches to W+0x1080.
//
STATIC CONST UINT32 mShellCode10248[] = {
  0xD538740FU, 0xD16AD822U, 0xD13C8042U, 0xD5087802U,
  0xD5033FDFU, 0xD5387409U, 0x37000A49U, 0x79400043U,
  0x528B49A4U, 0x6B04007FU, 0x540009C1U, 0xF9400803U,
  0xF9401864U, 0xEB02009FU, 0x54000941U, 0xB9404064U,
  0x52940005U, 0x72A02485U, 0x6B05009FU, 0x540008A1U,
  0x915A2043U, 0x91200063U, 0xD5087823U, 0xD5033FDFU,
  0xD5387409U, 0x370007E9U, 0xAA0303E4U, 0x528002E5U,
  0xB8404486U, 0x35000766U, 0x510004A5U, 0x35FFFFA5U,
  0x10000767U, 0xAA0303E4U, 0x528002E5U, 0xB84044E6U,
  0xB8004486U, 0x510004A5U, 0x35FFFFA5U, 0xAA0303E4U,
  0x52800085U, 0xD50B7A24U, 0x91008084U, 0x510004A5U,
  0x35FFFFA5U, 0x528000ACU, 0x91040063U, 0xAA0303E4U,
  0x52800545U, 0xB8404486U, 0x35000226U, 0x510004A5U,
  0x35FFFFA5U, 0x100007A7U, 0xAA0303E4U, 0x52800545U,
  0xB84044E6U, 0xB8004486U, 0x510004A5U, 0x35FFFFA5U,
  0xAA0303E4U, 0x528000C5U, 0xD50B7A24U, 0x91008084U,
  0x510004A5U, 0x35FFFFA5U, 0x5280012CU, 0x10000B27U,
  0x2A0C03E5U, 0xB84044E6U, 0xB84044E8U, 0xB84044EAU,
  0x8B060044U, 0xD5087824U, 0xD5033FDFU, 0xD5387409U,
  0x370000C9U, 0xB940008BU, 0x6B08017FU, 0x54000061U,
  0xB900008AU, 0xD50B7A24U, 0x510004A5U, 0x35FFFE45U,
  0xD5033B9FU, 0xD5087100U, 0xD5033B9FU, 0xD5033FDFU,
  0xD518740FU, 0xD5033FDFU, 0x17FFFF42U, 0xA9BF7BFDU,
  0x910003FDU, 0xB640024AU, 0x9257F94AU, 0xB240014AU,
  0xAA0A03EBU, 0xD53800A9U, 0x92780D29U, 0xD280000CU,
  0x5280010DU, 0xEB49219FU, 0x540000A0U, 0xD370BD88U,
  0xAA08016AU, 0xD518CBAAU, 0xD5033F9FU, 0x9100058CU,
  0x510005ADU, 0x35FFFF0DU, 0x14000002U, 0xD518CBAAU,
  0xA8C17BFDU, 0xD65F03C0U, 0x52800030U, 0x14000007U,
  0x52800050U, 0x14000005U, 0x52800070U, 0x14000003U,
  0x52800090U, 0x14000001U, 0xD5034FDFU, 0xAA0103E9U,
  0xAA0203EAU, 0x10FFFEAEU, 0xD15A21CEU, 0xD12401CEU,
  0x2A1001CEU, 0xD3607DCEU, 0x2A0003E1U, 0xAA0101C1U,
  0xAA0903E3U, 0xAA0A03E4U, 0xAA1E03E2U, 0x71000E1FU,
  0x54000063U, 0xF94007A3U, 0xAA1403E4U, 0x580001ABU,
  0x580001CCU, 0xD538204DU, 0x9278F9ADU, 0xD518204DU,
  0xD5033FDFU, 0xD518200BU, 0xD5033FDFU, 0xD508871FU,
  0xD5033F9FU, 0xD5033FDFU, 0xD61F0180U, 0xD503201FU,
  0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
  0x00276440U, 0xD5381028U, 0xD2800008U, 0x005E1D20U,
  0xD5381028U, 0xD2800008U, 0x0050E4D8U, 0xD5181028U,
  0xD503201FU, 0x0048CD98U, 0xD53BD2A8U, 0xD2800008U,
  0x004B26F8U, 0xD518CBAAU, 0x94075842U, 0x0025A660U,
  0xD503237FU, 0x1410B8A8U, 0x0025B340U, 0xD503237FU,
  0x1410B572U, 0x00486368U, 0x18000300U, 0x1408096AU,
  0x0048669CU, 0x180002A0U, 0x1408089FU,
};

//
// MMU-OFF Giant Hex-Text EL1 Synchronous / SError Exception FB reporter at
// W+0x1600, hooked from W+0x1A0C (and W+0x1800 / W+0x1980 / W+0x1B80 -> W+0x1A00).
// Disables SCTLR_EL1.{M,C}, clears a solid black box at Y=320..680, and draws
// ELR / ESR / FAR / SPSR as 4 rows of huge 32x40px white hex digits (8 + 8).
//
STATIC CONST UINT32 mExcReporter10248[] = {
  0xD5034FDFU, 0xD5386004U, 0x58000A85U, 0xB4000845U,
  0x58000A86U, 0xB4000806U, 0xD538100EU, 0xD28000AFU,
  0x8A2F01CEU, 0xD518100EU, 0xD5033F9FU, 0xD5033FDFU,
  0x8B0620A5U, 0x8B0618A5U, 0xAA0503E8U, 0xD2802D07U,
  0xAA0803E9U, 0xD280200AU, 0xA8817D3FU, 0xF100054AU,
  0x54FFFFC1U, 0x8B060108U, 0xF10004E7U, 0x54FFFF21U,
  0x8B0614A5U, 0x910300A5U, 0x10000590U, 0xD2800087U,
  0xAA0103E8U, 0xAA0503E9U, 0xD280020AU, 0xD37CFD0BU,
  0xB86B7A0CU, 0xAA0903EDU, 0xD28000AEU, 0xD280010FU,
  0xAA0D03F1U, 0xD2800092U, 0xAA0C03F3U, 0xD2800014U,
  0x92800015U, 0x720D027FU, 0x9A9412B4U, 0xA8815234U,
  0xA8815234U, 0x531F7A73U, 0xF1000652U, 0x54FFFF01U,
  0x8B0601ADU, 0xF10005EFU, 0x54FFFE41U, 0x531C6D8CU,
  0xF10005CEU, 0x54FFFDC1U, 0x91030129U, 0xF100255FU,
  0x54000041U, 0x91030129U, 0xD37CED08U, 0xF100054AU,
  0x54FFFC61U, 0x8B0618A5U, 0x8B0610A5U, 0xAA0303E1U,
  0xAA0403E3U, 0xAA0203E4U, 0xF10004E7U, 0x54FFFB21U,
  0xD5033F9FU, 0x14000000U, 0x00069996U, 0x00026227U,
  0x000E168FU, 0x000E161EU, 0x00099F11U, 0x000F8E1EU,
  0x00078E96U, 0x000F1244U, 0x00069696U, 0x0006971EU,
  0x00069F99U, 0x000E9E9EU, 0x00078887U, 0x000E999EU,
  0x000F8E8FU, 0x000F8E88U, 0x00000000U, 0x00000000U,
  0x00000000U, 0x00000000U,
};

typedef EFI_STATUS (EFIAPI *PMIC_PON_GET_PON_REASON_FN) (
  IN  UINT32  PmicDeviceIndex,
  OUT UINT32 *Reason);

typedef EFI_STATUS (EFIAPI *PMIC_PON_WARM_RESET_STATUS_FN) (
  IN  UINT32   PmicDeviceIndex,
  OUT BOOLEAN *WarmReset);

typedef struct {
  UINT64                       Revision;
  VOID                        *GetSpareReg;
  VOID                        *SetSpareReg;
  PMIC_PON_GET_PON_REASON_FN   GetPonReason;
  PMIC_PON_WARM_RESET_STATUS_FN WarmResetStatus;
} DIAG_QCOM_PMIC_PON_PROTOCOL;

STATIC CONST EFI_GUID mDiagQcomPmicPonGuid = {
  0x97044b58, 0xfea4, 0x4ad0,
  { 0x9d, 0x0b, 0xe4, 0x17, 0xd6, 0x0f, 0x11, 0xa1 }
};

STATIC
VOID
DumpPmicPonReason (
  VOID)
{
  DIAG_QCOM_PMIC_PON_PROTOCOL *Pon        = NULL;
  EFI_STATUS                   StLoc;
  EFI_STATUS                   StPon;
  EFI_STATUS                   StWarm;
  UINT32                       Reason     = 0;
  BOOLEAN                      Warm       = FALSE;
  UINTN                        GetPonAddr;
  UINTN                        ImgBase;
  CONST UINT8                 *Fifo;

  StLoc = gBS->LocateProtocol ((EFI_GUID *)&mDiagQcomPmicPonGuid, NULL, (VOID **)&Pon);
  if (EFI_ERROR (StLoc) || Pon == NULL) {
    DEBUG ((EFI_D_WARN, "[PON] LocateProtocol failed: %r\n", StLoc));
    return;
  }

  StPon  = (Pon->GetPonReason != NULL) ? Pon->GetPonReason (0, &Reason) : EFI_UNSUPPORTED;
  StWarm = (Pon->WarmResetStatus != NULL) ? Pon->WarmResetStatus (0, &Warm) : EFI_UNSUPPORTED;
  DEBUG ((EFI_D_WARN, "[PON] rev=0x%lx st=%r/%r reason=0x%02x warm=%u\n",
          Pon->Revision, StPon, StWarm, Reason & 0xFFU, Warm ? 1U : 0U));

  // Verify spacewar PmicDxeLa.efi layout before reading cached 29-entry PON FIFO (+0x21F00)
  GetPonAddr = (UINTN)Pon->GetPonReason;
  if (Pon->Revision == 0x00010001ULL &&
      GetPonAddr > 0x27E0U &&
      ((GetPonAddr - 0x27E0U) & 0xFFFU) == 0) {
    ImgBase = GetPonAddr - 0x27E0U;
    if ((UINTN)Pon->WarmResetStatus == (ImgBase + 0x282CU) &&
        *(CONST UINT16 *)ImgBase == 0x5A4DU &&
        *(CONST UINT32 *)(ImgBase + 0x27E0U) == 0xA9BE7BFDU &&
        *(CONST UINT32 *)(ImgBase + 0x282CU) == 0xB4000221U &&
        *(CONST UINT8 *)(ImgBase + 0x21FE9U) != 0) {
      Fifo = (CONST UINT8 *)(ImgBase + 0x21F00U);
      DEBUG ((EFI_D_WARN, "[PON0] %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x\n",
              Fifo[2],  Fifo[3],  Fifo[1],  Fifo[0],
              Fifo[6],  Fifo[7],  Fifo[5],  Fifo[4],
              Fifo[10], Fifo[11], Fifo[9],  Fifo[8],
              Fifo[14], Fifo[15], Fifo[13], Fifo[12],
              Fifo[18], Fifo[19], Fifo[17], Fifo[16],
              Fifo[22], Fifo[23], Fifo[21], Fifo[20]));
      DEBUG ((EFI_D_WARN, "[PON1] %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x %02x:%02x=%02x%02x\n",
              Fifo[26], Fifo[27], Fifo[25], Fifo[24],
              Fifo[30], Fifo[31], Fifo[29], Fifo[28],
              Fifo[34], Fifo[35], Fifo[33], Fifo[32],
              Fifo[38], Fifo[39], Fifo[37], Fifo[36],
              Fifo[42], Fifo[43], Fifo[41], Fifo[40],
              Fifo[46], Fifo[47], Fifo[45], Fifo[44]));
    }
  }
}

STATIC
BOOLEAN
IsZeroRange (
  IN EFI_PHYSICAL_ADDRESS Start,
  IN UINTN                Length)
{
  for (UINTN Off = 0; Off < Length; Off += ARM64_INSTRUCTION_LENGTH) {
    if (ARM64_INSTRUCTION (Start + Off) != 0) {
      return FALSE;
    }
  }
  return TRUE;
}

STATIC
BOOLEAN
TryPatchWinload10248 (
  IN EFI_PHYSICAL_ADDRESS Current)
{
  EFI_PHYSICAL_ADDRESS           WinloadImgBase = mWinloadBase - 0x1000;
  EFI_PHYSICAL_ADDRESS           ShellAddr      = WinloadImgBase + 0x1210;
  EFI_PHYSICAL_ADDRESS           ExcAddr        = WinloadImgBase + 0x1600;
  EFI_PHYSICAL_ADDRESS           RtBase         = 0;
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop            = NULL;
  UINT64                         FbBase         = 0;
  UINT64                         FbPitch        = 0;
  UINT64                        *L0;
  UINT64                        *L1;
  UINT64                        *L2;

  if (Current != WinloadImgBase + 0x69C4) {
    return FALSE;
  }

  if ((WinloadImgBase + 0x23000) > mWinloadEnd) {
    return FALSE;
  }

  if (ARM64_INSTRUCTION (WinloadImgBase + 0x177F4) != 0x7100067FU ||
      ARM64_INSTRUCTION (WinloadImgBase + 0x226AC) != 0x9406D3D3U) {
    return FALSE;
  }

  if (!IsZeroRange (ShellAddr, sizeof (mShellCode10248)) ||
      !IsZeroRange (ExcAddr, sizeof (mExcReporter10248))) {
    DEBUG ((EFI_D_ERROR, "[WINLOAD] 10248 caves non-zero, skipping targeted KEP\n"));
    return FALSE;
  }

  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) &&
      Gop != NULL && Gop->Mode != NULL && Gop->Mode->Info != NULL) {
    FbBase  = (UINT64)Gop->Mode->FrameBufferBase;
    FbPitch = (UINT64)Gop->Mode->Info->PixelsPerScanLine * 4ULL;
  }

  // Allocate 4 permanent EfiRuntimeServicesCode pages (never freed by ntoskrnl):
  //   Page 0: MMU-OFF Giant Hex Renderer (entry RtBase + 0x0008)
  //   Page 1..3: 48-bit 4KB-granule L0->L1->L2 identity map for RtBase's 2MB block
  if (EFI_ERROR (gBS->AllocatePages (AllocateAnyPages, EfiRuntimeServicesCode, 4, &RtBase))) {
    DEBUG ((EFI_D_ERROR, "[WINLOAD] Failed to allocate 4 RT pages for v38i\n"));
    return FALSE;
  }
  ZeroMem ((VOID *)(UINTN)RtBase, 4 * EFI_PAGE_SIZE);
  CopyMem ((VOID *)(UINTN)RtBase, (CONST VOID *)mExcReporter10248, sizeof (mExcReporter10248));
  *(UINT64 *)(UINTN)(RtBase + 0x158) = FbBase;
  *(UINT64 *)(UINTN)(RtBase + 0x160) = FbPitch;

  L0 = (UINT64 *)(UINTN)(RtBase + 0x1000);
  L1 = (UINT64 *)(UINTN)(RtBase + 0x2000);
  L2 = (UINT64 *)(UINTN)(RtBase + 0x3000);
  L0[(RtBase >> 39) & 0x1FFULL] = (RtBase + 0x2000) | 0x3ULL;
  L1[(RtBase >> 30) & 0x1FFULL] = (RtBase + 0x3000) | 0x3ULL;
  // 2MB block, EL1 RO + PXN=0 (executable even if WXN=1), UXN=1, AF=1, ISH
  L2[(RtBase >> 21) & 0x1FFULL] = (RtBase & ~0x1FFFFFULL) | 0x0040000000000781ULL;

  WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)RtBase, 4 * EFI_PAGE_SIZE);
  InvalidateInstructionCacheRange   ((VOID *)(UINTN)RtBase, EFI_PAGE_SIZE);

  CopyMem ((VOID *)ShellAddr, (CONST VOID *)mShellCode10248, sizeof (mShellCode10248));
  *(UINT64 *)(UINTN)(ShellAddr + 0x260) = (UINT64)(RtBase + 0x1000);
  *(UINT64 *)(UINTN)(ShellAddr + 0x268) = (UINT64)(RtBase + 0x0008);

  CopyMem ((VOID *)ExcAddr, (CONST VOID *)mExcReporter10248, sizeof (mExcReporter10248));
  *(UINT64 *)(UINTN)(ExcAddr + 0x158) = FbBase;
  *(UINT64 *)(UINTN)(ExcAddr + 0x160) = FbPitch;

  if (ARM64_INSTRUCTION (WinloadImgBase + 0x1A0C) == 0x14000000U) {
    ARM64_INSTRUCTION (WinloadImgBase + 0x1A0C) = 0x17FFFEFDU; // b W+0x1600
    WriteBackInvalidateDataCacheRange ((VOID *)(WinloadImgBase + 0x1A0C), ARM64_INSTRUCTION_LENGTH);
    InvalidateInstructionCacheRange   ((VOID *)(WinloadImgBase + 0x1A0C), ARM64_INSTRUCTION_LENGTH);
  }
  if (ARM64_INSTRUCTION (WinloadImgBase + 0x1800) == 0x14000000U) {
    ARM64_INSTRUCTION (WinloadImgBase + 0x1800) = 0x14000080U; // b W+0x1A00
    WriteBackInvalidateDataCacheRange ((VOID *)(WinloadImgBase + 0x1800), ARM64_INSTRUCTION_LENGTH);
    InvalidateInstructionCacheRange   ((VOID *)(WinloadImgBase + 0x1800), ARM64_INSTRUCTION_LENGTH);
  }
  if (ARM64_INSTRUCTION (WinloadImgBase + 0x1980) == 0x14000000U) {
    ARM64_INSTRUCTION (WinloadImgBase + 0x1980) = 0x14000020U; // b W+0x1A00
    WriteBackInvalidateDataCacheRange ((VOID *)(WinloadImgBase + 0x1980), ARM64_INSTRUCTION_LENGTH);
    InvalidateInstructionCacheRange   ((VOID *)(WinloadImgBase + 0x1980), ARM64_INSTRUCTION_LENGTH);
  }
  if (ARM64_INSTRUCTION (WinloadImgBase + 0x1B80) == 0x14000000U) {
    ARM64_INSTRUCTION (WinloadImgBase + 0x1B80) = 0x17FFFFA0U; // b W+0x1A00
    WriteBackInvalidateDataCacheRange ((VOID *)(WinloadImgBase + 0x1B80), ARM64_INSTRUCTION_LENGTH);
    InvalidateInstructionCacheRange   ((VOID *)(WinloadImgBase + 0x1B80), ARM64_INSTRUCTION_LENGTH);
  }

  ARM64_INSTRUCTION (Current) = ARM64_BRANCH_LOCATION_INSTRUCTION (Current, ShellAddr);

  WriteBackInvalidateDataCacheRange ((VOID *)ShellAddr, sizeof (mShellCode10248));
  InvalidateInstructionCacheRange   ((VOID *)ShellAddr, sizeof (mShellCode10248));
  WriteBackInvalidateDataCacheRange ((VOID *)ExcAddr, sizeof (mExcReporter10248));
  InvalidateInstructionCacheRange   ((VOID *)ExcAddr, sizeof (mExcReporter10248));
  WriteBackInvalidateDataCacheRange ((VOID *)Current, ARM64_INSTRUCTION_LENGTH);
  InvalidateInstructionCacheRange   ((VOID *)Current, ARM64_INSTRUCTION_LENGTH);

  DEBUG ((EFI_D_WARN, "[WINLOAD] 10248 v38j KEP+4Entry(RT=0x%lx TTBR0=0x%lx) FB=0x%lx\n", RtBase + 0x8, RtBase + 0x1000, FbBase));
  DumpPmicPonReason ();
  gBS->Stall (6000000);
  return TRUE;
}

STATIC
EFI_PHYSICAL_ADDRESS
FindTextZeroCave (
  IN EFI_PHYSICAL_ADDRESS Base,
  IN EFI_PHYSICAL_ADDRESS End,
  IN UINTN                RequiredSize)
{
  // Leave 8-byte zero guards on both ends so adjacent code/vector tables are never clipped
  CONST UINTN GuardBytes = 2 * ARM64_INSTRUCTION_LENGTH;
  CONST UINTN NeedBytes  = RequiredSize + (2 * GuardBytes);
  UINTN       ZeroRun    = 0;

  for (EFI_PHYSICAL_ADDRESS Addr = Base; Addr + ARM64_INSTRUCTION_LENGTH <= End; Addr += ARM64_INSTRUCTION_LENGTH) {
    if (ARM64_INSTRUCTION (Addr) == 0) {
      ZeroRun += ARM64_INSTRUCTION_LENGTH;
      if (ZeroRun >= NeedBytes) {
        EFI_PHYSICAL_ADDRESS CaveStart = (Addr + ARM64_INSTRUCTION_LENGTH) - ZeroRun + GuardBytes;
        return CaveStart;
      }
    } else {
      ZeroRun = 0;
    }
  }

  return 0;
}

VOID
PatchWinloadTransferToKernel (
  IN UINT8 *ShellCode,
  IN UINTN  ShellCodeSize)
{
  // Verify Winload Memory Range
  if (mWinloadBase == 0 || mWinloadEnd == 0) {
    return;
  }

  // Go thru each Codebase Semester
  for (UINT8 i = 0; i < ARRAY_SIZE (CodebaseSemester); i++) {
    // Set TransferToKernel Function Locations
    EFI_PHYSICAL_ADDRESS TransferToKernelAddr    = mWinloadBase + CodebaseSemester[i].TransferToKernelOffset;
    EFI_PHYSICAL_ADDRESS NewTransferToKernelAddr = TransferToKernelAddr - ShellCodeSize;
    BOOLEAN              UseTextCave             = FALSE;

    // Parse TransferToKernel Function
    for (EFI_PHYSICAL_ADDRESS Current = TransferToKernelAddr; Current < TransferToKernelAddr + (mWinloadEnd - TransferToKernelAddr); Current += ARM64_INSTRUCTION_LENGTH) {
      // Verify Branch Instruction
      if (ARM64_INSTRUCTION (Current) != ARM64_BRANCH_LOCATION_INSTRUCTION (Current, TransferToKernelAddr)) {
        continue;
      }

      // Verify Next Instruction
      if (ARM64_INSTRUCTION (Current + ARM64_TOTAL_INSTRUCTION_LENGTH (1)) != CodebaseSemester[i].TargetInstruction) {
        continue;
      }

      // Show Detected Codebase Semester
      DEBUG ((EFI_D_WARN, "[WINLOAD] Detected Codebase Semester = %a\n", CodebaseSemester[i].Name));

      // Use targeted, OOB-free, cache-coherent patcher on verified 26100.10248
      if (TryPatchWinload10248 (Current)) {
        return;
      }

      // Prefer an executable zero cave inside .text so PE headers (potentially NX) and .text[0..offset] are untouched
      EFI_PHYSICAL_ADDRESS CaveAddr = FindTextZeroCave (mWinloadBase, mWinloadEnd, ShellCodeSize + ARM64_INSTRUCTION_LENGTH);
      if (CaveAddr != 0) {
        NewTransferToKernelAddr = CaveAddr;
        UseTextCave             = TRUE;
      }

      // Inject Shell Code
      CopyMem ((VOID *)NewTransferToKernelAddr, (CONST VOID *)ShellCode, ShellCodeSize);

      if (UseTextCave) {
        EFI_PHYSICAL_ADDRESS TailBranchAddr = NewTransferToKernelAddr + ShellCodeSize;
        INT64                DeltaInsns     = ((INT64)TransferToKernelAddr - (INT64)TailBranchAddr) / ARM64_INSTRUCTION_LENGTH;
        ARM64_INSTRUCTION (TailBranchAddr)  = 0x14000000U | ((UINT32)DeltaInsns & 0x03FFFFFFU);
      }

      // Patch Jump Instruction
      ARM64_INSTRUCTION (Current) = ARM64_BRANCH_LOCATION_INSTRUCTION (Current, NewTransferToKernelAddr);

      // Flush Cache
      UINTN FlushSize = UseTextCave ? (ShellCodeSize + ARM64_INSTRUCTION_LENGTH) : ShellCodeSize;
      WriteBackInvalidateDataCacheRange ((VOID *)NewTransferToKernelAddr, FlushSize);
      InvalidateInstructionCacheRange   ((VOID *)NewTransferToKernelAddr, FlushSize);
      WriteBackInvalidateDataCacheRange ((VOID *)Current, ARM64_INSTRUCTION_LENGTH);
      InvalidateInstructionCacheRange   ((VOID *)Current, ARM64_INSTRUCTION_LENGTH);

      // Show Progress
      if (UseTextCave) {
        DEBUG ((EFI_D_WARN, "[WINLOAD] Injected Shell Code in .text cave at 0x%p (tail B -> 0x%p)\n", NewTransferToKernelAddr, TransferToKernelAddr));
      } else {
        DEBUG ((EFI_D_WARN, "[WINLOAD] Injected Shell Code at 0x%p\n", NewTransferToKernelAddr));
      }
      DEBUG ((EFI_D_WARN, "[WINLOAD] Patched Branch Instruction at 0x%p\n", Current));
      return;
    }
  }

  // Show Failure
  DEBUG ((EFI_D_ERROR, "[WINLOAD] Failed to Detect Codebase Semester!\n"));
}
