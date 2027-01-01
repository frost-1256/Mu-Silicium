/**
  Based on https://github.com/SamuelTulach/rainbow

  Copyright (c) 2021 Samuel Tulach
  Copyright (c) 2022-2023 DuoWoA authors
  Copyright (c) 2026 Project Silicium

  SPDX-License-Identifier: MIT
**/

#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/ErrataPatchesLib.h>
#include <Library/PerformanceLib.h>
#include <Protocol/GraphicsOutput.h>

#include "KernelErrataPatcherLib.h"

//
// gBS / gRT Function Backups
//
STATIC EFI_ALLOCATE_PAGES          mOrigAllocatePages        = NULL;
STATIC EFI_EXIT_BOOT_SERVICES      mOrigExitBootServices     = NULL;
STATIC EFI_SET_VIRTUAL_ADDRESS_MAP mOrigSetVirtualAddressMap = NULL;
STATIC UINT64                      mDiagFbBase               = 0;
STATIC UINT64                      mDiagFbPitch              = 0;

STATIC
VOID
DiagPaintSquare (
  IN UINT32 X,
  IN UINT32 ColorBgra)
{
  if (mDiagFbBase == 0 || mDiagFbPitch == 0) {
    return;
  }

  for (UINT32 Row = 0; Row < 32; Row++) {
    volatile UINT32 *Line = (volatile UINT32 *)(UINTN)(mDiagFbBase + (UINT64)Row * mDiagFbPitch + (UINT64)X * 4ULL);
    for (UINT32 Col = 0; Col < 32; Col++) {
      Line[Col] = ColorBgra;
    }
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)(mDiagFbBase + (UINT64)Row * mDiagFbPitch + (UINT64)X * 4ULL), 32 * 4);
  }
}

STATIC
EFI_STATUS
EFIAPI
KepSetVirtualAddressMapHook (
  IN UINTN                  MemoryMapSize,
  IN UINTN                  DescriptorSize,
  IN UINT32                 DescriptorVersion,
  IN EFI_MEMORY_DESCRIPTOR *VirtualMap)
{
  EFI_STATUS Status;

  // YELLOW at (64, 0): SetVirtualAddressMap entered
  DiagPaintSquare (64, 0xFFFFFF00U);

  Status = mOrigSetVirtualAddressMap (MemoryMapSize, DescriptorSize, DescriptorVersion, VirtualMap);

  // CYAN at (128, 0): SVAM returned EFI_SUCCESS (ORANGE if error)
  DiagPaintSquare (128, EFI_ERROR (Status) ? 0xFFFF8000U : 0xFF00FFFFU);
  return Status;
}

//
// Winload Memory
//
extern EFI_PHYSICAL_ADDRESS mWinloadBase;
extern EFI_PHYSICAL_ADDRESS mWinloadEnd;

STATIC
BOOLEAN
KepParseAllocatedMemory (
  IN EFI_PHYSICAL_ADDRESS Base,
  IN UINTN                Pages,
  IN EFI_MEMORY_TYPE      MemoryType)
{
  // Set Default Loader Range Details
  STATIC EFI_PHYSICAL_ADDRESS LoaderBase[MAX_LOADER_RANGES] = {0};
  STATIC EFI_PHYSICAL_ADDRESS LoaderEnd[MAX_LOADER_RANGES]  = {0};
  STATIC UINT8                LoaderCount                   = 0;

  // Save Memory Allocation
  if (MemoryType == EfiLoaderCode && LoaderCount < MAX_LOADER_RANGES) {
    LoaderBase[LoaderCount] = Base;
    LoaderEnd[LoaderCount]  = Base + EFI_PAGES_TO_SIZE (Pages);
    LoaderCount++;
  }

  // Go thru Saved Memory Allocations
  for (UINT8 i = 0; i < LoaderCount; i++) {
    // Check for Winload Memory
    if (IsWinloadMemory (LoaderBase[i], LoaderEnd[i])) {
      return TRUE;
    }
  }

  return FALSE;
}

EFI_STATUS
EFIAPI
KepAllocatePagesHook (
  IN     EFI_ALLOCATE_TYPE     Type,
  IN     EFI_MEMORY_TYPE       MemoryType,
  IN     UINTN                 Pages,
  IN OUT EFI_PHYSICAL_ADDRESS *Memory)
{
  EFI_STATUS Status;

  // Allocate Specified Pages
  Status = mOrigAllocatePages (Type, MemoryType, Pages, Memory);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  // Parse Allocated Memory
  if (!KepParseAllocatedMemory ((EFI_PHYSICAL_ADDRESS)(*Memory), Pages, MemoryType)) {
    return EFI_SUCCESS;
  }

  // Restore Original AllocatePages
  gBS->AllocatePages = mOrigAllocatePages;

  // Calculate new CRC32
  gBS->Hdr.CRC32 = 0;
  gBS->CalculateCrc32 (gBS, sizeof (EFI_BOOT_SERVICES), &gBS->Hdr.CRC32);

  // Show Winload .text Memory Range
  DEBUG ((EFI_D_WARN, "[KEP] Winload .text Memory Range = 0x%p - 0x%p\n", mWinloadBase, mWinloadEnd));

  // Unprotect Winload .text Section
  Status = SetWinloadProtection (FALSE);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "[KEP] Failed to Unprotect Winload .text Section! Status = %r\n", Status));
    return EFI_SUCCESS;
  }

  // Apply Platform Specific Patches
  ApplyPlatformErrataPatches (mWinloadBase, mWinloadEnd);

  // Reprotect Winload .text Section
  Status = SetWinloadProtection (TRUE);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "[KEP] Failed to Reprotect Winload .text Section! Status = %r\n", Status));
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
KepExitBootServicesHook (
  IN EFI_HANDLE ImageHandle,
  IN UINTN      MapKey)
{
  EFI_STATUS  Status;
  UINT8      *ShellCode;
  UINTN       ShellCodeSize;

  // Restore Original EBS
  gBS->ExitBootServices = mOrigExitBootServices;

  // Calculate new CRC32
  gBS->Hdr.CRC32 = 0;
  gBS->CalculateCrc32 (gBS, sizeof (EFI_BOOT_SERVICES), &gBS->Hdr.CRC32);

  // Verify Winload Memory Range
  if (mWinloadBase == 0 || mWinloadEnd == 0) {
    goto exit;
  }

  // Get Platform Shell Code
  GetPlatformShellCode (&ShellCode, &ShellCodeSize);
  if (ShellCode == NULL || ShellCodeSize == 0) {
    goto exit;
  }

  // Unprotect Winload .text Section
  Status = SetWinloadProtection (FALSE);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "[KEP] Failed to Unprotect Winload .text Section! Status = %r\n", Status));
    goto exit;
  }

  // Ensure Platform Errata Patches (e.g. ACTLR_EL1) are applied even if .text was populated after KepAllocatePagesHook
  ApplyPlatformErrataPatches (mWinloadBase, mWinloadEnd);

  // Patch Transfer to Kernel
  PatchWinloadTransferToKernel (ShellCode, ShellCodeSize);

  // Reprotect Winload .text Section
  Status = SetWinloadProtection (TRUE);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "[KEP] Failed to Reprotect Winload .text Section! Status = %r\n", Status));
  }

  // Capture GOP framebuffer for post-EBS color breadcrumbs
  if (mDiagFbBase == 0) {
    EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
    if (!EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) &&
        Gop != NULL && Gop->Mode != NULL && Gop->Mode->Info != NULL) {
      mDiagFbBase  = (UINT64)Gop->Mode->FrameBufferBase;
      mDiagFbPitch = (UINT64)Gop->Mode->Info->PixelsPerScanLine * 4ULL;
    }
  }

  // Hook gRT->SetVirtualAddressMap once for YELLOW/CYAN breadcrumbs
  if (mOrigSetVirtualAddressMap == NULL && gRT != NULL && gRT->SetVirtualAddressMap != NULL) {
    mOrigSetVirtualAddressMap = gRT->SetVirtualAddressMap;
    gRT->SetVirtualAddressMap = KepSetVirtualAddressMapHook;
    gRT->Hdr.CRC32 = 0;
    gBS->CalculateCrc32 (gRT, sizeof (EFI_RUNTIME_SERVICES), &gRT->Hdr.CRC32);
  }

exit:
  // Call Original EBS
  Status = mOrigExitBootServices (ImageHandle, MapKey);

  // RED at (0, 0) if EBS succeeded (dark red if EBS returned error / retry)
  DiagPaintSquare (0, EFI_ERROR (Status) ? 0xFF800000U : 0xFFFF0000U);
  return Status;
}

VOID
EFIAPI
ReadyToBootHandler (
  IN EFI_EVENT  Event,
  IN VOID      *Context)
{
  // Save Original gBS Functions
  mOrigExitBootServices = gBS->ExitBootServices;
  mOrigAllocatePages    = gBS->AllocatePages;

  // Hook into gBS
  gBS->AllocatePages    = KepAllocatePagesHook;
  gBS->ExitBootServices = KepExitBootServicesHook;

  // Calculate new CRC32
  gBS->Hdr.CRC32 = 0;
  gBS->CalculateCrc32 (gBS, sizeof (EFI_BOOT_SERVICES), &gBS->Hdr.CRC32);

  // Close Event
  gBS->CloseEvent (Event);
}

EFI_STATUS
EFIAPI
KernelErrataPatcherLibConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_STATUS Status;
  EFI_EVENT  ReadyToBootEvent;

  // Create Ready To Boot Event
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, ReadyToBootHandler, NULL, &gEfiEventReadyToBootGuid, &ReadyToBootEvent);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "%a: Failed to Create Ready To Boot Event! Status = %r\n", __FUNCTION__, Status));
    return EFI_SUCCESS;
  }

  // Locate Memory Attribute Protocol
  return LocateMemoryAttributeProtocol ();
}
