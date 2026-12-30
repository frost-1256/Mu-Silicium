/** @file
  UfsGuardDxe — UEFI-layer UFS write protection for Nothing Phone (1)
  (spacewar, SM7325 / Kodiak).

  Dispatched immediately after UFSDxe (in both APRIORI.inc and DXE.inc) and
  re-triggered via RegisterProtocolNotify on EFI_BLOCK_IO_PROTOCOL as well as
  ReadyToBoot to cover late child handles (PartitionDxe) or BlockIo refreshes.

  Two layers of protection:
    A) Hardware power-on write protect (fPowerOnWPEn, JEDEC Flag IDN 0x03) via
       Qualcomm's EFI_STORAGE_WP_PROTOCOL->SetLUWriteProtect() exported by
       UFSDxe on raw LUN handles. On spacewar, this protects LUN 1..4
       (bLUWriteProtect == 1, expected ponMask == 0x1E), leaving LUN 0 and
       LUN 5 hardware-writable (bLUWriteProtect == 0, verified live on
       hardware).
       CRITICAL SAFETY GATE: Because fPowerOnWPEn is a device-level flag that
       locks EVERY LUN whose bLUWriteProtect == 1 until power-off, this driver
       STRICTLY requires the exact expected spacewar WP topology on every pass
       (including ReadyToBoot) before calling SetLUWriteProtect():
         - LUN 0 MUST be discovered with EFI_SUCCESS and report exact
           WpTypes == EFI_WP_TYPE_LBA_MASK (0x38, i.e. bLUWriteProtect == 0).
         - LUN 5 MUST be discovered with EFI_SUCCESS and report exact
           WpTypes == EFI_WP_TYPE_LBA_MASK (0x38, i.e. bLUWriteProtect == 0;
           protected instead by the UEFI BlockIo guard and Windows
           EpiUfsGuard.sys).
         - ponMask MUST equal UFS_EXPECTED_PON_MASK (0x1E, LUN 1..4 ONLY) with
           a non-NULL mPonTargetWp handle.
       Any query error, missing LUN, or topology mismatch skips
       SetLUWriteProtect() completely (never warn-and-proceed).
       Permanent WP and storsec TZ paths are never called.
    B) UEFI protocol write guard (BlockIo / BlockIo2 / BlockIoCrypto /
       EraseBlock) on LUN 1..7 handles (including any child partition handles
       whose DevicePath starts with gEfiUfsLU1Guid .. gEfiUfsLU7Guid) during
       UEFI / bootmgfw.efi execution: marks Media->ReadOnly = TRUE and replaces
       WriteBlocks, WriteBlocksEx, WriteExtended, and EraseBlocks with stubs
       returning EFI_WRITE_PROTECTED. LUN 0 (ESP / WIN) is left completely
       writable.
       NOTE: RPMB is not guarded by layer B because UFSDxe.patched.efi installs
       EFI_RPMB_PROTOCOL (not EFI_BLOCK_IO_PROTOCOL) on the RPMB handle
       (RVA 0x3910).

  Failures are logged via DEBUG and never block boot.
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Protocol/BlockIo.h>
#include <Protocol/BlockIo2.h>
#include <Protocol/BlockIoCrypto.h>
#include <Protocol/DevicePath.h>
#include <Protocol/EraseBlock.h>

#include "EFIStorageWriteProtect.h"

#define UFS_LUN_NONE           (-1)
#define UFS_EXPECTED_PON_MASK  0x1EU  // Bits 1..4 (LUN 1..4) WP_POWERON on spacewar
#define UFS_MAX_LOGGED_DENY    16

//
// Defined locally to avoid AutoGen duplicate-GUID conflicts between
// MdePkg.dec and QcomPkg.dec for gEfiEraseBlockProtocolGuid, and because
// gEfiStorageWpProtocolGuid is not yet in QcomPkg.dec.
//
STATIC EFI_GUID  mEfiEraseBlockProtocolGuid = EFI_ERASE_BLOCK_PROTOCOL_GUID;
STATIC EFI_GUID  mEfiStorageWpProtocolGuid  = EFI_STORAGE_WP_PROTOCOL_GUID;

//
// Persistent state across initial pass, protocol-notify callbacks, and
// ReadyToBoot.
//
STATIC VOID                     *mBlockIoRegistration = NULL;
STATIC BOOLEAN                   mLun0Seen            = FALSE;
STATIC EFI_STATUS                mLun0WpStatus        = EFI_NOT_FOUND;
STATIC UINT32                    mLun0WpTypes         = 0;
STATIC BOOLEAN                   mLun5Seen            = FALSE;
STATIC EFI_STATUS                mLun5WpStatus        = EFI_NOT_FOUND;
STATIC UINT32                    mLun5WpTypes         = 0;
STATIC UINT8                     mLunQueriedMask      = 0;
STATIC UINT8                     mPonCapableMask      = 0;
STATIC UINT8                     mGuardedLunMask      = 0;
STATIC UINTN                     mGuardedHandleCount  = 0;
STATIC UINTN                     mBlockedWriteLogs    = 0;
STATIC EFI_STORAGE_WP_PROTOCOL  *mPonTargetWp         = NULL;
STATIC BOOLEAN                   mPonWpAttempted      = FALSE;
STATIC BOOLEAN                   mPonWpSucceeded      = FALSE;

STATIC
VOID
LogBlockedOp (
  IN CONST CHAR8  *OpName,
  IN UINT32       MediaId,
  IN EFI_LBA      Lba,
  IN UINTN        Size
  )
{
  (VOID)OpName;
  (VOID)MediaId;
  (VOID)Lba;
  (VOID)Size;

  if (mBlockedWriteLogs < UFS_MAX_LOGGED_DENY) {
    mBlockedWriteLogs++;
    DEBUG ((
      DEBUG_WARN,
      "UfsGuard: BLOCKED %a MediaId=%u Lba=0x%lx Size=0x%lx\n",
      OpName,
      (UINTN)MediaId,
      (UINT64)Lba,
      (UINT64)Size
      ));
  }
}

STATIC
EFI_STATUS
EFIAPI
UfsGuardWriteBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN EFI_LBA                Lba,
  IN UINTN                  BufferSize,
  IN VOID                   *Buffer
  )
{
  (VOID)This;
  (VOID)Buffer;
  LogBlockedOp ("WriteBlocks", MediaId, Lba, BufferSize);
  return EFI_WRITE_PROTECTED;
}

STATIC
EFI_STATUS
EFIAPI
UfsGuardWriteBlocksEx (
  IN     EFI_BLOCK_IO2_PROTOCOL  *This,
  IN     UINT32                  MediaId,
  IN     EFI_LBA                 LBA,
  IN OUT EFI_BLOCK_IO2_TOKEN     *Token,
  IN     UINTN                   BufferSize,
  IN     VOID                    *Buffer
  )
{
  (VOID)This;
  (VOID)Buffer;
  if (Token != NULL) {
    Token->TransactionStatus = EFI_WRITE_PROTECTED;
  }

  LogBlockedOp ("WriteBlocksEx", MediaId, LBA, BufferSize);
  return EFI_WRITE_PROTECTED;
}

STATIC
EFI_STATUS
EFIAPI
UfsGuardWriteExtended (
  IN     EFI_BLOCK_IO_CRYPTO_PROTOCOL  *This,
  IN     UINT32                        MediaId,
  IN     EFI_LBA                       LBA,
  IN OUT EFI_BLOCK_IO_CRYPTO_TOKEN     *Token,
  IN     UINT64                        BufferSize,
  IN     VOID                          *Buffer,
  IN     UINT64                        *Index OPTIONAL,
  IN     VOID                          *CryptoIvInput OPTIONAL
  )
{
  (VOID)This;
  (VOID)Buffer;
  (VOID)Index;
  (VOID)CryptoIvInput;
  if (Token != NULL) {
    Token->TransactionStatus = EFI_WRITE_PROTECTED;
  }

  LogBlockedOp ("WriteExtended", MediaId, LBA, (UINTN)BufferSize);
  return EFI_WRITE_PROTECTED;
}

STATIC
EFI_STATUS
EFIAPI
UfsGuardEraseBlocks (
  IN     EFI_ERASE_BLOCK_PROTOCOL  *This,
  IN     UINT32                    MediaId,
  IN     EFI_LBA                   LBA,
  IN OUT EFI_ERASE_BLOCK_TOKEN     *Token,
  IN     UINTN                     Size
  )
{
  (VOID)This;
  if (Token != NULL) {
    Token->TransactionStatus = EFI_WRITE_PROTECTED;
  }

  LogBlockedOp ("EraseBlocks", MediaId, LBA, Size);
  return EFI_WRITE_PROTECTED;
}

STATIC
INTN
GetUfsLunFromDevicePath (
  IN CONST EFI_DEVICE_PATH_PROTOCOL  *DevicePath
  )
{
  CONST EFI_DEVICE_PATH_PROTOCOL  *Node;
  CONST VENDOR_DEVICE_PATH        *VendorDp;
  CONST EFI_GUID                  *LunGuids[8];
  UINTN                            Index;
  UINTN                            NodeLen;

  if (DevicePath == NULL) {
    return UFS_LUN_NONE;
  }

  LunGuids[0] = &gEfiUfsLU0Guid;
  LunGuids[1] = &gEfiUfsLU1Guid;
  LunGuids[2] = &gEfiUfsLU2Guid;
  LunGuids[3] = &gEfiUfsLU3Guid;
  LunGuids[4] = &gEfiUfsLU4Guid;
  LunGuids[5] = &gEfiUfsLU5Guid;
  LunGuids[6] = &gEfiUfsLU6Guid;
  LunGuids[7] = &gEfiUfsLU7Guid;

  Node = DevicePath;
  while (!IsDevicePathEnd (Node)) {
    NodeLen = DevicePathNodeLength (Node);
    if (NodeLen < sizeof (EFI_DEVICE_PATH_PROTOCOL)) {
      return UFS_LUN_NONE;
    }

    if ((DevicePathType (Node) == HARDWARE_DEVICE_PATH) &&
        (DevicePathSubType (Node) == HW_VENDOR_DP) &&
        (NodeLen >= sizeof (VENDOR_DEVICE_PATH)))
    {
      VendorDp = (CONST VENDOR_DEVICE_PATH *)Node;
      for (Index = 0; Index < ARRAY_SIZE (LunGuids); Index++) {
        if (CompareGuid (&VendorDp->Guid, LunGuids[Index])) {
          return (INTN)Index;
        }
      }
    }

    Node = NextDevicePathNode (Node);
  }

  return UFS_LUN_NONE;
}

STATIC
BOOLEAN
IsWholeLunHandle (
  IN CONST EFI_DEVICE_PATH_PROTOCOL  *DevicePath,
  IN CONST EFI_BLOCK_IO_PROTOCOL     *BlockIo
  )
{
  CONST EFI_DEVICE_PATH_PROTOCOL  *Node;
  UINTN                            NodeLen;

  if ((DevicePath == NULL) || (BlockIo == NULL) || (BlockIo->Media == NULL)) {
    return FALSE;
  }

  if (BlockIo->Media->LogicalPartition) {
    return FALSE;
  }

  Node = DevicePath;
  while (!IsDevicePathEnd (Node)) {
    NodeLen = DevicePathNodeLength (Node);
    if (NodeLen < sizeof (EFI_DEVICE_PATH_PROTOCOL)) {
      return FALSE;
    }

    if (DevicePathType (Node) == MEDIA_DEVICE_PATH) {
      return FALSE;
    }

    Node = NextDevicePathNode (Node);
  }

  return TRUE;
}

STATIC
VOID
GuardHandleBlockProtocols (
  IN EFI_HANDLE             Handle,
  IN EFI_BLOCK_IO_PROTOCOL  *BlockIo,
  IN INTN                   Lun
  )
{
  EFI_STATUS                    Status;
  EFI_BLOCK_IO2_PROTOCOL        *BlockIo2;
  EFI_BLOCK_IO_CRYPTO_PROTOCOL  *BlockIoCrypto;
  EFI_ERASE_BLOCK_PROTOCOL      *EraseBlock;
  BOOLEAN                       HookedAny;

  HookedAny = FALSE;

  if (BlockIo->Media != NULL) {
    if (!BlockIo->Media->ReadOnly) {
      BlockIo->Media->ReadOnly = TRUE;
      HookedAny                = TRUE;
    }
  }

  if (BlockIo->WriteBlocks != UfsGuardWriteBlocks) {
    BlockIo->WriteBlocks = UfsGuardWriteBlocks;
    HookedAny            = TRUE;
  }

  BlockIo2 = NULL;
  Status   = gBS->HandleProtocol (
                    Handle,
                    &gEfiBlockIo2ProtocolGuid,
                    (VOID **)&BlockIo2
                    );
  if (!EFI_ERROR (Status) && (BlockIo2 != NULL)) {
    if ((BlockIo2->Media != NULL) && !BlockIo2->Media->ReadOnly) {
      BlockIo2->Media->ReadOnly = TRUE;
      HookedAny                 = TRUE;
    }

    if (BlockIo2->WriteBlocksEx != UfsGuardWriteBlocksEx) {
      BlockIo2->WriteBlocksEx = UfsGuardWriteBlocksEx;
      HookedAny               = TRUE;
    }
  }

  BlockIoCrypto = NULL;
  Status        = gBS->HandleProtocol (
                         Handle,
                         &gEfiBlockIoCryptoProtocolGuid,
                         (VOID **)&BlockIoCrypto
                         );
  if (!EFI_ERROR (Status) && (BlockIoCrypto != NULL)) {
    if ((BlockIoCrypto->Media != NULL) && !BlockIoCrypto->Media->ReadOnly) {
      BlockIoCrypto->Media->ReadOnly = TRUE;
      HookedAny                      = TRUE;
    }

    if (BlockIoCrypto->WriteExtended != UfsGuardWriteExtended) {
      BlockIoCrypto->WriteExtended = UfsGuardWriteExtended;
      HookedAny                    = TRUE;
    }
  }

  EraseBlock = NULL;
  Status     = gBS->HandleProtocol (
                      Handle,
                      &mEfiEraseBlockProtocolGuid,
                      (VOID **)&EraseBlock
                      );
  if (!EFI_ERROR (Status) && (EraseBlock != NULL)) {
    if (EraseBlock->EraseBlocks != UfsGuardEraseBlocks) {
      EraseBlock->EraseBlocks = UfsGuardEraseBlocks;
      HookedAny               = TRUE;
    }
  }

  if (HookedAny) {
    mGuardedHandleCount++;
    if ((Lun >= 1) && (Lun <= 7)) {
      mGuardedLunMask |= (UINT8)(1U << (UINTN)Lun);
    }

    DEBUG ((
      DEBUG_INFO,
      "UfsGuard: guarded handle=%p LUN=%d part=%d\n",
      Handle,
      Lun,
      (BlockIo->Media != NULL && BlockIo->Media->LogicalPartition) ? 1 : 0
      ));
  }
}

STATIC
VOID
InspectHardwareWpProtocol (
  IN EFI_HANDLE  Handle,
  IN INTN        Lun
  )
{
  EFI_STATUS               Status;
  EFI_STORAGE_WP_PROTOCOL  *Wp;
  UINT32                   WpTypes;
  UINT8                    LunBit;

  if ((Lun < 0) || (Lun > 7)) {
    return;
  }

  LunBit = (UINT8)(1U << (UINTN)Lun);
  if ((mLunQueriedMask & LunBit) != 0) {
    return;
  }

  Wp     = NULL;
  Status = gBS->HandleProtocol (
                  Handle,
                  &mEfiStorageWpProtocolGuid,
                  (VOID **)&Wp
                  );
  if (EFI_ERROR (Status) || (Wp == NULL)) {
    return;
  }

  if ((Wp->Revision != EFI_STORAGE_WP_PROTOCOL_REVISION) ||
      (Wp->GetSupportedLbaWriteProtectTypes == NULL) ||
      (Wp->SetLUWriteProtect == NULL))
  {
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: LUN%d unexpected EFI_STORAGE_WP_PROTOCOL rev=0x%lx, skipping\n",
      Lun,
      Wp->Revision
      ));
    mLunQueriedMask |= LunBit;
    if (Lun == 0) {
      mLun0Seen     = TRUE;
      mLun0WpStatus = EFI_UNSUPPORTED;
      mLun0WpTypes  = 0;
    } else if (Lun == 5) {
      mLun5Seen     = TRUE;
      mLun5WpStatus = EFI_UNSUPPORTED;
      mLun5WpTypes  = 0;
    }

    return;
  }

  WpTypes = 0;
  Status  = Wp->GetSupportedLbaWriteProtectTypes (Wp, &WpTypes);
  mLunQueriedMask |= LunBit;

  DEBUG ((
    DEBUG_ERROR,
    "UfsGuard: LUN%d WP query Status=%r WpTypes=0x%x\n",
    Lun,
    Status,
    (UINTN)WpTypes
    ));

  if (Lun == 0) {
    mLun0Seen     = TRUE;
    mLun0WpStatus = Status;
    mLun0WpTypes  = WpTypes;
  } else {
    if (Lun == 5) {
      mLun5Seen     = TRUE;
      mLun5WpStatus = Status;
      mLun5WpTypes  = WpTypes;
    }

    if (!EFI_ERROR (Status) && ((WpTypes & EFI_WP_TYPE_POWERON) != 0)) {
      mPonCapableMask |= LunBit;
      if (mPonTargetWp == NULL) {
        mPonTargetWp = Wp;
      }
    }
  }
}

STATIC
VOID
MaybeEnablePowerOnWp (
  IN BOOLEAN  IsFinalPass
  )
{
  EFI_STATUS  Status;

  if (mPonWpAttempted) {
    return;
  }

  //
  // CRITICAL SAFETY CHECK:
  // fPowerOnWPEn (UFS Flag IDN 0x03) is device-wide and locks EVERY LUN with
  // bLUWriteProtect == 1 until power-off. Immediately abort on ANY
  // already-discovered unsafe or unexpected state so SetLUWriteProtect() is
  // never called.
  //
  if (mLun0Seen &&
      (EFI_ERROR (mLun0WpStatus) || (mLun0WpTypes != EFI_WP_TYPE_LBA_MASK)))
  {
    mPonWpAttempted = TRUE;
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: ABORT fPowerOnWPEn — LUN0 Status=%r WpTypes=0x%x (expected Success, 0x%x)\n",
      mLun0WpStatus,
      (UINTN)mLun0WpTypes,
      (UINTN)EFI_WP_TYPE_LBA_MASK
      ));
    return;
  }

  if (mLun5Seen &&
      (EFI_ERROR (mLun5WpStatus) || (mLun5WpTypes != EFI_WP_TYPE_LBA_MASK)))
  {
    mPonWpAttempted = TRUE;
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: ABORT fPowerOnWPEn — LUN5 Status=%r WpTypes=0x%x (expected Success, 0x%x)\n",
      mLun5WpStatus,
      (UINTN)mLun5WpTypes,
      (UINTN)EFI_WP_TYPE_LBA_MASK
      ));
    return;
  }

  if ((mPonCapableMask & ~UFS_EXPECTED_PON_MASK) != 0) {
    mPonWpAttempted = TRUE;
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: ABORT fPowerOnWPEn — unexpected WP_POWERON LUNs ponMask=0x%x expected=0x%x extra=0x%x\n",
      (UINTN)mPonCapableMask,
      (UINTN)UFS_EXPECTED_PON_MASK,
      (UINTN)(mPonCapableMask & ~UFS_EXPECTED_PON_MASK)
      ));
    return;
  }

  //
  // On non-final passes, wait until LUN 0, LUN 5, and the exact expected
  // spacewar WP_POWERON topology (ponMask == 0x1E, LUN 1..4 only) are all
  // discovered so partial BlockIoNotify callbacks do not abort prematurely.
  //
  if (!IsFinalPass &&
      (!mLun0Seen ||
       !mLun5Seen ||
       (mPonCapableMask != UFS_EXPECTED_PON_MASK) ||
       (mPonTargetWp == NULL)))
  {
    return;
  }

  //
  // Mandatory gate enforced identically on every pass including ReadyToBoot:
  // never warn-and-proceed if any invariant is missing or mismatched.
  //
  if (!mLun0Seen ||
      !mLun5Seen ||
      EFI_ERROR (mLun0WpStatus) ||
      (mLun0WpTypes != EFI_WP_TYPE_LBA_MASK) ||
      EFI_ERROR (mLun5WpStatus) ||
      (mLun5WpTypes != EFI_WP_TYPE_LBA_MASK) ||
      (mPonCapableMask != UFS_EXPECTED_PON_MASK) ||
      (mPonTargetWp == NULL))
  {
    mPonWpAttempted = TRUE;
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: ABORT fPowerOnWPEn on final pass — lun0Seen=%d lun0Status=%r lun0Wp=0x%x lun5Seen=%d lun5Status=%r lun5Wp=0x%x (expected Success/0x%x) ponMask=0x%x expected=0x%x missing=0x%x extra=0x%x target=%p\n",
      mLun0Seen ? 1 : 0,
      mLun0WpStatus,
      (UINTN)mLun0WpTypes,
      mLun5Seen ? 1 : 0,
      mLun5WpStatus,
      (UINTN)mLun5WpTypes,
      (UINTN)EFI_WP_TYPE_LBA_MASK,
      (UINTN)mPonCapableMask,
      (UINTN)UFS_EXPECTED_PON_MASK,
      (UINTN)(UFS_EXPECTED_PON_MASK & ~mPonCapableMask),
      (UINTN)(mPonCapableMask & ~UFS_EXPECTED_PON_MASK),
      mPonTargetWp
      ));
    return;
  }

  mPonWpAttempted = TRUE;
  Status          = mPonTargetWp->SetLUWriteProtect (mPonTargetWp);
  if (EFI_ERROR (Status)) {
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: SetLUWriteProtect (fPowerOnWPEn) FAILED: %r (lun0Wp=0x%x lun5Wp=0x%x ponMask=0x%x expected=0x%x)\n",
      Status,
      (UINTN)mLun0WpTypes,
      (UINTN)mLun5WpTypes,
      (UINTN)mPonCapableMask,
      (UINTN)UFS_EXPECTED_PON_MASK
      ));
  } else {
    mPonWpSucceeded = TRUE;
    DEBUG ((
      DEBUG_ERROR,
      "UfsGuard: fPowerOnWPEn ENABLED (lun0Wp=0x%x lun5Wp=0x%x ponMask=0x%x expected=0x%x)\n",
      (UINTN)mLun0WpTypes,
      (UINTN)mLun5WpTypes,
      (UINTN)mPonCapableMask,
      (UINTN)UFS_EXPECTED_PON_MASK
      ));
  }
}

STATIC
VOID
UfsGuardScanAll (
  IN BOOLEAN  IsFinalPass
  )
{
  EFI_STATUS                Status;
  EFI_HANDLE                *Handles;
  UINTN                     HandleCount;
  UINTN                     Index;
  EFI_DEVICE_PATH_PROTOCOL  *DevicePath;
  EFI_BLOCK_IO_PROTOCOL     *BlockIo;
  INTN                      Lun;

  Handles     = NULL;
  HandleCount = 0;
  Status      = gBS->LocateHandleBuffer (
                       ByProtocol,
                       &gEfiBlockIoProtocolGuid,
                       NULL,
                       &HandleCount,
                       &Handles
                       );
  if (EFI_ERROR (Status) || (Handles == NULL)) {
    return;
  }

  for (Index = 0; Index < HandleCount; Index++) {
    DevicePath = NULL;
    Status     = gBS->HandleProtocol (
                        Handles[Index],
                        &gEfiDevicePathProtocolGuid,
                        (VOID **)&DevicePath
                        );
    if (EFI_ERROR (Status) || (DevicePath == NULL)) {
      continue;
    }

    Lun = GetUfsLunFromDevicePath (DevicePath);
    if (Lun == UFS_LUN_NONE) {
      continue;
    }

    BlockIo = NULL;
    Status  = gBS->HandleProtocol (
                     Handles[Index],
                     &gEfiBlockIoProtocolGuid,
                     (VOID **)&BlockIo
                     );
    if (EFI_ERROR (Status) || (BlockIo == NULL)) {
      continue;
    }

    if (IsWholeLunHandle (DevicePath, BlockIo)) {
      InspectHardwareWpProtocol (Handles[Index], Lun);
    }

    //
    // Leave LUN 0 completely writable (ESP and WIN live on LUN 0).
    // Only LUN 1..7 expose EFI_BLOCK_IO_PROTOCOL handles; UFSDxe.patched.efi
    // installs EFI_RPMB_PROTOCOL (not EFI_BLOCK_IO_PROTOCOL) on the RPMB
    // handle (RVA 0x3910).
    //
    if ((Lun >= 1) && (Lun <= 7)) {
      GuardHandleBlockProtocols (Handles[Index], BlockIo, Lun);
    }
  }

  FreePool (Handles);

  //
  // Attempt Protection A only after scanning every handle so LUN 0 and LUN 5
  // have been inspected before any LUN 1..7 trigger can fire.
  //
  MaybeEnablePowerOnWp (IsFinalPass);
}

STATIC
VOID
EFIAPI
UfsGuardBlockIoNotify (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  UfsGuardScanAll (FALSE);
}

STATIC
VOID
EFIAPI
UfsGuardReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  (VOID)Context;
  UfsGuardScanAll (TRUE);

  if (!mPonWpSucceeded) {
    if (mLun0Seen &&
        (EFI_ERROR (mLun0WpStatus) || (mLun0WpTypes != EFI_WP_TYPE_LBA_MASK)))
    {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — LUN0 Status=%r WpTypes=0x%x (expected Success/0x%x)\n",
        mLun0WpStatus,
        (UINTN)mLun0WpTypes,
        (UINTN)EFI_WP_TYPE_LBA_MASK
        ));
    } else if (mLun5Seen &&
               (EFI_ERROR (mLun5WpStatus) || (mLun5WpTypes != EFI_WP_TYPE_LBA_MASK)))
    {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — LUN5 Status=%r WpTypes=0x%x (expected Success/0x%x)\n",
        mLun5WpStatus,
        (UINTN)mLun5WpTypes,
        (UINTN)EFI_WP_TYPE_LBA_MASK
        ));
    } else if ((mPonCapableMask & ~UFS_EXPECTED_PON_MASK) != 0) {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — unexpected WP_POWERON LUNs ponMask=0x%x expected=0x%x extra=0x%x\n",
        (UINTN)mPonCapableMask,
        (UINTN)UFS_EXPECTED_PON_MASK,
        (UINTN)(mPonCapableMask & ~UFS_EXPECTED_PON_MASK)
        ));
    } else if (!mLun0Seen) {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — LUN0 was never discovered (lun5Seen=%d ponMask=0x%x expected=0x%x)\n",
        mLun5Seen ? 1 : 0,
        (UINTN)mPonCapableMask,
        (UINTN)UFS_EXPECTED_PON_MASK
        ));
    } else if (!mLun5Seen) {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — LUN5 was never discovered (lun0Wp=0x%x ponMask=0x%x expected=0x%x)\n",
        (UINTN)mLun0WpTypes,
        (UINTN)mPonCapableMask,
        (UINTN)UFS_EXPECTED_PON_MASK
        ));
    } else if (mPonCapableMask != UFS_EXPECTED_PON_MASK) {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — ponMask=0x%x != expected=0x%x (missing=0x%x extra=0x%x)\n",
        (UINTN)mPonCapableMask,
        (UINTN)UFS_EXPECTED_PON_MASK,
        (UINTN)(UFS_EXPECTED_PON_MASK & ~mPonCapableMask),
        (UINTN)(mPonCapableMask & ~UFS_EXPECTED_PON_MASK)
        ));
    } else if (mPonTargetWp == NULL) {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — no WP_POWERON target handle (ponMask=0x%x expected=0x%x)\n",
        (UINTN)mPonCapableMask,
        (UINTN)UFS_EXPECTED_PON_MASK
        ));
    } else if (!mPonWpAttempted) {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn SKIPPED — SetLUWriteProtect was not attempted\n"
        ));
    } else {
      DEBUG ((
        DEBUG_ERROR,
        "UfsGuard: fPowerOnWPEn NOT enabled — SetLUWriteProtect failed (ponMask=0x%x expected=0x%x)\n",
        (UINTN)mPonCapableMask,
        (UINTN)UFS_EXPECTED_PON_MASK
        ));
    }
  }

  DEBUG ((
    DEBUG_ERROR,
    "UfsGuard: summary handles=%u lunMask=0x%x lun0Seen=%d lun0Status=%r lun0Wp=0x%x lun5Seen=%d lun5Status=%r lun5Wp=0x%x ponMask=0x%x expectedPon=0x%x ponAttempted=%d ponSet=%d\n",
    (UINTN)mGuardedHandleCount,
    (UINTN)mGuardedLunMask,
    mLun0Seen ? 1 : 0,
    mLun0WpStatus,
    (UINTN)mLun0WpTypes,
    mLun5Seen ? 1 : 0,
    mLun5WpStatus,
    (UINTN)mLun5WpTypes,
    (UINTN)mPonCapableMask,
    (UINTN)UFS_EXPECTED_PON_MASK,
    mPonWpAttempted ? 1 : 0,
    mPonWpSucceeded ? 1 : 0
    ));

  gBS->CloseEvent (Event);
}

EFI_STATUS
EFIAPI
UfsGuardDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_EVENT   BlockIoEvent;
  EFI_EVENT   ReadyToBootEvent;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  BlockIoEvent = NULL;
  Status       = gBS->CreateEvent (
                        EVT_NOTIFY_SIGNAL,
                        TPL_CALLBACK,
                        UfsGuardBlockIoNotify,
                        NULL,
                        &BlockIoEvent
                        );
  if (!EFI_ERROR (Status)) {
    Status = gBS->RegisterProtocolNotify (
                    &gEfiBlockIoProtocolGuid,
                    BlockIoEvent,
                    &mBlockIoRegistration
                    );
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "UfsGuard: RegisterProtocolNotify failed: %r\n", Status));
      gBS->CloseEvent (BlockIoEvent);
    }
  } else {
    DEBUG ((DEBUG_ERROR, "UfsGuard: CreateEvent(BlockIo) failed: %r\n", Status));
  }

  //
  // Scan immediately after registration so handles already published by UFSDxe
  // are guarded right away before Fat/TzDxe/Bds execute.
  //
  UfsGuardScanAll (FALSE);

  ReadyToBootEvent = NULL;
  Status           = gBS->CreateEventEx (
                            EVT_NOTIFY_SIGNAL,
                            TPL_CALLBACK,
                            UfsGuardReadyToBoot,
                            NULL,
                            &gEfiEventReadyToBootGuid,
                            &ReadyToBootEvent
                            );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "UfsGuard: CreateEventEx(ReadyToBoot) failed: %r\n", Status));
  }

  return EFI_SUCCESS;
}
