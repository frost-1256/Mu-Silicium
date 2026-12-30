/** @file
  EFI_STORAGE_WP_PROTOCOL definitions recovered from spacewar's UFSDxe.efi
  (KodiakLAA BOOT.MXF.1.0, Device-Binaries/spacewar/QcomPkg/Drivers/UFSDxe).

  Static verification against UFSDxe.efi:
  - GUID AE1CDD2B-B59A-413A-8DFF-56D2FC63B7E0 installed on every raw UFS LUN
    handle (LUN 0..7) at InstallMultipleProtocolInterfaces (0x3780..0x37e0).
  - Protocol table template at 0x17d10 (48 bytes = Revision + 5 fn pointers):
      +0x00  Revision                         = 0x00010000
      +0x08  GetSupportedLbaWriteProtectTypes = 0x1a6c
      +0x10  SetLUWriteProtect                = 0x1bac -> 0x9e80 -> 0xc28c
             (sets device-level UFS flag fPowerOnWPEn, IDN=0x03, to 1)
      +0x18  SetLbaWriteProtect               = 0x1f00 (storsec TZ path; unused)
      +0x20  ClearWriteProtect                = 0x2300 (storsec TZ path; unused)
      +0x28  GetLbaWriteProtect               = 0x1ea8 (storsec TZ path; unused)
  - GetSupportedLbaWriteProtectTypes reads bLUWriteProtect from
    ufs_get_device_info (0x9d90, offset 0x26) and sets:
      bLUWriteProtect == 0  ->  0x38 (0x08 | 0x10 | 0x20; LBA WP types)
      bLUWriteProtect == 1  ->  0x02 (WP_POWERON; whole-LU power-on WP)
      bLUWriteProtect == 2  ->  0x04 (WP_PERMANENT; whole-LU permanent WP)
**/

#ifndef __EFI_STORAGE_WRITE_PROTECT_H__
#define __EFI_STORAGE_WRITE_PROTECT_H__

#include <Uefi.h>

#define EFI_STORAGE_WP_PROTOCOL_REVISION  0x0000000000010000ULL

#define EFI_STORAGE_WP_PROTOCOL_GUID                                          \
  {                                                                           \
    0xAE1CDD2B, 0xB59A, 0x413A,                                               \
    { 0x8D, 0xFF, 0x56, 0xD2, 0xFC, 0x63, 0xB7, 0xE0 }                        \
  }

//
// Bitmasks returned by GetSupportedLbaWriteProtectTypes (UFSDxe 0x1b28..0x1b64).
//
#define EFI_WP_TYPE_POWERON     0x00000002U  // bLUWriteProtect == 1
#define EFI_WP_TYPE_PERMANENT   0x00000004U  // bLUWriteProtect == 2
#define EFI_WP_TYPE_LBA_TEMP    0x00000008U  // bLUWriteProtect == 0
#define EFI_WP_TYPE_LBA_PON     0x00000010U  // bLUWriteProtect == 0
#define EFI_WP_TYPE_LBA_PERM    0x00000020U  // bLUWriteProtect == 0
#define EFI_WP_TYPE_LBA_MASK    (EFI_WP_TYPE_LBA_TEMP | \
                                 EFI_WP_TYPE_LBA_PON  | \
                                 EFI_WP_TYPE_LBA_PERM)

typedef struct _EFI_STORAGE_WP_PROTOCOL EFI_STORAGE_WP_PROTOCOL;

typedef
EFI_STATUS
(EFIAPI *EFI_STORAGE_WP_GET_SUPPORTED_TYPES)(
  IN  EFI_STORAGE_WP_PROTOCOL  *This,
  OUT UINT32                   *LbaWpTypes
  );

typedef
EFI_STATUS
(EFIAPI *EFI_STORAGE_WP_SET_LU_WRITE_PROTECT)(
  IN  EFI_STORAGE_WP_PROTOCOL  *This
  );

typedef
EFI_STATUS
(EFIAPI *EFI_STORAGE_WP_SET_LBA_WRITE_PROTECT)(
  IN  EFI_STORAGE_WP_PROTOCOL  *This,
  IN  VOID                     *WpConfig
  );

typedef
EFI_STATUS
(EFIAPI *EFI_STORAGE_WP_CLEAR_WRITE_PROTECT)(
  IN  EFI_STORAGE_WP_PROTOCOL  *This
  );

typedef
EFI_STATUS
(EFIAPI *EFI_STORAGE_WP_GET_LBA_WRITE_PROTECT)(
  IN  EFI_STORAGE_WP_PROTOCOL  *This,
  OUT VOID                     *WpEntry
  );

struct _EFI_STORAGE_WP_PROTOCOL {
  UINT64                               Revision;
  EFI_STORAGE_WP_GET_SUPPORTED_TYPES   GetSupportedLbaWriteProtectTypes;
  EFI_STORAGE_WP_SET_LU_WRITE_PROTECT  SetLUWriteProtect;
  EFI_STORAGE_WP_SET_LBA_WRITE_PROTECT SetLbaWriteProtect;
  EFI_STORAGE_WP_CLEAR_WRITE_PROTECT   ClearWriteProtect;
  EFI_STORAGE_WP_GET_LBA_WRITE_PROTECT GetLbaWriteProtect;
};

#endif // __EFI_STORAGE_WRITE_PROTECT_H__
