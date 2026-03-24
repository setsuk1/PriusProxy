"""
QueryServer Launcher - Premium Cash Fix

Starts QueryServerRelease.exe and applies runtime memory patches to fix:
1. LoadPremiumCash: Returns configurable cash value instead of hardcoded 0
2. PremiumShopBuyQuery: Allows purchases without external billing verification
3. LoadPremiumFeature bypass: Ensures LoadPremiumShopping always runs so
   purchased items are loaded into GameServer's PremiumShoppingList for TakeOut

The original exe file on disk is NEVER modified. All patches are applied
only in process memory after the process is created in suspended state.

Background:
  The original Prius Online system used Netmarble's external billing API for
  premium cash. LoadPremiumCash was a stub that always returned Cash=0, Coupon=0.
  The shop buy handler always returned FAILURE_NOT_ENOUGH_CASH (code 5) for
  normal player purchases because m_CashCheckDisabled=false. The actual cash
  validation was done externally by Netmarble's billing server which no longer
  exists.

  This launcher fixes both issues so the premium cash system works standalone.

Usage:
  python launch_queryserver.py [options]
  python launch_queryserver.py                     # default: cash=999999
  python launch_queryserver.py --cash 50000        # set display cash to 50000
  python launch_queryserver.py --exe path/to/exe   # custom exe path
  python launch_queryserver.py --dry-run            # verify patches without starting
"""

import sys
import os
import csv
import shutil
import struct
import ctypes
import ctypes.wintypes
import argparse
import time
import subprocess
from datetime import datetime

# ─── Windows API constants ─────────────────────────────────────────────────────

CREATE_SUSPENDED    = 0x00000004
PROCESS_ALL_ACCESS  = 0x001F0FFF
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_READ      = 0x20
MEM_COMMIT          = 0x1000
MEM_RESERVE         = 0x2000
INFINITE            = 0xFFFFFFFF

# ─── Windows API structures ────────────────────────────────────────────────────

class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb",              ctypes.wintypes.DWORD),
        ("lpReserved",      ctypes.wintypes.LPSTR),
        ("lpDesktop",       ctypes.wintypes.LPSTR),
        ("lpTitle",         ctypes.wintypes.LPSTR),
        ("dwX",             ctypes.wintypes.DWORD),
        ("dwY",             ctypes.wintypes.DWORD),
        ("dwXSize",         ctypes.wintypes.DWORD),
        ("dwYSize",         ctypes.wintypes.DWORD),
        ("dwXCountChars",   ctypes.wintypes.DWORD),
        ("dwYCountChars",   ctypes.wintypes.DWORD),
        ("dwFillAttribute", ctypes.wintypes.DWORD),
        ("dwFlags",         ctypes.wintypes.DWORD),
        ("wShowWindow",     ctypes.wintypes.WORD),
        ("cbReserved2",     ctypes.wintypes.WORD),
        ("lpReserved2",     ctypes.c_void_p),
        ("hStdInput",       ctypes.wintypes.HANDLE),
        ("hStdOutput",      ctypes.wintypes.HANDLE),
        ("hStdError",       ctypes.wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess",    ctypes.wintypes.HANDLE),
        ("hThread",     ctypes.wintypes.HANDLE),
        ("dwProcessId", ctypes.wintypes.DWORD),
        ("dwThreadId",  ctypes.wintypes.DWORD),
    ]


# ─── Windows API function bindings ─────────────────────────────────────────────

kernel32 = ctypes.windll.kernel32

CreateProcessA = kernel32.CreateProcessA
CreateProcessA.restype = ctypes.wintypes.BOOL
CreateProcessA.argtypes = [
    ctypes.wintypes.LPCSTR,   # lpApplicationName
    ctypes.wintypes.LPSTR,    # lpCommandLine
    ctypes.c_void_p,          # lpProcessAttributes
    ctypes.c_void_p,          # lpThreadAttributes
    ctypes.wintypes.BOOL,     # bInheritHandles
    ctypes.wintypes.DWORD,    # dwCreationFlags
    ctypes.c_void_p,          # lpEnvironment
    ctypes.wintypes.LPCSTR,   # lpCurrentDirectory
    ctypes.POINTER(STARTUPINFO),        # lpStartupInfo
    ctypes.POINTER(PROCESS_INFORMATION), # lpProcessInformation
]

ReadProcessMemory = kernel32.ReadProcessMemory
ReadProcessMemory.restype = ctypes.wintypes.BOOL
ReadProcessMemory.argtypes = [
    ctypes.wintypes.HANDLE,   # hProcess
    ctypes.c_void_p,          # lpBaseAddress
    ctypes.c_void_p,          # lpBuffer
    ctypes.c_size_t,          # nSize
    ctypes.POINTER(ctypes.c_size_t),  # lpNumberOfBytesRead
]

WriteProcessMemory = kernel32.WriteProcessMemory
WriteProcessMemory.restype = ctypes.wintypes.BOOL
WriteProcessMemory.argtypes = [
    ctypes.wintypes.HANDLE,   # hProcess
    ctypes.c_void_p,          # lpBaseAddress
    ctypes.c_void_p,          # lpBuffer
    ctypes.c_size_t,          # nSize
    ctypes.POINTER(ctypes.c_size_t),  # lpNumberOfBytesWritten
]

VirtualProtectEx = kernel32.VirtualProtectEx
VirtualProtectEx.restype = ctypes.wintypes.BOOL
VirtualProtectEx.argtypes = [
    ctypes.wintypes.HANDLE,   # hProcess
    ctypes.c_void_p,          # lpAddress
    ctypes.c_size_t,          # dwSize
    ctypes.wintypes.DWORD,    # flNewProtect
    ctypes.POINTER(ctypes.wintypes.DWORD),  # lpflOldProtect
]

ResumeThread = kernel32.ResumeThread
ResumeThread.restype = ctypes.wintypes.DWORD
ResumeThread.argtypes = [ctypes.wintypes.HANDLE]

TerminateProcess = kernel32.TerminateProcess
TerminateProcess.restype = ctypes.wintypes.BOOL
TerminateProcess.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_uint]

CloseHandle = kernel32.CloseHandle
CloseHandle.restype = ctypes.wintypes.BOOL
CloseHandle.argtypes = [ctypes.wintypes.HANDLE]

WaitForSingleObject = kernel32.WaitForSingleObject
WaitForSingleObject.restype = ctypes.wintypes.DWORD
WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]

GetExitCodeProcess = kernel32.GetExitCodeProcess
GetExitCodeProcess.restype = ctypes.wintypes.BOOL
GetExitCodeProcess.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]

GetLastError = kernel32.GetLastError
GetLastError.restype = ctypes.wintypes.DWORD


# ─── Patch definitions ──────────────────────────────────────────────────────────

# Image base for QueryServerRelease.exe (non-ASLR 32-bit binary)
IMAGE_BASE = 0x20000000


SUPPORTED_PREMIUM_FEATURE_TYPES = {
    "TRANSIT_ACTIVATION",
    "TRANSIT_FREERIDE",
    "BIND_LIST",
    "ITEM_DURABILITY",
    "STORAGE_ACCOUNT",
    "STORAGE_ACCOUNT_EXPAND",
    "STORAGE_AUXINVENTORY",
    "MAIL_ATTACHMENT",
    "ANIMA_METAMORPHOSIS",
    "ANIMA_INTIMACY",
    "ANIMA_RESISTANCE",
    "CRAFT_ACCELERATION",
    "CRAFT_ELEVATION",
    "PURIFICATION_ELEVATION",
    "COLLECTING_ELEVATION",
    "TAMING_ELEVATION",
    "COOKING_ELEVATION",
    "MINING_ELEVATION",
    "STORAGE_MARBLE_INVENTORY",
}

PREMIUM_ITEM_CLASS_NAME_TO_CODE = {
    "GEAR": 0,
    "USEUP": 1,
    "MISC": 3,
}


def sanitize_premiumshopinfo_for_legacy_queryserver(exe_path: str) -> bool:
    """Remove unsupported $Feature type rows from PremiumShopInfo.csv.

    Older JP QueryServer builds fail to load the entire premium-shop collection
    when encountering unsupported Feature Type text (for example:
    DROP_RATIO_INCREMENT, PC_SKILL_LEVEL_INCREMENT, PC_ITEM_LEVEL_INCREMENT).
    """
    data_dir = os.path.join(os.path.dirname(exe_path), "data")
    csv_path = os.path.join(data_dir, "PremiumShopInfo.csv")
    if not os.path.isfile(csv_path):
        print(f"  [PremiumShopInfo] Skip: file not found: {csv_path}")
        return True

    enc_used = None
    rows = None
    for enc in ("utf-8-sig", "cp950", "cp932", "cp949", "latin1"):
        try:
            with open(csv_path, "r", encoding=enc, newline="") as f:
                rows = list(csv.reader(f))
            enc_used = enc
            break
        except Exception:
            continue

    if rows is None or enc_used is None:
        print("  [PremiumShopInfo] ERROR: failed to read PremiumShopInfo.csv with known encodings")
        return False

    in_feature = False
    out_rows = []
    removed_rows = []
    for row in rows:
        if not row:
            out_rows.append(row)
            continue
        first = (row[0] or "").strip()
        marker = first.upper()

        if first.startswith("$"):
            in_feature = marker.startswith("$FEATURE")
            out_rows.append(row)
            continue

        if in_feature and marker != "ID" and len(row) >= 3:
            ftype = (row[2] or "").strip().upper()
            if ftype and ftype not in SUPPORTED_PREMIUM_FEATURE_TYPES:
                removed_rows.append((row[0].strip(), ftype))
                continue

        out_rows.append(row)

    if not removed_rows:
        print("  [PremiumShopInfo] OK: feature types already compatible")
        return True

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = f"{csv_path}.bak_legacy_feature_fix_{timestamp}"
    try:
        shutil.copy2(csv_path, backup_path)
    except Exception as e:
        print(f"  [PremiumShopInfo] ERROR: backup failed: {e}")
        return False

    try:
        with open(csv_path, "w", encoding=enc_used, newline="") as f:
            writer = csv.writer(f)
            writer.writerows(out_rows)
    except Exception as e:
        print(f"  [PremiumShopInfo] ERROR: write failed: {e}")
        return False

    removed_types = sorted({ft for _, ft in removed_rows})
    print(
        "  [PremiumShopInfo] Sanitized for legacy QueryServer: "
        f"removed {len(removed_rows)} unsupported feature rows "
        f"(types={','.join(removed_types)})"
    )
    print(f"  [PremiumShopInfo] Backup: {backup_path}")
    return True


def load_premiumshop_item_templates(csv_path: str) -> dict[int, list[tuple[int, int, int]]]:
    """Load PremiumShopInfo.csv $Item rows as ShopId -> [(ItemClass, Type, Count)]."""
    for enc in ("utf-8-sig", "cp950", "cp932", "cp949", "latin1"):
        templates: dict[int, list[tuple[int, int, int]]] = {}
        try:
            with open(csv_path, "r", encoding=enc, errors="strict", newline="") as f:
                reader = csv.reader(f)
                in_item = False
                for row in reader:
                    if not row:
                        continue
                    first = (row[0] or "").strip()
                    if not first:
                        continue

                    if first.startswith("$"):
                        in_item = first.upper().startswith("$ITEM")
                        continue
                    if not in_item:
                        continue
                    if first.upper() == "ID":
                        continue
                    if len(row) < 5:
                        continue

                    try:
                        shop_id = int(first, 10)
                        class_name = (row[2] or "").strip().upper()
                        item_class = PREMIUM_ITEM_CLASS_NAME_TO_CODE.get(class_name)
                        item_type = int((row[3] or "").strip(), 10)
                        item_count = int((row[4] or "").strip(), 10)
                    except Exception:
                        continue

                    if item_class is None:
                        continue
                    templates.setdefault(shop_id, []).append((item_class, item_type, item_count))

            if templates:
                return templates
        except Exception:
            continue

    return {}


def query_shop_template_rows(shop_ids: list[int]) -> dict[int, list[tuple[int, int, int]]]:
    if not shop_ids:
        return {}

    id_list = ",".join(str(int(x)) for x in sorted(set(shop_ids)))
    sql = (
        "SET NOCOUNT ON; "
        "SELECT ShopId, ItemClass, [Type], [Count] "
        "FROM PRIUS_MANAGEMENT.dbo.Shop_Template "
        f"WHERE ShopId IN ({id_list}) "
        "ORDER BY ShopId, ItemClass, [Type], [Count]"
    )

    try:
        result = subprocess.run(
            ["sqlcmd", "-S", "localhost", "-E", "-d", "PRIUS_MANAGEMENT", "-Q", sql, "-W", "-h", "-1", "-s", "|"],
            capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=20,
        )
    except Exception as e:
        print(f"  [ShopTemplate] ERROR: query failed: {e}")
        return {}

    if result.returncode != 0:
        print(f"  [ShopTemplate] ERROR: query failed rc={result.returncode} stderr={result.stderr.strip()}")
        return {}

    rows_by_shop: dict[int, list[tuple[int, int, int]]] = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 4:
            continue
        try:
            shop_id = int(parts[0], 10)
            item_class = int(parts[1], 10)
            item_type = int(parts[2], 10)
            item_count = int(parts[3], 10)
        except Exception:
            continue
        rows_by_shop.setdefault(shop_id, []).append((item_class, item_type, item_count))

    return rows_by_shop


def sync_shop_template_from_premiumshopinfo(exe_path: str) -> bool:
    """Sync all PremiumShopInfo $Item mappings into PRIUS_MANAGEMENT.dbo.Shop_Template."""
    data_dir = os.path.join(os.path.dirname(exe_path), "data")
    csv_path = os.path.join(data_dir, "PremiumShopInfo.csv")
    if not os.path.isfile(csv_path):
        print(f"  [ShopTemplate] Skip: file not found: {csv_path}")
        return True

    templates = load_premiumshop_item_templates(csv_path)
    if not templates:
        print("  [ShopTemplate] ERROR: no $Item templates parsed from PremiumShopInfo.csv")
        return False

    shop_ids = sorted(templates.keys())
    current_rows = query_shop_template_rows(shop_ids)

    ids_to_update: list[int] = []
    for shop_id in shop_ids:
        desired = sorted(templates.get(shop_id, []))
        actual = sorted(current_rows.get(shop_id, []))
        if desired != actual:
            ids_to_update.append(shop_id)

    if not ids_to_update:
        print(f"  [ShopTemplate] OK: already synced (shop_ids={len(shop_ids)})")
        print("  [ShopTemplate] NOTE: GameServer must be restarted to reload commodity templates.")
        return True

    delete_id_list = ",".join(str(x) for x in ids_to_update)
    insert_values: list[str] = []
    for shop_id in ids_to_update:
        for item_class, item_type, item_count in templates[shop_id]:
            durability = 100 if item_class == 0 else 0
            insert_values.append(
                f"({shop_id},{item_class},{item_type},{item_count},"
                f"{durability},0,0,'2050-01-01T01:01:01',0,0,0,0,'',0,0)"
            )

    sql = (
        "SET NOCOUNT ON; "
        "SET XACT_ABORT ON; "
        "BEGIN TRAN; "
        f"DELETE FROM PRIUS_MANAGEMENT.dbo.Shop_Template WHERE ShopId IN ({delete_id_list}); "
        "INSERT INTO PRIUS_MANAGEMENT.dbo.Shop_Template "
        "(ShopId, ItemClass, [Type], [Count], Durability, EnchantLevel, Rank, TimeLimitPoint, "
        "TimeLimitDuration, UseTimeLimit, MagicLevel, MagicCircle, [Options], Prefix, SealCount) "
        f"VALUES {','.join(insert_values)}; "
        "COMMIT TRAN;"
    )

    try:
        result = subprocess.run(
            ["sqlcmd", "-S", "localhost", "-E", "-d", "PRIUS_MANAGEMENT", "-Q", sql, "-W", "-h", "-1", "-b"],
            capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=45,
        )
    except Exception as e:
        print(f"  [ShopTemplate] ERROR: sync failed: {e}")
        return False

    if result.returncode != 0:
        print(f"  [ShopTemplate] ERROR: sync failed rc={result.returncode} stderr={result.stderr.strip()}")
        return False

    verified_rows = query_shop_template_rows(ids_to_update)
    verify_ok = True
    for shop_id in ids_to_update:
        desired = sorted(templates.get(shop_id, []))
        actual = sorted(verified_rows.get(shop_id, []))
        if desired != actual:
            verify_ok = False
            print(
                f"  [ShopTemplate] VERIFY-FAIL: shop_id={shop_id} "
                f"desired_rows={len(desired)} actual_rows={len(actual)}"
            )

    if not verify_ok:
        return False

    print(
        "  [ShopTemplate] Synced from PremiumShopInfo.csv: "
        f"updated_shop_ids={len(ids_to_update)} / total_item_shop_ids={len(shop_ids)} "
        f"(rows={len(insert_values)})"
    )
    print("  [ShopTemplate] NOTE: Restart GameServerRelease64.exe after sync to apply new mappings.")
    return True

def build_load_premium_cash_patch(cash_value):
    """
    Patch #1: LoadPremiumCash at VA 0x2002b610

    Original (23 bytes): Hardcodes Cash=0, Coupon=0
      PUSH ECX
      CALL GetInstance<cServerInfoHolder>   ; relative call, same offset
      XOR ECX, ECX
      CMP byte [EAX+0x3C], CL              ; PremiumInfo.Enabled
      MOV AL, 1                             ; return true
      JZ +6                                 ; skip if not enabled
      MOV [ESI+4], ECX                      ; m_Cash = 0
      MOV [ESI+8], ECX                      ; m_Coupon = 0
      POP ECX
      RET

    Patched (30 bytes): Sets Cash=cash_value, Coupon=0
      PUSH ECX
      CALL GetInstance<cServerInfoHolder>   ; same relative call
      CMP byte [EAX+0x3C], 0               ; PremiumInfo.Enabled
      MOV AL, 1                             ; return true
      JZ +0x0E                              ; skip to POP ECX if not enabled
      MOV dword [ESI+4], cash_value         ; m_Cash = cash_value
      MOV dword [ESI+8], 0                  ; m_Coupon = 0
      POP ECX
      RET
      INT3; INT3                            ; padding
    """
    cash_le = struct.pack('<I', cash_value)

    original = bytes([
        0x51,                               # PUSH ECX
        0xE8, 0xCA, 0x0D, 0xFE, 0xFF,      # CALL GetInstance (relative)
        0x33, 0xC9,                         # XOR ECX, ECX
        0x38, 0x48, 0x3C,                   # CMP byte [EAX+0x3C], CL
        0xB0, 0x01,                         # MOV AL, 1
        0x74, 0x06,                         # JZ +6
        0x89, 0x4E, 0x04,                   # MOV [ESI+4], ECX  (Cash = 0)
        0x89, 0x4E, 0x08,                   # MOV [ESI+8], ECX  (Coupon = 0)
        0x59,                               # POP ECX
        0xC3,                               # RET
    ])

    patched = bytes([
        0x51,                               # PUSH ECX
        0xE8, 0xCA, 0x0D, 0xFE, 0xFF,      # CALL GetInstance (same relative offset)
        0x80, 0x78, 0x3C, 0x00,             # CMP byte [EAX+0x3C], 0
        0xB0, 0x01,                         # MOV AL, 1
        0x74, 0x0E,                         # JZ +0x0E (skip to POP ECX)
        0xC7, 0x46, 0x04,                   # MOV dword [ESI+4], imm32
        cash_le[0], cash_le[1], cash_le[2], cash_le[3],
        0xC7, 0x46, 0x08,                   # MOV dword [ESI+8], imm32
        0x00, 0x00, 0x00, 0x00,             # coupon = 0
        0x59,                               # POP ECX
        0xC3,                               # RET
        0xCC, 0xCC,                         # INT3 padding
    ])

    return 0x2002b610, original, patched


def build_buy_handler_patch_1():
    """
    Patch #2: First cash check in cQSPremiumShopBuyQueryHandler::Execute

    At VA 0x20015a66:
      Original: 0F 85 BB 00 00 00    JNZ 0x20015b27  (jump if m_CashCheckDisabled != 0)
      Patched:  E9 BC 00 00 00 90    JMP 0x20015b27  (always jump - bypass cash check)
                                     NOP

    This makes all purchases proceed to the purchase flow regardless of
    the m_CashCheckDisabled flag in the packet.
    """
    original = bytes([0x0F, 0x85, 0xBB, 0x00, 0x00, 0x00])  # JNZ +0xBB
    patched  = bytes([0xE9, 0xBC, 0x00, 0x00, 0x00, 0x90])   # JMP +0xBC, NOP
    return 0x20015a66, original, patched


def build_buy_handler_patch_2():
    """
    Patch #3: Second cash check in cQSPremiumShopBuyQueryHandler::Execute

    At VA 0x20015b62:
      Original: 0F 85 4D 01 00 00    JNZ 0x20015cb5  (jump if m_CashCheckDisabled != 0)
      Patched:  E9 4E 01 00 00 90    JMP 0x20015cb5  (always jump to success path)
                                     NOP

    When m_CashCheckDisabled is true, the code at 0x20015cb5 sets result=0 (SUCCESS)
    and falls through to call ApproveCommodity. This patch makes that path always taken.
    """
    original = bytes([0x0F, 0x85, 0x4D, 0x01, 0x00, 0x00])  # JNZ +0x14D
    patched  = bytes([0xE9, 0x4E, 0x01, 0x00, 0x00, 0x90])   # JMP +0x14E, NOP
    return 0x20015b62, original, patched


def build_load_premium_feature_bypass():
    """
    Patch #4: Bypass LoadPremiumFeature check in cQSArchiveLoadHandler::Execute

    At VA 0x20001515 (inside the archive load handler):
      Original: 74 18    JZ +0x18  (skip LoadPremiumShopping if LoadPremiumFeature returns false)
      Patched:  90 90    NOP NOP   (always fall through to call LoadPremiumShopping)

    Context: The archive handler calls three functions in sequence:
      0x200014F6: CALL LoadPremiumCash      → TEST AL,AL → JZ skip
      0x2000150E: CALL LoadPremiumFeature   → TEST AL,AL → JZ skip  ← THIS JZ
      0x20001526: CALL LoadPremiumShopping  → TEST AL,AL → JNZ success

    LoadPremiumFeature calls USP_BILLING_FEATURE which returns no rows on a
    private server (no Netmarble feature subscriptions). This causes
    LoadPremiumShopping to be skipped entirely, leaving the GameServer's
    internal PremiumShoppingList empty. Without this list, TakeOut (0x022D)
    fails with "wrong item information" because the GameServer can't find
    the serial number.

    By NOPing out the JZ, LoadPremiumShopping always runs regardless of
    whether LoadPremiumFeature succeeds, allowing purchased items to be
    loaded and delivered via TakeOut.
    """
    original = bytes([0x74, 0x18])  # JZ +0x18
    patched  = bytes([0x90, 0x90])  # NOP NOP
    return 0x20001515, original, patched


# ─── Memory read/write helpers ──────────────────────────────────────────────────

def read_memory(hProcess, address, size):
    """Read bytes from process memory."""
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = ReadProcessMemory(hProcess, ctypes.c_void_p(address), buf, size,
                           ctypes.byref(bytes_read))
    if not ok or bytes_read.value != size:
        raise OSError(f"ReadProcessMemory failed at 0x{address:08X} "
                      f"(read {bytes_read.value}/{size}, error={GetLastError()})")
    return bytes(buf.raw)


def write_memory(hProcess, address, data):
    """Write bytes to process memory, temporarily changing page protection."""
    size = len(data)
    old_protect = ctypes.wintypes.DWORD(0)

    # Make writable
    ok = VirtualProtectEx(hProcess, ctypes.c_void_p(address), size,
                          PAGE_EXECUTE_READWRITE, ctypes.byref(old_protect))
    if not ok:
        raise OSError(f"VirtualProtectEx failed at 0x{address:08X} "
                      f"(error={GetLastError()})")

    # Write
    buf = ctypes.create_string_buffer(data)
    bytes_written = ctypes.c_size_t(0)
    ok = WriteProcessMemory(hProcess, ctypes.c_void_p(address), buf, size,
                            ctypes.byref(bytes_written))
    if not ok or bytes_written.value != size:
        # Restore protection before raising
        VirtualProtectEx(hProcess, ctypes.c_void_p(address), size,
                         old_protect.value, ctypes.byref(old_protect))
        raise OSError(f"WriteProcessMemory failed at 0x{address:08X} "
                      f"(wrote {bytes_written.value}/{size}, error={GetLastError()})")

    # Restore original protection
    VirtualProtectEx(hProcess, ctypes.c_void_p(address), size,
                     old_protect.value, ctypes.byref(old_protect))


def apply_patch(hProcess, address, expected, patch, name):
    """Verify expected bytes at address, then write patch bytes."""
    actual = read_memory(hProcess, address, len(expected))
    if actual != expected:
        # Check if already patched
        if len(patch) <= len(actual):
            check = read_memory(hProcess, address, len(patch))
            if check == patch:
                print(f"  [{name}] Already patched at 0x{address:08X}")
                return True

        print(f"  [{name}] ERROR: Unexpected bytes at 0x{address:08X}")
        print(f"    Expected: {expected.hex(' ')}")
        print(f"    Actual:   {actual.hex(' ')}")
        return False

    write_memory(hProcess, address, patch)

    # Verify
    verify = read_memory(hProcess, address, len(patch))
    if verify != patch:
        print(f"  [{name}] ERROR: Verification failed at 0x{address:08X}")
        return False

    print(f"  [{name}] Patched at 0x{address:08X} ({len(patch)} bytes)")
    return True


# ─── Offline verification ───────────────────────────────────────────────────────

def verify_patches_offline(exe_path, cash_value):
    """Verify that the expected byte patterns exist in the exe file on disk."""
    with open(exe_path, 'rb') as f:
        data = f.read()

    # Read PE header to find section mappings
    pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
    num_sections = struct.unpack_from('<H', data, pe_offset + 6)[0]
    opt_hdr_size = struct.unpack_from('<H', data, pe_offset + 20)[0]
    section_offset = pe_offset + 24 + opt_hdr_size

    sections = []
    for i in range(num_sections):
        s_off = section_offset + i * 40
        name = data[s_off:s_off+8].rstrip(b'\x00').decode('ascii', errors='replace')
        vsize = struct.unpack_from('<I', data, s_off + 8)[0]
        va = struct.unpack_from('<I', data, s_off + 12)[0]
        raw_size = struct.unpack_from('<I', data, s_off + 16)[0]
        raw_ptr = struct.unpack_from('<I', data, s_off + 20)[0]
        sections.append((name, va, vsize, raw_ptr, raw_size))

    def va_to_file_offset(va_addr):
        rva = va_addr - IMAGE_BASE
        for name, sec_va, sec_vsize, sec_raw, sec_rawsize in sections:
            if sec_va <= rva < sec_va + sec_vsize:
                return sec_raw + (rva - sec_va)
        return None

    print(f"\n=== Offline Verification: {exe_path} ===\n")
    all_ok = True

    patches = [
        ("LoadPremiumCash", *build_load_premium_cash_patch(cash_value)),
        ("BuyHandler_Check1", *build_buy_handler_patch_1()),
        ("BuyHandler_Check2", *build_buy_handler_patch_2()),
        ("FeatureBypass", *build_load_premium_feature_bypass()),
    ]

    for name, va, expected, patched in patches:
        file_off = va_to_file_offset(va)
        if file_off is None:
            print(f"  [{name}] ERROR: Cannot map VA 0x{va:08X} to file offset")
            all_ok = False
            continue

        actual = data[file_off:file_off + len(expected)]
        if actual == expected:
            print(f"  [{name}] OK - Original bytes found at VA 0x{va:08X} "
                  f"(file offset 0x{file_off:X})")
        elif actual[:len(patched)] == patched:
            print(f"  [{name}] ALREADY PATCHED (in memory from previous run?) "
                  f"at VA 0x{va:08X}")
        else:
            print(f"  [{name}] MISMATCH at VA 0x{va:08X} (file offset 0x{file_off:X})")
            print(f"    Expected: {expected.hex(' ')}")
            print(f"    Actual:   {actual.hex(' ')}")
            all_ok = False

    return all_ok


# ─── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Launch QueryServerRelease.exe with premium cash fixes applied in memory.")
    parser.add_argument("--cash", type=int, default=999999,
                        help="Premium cash value to display (default: 999999)")
    parser.add_argument("--exe", type=str,
                        default=r"C:\PriusServer\Server_Bin\QueryServerRelease.exe",
                        help="Path to QueryServerRelease.exe")
    parser.add_argument("--dry-run", action="store_true",
                        help="Verify patch patterns in the exe file without starting it")
    parser.add_argument("--no-wait", action="store_true",
                        help="Don't wait for the process to exit (detach after patching)")
    args = parser.parse_args()

    cash_value = args.cash
    exe_path = args.exe

    if cash_value < 0 or cash_value > 0x7FFFFFFF:
        print(f"ERROR: Cash value {cash_value} out of range (0 - 2147483647)")
        sys.exit(1)

    if not os.path.isfile(exe_path):
        print(f"ERROR: File not found: {exe_path}")
        sys.exit(1)

    # Keep server-side PremiumShopInfo.csv compatible with legacy QueryServer parser.
    if not sanitize_premiumshopinfo_for_legacy_queryserver(exe_path):
        print("ERROR: PremiumShopInfo compatibility sanitize failed.")
        sys.exit(1)

    # QueryServer caches premium item templates at startup, so sync DB first.
    if not sync_shop_template_from_premiumshopinfo(exe_path):
        print("ERROR: Shop_Template sync from PremiumShopInfo.csv failed.")
        sys.exit(1)

    print(f"=== QueryServer Launcher - Premium Cash Fix ===")
    print(f"  Target:     {exe_path}")
    print(f"  Cash value: {cash_value}")
    print()

    # Dry run: verify patterns exist in the file
    if args.dry_run:
        ok = verify_patches_offline(exe_path, cash_value)
        if ok:
            print(f"\n  All patch patterns verified. Ready to launch.")
        else:
            print(f"\n  Some patterns did not match. Check the exe version.")
        sys.exit(0 if ok else 1)

    # Build patch list
    patches = [
        ("LoadPremiumCash", *build_load_premium_cash_patch(cash_value)),
        ("BuyHandler_Check1", *build_buy_handler_patch_1()),
        ("BuyHandler_Check2", *build_buy_handler_patch_2()),
        ("FeatureBypass", *build_load_premium_feature_bypass()),
    ]

    # Create process in suspended state
    working_dir = os.path.dirname(exe_path).encode('ascii')
    exe_bytes = exe_path.encode('ascii')

    si = STARTUPINFO()
    si.cb = ctypes.sizeof(STARTUPINFO)
    pi = PROCESS_INFORMATION()

    print(f"  Creating process (suspended)...")
    ok = CreateProcessA(
        exe_bytes,          # lpApplicationName
        None,               # lpCommandLine
        None,               # lpProcessAttributes
        None,               # lpThreadAttributes
        False,              # bInheritHandles
        CREATE_SUSPENDED,   # dwCreationFlags
        None,               # lpEnvironment
        working_dir,        # lpCurrentDirectory
        ctypes.byref(si),
        ctypes.byref(pi),
    )

    if not ok:
        err = GetLastError()
        print(f"  ERROR: CreateProcess failed (error={err})")
        sys.exit(1)

    print(f"  Process created: PID={pi.dwProcessId}, TID={pi.dwThreadId}")
    print()

    # Apply patches
    try:
        all_ok = True
        for name, va, expected, patched in patches:
            if not apply_patch(pi.hProcess, va, expected, patched, name):
                all_ok = False

        if not all_ok:
            print(f"\n  ERROR: Some patches failed. Terminating process.")
            TerminateProcess(pi.hProcess, 1)
            CloseHandle(pi.hThread)
            CloseHandle(pi.hProcess)
            sys.exit(1)

        print()
        print(f"  All patches applied successfully!")
        print(f"  Resuming process...")

        # Resume the main thread
        suspend_count = ResumeThread(pi.hThread)
        if suspend_count == 0xFFFFFFFF:
            print(f"  ERROR: ResumeThread failed (error={GetLastError()})")
            TerminateProcess(pi.hProcess, 1)
            CloseHandle(pi.hThread)
            CloseHandle(pi.hProcess)
            sys.exit(1)

        print(f"  QueryServer is running (PID={pi.dwProcessId})")
        print()
        print(f"  Premium cash fixes active:")
        print(f"    - LoadPremiumCash returns Cash={cash_value}, Coupon=0")
        print(f"    - Shop purchases bypass external billing check")
        print(f"    - LoadPremiumFeature bypass: shopping items always loaded for TakeOut")
        print()

        if args.no_wait:
            print(f"  Detaching (--no-wait). QueryServer continues running.")
        else:
            print(f"  Waiting for QueryServer to exit... (Ctrl+C to detach)")
            try:
                WaitForSingleObject(pi.hProcess, INFINITE)
                exit_code = ctypes.wintypes.DWORD(0)
                GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code))
                print(f"  QueryServer exited with code {exit_code.value}")
            except KeyboardInterrupt:
                print(f"\n  Detaching. QueryServer continues running (PID={pi.dwProcessId}).")

    except Exception as e:
        print(f"\n  ERROR: {e}")
        print(f"  Terminating process...")
        TerminateProcess(pi.hProcess, 1)
        CloseHandle(pi.hThread)
        CloseHandle(pi.hProcess)
        raise

    finally:
        CloseHandle(pi.hThread)
        CloseHandle(pi.hProcess)


if __name__ == '__main__':
    main()
