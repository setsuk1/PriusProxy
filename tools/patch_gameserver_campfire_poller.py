"""
Runtime patch for GameServerRelease64 campfire crash.

Root cause:
- cCampfire returns object index 10.
- cObjectPoller::s_PollerArray[10] is null in this server build.
- On first campfire heartbeat, server calls null function pointer and crashes.

Fix strategy:
- Do NOT modify executable on disk.
- Patch process memory at runtime:
  s_PollerArray[10] <- s_PollerArray[9]

Default addresses are for GameServerRelease64.exe used in this project.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import sys
import time


TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020

PAGE_READWRITE = 0x04


kernel32 = ctypes.windll.kernel32


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_ubyte)),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * 260),
    ]


CreateToolhelp32Snapshot = kernel32.CreateToolhelp32Snapshot
CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
CreateToolhelp32Snapshot.restype = wintypes.HANDLE

Process32FirstW = kernel32.Process32FirstW
Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
Process32FirstW.restype = wintypes.BOOL

Process32NextW = kernel32.Process32NextW
Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
Process32NextW.restype = wintypes.BOOL

Module32FirstW = kernel32.Module32FirstW
Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
Module32FirstW.restype = wintypes.BOOL

Module32NextW = kernel32.Module32NextW
Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
Module32NextW.restype = wintypes.BOOL

OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

ReadProcessMemory = kernel32.ReadProcessMemory
ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    wintypes.LPVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
ReadProcessMemory.restype = wintypes.BOOL

WriteProcessMemory = kernel32.WriteProcessMemory
WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    wintypes.LPCVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
WriteProcessMemory.restype = wintypes.BOOL

VirtualProtectEx = kernel32.VirtualProtectEx
VirtualProtectEx.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    ctypes.c_size_t,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
VirtualProtectEx.restype = wintypes.BOOL

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

GetLastError = kernel32.GetLastError
GetLastError.argtypes = []
GetLastError.restype = wintypes.DWORD


def _iter_processes():
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            yield int(pe.th32ProcessID), pe.szExeFile
            ok = Process32NextW(snap, ctypes.byref(pe))
    finally:
        CloseHandle(snap)


def find_pids_by_name(process_name: str) -> list[int]:
    name = process_name.lower()
    return [pid for pid, exe in _iter_processes() if exe.lower() == name]


def get_module_base(pid: int, module_name: str) -> int | None:
    flags = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32
    snap = CreateToolhelp32Snapshot(flags, pid)
    if snap == INVALID_HANDLE_VALUE:
        return None
    try:
        me = MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        ok = Module32FirstW(snap, ctypes.byref(me))
        target = module_name.lower()
        while ok:
            if me.szModule.lower() == target:
                return ctypes.addressof(me.modBaseAddr.contents)
            ok = Module32NextW(snap, ctypes.byref(me))
    finally:
        CloseHandle(snap)
    return None


def read_u64(h_process: int, address: int) -> int:
    buf = ctypes.create_string_buffer(8)
    read = ctypes.c_size_t(0)
    ok = ReadProcessMemory(h_process, address, buf, 8, ctypes.byref(read))
    if not ok or read.value != 8:
        raise RuntimeError(f"ReadProcessMemory failed at 0x{address:016X}, gle={GetLastError()}")
    return int.from_bytes(buf.raw, "little", signed=False)


def write_u64(h_process: int, address: int, value: int) -> None:
    payload = (value & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little", signed=False)
    old_protect = wintypes.DWORD(0)
    if not VirtualProtectEx(h_process, address, 8, PAGE_READWRITE, ctypes.byref(old_protect)):
        raise RuntimeError(f"VirtualProtectEx failed at 0x{address:016X}, gle={GetLastError()}")
    try:
        written = ctypes.c_size_t(0)
        ok = WriteProcessMemory(h_process, address, payload, 8, ctypes.byref(written))
        if not ok or written.value != 8:
            raise RuntimeError(f"WriteProcessMemory failed at 0x{address:016X}, gle={GetLastError()}")
    finally:
        restore = wintypes.DWORD(0)
        VirtualProtectEx(h_process, address, 8, old_protect.value, ctypes.byref(restore))


def patch_pid(
    pid: int,
    module_name: str,
    slot9_rva: int,
    slot10_rva: int,
    dry_run: bool,
) -> tuple[bool, str]:
    base = get_module_base(pid, module_name)
    if base is None:
        return False, f"PID {pid}: module '{module_name}' not found"

    access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION
    h_process = OpenProcess(access, False, pid)
    if not h_process:
        return False, f"PID {pid}: OpenProcess failed, gle={GetLastError()}"

    try:
        slot9_addr = base + slot9_rva
        slot10_addr = base + slot10_rva

        slot9 = read_u64(h_process, slot9_addr)
        slot10 = read_u64(h_process, slot10_addr)

        if slot10 == slot9 and slot10 != 0:
            return True, (
                f"PID {pid}: already patched "
                f"(base=0x{base:016X}, slot10=0x{slot10:016X})"
            )

        if slot9 == 0:
            return False, f"PID {pid}: slot9 is zero, refusing patch"

        if slot10 != 0 and slot10 != slot9:
            return True, (
                f"PID {pid}: slot10 already non-zero "
                f"(slot9=0x{slot9:016X}, slot10=0x{slot10:016X}), not overriding"
            )

        if dry_run:
            return True, (
                f"PID {pid}: dry-run would patch slot10 "
                f"0x{slot10_addr:016X} <- 0x{slot9:016X}"
            )

        write_u64(h_process, slot10_addr, slot9)
        verify = read_u64(h_process, slot10_addr)
        if verify != slot9:
            return False, (
                f"PID {pid}: verify failed "
                f"(expected=0x{slot9:016X}, got=0x{verify:016X})"
            )
        return True, (
            f"PID {pid}: patched slot10=0x{slot10_addr:016X} "
            f"with 0x{slot9:016X} (module base=0x{base:016X})"
        )
    finally:
        CloseHandle(h_process)


def run_once(args: argparse.Namespace) -> bool:
    pids = find_pids_by_name(args.process_name)
    if not pids:
        return False

    ok_any = False
    for pid in pids:
        ok, msg = patch_pid(
            pid=pid,
            module_name=args.module_name,
            slot9_rva=args.slot9_rva,
            slot10_rva=args.slot10_rva,
            dry_run=args.dry_run,
        )
        print(msg)
        ok_any = ok_any or ok
    return ok_any


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Runtime patch: fix GameServer campfire null poller slot without modifying executables."
    )
    parser.add_argument("--process-name", default="GameServerRelease64.exe")
    parser.add_argument("--module-name", default="GameServerRelease64.exe")
    parser.add_argument("--slot9-rva", type=lambda x: int(x, 0), default=0x710788)
    parser.add_argument("--slot10-rva", type=lambda x: int(x, 0), default=0x710790)
    parser.add_argument("--wait-s", type=float, default=10.0)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--watch-timeout-s", type=float, default=0.0)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    deadline = time.time() + max(args.wait_s, 0.0)
    patched_once = False

    while True:
        patched_now = run_once(args)
        patched_once = patched_once or patched_now

        if args.watch:
            if args.watch_timeout_s > 0 and time.time() >= deadline + args.watch_timeout_s:
                return 0 if patched_once else 2
            time.sleep(max(args.interval, 0.1))
            continue

        if patched_now:
            return 0

        if time.time() >= deadline:
            print(
                f"No running process matched '{args.process_name}' within {args.wait_s:.1f}s.",
                file=sys.stderr,
            )
            return 1
        time.sleep(max(args.interval, 0.1))


if __name__ == "__main__":
    raise SystemExit(main())
