import argparse
import csv
import math
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path


def _connect_with_retry(
    sock: socket.socket,
    host: str,
    port: int,
    *,
    max_wait_s: float = 30.0,
    delay_s: float = 0.5,
) -> None:
    """Connect with retry to handle server not-yet-listening cases.

    Set max_wait_s <= 0 to wait indefinitely.
    """
    deadline: float | None = None if max_wait_s <= 0 else (time.monotonic() + max_wait_s)
    last_exc: OSError | None = None
    while deadline is None or time.monotonic() < deadline:
        try:
            sock.connect((host, port))
            return
        except OSError as exc:
            last_exc = exc
            time.sleep(delay_s)
    if last_exc is not None:
        raise last_exc
    raise ConnectionError(f"connect({host}:{port}) failed")


def _parse_hostport(value: str) -> tuple[str, int]:
    if ":" not in value:
        raise argparse.ArgumentTypeError("Expected HOST:PORT")
    host, port_str = value.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PORT must be an integer") from exc
    return host, port


def _hexdump(data: bytes, width: int = 16) -> str:
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04X}  {hex_part:<{width*3}}  {ascii_part}")
    return "\n".join(lines)


@dataclass(frozen=True)
class PacketInfo:
    """Parsed packet information."""
    packet_id: int
    payload_size: int
    total_size: int
    payload: bytes


@dataclass(frozen=True)
class _PortalMultiHint:
    multiportal_id: int
    x: float
    y: float
    z: float


# Prius packet header format (confirmed from RE):
# [PacketID: 2 bytes LE][PayloadSize: 4 bytes LE][Payload...]
HEADER_SIZE = 6

# Known GameServer packet IDs (to be discovered)
# Add packet IDs here as we discover them from captures
PKT_IDENTITY_ID = 0x000F
PKT_PCLIST_ID = 0x0006
PKT_RECONNECT_ID = 0x000D
PKT_NEWPC_ID = 0x0012
PKT_MOVE_ID = 0x001B
PKT_NEWNPC_ID = 0x0014
PKT_NEWANIMA_ID = 0x0015
PKT_NEWGADGET_ID = 0x0018
PKT_NEWZONE_ID = 0x0051
PKT_ANIMA_UPDATE_ID = 0x0059
PKT_INITGAME_ID = 0x000C
PKT_MILEAGE_UPDATE_ID = 0x01C0
PKT_ASSET_CONFIG_ID = 0x01D4
PKT_PING_ID = 0x0069
PKT_PONG_ID = 0x006A
# Packet IDs verified via RE (Prius.exe 2010-12-06 KR build) and cross-checked against server sampleclient.
# - 0x0010 is PKTArchiveLoad (NOT GameReady on this build)
# - 0x00B3 is PKTGameReady
PKT_ARCHIVE_LOAD_ID = 0x0010
PKT_GAME_READY_ID = 0x00B3
PKT_POPUP_QUESTION_ID = 0x00E2
PKT_POPUP_ANSWER_ID = 0x00E3
PKT_ANIMA_PROFESSION_UPDATE_ID = 0x00CB
PKT_ANIMA_MODE_START_ID = 0x00D9
PKT_ANIMA_MODE_FINISH_ID = 0x00DA
PKT_ANIMA_MODE_REQUEST_ID = 0x00DB
PKT_ANIMA_MODE_REQUEST_RESULT_ID = 0x00DF
PKT_DIALOG_START_ID = 0x002E
PKT_DIALOG_ASK_ID = 0x002F
PKT_DIALOG_ANSWER_ID = 0x0030
PKT_DIALOG_END_ID = 0x0031
PKT_DIALOG_INTERFACE_ID = 0x0032
PKT_EFFECT_ADD_ID = 0x0026
PKT_EFFECT_REMOVE_ID = 0x002A
PKT_SKILL_LEARN_ID = 0x0022
PKT_SKILL_LEARN_RESULT_ID = 0x0023
PKT_ITEM_MOVE_ID = 0x0033
PKT_ITEM_MOVE_RESULT_ID = 0x0034
PKT_ITEM_ACQUIRED_ID = 0x003F
PKT_MODIFY_GOLD_ID = 0x0048
PKT_MODIFY_REMAIN_EXP_ID = 0x0049
PKT_SHOP_BUY_ID = 0x0052
PKT_SHOP_BUY_RESULT_ID = 0x0053
PKT_SHOP_SELL_ID = 0x0054
PKT_SHOP_SELL_RESULT_ID = 0x0055
PKT_TRAIT_CHANGE_ID = 0x00A5
PKT_SKILL_RESULT_ID = 0x00DD
PKT_SKILL_UPDATE_NOTIFY_ID = 0x00EA
PKT_OBJECT_SELECT_ID = 0x00D7
PKT_OBJECT_SELECT_NOTIFY_ID = 0x00D8
PKT_OBJECT_DESELECT_ID = 0x02ED
PKT_MOTION_CHANGE_ID = 0x0106
PKT_MOTION_CHANGE_NOTIFY_ID = 0x00EE
PKT_VEHICLE_SUMMON_STATE_ID = 0x0120
PKT_TRANSIT_ON_ID = 0x0122
PKT_TRANSIT_ROUTE_CHANGE_ID = 0x013D
PKT_TRANSIT_HISTORY_UPDATE_ID = 0x019B
PKT_PREMIUM_SERVICE_UPDATE_ID = 0x0228
PKT_PREMIUM_CASH_UPDATE_ID = 0x022A
OBJECT_SELECT_NONE_ID = 1000
SKILL_RESULT_FIXED_PREFIX_LEN = 35
PKT_PREMIUM_SHOP_BUY_QUERY_ID = 0x022B
PKT_PREMIUM_SHOP_BUY_RESULT_ID = 0x022C
PKT_PREMIUM_SHOP_TAKEOUT_ID = 0x022D
PKT_PREMIUM_SHOP_TAKEOUT_RESULT_ID = 0x022E
PKT_PREMIUM_CASH_REFRESH_ID = 0x0261
PKT_VEHICLE_STATE_UPDATE_ID = 0x0245
PKT_VEHICLE_UPDATE_ID = 0x0246
PKT_VEHICLE_SUMMON_REQ_ID = 0x0247
PKT_VEHICLE_SUMMON_RESULT_ID = 0x0248
PKT_VEHICLE_POST_SUMMON_FOLLOWUP_ID = 0x02F7

# Keep selected server effect IDs unchanged (normally empty).
_EFFECT_REMAP_PASSTHROUGH_SERVER_IDS: set[int] = set()

# Safety: if framing reads an absurd payload size, disable transforms and passthrough.
MAX_PAYLOAD_SIZE = 1024 * 1024

# Observed transport popup-question variants: (mode, token_u32).
_TRANSPORT_POPUP_QUESTION_KEYS: set[tuple[int, int]] = {
    (0x02, 0x00000002),
    (0x0C, 0x0000000C),
    (0x19, 0x00000019),
}

# From Prius.exe RE:
# - cItemOptionData serialized size = 5 bytes
# - cEffectData serialized size = 11 bytes
ITEM_OPTION_ENTRY_SIZE = 5
ITEM_EFFECT_ENTRY_SIZE = 11

# Minimal packet name map (from Prius.exe). Used for more readable logs.
_KNOWN_PACKET_NAMES: dict[int, str] = {
    0x0002: "PKTLogin",
    0x0003: "PKTLoginResult",
    0x0004: "PKTWorldSelect",
    0x0006: "PKTPCList",
    0x000B: "PKTPCSelect",
    0x000C: "PKTInitGame",
    0x000D: "PKTReconnect",
    0x000E: "PKTPassport",
    0x000F: "PKTIdentity",
    0x0010: "PKTArchiveLoad",
    0x0012: "PKTNewPC",
    0x0014: "PKTNewNpc",
    0x0015: "PKTNewAnima",
    0x0018: "PKTNewGadget",
    0x001F: "PKTSayNotify",
    0x0022: "PKTSkillLearn",
    0x0023: "PKTSkillLearnResult",
    0x0026: "PKTEffectAdd",
    0x002A: "PKTEffectRemove",
    0x002E: "PKTDialogStart",
    0x002F: "PKTDialogAsk",
    0x0030: "PKTDialogAnswer",
    0x0031: "PKTDialogEnd",
    0x0032: "PKTDialogInterface",
    0x0033: "PKTItemMove",
    0x0034: "PKTItemMoveResult",
    0x003D: "PKTItemCorrode",
    0x003F: "PKTItemAcquired",
    0x0048: "PKTModifyGold",
    0x0049: "PKTModifyRemainExp",
    0x0051: "PKTNewZone",
    0x0052: "PKTShopBuy",
    0x0053: "PKTShopBuyResult",
    0x0054: "PKTShopSell",
    0x0055: "PKTShopSellResult",
    0x0059: "PKTAnimaUpdate",
    0x0069: "PKTPing",
    0x006A: "PKTPong",
    0x0081: "PKTAtriumUpdate",
    0x00A5: "PKTTraitChange",
    0x00A6: "PKTTraitChangeByEffect",
    0x00B4: "PKTCombatStatus",
    0x00BB: "PKTMailList",
    0x00CB: "PKTAnimaProfessionUpdate",
    0x00EA: "PKTSkillUpdateNotify",
    0x00D7: "PKTObjectSelect",
    0x00D8: "PKTObjectSelectNotify",
    0x00D9: "PKTAnimaModeStart",
    0x00DA: "PKTAnimaModeFinish",
    0x00DB: "PKTAnimaModeRequest",
    0x00DD: "PKTSkillResult",
    0x00DF: "PKTAnimaModeRequestResult",
    0x00B3: "PKTGameReady",
    0x00E2: "PKTPopup",
    0x00E3: "PKTPopupAnswer",
    0x00EE: "PKTMotionChangeNotify",
    0x0106: "PKTMotionChange",
    0x0120: "PKTNewVehicle",
    0x0122: "PKTTransitOn",
    0x0136: "PKTStorageSizeChange",
    0x013C: "PKTCombatAlert",
    0x013D: "PKTTransitRouteChange",
    0x0191: "PKTCombatEnemyChange",
    0x019B: "PKTTransitHistoryUpdate",
    0x01C0: "PKTMileageUpdate",
    0x01D4: "PKTAssetConfig",
    0x0226: "PKTGuildWarPhaseChange",
    0x0228: "PKTPremiumServiceUpdate",
    0x022A: "PKTPremiumCashUpdate",
    0x022B: "PKTPremiumShopBuyQuery",
    0x022C: "PKTPremiumShopBuyQueryResult",
    0x022D: "PKTPremiumShopTakeOut",
    0x022E: "PKTPremiumShopTakeOutResult",
    0x0245: "PKTVehicleUpdate",
    0x0246: "PKTVehicleAddNotify",
    0x023B: "PKTBindListRequest",
    0x023C: "PKTBindListRequestResult",
    0x0257: "PKTWarp",
    0x0258: "PKTWarpResult",
    0x0261: "PKTPremiumCashRefresh",
    0x02ED: "PKTObjectDeselect",
}


def _fmt_packet_id(packet_id: int) -> str:
    name = _KNOWN_PACKET_NAMES.get(packet_id)
    if name:
        return f"0x{packet_id:04X} ({name})"
    return f"0x{packet_id:04X}"


_SERVER_CONSTANT_LUA_DEFAULT = Path(r"C:\PriusServer\Server_Bin\data\Constant.lua")
_CLIENT_SKILLTREE_CSV_DEFAULT = (Path(__file__).resolve().parent.parent / "script" / "db" / "skilltreeinfo.csv")
_CLIENT_EFFECTINFO_YML_DEFAULT = (Path(__file__).resolve().parent.parent / "script" / "db" / "effectinfo.yml")
_CLIENT_EFFECTINFO_CSV_DEFAULT = (Path(__file__).resolve().parent.parent / "script" / "db" / "effectinfo.csv")
_SKILL_CONSTANT_SKIP_PREFIXES: tuple[str, ...] = (
    "SKILL_FAILURE_",
    "SKILL_MODE_",
    "SKILL_SLOT_STATUS_",
    "SKILL_LEARN_TYPE_",
    "SKILL_RESET_TYPE_",
    "SKILL_RESET_RESULT_",
)
_SKILL_CONSTANT_SKIP_NAMES: set[str] = {
    "INVALID_SKILL_ID",
    "MAX_SKILL_SLOT",
}
_SKILL_CONSTANT_LINE_RE = re.compile(r"^\s*(SKILL_[A-Z0-9_]+)\s*=\s*(-?\d+)\b")
_EFFECT_CONSTANT_LINE_RE = re.compile(r"^\s*(EFFECT_[A-Z0-9_]+)\s*=\s*(-?\d+)\b")
_EFFECTINFO_YML_ID_RE = re.compile(r"^\s*-\s*Id:\s*([A-Z0-9_]+)\b")
_SKILLTREE_NAME_RE = re.compile(r"^[A-Z0-9_]+$")
_SKILL_GROUP_FALLBACK_ALLOWLIST: set[str] = {
    "ELEMENTALIST",
    "GUNSLINGER",
    "WARRIOR",
    "HUNTRESS",
    "BLADE",
    "MUSICIAN",
    "STRIKER",
    "DEFENDER",
    "SNIPER",
    "ASSASSIN",
    "WARLOCK",
    "SCHOLAR",
    "KNIGHT",
    "ANIMA_INFANT",
}
_skill_id_remap_loaded: bool = False
_skill_id_remap_ready: bool = False
_server_to_client_skill_id_map: dict[int, int] = {}
_client_to_server_skill_id_map: dict[int, int] = {}
_effect_id_remap_loaded: bool = False
_effect_id_remap_ready: bool = False
_server_to_client_effect_id_map: dict[int, int] = {}
_effect_id_remap_overrides: dict[int, int] = {
    # Move-speed potion:
    # - Server uses EFFECT_ITEM_MOVESPEEDINCREMENT=184.
    # - Client runtime effect IDs follow the EXE string-id pointer table, not CSV/YML row order.
    # - Ghidra: "ITEM_MOVESPEEDINCREMENT" string at 0x0100D604 is referenced from
    #   pointer slot 0x0117B7CC; with table base 0x0117B558 this resolves to index 157.
    184: 157,
    # Premium auto-recovery potions:
    # - Server uses EFFECT_ITEM_HPREGENERATION=215 / EFFECT_ITEM_MPREGENERATION=216.
    # - Client display/wording expected by this build is the service-gauge family:
    #   SYSTEM_SERVICE_GAUGE_HP / SYSTEM_SERVICE_GAUGE_MP.
    # - Verified from client EXE effect string table pointer array base 0x0117B558:
    #   SYSTEM_SERVICE_GAUGE_HP index=28, SYSTEM_SERVICE_GAUGE_MP index=29.
    215: 28,
    216: 29,
}

# Optional display-value seed for premium auto-recovery effects.
# In 0x0026 payloads on this build, the effect-param u32 sits at offset +12
# and is used by some client display paths/counter tooltips.
_effect_display_value_seed: dict[int, int] = {
    215: 1_000_000,  # HP auto-recovery pool
    216: 1_000_000,  # MP auto-recovery pool
}


def _skill_group_key(skill_name: str) -> str | None:
    """Return coarse skill-family key used for fallback ID mapping."""
    name = (skill_name or "").strip().upper()
    if not name:
        return None
    if name.startswith("ANIMA_INFANT_"):
        return "ANIMA_INFANT"
    if "_" not in name:
        return None
    head = name.split("_", 1)[0]
    if not head or not _SKILLTREE_NAME_RE.match(head):
        return None
    return head


def _load_server_skill_ids_from_constant(path: Path) -> dict[str, int]:
    skill_ids: dict[str, int] = {}
    with path.open("r", encoding="latin-1", errors="ignore", newline="") as f:
        for raw in f:
            m = _SKILL_CONSTANT_LINE_RE.match(raw)
            if not m:
                continue
            full_name = m.group(1)
            if any(full_name.startswith(prefix) for prefix in _SKILL_CONSTANT_SKIP_PREFIXES):
                continue
            if full_name in _SKILL_CONSTANT_SKIP_NAMES:
                continue
            try:
                sid = int(m.group(2), 10)
            except ValueError:
                continue
            if sid < 0 or sid > 0xFFFF:
                continue
            name = full_name[6:] if full_name.startswith("SKILL_") else full_name
            if not _SKILLTREE_NAME_RE.match(name):
                continue
            # Keep first definition to stay deterministic when aliases exist.
            if name not in skill_ids:
                skill_ids[name] = sid
    return skill_ids


def _load_client_skill_ids_from_skilltree(path: Path) -> dict[str, int]:
    skill_ids: dict[str, int] = {}
    in_basic = False
    with path.open("r", encoding="utf-8-sig", errors="ignore", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            first = (row[0] or "").strip()
            if not first:
                continue
            if first.startswith("$"):
                section = first.upper()
                if section.startswith("$BASIC"):
                    in_basic = True
                elif in_basic:
                    break
                continue
            if not in_basic:
                continue
            if first.upper() == "ID":
                continue
            if not _SKILLTREE_NAME_RE.match(first):
                continue
            if first not in skill_ids:
                skill_ids[first] = len(skill_ids)
    return skill_ids


def _initialize_skill_id_remap(
    *,
    server_constant_path: Path = _SERVER_CONSTANT_LUA_DEFAULT,
    client_skilltree_path: Path = _CLIENT_SKILLTREE_CSV_DEFAULT,
) -> None:
    global _skill_id_remap_loaded
    global _skill_id_remap_ready
    global _server_to_client_skill_id_map
    global _client_to_server_skill_id_map

    if _skill_id_remap_loaded:
        return
    _skill_id_remap_loaded = True
    _skill_id_remap_ready = False
    _server_to_client_skill_id_map = {}
    _client_to_server_skill_id_map = {}

    if not server_constant_path.exists() or not client_skilltree_path.exists():
        missing: list[str] = []
        if not server_constant_path.exists():
            missing.append(str(server_constant_path))
        if not client_skilltree_path.exists():
            missing.append(str(client_skilltree_path))
        msg = "SKILL-ID-REMAP disabled (missing files: " + ", ".join(missing) + ")"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return

    try:
        server_by_name = _load_server_skill_ids_from_constant(server_constant_path)
        client_by_name = _load_client_skill_ids_from_skilltree(client_skilltree_path)
    except Exception as exc:
        msg = f"SKILL-ID-REMAP disabled (load failed: {type(exc).__name__}: {exc})"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return

    matched_names = 0
    remap: dict[int, int] = {}
    remap_collisions = 0
    for skill_name, server_id in server_by_name.items():
        client_id = client_by_name.get(skill_name)
        if client_id is None:
            continue
        matched_names += 1
        if server_id == client_id:
            continue
        existing = remap.get(server_id)
        if existing is not None and existing != client_id:
            remap_collisions += 1
            continue
        remap[server_id] = client_id

    # Fallback remap for pre-BA -> BA renamed skill families:
    # keep exact-name mapping first, then fill remaining IDs within the same
    # class family by stable ID order.
    remap_fallback_added = 0
    remap_fallback_groups: list[str] = []
    used_client_ids: set[int] = set(remap.values())
    server_group_entries: dict[str, list[tuple[int, str]]] = {}
    client_group_entries: dict[str, list[tuple[int, str]]] = {}
    for skill_name, server_id in server_by_name.items():
        group = _skill_group_key(skill_name)
        if group is None or group not in _SKILL_GROUP_FALLBACK_ALLOWLIST:
            continue
        server_group_entries.setdefault(group, []).append((server_id, skill_name))
    for skill_name, client_id in client_by_name.items():
        group = _skill_group_key(skill_name)
        if group is None or group not in _SKILL_GROUP_FALLBACK_ALLOWLIST:
            continue
        client_group_entries.setdefault(group, []).append((client_id, skill_name))

    for group, raw_server_entries in server_group_entries.items():
        raw_client_entries = client_group_entries.get(group)
        if not raw_client_entries:
            continue

        server_entries = sorted(raw_server_entries, key=lambda it: (it[0], it[1]))
        client_entries = sorted(raw_client_entries, key=lambda it: (it[0], it[1]))

        direct_hits = 0
        for server_id, server_name in server_entries:
            client_id = client_by_name.get(server_name)
            if client_id is not None and remap.get(server_id) == client_id:
                direct_hits += 1
        # Require at least one exact match in the family to anchor fallback.
        if direct_hits <= 0:
            continue

        available_client_ids: list[int] = []
        seen_client_ids: set[int] = set()
        for client_id, _ in client_entries:
            if client_id in used_client_ids:
                continue
            if client_id in seen_client_ids:
                continue
            seen_client_ids.add(client_id)
            available_client_ids.append(client_id)
        if not available_client_ids:
            continue

        available_idx = 0
        group_added = 0
        seen_server_ids: set[int] = set()
        for server_id, _ in server_entries:
            if server_id in seen_server_ids:
                continue
            seen_server_ids.add(server_id)
            if server_id in remap:
                continue
            if available_idx >= len(available_client_ids):
                break
            mapped_client_id = available_client_ids[available_idx]
            available_idx += 1
            remap[server_id] = mapped_client_id
            used_client_ids.add(mapped_client_id)
            group_added += 1

        if group_added > 0:
            remap_fallback_added += group_added
            remap_fallback_groups.append(f"{group}:{group_added}")

    _server_to_client_skill_id_map = remap

    reverse_map: dict[int, int] = {}
    reverse_collisions = 0
    for server_id, client_id in remap.items():
        prev = reverse_map.get(client_id)
        if prev is None:
            reverse_map[client_id] = server_id
            continue
        if prev != server_id:
            reverse_collisions += 1
            # Ambiguous reverse mapping; disable this key to avoid corrupt rewrites.
            reverse_map.pop(client_id, None)
    _client_to_server_skill_id_map = reverse_map
    _skill_id_remap_ready = bool(remap)

    if _skill_id_remap_ready:
        msg = (
            "SKILL-ID-REMAP enabled "
            f"(server_names={len(server_by_name)}, client_names={len(client_by_name)}, "
            f"matched_names={matched_names}, remap_entries={len(remap)}, "
            f"fallback_added={remap_fallback_added}, "
            f"fallback_groups={';'.join(remap_fallback_groups) if remap_fallback_groups else 'none'}, "
            f"reverse_entries={len(reverse_map)}, collisions={remap_collisions}, "
            f"reverse_collisions={reverse_collisions})"
        )
    else:
        msg = (
            "SKILL-ID-REMAP disabled "
            f"(server_names={len(server_by_name)}, client_names={len(client_by_name)}, "
            f"matched_names={matched_names}, remap_entries=0)"
        )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _remap_skill_id_u16(skill_id: int) -> int:
    sid = int(skill_id) & 0xFFFF
    if not _skill_id_remap_ready:
        return sid
    return _server_to_client_skill_id_map.get(sid, sid)


def _remap_skill_id_u32(skill_id: int) -> int:
    sid = int(skill_id) & 0xFFFFFFFF
    if sid > 0xFFFF:
        return sid
    if not _skill_id_remap_ready:
        return sid
    mapped = _server_to_client_skill_id_map.get(sid)
    if mapped is None:
        return sid
    return int(mapped) & 0xFFFFFFFF


def _remap_skill_id_u16_client_to_server(skill_id: int) -> int:
    sid = int(skill_id) & 0xFFFF
    if not _skill_id_remap_ready:
        return sid
    return _client_to_server_skill_id_map.get(sid, sid)


def _remap_skill_id_u32_client_to_server(skill_id: int) -> int:
    sid = int(skill_id) & 0xFFFFFFFF
    if sid > 0xFFFF:
        return sid
    if not _skill_id_remap_ready:
        return sid
    mapped = _client_to_server_skill_id_map.get(sid)
    if mapped is None:
        return sid
    return int(mapped) & 0xFFFFFFFF


def _normalize_client_skillslot_status_u32(server_status: int) -> int:
    status = int(server_status) & 0xFFFFFFFF
    # Old server cSkillSlotData defaults m_Status to 1. On this KR client build,
    # treating simple 0/1 legacy states as 0 avoids slots rendering unusable.
    if status in (0, 1):
        return 0
    return status


def _pack_client_skillslot_11_from_server_22(rec: bytes) -> bytes:
    """Pack a legacy 22-byte cSkillSlotData record into the client 11-byte form."""
    if len(rec) != 22:
        raise ValueError(f"expected 22-byte skill record, got {len(rec)}")
    client_level = _compat_client_skill_level_from_server(rec[2])
    # The BA client expects a single learnable "skill level" concept. Legacy
    # server records only have cSkillKey.level + separate improvement/proficiency/
    # understanding ranks. Client-side code reads the visible grade from the
    # third byte of the first packed u32 (slot+0x0A in memory), so place the
    # synthesized level in that byte position instead of the low byte.
    client_visible_level = max(1, int(client_level) & 0xFF)
    packed_visible_level = int(client_visible_level) << 16
    out_rec = bytearray()
    out_rec += rec[0:2]  # cSkillKey.id
    out_rec += struct.pack("<B", client_level)  # cSkillKey.level
    out_rec += struct.pack("<I", packed_visible_level)
    out_rec += struct.pack("<I", packed_visible_level)
    return bytes(out_rec)


def _compat_client_skill_point_value(server_value: int) -> int:
    """Return a client-only skill-point floor for old-server compatibility.

    The 2009-era server does not maintain BA-style spendable skill points for
    base learn. The newer client still gates the learn/level-up UI on a local
    point counter, so expose a stable nonzero floor client-side and keep server
    values when they already exceed it.
    """
    value = int(server_value) & 0xFFFFFFFF
    floor = 255
    if value >= floor:
        return value
    return floor


def _compat_client_skill_level_from_server(server_level: int) -> int:
    """Map old-server skill levels to a BA-client-visible learned level.

    The pre-BA server exposes newly learned skills at level 0, while the BA
    client treats level 0 as disabled and needs at least level 1 for a usable
    skill. Shift the visible client level up by one.
    """
    level = int(server_level) & 0xFF
    if level >= 0xFF:
        return 0xFF
    return (level + 1) & 0xFF


def _compat_server_skill_level_from_client(client_level: int) -> int:
    """Undo the BA-client-visible skill level shift before forwarding to server."""
    level = int(client_level) & 0xFF
    if level == 0:
        return 0
    return (level - 1) & 0xFF


def _load_effect_ids_from_effectinfo_csv(path: Path) -> dict[str, int]:
    """Load EffectInfo.csv $Basic IDs as name->index map (index is row order, 0-based)."""
    for enc in ("utf-8-sig", "cp949", "cp932", "cp950", "latin1"):
        try:
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
                reader = csv.reader(f)
                in_basic = False
                effect_ids: dict[str, int] = {}
                row_index = 0
                for row in reader:
                    if not row:
                        continue
                    first = (row[0] or "").strip()
                    if not first:
                        continue
                    if first.startswith("$"):
                        marker = first.upper()
                        if marker.startswith("$BASIC"):
                            in_basic = True
                            continue
                        if in_basic:
                            break
                        continue
                    if not in_basic:
                        continue
                    if first.upper() == "ID":
                        continue
                    # Keep first occurrence to remain deterministic when duplicates exist.
                    if first not in effect_ids:
                        effect_ids[first] = row_index
                    row_index += 1
                if effect_ids:
                    return effect_ids
        except Exception:
            continue
    return {}


def _load_effect_ids_from_effectinfo_yml(path: Path) -> dict[str, int]:
    """Load EffectInfo.yml IDs as name->index map (index is declaration order, 0-based)."""
    for enc in ("utf-8-sig", "cp949", "cp932", "cp950", "latin1"):
        try:
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
                effect_ids: dict[str, int] = {}
                row_index = 0
                for raw in f:
                    m = _EFFECTINFO_YML_ID_RE.match(raw)
                    if not m:
                        continue
                    effect_name = (m.group(1) or "").strip()
                    if not effect_name:
                        continue
                    # Keep first occurrence to remain deterministic when duplicates exist.
                    if effect_name not in effect_ids:
                        effect_ids[effect_name] = row_index
                    row_index += 1
                if effect_ids:
                    return effect_ids
        except Exception:
            continue
    return {}


def _load_server_effect_ids_from_constant(path: Path) -> dict[str, int]:
    """Load server effect IDs from Constant.lua EFFECT_* constants."""
    effect_ids: dict[str, int] = {}
    with path.open("r", encoding="latin-1", errors="ignore", newline="") as f:
        for raw in f:
            m = _EFFECT_CONSTANT_LINE_RE.match(raw)
            if not m:
                continue
            full_name = m.group(1)
            try:
                effect_id = int(m.group(2), 10)
            except ValueError:
                continue
            if effect_id < 0 or effect_id > 0xFFFF:
                continue
            effect_name = full_name[7:] if full_name.startswith("EFFECT_") else full_name
            if not effect_name:
                continue
            # Keep first definition to stay deterministic with aliases.
            if effect_name not in effect_ids:
                effect_ids[effect_name] = effect_id
    return effect_ids


def _initialize_effect_id_remap(
    *,
    server_constant_path: Path = _SERVER_CONSTANT_LUA_DEFAULT,
    client_effectinfo_yml_path: Path = _CLIENT_EFFECTINFO_YML_DEFAULT,
    client_effectinfo_csv_path: Path = _CLIENT_EFFECTINFO_CSV_DEFAULT,
) -> None:
    global _effect_id_remap_loaded
    global _effect_id_remap_ready
    global _server_to_client_effect_id_map

    if _effect_id_remap_loaded:
        return
    _effect_id_remap_loaded = True
    _effect_id_remap_ready = False
    _server_to_client_effect_id_map = {}
    _EFFECT_REMAP_PASSTHROUGH_SERVER_IDS.clear()

    has_client_effectinfo = client_effectinfo_yml_path.exists() or client_effectinfo_csv_path.exists()
    if not server_constant_path.exists() or not has_client_effectinfo:
        missing: list[str] = []
        if not server_constant_path.exists():
            missing.append(str(server_constant_path))
        if not has_client_effectinfo:
            missing.append(f"{client_effectinfo_yml_path} or {client_effectinfo_csv_path}")
        msg = "EFFECT-ID-REMAP disabled (missing files: " + ", ".join(missing) + ")"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return

    try:
        server_by_name = _load_server_effect_ids_from_constant(server_constant_path)
        client_by_name: dict[str, int] = {}
        client_source = ""
        if client_effectinfo_yml_path.exists():
            client_by_name = _load_effect_ids_from_effectinfo_yml(client_effectinfo_yml_path)
            if client_by_name:
                client_source = str(client_effectinfo_yml_path)
        if not client_by_name and client_effectinfo_csv_path.exists():
            client_by_name = _load_effect_ids_from_effectinfo_csv(client_effectinfo_csv_path)
            if client_by_name:
                client_source = str(client_effectinfo_csv_path)
        if not client_by_name:
            msg = (
                "EFFECT-ID-REMAP disabled "
                f"(no client effect IDs from {client_effectinfo_yml_path} / {client_effectinfo_csv_path})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return
    except Exception as exc:
        msg = f"EFFECT-ID-REMAP disabled (load failed: {type(exc).__name__}: {exc})"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return

    remap: dict[int, int] = {}
    matched_names = 0
    collisions = 0
    for effect_name, server_id in server_by_name.items():
        client_id = client_by_name.get(effect_name)
        if client_id is None:
            continue
        matched_names += 1
        if server_id == client_id:
            continue
        prev = remap.get(server_id)
        if prev is not None and prev != client_id:
            collisions += 1
            continue
        remap[server_id] = client_id

    _server_to_client_effect_id_map = remap
    _effect_id_remap_ready = bool(remap)
    if _effect_id_remap_ready:
        msg = (
            "EFFECT-ID-REMAP enabled "
            f"(client_source={client_source}, "
            f"server_names={len(server_by_name)}, client_names={len(client_by_name)}, "
            f"matched_names={matched_names}, remap_entries={len(remap)}, collisions={collisions})"
        )
    else:
        msg = (
            "EFFECT-ID-REMAP disabled "
            f"(client_source={client_source}, "
            f"server_names={len(server_by_name)}, client_names={len(client_by_name)}, "
            f"matched_names={matched_names}, remap_entries=0)"
        )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _remap_effect_id_u16(effect_id: int) -> int:
    eid = int(effect_id) & 0xFFFF
    if eid in _EFFECT_REMAP_PASSTHROUGH_SERVER_IDS:
        return eid
    override = _effect_id_remap_overrides.get(eid)
    if override is not None:
        return int(override) & 0xFFFF
    if not _effect_id_remap_ready:
        return eid
    return _server_to_client_effect_id_map.get(eid, eid)

# Optional Account->CN mapping injection (set via command line)
_cn_map: dict[str, str] = {}
_cn_default: str | None = None
_sanitize_pclist: bool = False
_rewrite_pclist: bool = False
_rewrite_pclist_full: bool = False
_pclist_tutorial_override: int | None = None
_rewrite_ip: tuple[str, int] | None = None
_drop_s2c_ids: set[int] = set()
_drop_c2s_ids: set[int] = set()
_s2c_throttle_ms: int = 0
_s2c_throttle_skip_ids: set[int] = set()
_log_s2c_forward: bool = False
_log_c2s_forward: bool = False
_c2s_keepalive_ms: int = 0
_fix_popupanswer_size: bool = False
_inject_archive_load: bool = False
_inject_archive_load_delay_ms: int = 0
_inject_archive_load_when: str = "identity"  # identity | initgame | newzone
_inject_game_ready: bool = False
_inject_game_ready_delay_ms: int = 0
_inject_game_ready_when: str = "newzone"  # identity | initgame | newzone
_rewrite_newnpc: bool = False
_rewrite_newanima: bool = False
_rewrite_newanima_stub: bool = False
_rewrite_newgadget: bool = False
_rewrite_newzone: bool = False
_rewrite_premium_cash: bool = False
_billing_insert: bool = False
_billing_account: str = ""
_billing_cn: str = ""
_last_premium_buy_shop_id: int = 0
_last_premium_buy_lock = threading.Lock()
_last_takeout_serial: int = 0
_last_takeout_lock = threading.Lock()
_takeout_trace_until: float = 0.0  # monotonic time until which to trace all S???packets
_premium_shop_supported_ids: set[int] = set()
_premium_shop_buy_id_remap: dict[int, int] = {}
_premium_shop_buy_warned_unmapped_ids: set[int] = set()
_premium_shop_item_templates_by_id: dict[int, list[tuple[int, int, int]]] = {}
_premium_shop_template_synced_ids: set[int] = set()
_premium_shop_template_sync_lock = threading.Lock()
_vehicle_ticket_item_model_map: dict[int, int] = {}
_vehicle_model_base_levels: dict[int, tuple[int, int, int]] = {}
_pending_s2c_injected_packets: list[bytes] = []
_pending_legacy_combat_motion_id: int | None = None
_pending_legacy_combat_motion_aux: int | None = None
_pending_legacy_combat_motion_until: float = 0.0
_legacy_combat_move_state_until_by_obj: dict[int, float] = {}
_LEGACY_COMBAT_MOVE_STATE_WINDOW_S: float = 1.5
_last_injected_vehicle_model: int | None = None
_last_injected_vehicle_until: float = 0.0
_last_server_vehicle_model: int | None = None
_last_server_vehicle_until: float = 0.0
_vehicle_post_summon_drop_until: float = 0.0
_vehicle_summon_state_drop_until: float = 0.0
_vehicle_summon_drop_delobj_until: float = 0.0
_vehicle_summon_drop_delobj_obj_id: int | None = None
_vehicle_update_unknown_delete_guard_until: float = 0.0
_vehicle_update_unknown_delete_guard_remaining: int = 0
_client_known_object_ids: set[int] = set()
_rewrite_animaupdate: bool = False
_rewrite_animaupdate_stub_tail: bool = False
_rewrite_animaupdate_stub_tail_until_ready: bool = False
_rewrite_animaupdate_fix_tail: bool = False
_rewrite_animaupdate_minimal_safe_enabled: bool = False
_rewrite_animaupdate_expand_scalars_enabled: bool = False
_rewrite_animaupdate_skip_skillslot_convert_enabled: bool = False
_rewrite_animaupdate_skillslot_map_mode: str = "current"
_rewrite_animaupdate_drop_skills_enabled: bool = False
_rewrite_animaupdate_drop_recipes_enabled: bool = False
_defer_animaupdate_until_ready: bool = False
_defer_animaupdate_until_input: bool = False
_newzone_mode: str = "append"
_newzone_flag3: int = 0
_log_newnpc: bool = False
_log_newzone: bool = False
_defer_mileage_until_zone: bool = False
_defer_assetconfig_until_zone: bool = False
_pad_initgame: bool = False
_fix_initgame_itemlists: bool = False
_fix_initgame_strings: bool = False
_fix_initgame_v2: bool = False  # New improved transformation based on RE analysis
_fix_initgame_v3: bool = False  # Convert u8 ItemDataList counts to u16 (server=u8, client=u16)
_fix_initgame_v4: bool = False  # Convert u8 counts in cNamedItemDataListMap to u16
_fix_initgame_bind: bool = False  # Fix cPCData bind list mismatch (KR client compatibility)
_fix_initgame_itemcase: bool = False  # Fix cItemCaseDataListMap list-count mismatch (KR client compatibility)
_fix_initgame_contract: bool = False  # Fix cContractData layout mismatch (KR client compatibility)
_fix_initgame_tail_stub: bool = False  # Replace post-ws2 cPCData tail + map with safe defaults (last resort)
_fix_initgame_v4_word_mode: str = "strip"  # strip | preserve for legacy word-keyed cNamedItemDataListMap
_pclist_drop_equipment: bool = False  # Drop equipment/anima equipment in PKTPCList full rewrite (avoid client crashes)
_pclist_equip_limit: int | None = None  # Limit number of PC equipment items sent (for bisecting crashes)

# Fine-grained InitGame V3 controls (for bisecting protocol mismatches)
_initgame_v3_insert_list7: bool = True
_initgame_v3_item_insert_u8: bool = True
_initgame_v3_item_insert_wordstr: bool = True
_initgame_v3_expand_scalars: bool = False
_drop_newnpc_models: set[int] = set()
_transform_logger = None  # Global logger for transform functions
_newnpc_model_map: dict[int, int] = {}
_newnpc_force_model: int | None = None
_warned_short_dialog_interface: bool = False
_client_game_ready_seen = threading.Event()
_client_game_ready_seen_at: float = 0.0
_client_world_input_seen = threading.Event()
_drop_newpc_after_anima_mode_request: bool = False
_drop_newpc_after_anima_mode_request_window_s: float = 1.5
_drop_newpc_after_anima_mode_request_deadline: float = 0.0
_drop_newpc_after_anima_mode_request_lock = threading.Lock()
_drop_animaupdate_after_anima_mode_request_deadline: float = 0.0
_drop_animaupdate_after_anima_mode_request_lock = threading.Lock()
_newnpc_state_hint_by_model: dict[int, int] = {}
_LOAD_COMBAT_GUARD_PACKET_IDS: frozenset[int] = frozenset({
    0x003D,
    PKT_EFFECT_ADD_ID,
    PKT_EFFECT_REMOVE_ID,
    0x00A5,
    0x00A6,
    0x00D8,
})
_LOAD_COMBAT_GUARD_AFTER_READY_S: float = 2.0
_LOAD_COMBAT_GUARD_MOB_UPDATE_MAX_OBJ_ID: int = 0x10000
_newnpc_state_hint_loaded: bool = False
_newnpc_state_hint_source: str = ""
_last_selected_object_id: int = 0
_last_selected_object_at: float = 0.0
_drop_move_after_popupquestion_window_s: float = 0.0
_drop_move_after_popupquestion_deadline: float = 0.0
_drop_move_after_popupquestion_armed: bool = False
_drop_move_after_popupquestion_drop_count: int = 0
_drop_move_after_popupquestion_ctx_mode: int = -1
_drop_move_after_popupquestion_ctx_token: int = -1
_drop_move_after_popupquestion_seen_transit_on: bool = False
_drop_move_after_popupquestion_last_transit_on: int = -1
_drop_move_after_popupquestion_lock = threading.Lock()
_drop_animaupdate_after_transport_deadline: float = 0.0
_drop_animaupdate_after_transport_remaining: int = 0
_drop_animaupdate_after_transport_lock = threading.Lock()
_transport_link_selector_to_index_map: dict[tuple[int, int], int] = {}
_transport_link_desc_selector_to_index_map: dict[tuple[int, int], int] = {}
_transport_link_destinations_by_id: dict[int, list[int]] = {}
_transport_multiportal_ids: set[int] = set()
_field_multiportal_hints: list[_PortalMultiHint] = []
_transport_context_lock = threading.Lock()
_last_move_pos_xyz: tuple[float, float, float] | None = None
_mode0_popup_multiportal_hint_id: int | None = None
_mode0_popup_multiportal_hint_deadline: float = 0.0
_shop_context_lock = threading.Lock()
_active_shop_model_id: int | None = None
_server_shop_commodity_itemtypes_by_model: dict[int, list[int]] = {}
# Some shops on this pre-BA GameServer path are strictly 0-based on wire.
# For these models, do not treat incoming slot as potentially 1-based.
_shopbuy_force_zero_based_models: set[int] = {
    715,  # camp/anima consumable shop (includes item 14005)
}
# Legacy server item-type aliases for BA-client shop requests.
# Keep empty by default. Enabling aliases can buy the wrong visible item when
# server data has already been patched to newer item IDs.
_shopbuy_item_type_alias_by_model: dict[int, dict[int, int]] = {}

_MODE0_POPUP_HINT_MAX_DISTANCE: float = 120.0
_MODE0_POPUP_HINT_TTL_S: float = 20.0


def _is_transport_popup_question_context(mode: int, token: int) -> bool:
    """Return True when popup question fields represent transport-route confirmation context."""
    mode_u8 = int(mode) & 0xFF
    token_u32 = int(token) & 0xFFFFFFFF
    if mode_u8 != (token_u32 & 0xFF):
        return False
    if token_u32 != mode_u8:
        return False
    # Mode 0 lacks explicit portal id on this server path; handle it via nearest-portal hinting.
    if mode_u8 == 0:
        return False
    if mode_u8 in _transport_multiportal_ids:
        return True
    return (mode_u8, token_u32) in _TRANSPORT_POPUP_QUESTION_KEYS


def _arm_newpc_drop_after_anima_mode_request() -> None:
    """Arm a short S->C drop window for PKTNewPC after C->S PKTAnimaModeRequest."""
    global _drop_newpc_after_anima_mode_request_deadline
    if not _drop_newpc_after_anima_mode_request:
        return
    window_s = max(0.0, float(_drop_newpc_after_anima_mode_request_window_s))
    with _drop_newpc_after_anima_mode_request_lock:
        _drop_newpc_after_anima_mode_request_deadline = time.monotonic() + window_s


def _consume_newpc_drop_after_anima_mode_request() -> bool:
    """Consume one armed drop window for PKTNewPC if still active."""
    global _drop_newpc_after_anima_mode_request_deadline
    if not _drop_newpc_after_anima_mode_request:
        return False
    now = time.monotonic()
    with _drop_newpc_after_anima_mode_request_lock:
        deadline = _drop_newpc_after_anima_mode_request_deadline
        if deadline <= 0.0:
            return False
        if now > deadline:
            _drop_newpc_after_anima_mode_request_deadline = 0.0
            return False
        _drop_newpc_after_anima_mode_request_deadline = 0.0
        return True


def _arm_animaupdate_drop_after_anima_mode_request() -> None:
    """Arm a short S->C drop window for PKTAnimaUpdate after C->S PKTAnimaModeRequest."""
    global _drop_animaupdate_after_anima_mode_request_deadline
    if not _drop_newpc_after_anima_mode_request:
        return
    window_s = max(0.0, float(_drop_newpc_after_anima_mode_request_window_s))
    with _drop_animaupdate_after_anima_mode_request_lock:
        _drop_animaupdate_after_anima_mode_request_deadline = time.monotonic() + window_s


def _consume_animaupdate_drop_after_anima_mode_request() -> bool:
    """Consume one armed drop window for PKTAnimaUpdate if still active."""
    global _drop_animaupdate_after_anima_mode_request_deadline
    if not _drop_newpc_after_anima_mode_request:
        return False
    now = time.monotonic()
    with _drop_animaupdate_after_anima_mode_request_lock:
        deadline = _drop_animaupdate_after_anima_mode_request_deadline
        if deadline <= 0.0:
            return False
        if now > deadline:
            _drop_animaupdate_after_anima_mode_request_deadline = 0.0
            return False
        _drop_animaupdate_after_anima_mode_request_deadline = 0.0
        return True


def _parse_bool_token(value: str) -> bool:
    tok = value.strip().upper()
    return tok in {"1", "TRUE", "YES", "Y", "T"}


def _load_server_shop_commodity_itemtypes(path: Path) -> dict[int, list[int]]:
    """Load server ShopInfo commodity item-type lists by model (slot order preserved)."""
    commodity_by_model: dict[int, list[int]] = {}
    for enc in ("utf-8-sig", "cp949", "cp932", "latin1"):
        try:
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
                reader = csv.reader(f)
                in_commodity = False
                for row in reader:
                    if not row:
                        continue
                    first = (row[0] or "").strip()
                    if not first:
                        continue
                    if first.startswith("$"):
                        in_commodity = first.upper().startswith("$COMMODITY")
                        continue
                    if not in_commodity:
                        continue
                    if first.upper() == "MODEL":
                        continue
                    if len(row) < 3:
                        continue
                    try:
                        model_id = int(first, 10)
                        item_type = int((row[2] or "").strip(), 10)
                    except Exception:
                        continue
                    commodity_by_model.setdefault(model_id, []).append(item_type & 0xFFFF)

            if commodity_by_model:
                return commodity_by_model
        except Exception:
            continue
    return commodity_by_model


def _load_vehicle_ticket_item_model_map(path: Path) -> dict[int, int]:
    """Load USEUP itemType->vehicle model map from ItemActionInfo YAML ADD_VEHICLE actions."""
    item_class_re = re.compile(r"^\s*-\s*ItemClass:\s*([A-Z0-9_]+)\s*$")
    item_type_re = re.compile(r"^\s*ItemType:\s*(-?\d+)\s*$")
    add_vehicle_re = re.compile(r"^\s*-\s*Type:\s*ADD_VEHICLE\s*$")
    model_re = re.compile(r"^\s*Model:\s*(-?\d+)\s*$")

    for enc in ("utf-8-sig", "cp949", "cp932", "cp950", "latin1"):
        try:
            mapping: dict[int, int] = {}
            current_item_class: str | None = None
            current_item_type: int | None = None
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
                lines = list(f)

            for i, raw in enumerate(lines):
                m_item_class = item_class_re.match(raw)
                if m_item_class:
                    current_item_class = m_item_class.group(1).strip().upper()
                    current_item_type = None
                    continue

                m_item_type = item_type_re.match(raw)
                if m_item_type:
                    try:
                        current_item_type = int(m_item_type.group(1), 10)
                    except Exception:
                        current_item_type = None
                    continue

                if not add_vehicle_re.match(raw):
                    continue
                if current_item_class != "USEUP" or current_item_type is None or current_item_type < 0:
                    continue

                model: int | None = None
                for j in range(i + 1, min(i + 8, len(lines))):
                    probe = lines[j]
                    if item_class_re.match(probe):
                        break
                    m_model = model_re.match(probe)
                    if m_model:
                        try:
                            parsed_model = int(m_model.group(1), 10)
                        except Exception:
                            parsed_model = -1
                        if parsed_model >= 0:
                            model = parsed_model
                        break
                if model is None:
                    continue
                # Keep first mapping for deterministic behavior.
                if current_item_type not in mapping:
                    mapping[current_item_type] = model

            if mapping:
                return mapping
        except Exception:
            continue

    return {}


def _load_vehicle_model_base_levels(path: Path) -> dict[int, tuple[int, int, int]]:
    """Load vehicle model -> (speed_level, hp_level, summon_level) from VehicleInfo.csv."""
    for enc in ("utf-8-sig", "cp949", "cp932", "cp950", "latin1"):
        try:
            model_levels: dict[int, tuple[int, int, int]] = {}
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
                reader = csv.reader(f)
                in_basic = False
                for row in reader:
                    if not row:
                        continue
                    first = (row[0] or "").strip()
                    if not first:
                        continue
                    if first.startswith("$"):
                        marker = first.upper()
                        if marker.startswith("$BASIC"):
                            in_basic = True
                            continue
                        if in_basic:
                            break
                        continue
                    if not in_basic:
                        continue
                    if first.upper() == "MODEL":
                        continue
                    if len(row) < 16:
                        continue
                    try:
                        model = int(first, 10)
                        speed_level = int((row[13] or "0").strip(), 10)
                        hp_level = int((row[14] or "0").strip(), 10)
                        summon_level = int((row[15] or "0").strip(), 10)
                    except Exception:
                        continue
                    if model < 0:
                        continue
                    # Client mount UI/stat tables on this build are 1..36 based.
                    # Clamp server CSV defaults to avoid out-of-range level payloads.
                    speed_level = min(36, speed_level)
                    hp_level = min(36, hp_level)
                    summon_level = min(36, summon_level)
                    model_levels[model] = (
                        max(1, speed_level),
                        max(1, hp_level),
                        max(1, summon_level),
                    )
            if model_levels:
                return model_levels
        except Exception:
            continue

    return {}


_PREMIUM_ITEM_CLASS_NAME_TO_CODE: dict[str, int] = {
    "GEAR": 0,
    "USEUP": 1,
    "MISC": 3,
}


def _load_premiumshop_csv_maps(path: Path) -> tuple[dict[int, str], dict[int, tuple[int, int]]]:
    """Load PremiumShopInfo.csv maps: ShopId->MenuId and ShopId->(item_type,count)."""
    basic_menuid: dict[int, str] = {}
    item_type_count: dict[int, tuple[int, int]] = {}

    for enc in ("utf-8-sig", "cp950", "cp932", "cp949", "latin1"):
        try:
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
                reader = csv.reader(f)
                in_basic = False
                in_item = False
                for row in reader:
                    if not row:
                        continue
                    first = (row[0] or "").strip()
                    if not first:
                        continue
                    if first.startswith("$"):
                        marker = first.upper()
                        in_basic = marker.startswith("$BASIC")
                        in_item = marker.startswith("$ITEM")
                        continue
                    if first.upper() == "ID":
                        continue

                    try:
                        shop_id = int(first, 10)
                    except Exception:
                        continue

                    if in_basic and len(row) >= 7:
                        menuid = (row[6] or "").strip().upper()
                        if menuid and shop_id not in basic_menuid:
                            basic_menuid[shop_id] = menuid
                    elif in_item and len(row) >= 5:
                        try:
                            item_type = int((row[3] or "").strip(), 10)
                            count = int((row[4] or "").strip(), 10)
                        except Exception:
                            continue
                        if shop_id not in item_type_count:
                            item_type_count[shop_id] = (item_type, count)

            if basic_menuid or item_type_count:
                return basic_menuid, item_type_count
        except Exception:
            continue

    return basic_menuid, item_type_count


def _load_premiumshop_item_templates(path: Path) -> tuple[dict[int, list[tuple[int, int, int]]], int]:
    """Load PremiumShopInfo.csv $Item rows as ShopId -> [(item_class,type,count), ...]."""
    for enc in ("utf-8-sig", "cp950", "cp932", "cp949", "latin1"):
        templates: dict[int, list[tuple[int, int, int]]] = {}
        skipped_rows = 0
        try:
            with path.open("r", encoding=enc, errors="strict", newline="") as f:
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
                        skipped_rows += 1
                        continue
                    try:
                        shop_id = int(first, 10)
                        class_name = (row[2] or "").strip().upper()
                        item_class = _PREMIUM_ITEM_CLASS_NAME_TO_CODE.get(class_name)
                        item_type = int((row[3] or "").strip(), 10)
                        count = int((row[4] or "").strip(), 10)
                    except Exception:
                        skipped_rows += 1
                        continue
                    if item_class is None:
                        skipped_rows += 1
                        continue
                    templates.setdefault(shop_id, []).append((item_class, item_type, count))
            if templates:
                return templates, skipped_rows
        except Exception:
            continue
    return {}, 0


def _build_premium_shop_buy_remap(
    *,
    client_csv: Path,
    server_csv: Path,
) -> tuple[set[int], dict[int, int], str]:
    """Build client->server premium shop id remap for legacy server compatibility."""
    client_menuid, client_item = _load_premiumshop_csv_maps(client_csv)
    server_menuid, server_item = _load_premiumshop_csv_maps(server_csv)

    server_ids: set[int] = set(server_menuid.keys()) | set(server_item.keys())
    remap: dict[int, int] = {}

    menu_to_server: dict[str, int] = {}
    for sid, menuid in sorted(server_menuid.items()):
        if menuid and menuid not in menu_to_server:
            menu_to_server[menuid] = sid

    item_to_server: dict[tuple[int, int], int] = {}
    ambiguous_items: set[tuple[int, int]] = set()
    for sid, key in sorted(server_item.items()):
        prev = item_to_server.get(key)
        if prev is None:
            item_to_server[key] = sid
        elif prev != sid:
            ambiguous_items.add(key)
    for key in ambiguous_items:
        item_to_server.pop(key, None)

    direct_keep = 0
    mapped_by_menuid = 0
    mapped_by_item = 0
    unresolved = 0

    client_ids = set(client_menuid.keys()) | set(client_item.keys())
    for cid in sorted(client_ids):
        if cid in server_ids:
            direct_keep += 1
            continue

        target_id: int | None = None
        menuid = client_menuid.get(cid)
        if menuid:
            target_id = menu_to_server.get(menuid)
            if target_id is not None:
                mapped_by_menuid += 1

        if target_id is None:
            item_key = client_item.get(cid)
            if item_key is not None:
                target_id = item_to_server.get(item_key)
                if target_id is not None:
                    mapped_by_item += 1

        if target_id is None:
            unresolved += 1
            continue

        if target_id != cid:
            remap[cid] = target_id

    stats = (
        f"client_ids={len(client_ids)}, server_ids={len(server_ids)}, "
        f"direct_keep={direct_keep}, remap={len(remap)} "
        f"(menuid={mapped_by_menuid}, item={mapped_by_item}), unresolved={unresolved}"
    )
    return server_ids, remap, stats


def _set_active_shop_model(model_id: int, *, mode_u8: int, arg_a_u32: int, arg_b_u32: int) -> None:
    global _active_shop_model_id
    with _shop_context_lock:
        previous = _active_shop_model_id
        _active_shop_model_id = int(model_id) & 0xFFFF

    if previous == _active_shop_model_id:
        return

    msg = (
        "SHOP context armed "
        f"(model={_active_shop_model_id}, mode={mode_u8}, arg_a=0x{arg_a_u32:08X}, arg_b=0x{arg_b_u32:08X})"
    )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _clear_active_shop_model(reason: str) -> None:
    global _active_shop_model_id
    with _shop_context_lock:
        previous = _active_shop_model_id
        _active_shop_model_id = None
    if previous is None:
        return
    msg = f"SHOP context cleared (model={previous}, reason={reason})"
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _note_dialoginterface_shop_context(mode_u8: int, short_arg_u16: int, arg_a_u32: int, arg_b_u32: int) -> None:
    """Remember active shop model from S->C PKTDialogInterface when it matches server ShopInfo."""
    model_id = int(short_arg_u16) & 0xFFFF
    if mode_u8 != 1 or model_id <= 0:
        return
    if model_id not in _server_shop_commodity_itemtypes_by_model:
        return
    _set_active_shop_model(model_id, mode_u8=mode_u8, arg_a_u32=arg_a_u32, arg_b_u32=arg_b_u32)


def _rewrite_pkt_shopbuy_itemtype_to_server_slot(payload: bytes) -> tuple[bytes, str] | None:
    """Rewrite C->S PKTShopBuy to a server-valid slot for the same item type when possible.

    Safety rule: never rewrite a buy request to a *different* item type, because that can
    purchase the wrong item when client/server `shopinfo` contents diverge.
    """
    if len(payload) != 11:
        return None
    if not _server_shop_commodity_itemtypes_by_model:
        return None

    try:
        shop_slot = struct.unpack_from("<H", payload, 0)[0]
        dst_storage = payload[2]
        dst_storage_no = payload[3]
        dst_slot = struct.unpack_from("<H", payload, 4)[0]
        buy_count = struct.unpack_from("<H", payload, 6)[0]
        item_class = payload[8]
        item_type = struct.unpack_from("<H", payload, 9)[0]
    except struct.error:
        return None

    with _shop_context_lock:
        active_model = _active_shop_model_id
    if active_model is None:
        return None

    requested_item_type = item_type
    alias_map = _shopbuy_item_type_alias_by_model.get(active_model)
    if alias_map:
        item_type = int(alias_map.get(item_type, item_type)) & 0xFFFF

    server_items = _server_shop_commodity_itemtypes_by_model.get(active_model)
    if not server_items:
        return None
    # Treat server commodity list indexing as 0-based on the wire (matches observed JP
    # GameServer behavior for model 722 after server shop data was synchronized).
    expected_item_type = None
    if 0 <= shop_slot < len(server_items):
        expected_item_type = int(server_items[shop_slot]) & 0xFFFF

    # Fast path: slot already matches the requested item type on server.
    if expected_item_type == item_type:
        if requested_item_type == item_type:
            return None
        out = bytearray(payload)
        struct.pack_into("<H", out, 9, item_type)
        msg = (
            "REWRITE C->S 0x0052 (PKTShopBuy): "
            f"model={active_model}, slot={shop_slot} (kept), "
            f"item_type={requested_item_type}->{item_type} (legacy-alias), "
            f"item_class={item_class}, count={buy_count}, "
            f"dst_storage={dst_storage}, dst_storage_no={dst_storage_no}, dst_slot={dst_slot}"
        )
        return bytes(out), msg

    # Be tolerant if some paths send 1-based slot numbering already; forward raw when
    # the incoming slot matches in 1-based form.
    # Exception: force strict 0-based handling for known models.
    if active_model not in _shopbuy_force_zero_based_models:
        if 1 <= shop_slot <= len(server_items):
            one_based_item_type = int(server_items[shop_slot - 1]) & 0xFFFF
            if one_based_item_type == item_type:
                if requested_item_type == item_type:
                    return None
                out = bytearray(payload)
                struct.pack_into("<H", out, 9, item_type)
                msg = (
                    "REWRITE C->S 0x0052 (PKTShopBuy): "
                    f"model={active_model}, slot={shop_slot} (kept, 1-based pass), "
                    f"item_type={requested_item_type}->{item_type} (legacy-alias), "
                    f"item_class={item_class}, count={buy_count}, "
                    f"dst_storage={dst_storage}, dst_storage_no={dst_storage_no}, dst_slot={dst_slot}"
                )
                return bytes(out), msg

    # Preferred compatibility: find the same item type elsewhere in the server's slot list.
    match_slots = [idx for idx, t in enumerate(server_items) if (int(t) & 0xFFFF) == item_type]
    if match_slots:
        # Keep slot numbering 0-based when rewriting. The BA client requests we observe use
        # 0-based slots, and JP GameServer accepts that form.
        new_shop_slot = int(match_slots[0]) & 0xFFFF
        out = bytearray(payload)
        struct.pack_into("<H", out, 0, new_shop_slot)
        if requested_item_type != item_type:
            struct.pack_into("<H", out, 9, item_type)
        msg = (
            "REWRITE C->S 0x0052 (PKTShopBuy): "
            f"model={active_model}, slot={shop_slot}->{new_shop_slot}, "
            f"item_type={requested_item_type}->{item_type}, "
            f"item_class={item_class}, count={buy_count}, "
            f"dst_storage={dst_storage}, dst_storage_no={dst_storage_no}, dst_slot={dst_slot}"
        )
        if len(match_slots) > 1:
            msg += f", ambiguous_same_item_slots={match_slots}"
        return bytes(out), msg

    # Do not rewrite to a different item type. Let the server reject instead of buying the wrong item.
    if expected_item_type is not None:
        warn = (
            "WARN 0x0052 (PKTShopBuy): client/server shop mismatch; not remapping to different item type "
            f"(model={active_model}, slot={shop_slot}, requested_item_type={item_type}, "
            f"server_slot_item_type={expected_item_type}, count={buy_count})"
        )
    else:
        warn = (
            "WARN 0x0052 (PKTShopBuy): client slot out of server shop range; forwarding raw "
            f"(model={active_model}, slot={shop_slot}, requested_item_type={item_type}, count={buy_count})"
        )
    print(f"[game-proxy] {warn}")
    if _transform_logger:
        _transform_logger.log_note(warn)
    return None


def _load_newnpc_state_hints_from_npcinfo(path: Path | None = None) -> dict[int, int]:
    """Build model->KR-state hints from npcinfo.csv.

    JP GameServer NewNpc(51-byte) does not include KR's explicit state byte.
    We synthesize a stable state from client-side metadata:
      - 2 => normal NPC / interactable object
      - 3 => monster (both passive and active)
    """
    hints: dict[int, int] = {}

    candidates: list[Path] = []
    if path is not None:
        candidates.append(path)
    # Prefer project-root path so lookups are stable regardless of launch CWD.
    candidates.append(Path(__file__).resolve().parent.parent / "script/db/npcinfo.csv")
    # Keep historical CWD-relative fallback for compatibility.
    candidates.append(Path("script/db/npcinfo.csv"))

    tried: set[str] = set()
    for candidate in candidates:
        key = str(candidate.resolve()) if candidate.exists() else str(candidate)
        if key in tried:
            continue
        tried.add(key)
        if not candidate.exists():
            continue

        for enc in ("utf-8-sig", "cp950", "cp949", "latin1"):
            try:
                with candidate.open("r", encoding=enc, errors="strict", newline="") as f:
                    reader = csv.reader(f)
                    for row in reader:
                        if not row or len(row) < 30:
                            continue
                        try:
                            model_id = int(row[0].strip())
                        except Exception:
                            continue

                        faction = row[2].strip().upper() if len(row) > 2 else ""
                        alignment = row[13].strip().upper() if len(row) > 13 else ""
                        attackable = _parse_bool_token(row[27]) if len(row) > 27 else False
                        invulnerable = _parse_bool_token(row[28]) if len(row) > 28 else False
                        controller = row[29].strip().upper() if len(row) > 29 else ""

                        # Default to NPC-like behavior for unknown/non-combat rows.
                        state = 2

                        # Town NPCs and immovable world objects must remain NPC-like.
                        if controller in {"TOWNSFOLK", "IMMOVABLE"}:
                            state = 2
                        else:
                            is_monster = (controller == "MONSTER") or (faction == "MONSTER")
                            if is_monster or (attackable and not invulnerable):
                                # KR client treats state=3 as monster-class entity.
                                # Passive/active behavior is resolved by AI/model data, not this byte.
                                state = 3

                        hints[model_id] = state & 0xFF

                if hints:
                    global _newnpc_state_hint_source
                    _newnpc_state_hint_source = f"{candidate} ({enc})"
                return hints
            except Exception:
                continue

    return hints


def _infer_newnpc_state_u8(model_id: int, fallback: int) -> int:
    global _newnpc_state_hint_by_model
    global _newnpc_state_hint_loaded
    global _newnpc_state_hint_source

    if not _newnpc_state_hint_loaded:
        _newnpc_state_hint_by_model = _load_newnpc_state_hints_from_npcinfo()
        _newnpc_state_hint_loaded = True
        if _newnpc_state_hint_by_model:
            print(
                "[game-proxy] NEWNPC state hints loaded "
                f"(models={len(_newnpc_state_hint_by_model)}, source={_newnpc_state_hint_source})"
            )
        else:
            print(
                "[game-proxy] WARN: NEWNPC state hints unavailable; "
                "falling back to packet-derived/default state"
            )

    hinted = _newnpc_state_hint_by_model.get(model_id)
    if hinted is not None:
        return hinted & 0xFF
    if fallback in (0, 1, 2, 3):
        return fallback & 0xFF
    return 0


def _note_last_move_position(payload: bytes) -> None:
    """Track latest C->S move position for mode-0 popup -> MultiPortalId hinting."""
    global _last_move_pos_xyz
    if len(payload) < 12:
        return
    try:
        x, y, z = struct.unpack_from("<fff", payload, 0)
    except struct.error:
        return
    if not (math.isfinite(x) and math.isfinite(y) and math.isfinite(z)):
        return
    with _transport_context_lock:
        _last_move_pos_xyz = (float(x), float(y), float(z))


def _remember_mode0_popup_multiportal_hint(payload: bytes) -> None:
    """On mode-0 popup question, infer active MultiPortalId from nearest portal position."""
    global _mode0_popup_multiportal_hint_id
    global _mode0_popup_multiportal_hint_deadline

    if len(payload) != 5:
        return
    mode = int(payload[0]) & 0xFF
    token = struct.unpack_from("<I", payload, 1)[0]
    if mode != 0 or token != 0:
        return

    with _transport_context_lock:
        _mode0_popup_multiportal_hint_id = None
        _mode0_popup_multiportal_hint_deadline = 0.0

    with _transport_context_lock:
        move_pos = _last_move_pos_xyz
    if move_pos is None or not _field_multiportal_hints:
        return

    mx, my, mz = move_pos
    best_mid: int | None = None
    best_dist2: float = float("inf")
    for hint in _field_multiportal_hints:
        dx = mx - hint.x
        dy = my - hint.y
        dz = mz - hint.z
        dist2 = dx * dx + dy * dy + dz * dz
        if dist2 < best_dist2:
            best_dist2 = dist2
            best_mid = hint.multiportal_id

    if best_mid is None:
        return
    best_dist = math.sqrt(max(0.0, best_dist2))
    if best_dist > _MODE0_POPUP_HINT_MAX_DISTANCE:
        return

    with _transport_context_lock:
        _mode0_popup_multiportal_hint_id = int(best_mid) & 0xFFFFFFFF
        _mode0_popup_multiportal_hint_deadline = time.monotonic() + _MODE0_POPUP_HINT_TTL_S

    msg = (
        "MODE0 popup context hint: inferred MultiPortalId "
        f"{best_mid} from latest move pos=({mx:.3f},{my:.3f},{mz:.3f}), "
        f"distance={best_dist:.3f}"
    )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _get_mode0_popup_multiportal_hint() -> int | None:
    """Return active MultiPortalId hint inferred for mode-0 popup answers."""
    with _transport_context_lock:
        hint_id = _mode0_popup_multiportal_hint_id
        deadline = _mode0_popup_multiportal_hint_deadline
    if hint_id is None or deadline <= 0.0:
        return None
    if time.monotonic() > deadline:
        return None
    return int(hint_id) & 0xFFFFFFFF


def _clear_mode0_popup_multiportal_hint() -> None:
    global _mode0_popup_multiportal_hint_id
    global _mode0_popup_multiportal_hint_deadline
    with _transport_context_lock:
        _mode0_popup_multiportal_hint_id = None
        _mode0_popup_multiportal_hint_deadline = 0.0


def _arm_move_drop_after_popup_question(payload: bytes) -> None:
    """Arm a short C->S move drop window after portal-style popup question."""
    global _drop_move_after_popupquestion_deadline
    global _drop_move_after_popupquestion_armed
    global _drop_move_after_popupquestion_drop_count
    global _drop_move_after_popupquestion_ctx_mode
    global _drop_move_after_popupquestion_ctx_token
    global _drop_move_after_popupquestion_seen_transit_on
    global _drop_move_after_popupquestion_last_transit_on
    global _drop_animaupdate_after_transport_deadline
    global _drop_animaupdate_after_transport_remaining
    if _drop_move_after_popupquestion_window_s <= 0.0:
        return
    if len(payload) != 5:
        return
    mode = payload[0]
    token = struct.unpack_from("<I", payload, 1)[0]
    # Transport prompt variants observed in captures use mode/token mirror and map to MultiPortalId.
    if not _is_transport_popup_question_context(mode, token):
        return
    window_s = max(0.0, float(_drop_move_after_popupquestion_window_s))
    with _drop_move_after_popupquestion_lock:
        _drop_move_after_popupquestion_armed = True
        _drop_move_after_popupquestion_drop_count = 0
        _drop_move_after_popupquestion_ctx_mode = mode
        _drop_move_after_popupquestion_ctx_token = token
        _drop_move_after_popupquestion_seen_transit_on = False
        _drop_move_after_popupquestion_last_transit_on = -1
        _drop_move_after_popupquestion_deadline = time.monotonic() + window_s
    msg = (
        "ARM C->S move-drop window after S->C PKTPopupQuestion "
        f"(mode={mode}, token={token}, window={window_s:.3f}s)"
    )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _disarm_move_drop_after_popup_question(*, reason: str) -> None:
    """Disarm popup-question move-drop window and emit a summary note."""
    global _drop_move_after_popupquestion_deadline
    global _drop_move_after_popupquestion_armed
    global _drop_move_after_popupquestion_drop_count
    global _drop_move_after_popupquestion_ctx_mode
    global _drop_move_after_popupquestion_ctx_token
    global _drop_move_after_popupquestion_seen_transit_on
    global _drop_move_after_popupquestion_last_transit_on
    with _drop_move_after_popupquestion_lock:
        if not _drop_move_after_popupquestion_armed:
            return
        dropped = _drop_move_after_popupquestion_drop_count
        mode = _drop_move_after_popupquestion_ctx_mode
        token = _drop_move_after_popupquestion_ctx_token
        seen_transit = _drop_move_after_popupquestion_seen_transit_on
        last_transit = _drop_move_after_popupquestion_last_transit_on
        _drop_move_after_popupquestion_armed = False
        _drop_move_after_popupquestion_deadline = 0.0
        _drop_move_after_popupquestion_drop_count = 0
        _drop_move_after_popupquestion_ctx_mode = -1
        _drop_move_after_popupquestion_ctx_token = -1
        _drop_move_after_popupquestion_seen_transit_on = False
        _drop_move_after_popupquestion_last_transit_on = -1
    msg = (
        "DISARM C->S move-drop window after PKTPopupQuestion "
        f"(mode={mode}, token={token}, dropped_moves={dropped}, "
        f"seen_transit_on={int(seen_transit)}, last_transit_on={last_transit}, reason={reason})"
    )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _is_move_drop_after_popup_question_armed() -> bool:
    with _drop_move_after_popupquestion_lock:
        if not _drop_move_after_popupquestion_armed:
            return False
        return time.monotonic() <= _drop_move_after_popupquestion_deadline


def _has_transport_popup_guard_context_for_answer(payload: bytes) -> bool:
    """Return True when PKTPopupAnswer payload matches an armed transport popup context.

    Important: this intentionally does not enforce the move-drop deadline because users can
    keep the popup open longer than the guard window before clicking confirm.
    """
    return _get_transport_popup_guard_token_for_answer(payload) is not None


def _get_transport_popup_guard_token_for_answer(payload: bytes) -> int | None:
    """Return active popup-question token for this answer payload when transport guard is valid."""
    if len(payload) < 1:
        return None
    mode = int(payload[0]) & 0xFF
    with _drop_move_after_popupquestion_lock:
        if not _drop_move_after_popupquestion_armed:
            return None
        ctx_mode = int(_drop_move_after_popupquestion_ctx_mode) & 0xFF
        ctx_token = int(_drop_move_after_popupquestion_ctx_token) & 0xFFFFFFFF
        if ctx_mode != mode:
            return None
        if not _is_transport_popup_question_context(ctx_mode, ctx_token):
            return None
        return ctx_token


def _should_drop_move_after_popup_question() -> tuple[bool, int]:
    """Return (drop, count). Drop C->S move while popup guard window is active."""
    global _drop_move_after_popupquestion_deadline
    global _drop_move_after_popupquestion_armed
    global _drop_move_after_popupquestion_drop_count
    global _drop_move_after_popupquestion_ctx_mode
    global _drop_move_after_popupquestion_ctx_token
    global _drop_move_after_popupquestion_seen_transit_on
    global _drop_move_after_popupquestion_last_transit_on
    if _drop_move_after_popupquestion_window_s <= 0.0:
        return False, 0
    now = time.monotonic()
    with _drop_move_after_popupquestion_lock:
        if not _drop_move_after_popupquestion_armed:
            return False, 0
        # Transport popup flow is sensitive to both portal context and delayed user confirm.
        # Keep dropping moves until PKTPopupAnswer disarms the context.
        if _is_transport_popup_question_context(
            _drop_move_after_popupquestion_ctx_mode,
            _drop_move_after_popupquestion_ctx_token,
        ):
            _drop_move_after_popupquestion_drop_count += 1
            return True, _drop_move_after_popupquestion_drop_count
        if now > _drop_move_after_popupquestion_deadline:
            dropped = _drop_move_after_popupquestion_drop_count
            _drop_move_after_popupquestion_armed = False
            _drop_move_after_popupquestion_deadline = 0.0
            _drop_move_after_popupquestion_drop_count = 0
            _drop_move_after_popupquestion_ctx_mode = -1
            _drop_move_after_popupquestion_ctx_token = -1
            _drop_move_after_popupquestion_seen_transit_on = False
            _drop_move_after_popupquestion_last_transit_on = -1
            if dropped > 0:
                msg = (
                    "EXPIRE C->S move-drop window after PKTPopupQuestion "
                    f"(dropped_moves={dropped})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
            return False, 0
        _drop_move_after_popupquestion_drop_count += 1
        return True, _drop_move_after_popupquestion_drop_count


def _note_native_transit_on(route_u16: int) -> None:
    """Attach native C->S PKTTransitOn route to active popup guard context."""
    global _drop_move_after_popupquestion_seen_transit_on
    global _drop_move_after_popupquestion_last_transit_on
    with _drop_move_after_popupquestion_lock:
        if _drop_move_after_popupquestion_armed:
            _drop_move_after_popupquestion_seen_transit_on = True
            _drop_move_after_popupquestion_last_transit_on = int(route_u16) & 0xFFFF


def _arm_animaupdate_drop_after_transport(*, count: int = 1, window_s: float = 3.0) -> None:
    """After transport confirmation, drop immediate S->C PKTAnimaUpdate(s) to avoid post-TP client crash."""
    global _drop_animaupdate_after_transport_deadline
    global _drop_animaupdate_after_transport_remaining
    if count <= 0 or window_s <= 0.0:
        return
    with _drop_animaupdate_after_transport_lock:
        _drop_animaupdate_after_transport_remaining = int(count)
        _drop_animaupdate_after_transport_deadline = time.monotonic() + float(window_s)
    msg = (
        "ARM S->C PKTAnimaUpdate drop after transport "
        f"(count={count}, window={window_s:.3f}s)"
    )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)


def _consume_animaupdate_drop_after_transport() -> tuple[bool, int]:
    global _drop_animaupdate_after_transport_deadline
    global _drop_animaupdate_after_transport_remaining
    now = time.monotonic()
    with _drop_animaupdate_after_transport_lock:
        if _drop_animaupdate_after_transport_remaining <= 0:
            return False, 0
        if now > _drop_animaupdate_after_transport_deadline:
            _drop_animaupdate_after_transport_remaining = 0
            _drop_animaupdate_after_transport_deadline = 0.0
            return False, 0
        seq = _drop_animaupdate_after_transport_remaining
        _drop_animaupdate_after_transport_remaining -= 1
        if _drop_animaupdate_after_transport_remaining <= 0:
            _drop_animaupdate_after_transport_deadline = 0.0
        return True, seq


@dataclass
class _AnimaSeed:
    level: int
    current_hp: int
    max_hp: int


_anima_seed_by_obj: dict[int, _AnimaSeed] = {}


@dataclass
class _SessionSignals:
    saw_initgame: threading.Event
    saw_newzone: threading.Event

    @classmethod
    def create(cls) -> "_SessionSignals":
        return cls(saw_initgame=threading.Event(), saw_newzone=threading.Event())


def _parse_packet_id(value: str) -> int:
    try:
        packet_id = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Packet ID must be an integer (e.g. 0x01CF or 463)") from exc
    if not (0 <= packet_id <= 0xFFFF):
        raise argparse.ArgumentTypeError("Packet ID must fit in 16 bits")
    return packet_id


def _parse_packet_id_list(value: str) -> set[int]:
    ids: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        ids.add(_parse_packet_id(part))
    return ids


def _parse_u16(value: str) -> int:
    try:
        num = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Value must be an integer (e.g. 0x2F4C or 12108)") from exc
    if not (0 <= num <= 0xFFFF):
        raise argparse.ArgumentTypeError("Value must fit in 16 bits")
    return num


def _parse_u8(value: str) -> int:
    try:
        num = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Value must be an integer (e.g. 0x2 or 2)") from exc
    if not (0 <= num <= 0xFF):
        raise argparse.ArgumentTypeError("Value must fit in 8 bits")
    return num


def _parse_u16_list(value: str) -> set[int]:
    values: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        values.add(_parse_u16(part))
    return values


def _load_cn_map(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            if row[0].lstrip().startswith("#"):
                continue
            if len(row) < 2:
                continue
            account = row[0].strip()
            cn = row[1].strip()
            if not account or not cn:
                continue
            if account.lower() in {"account", "accountid"} and cn.lower() in {"cn", "netmarbleid"}:
                continue
            mapping[account.lower()] = cn
    return mapping


def _load_u16_map(path: Path) -> dict[int, int]:
    mapping: dict[int, int] = {}
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            if row[0].lstrip().startswith("#"):
                continue
            if len(row) < 2:
                continue
            src_raw = row[0].strip()
            dst_raw = row[1].strip()
            if not src_raw or not dst_raw:
                continue
            if src_raw.lower() in {"from", "src", "model", "model_from"} and dst_raw.lower() in {"to", "dst", "model_to"}:
                continue
            src = _parse_u16(src_raw)
            dst = _parse_u16(dst_raw)
            mapping[src] = dst
    return mapping


def _load_transport_link_selector_to_index_map(path: Path) -> dict[tuple[int, int], int]:
    """Load (MultiPortalId, client Site.Id selector) -> server destination index from Link section.

    `script/db/multiportalinfo.yml` keeps a `Link:` block where each entry:
      - `Id` is multi-portal id
      - `Destinations` is ordered Site.Id list used by client popup selection
    GameServer popup-answer path resolves by destination index, so we remap selector-by-id to
    selector-by-position for compatibility.
    """
    id_re = re.compile(r"^\s*-\s*Id:\s*(-?\d+)\s*$")
    dest_re = re.compile(r"^\s*Destinations:\s*(.*)$")
    mapping: dict[tuple[int, int], int] = {}
    in_link = False
    current_link_id: int | None = None

    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if not in_link:
                if line.strip() == "Link:":
                    in_link = True
                continue

            m_id = id_re.match(line)
            if m_id:
                current_link_id = int(m_id.group(1))
                continue

            if current_link_id is None:
                continue

            m_dest = dest_re.match(line)
            if not m_dest:
                continue

            tail = m_dest.group(1).strip()
            if not tail:
                current_link_id = None
                continue

            site_ids: list[int] = []
            for part in tail.split(","):
                token = part.strip()
                if not token:
                    continue
                try:
                    site_id = int(token)
                except ValueError:
                    continue
                if site_id < 0:
                    continue
                site_ids.append(site_id & 0xFF)

            if current_link_id >= 0:
                link_id = int(current_link_id) & 0xFFFFFFFF
                for idx, site_id in enumerate(site_ids):
                    if idx > 0xFF:
                        break
                    mapping[(link_id, site_id)] = idx & 0xFF

            current_link_id = None

    return mapping


def _load_transport_link_destinations_by_id(path: Path) -> dict[int, list[int]]:
    """Load ordered Link.Destinations list by MultiPortalId from script/db/multiportalinfo.yml."""
    id_re = re.compile(r"^\s*-\s*Id:\s*(-?\d+)\s*$")
    dest_re = re.compile(r"^\s*Destinations:\s*(.*)$")
    mapping: dict[int, list[int]] = {}
    in_link = False
    current_link_id: int | None = None

    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if not in_link:
                if line.strip() == "Link:":
                    in_link = True
                continue

            m_id = id_re.match(line)
            if m_id:
                try:
                    current_link_id = int(m_id.group(1))
                except ValueError:
                    current_link_id = None
                continue

            if current_link_id is None:
                continue

            m_dest = dest_re.match(line)
            if not m_dest:
                continue

            tail = m_dest.group(1).strip()
            site_ids: list[int] = []
            if tail:
                for part in tail.split(","):
                    token = part.strip()
                    if not token:
                        continue
                    try:
                        site_id = int(token)
                    except ValueError:
                        continue
                    if site_id < 0:
                        continue
                    site_ids.append(int(site_id) & 0xFF)

            if current_link_id >= 0:
                mapping[int(current_link_id) & 0xFFFFFFFF] = site_ids

            current_link_id = None

    return mapping


def _load_client_multiportal_site_meta(path: Path) -> dict[int, dict[str, int | float | None]]:
    """Load client Site table metadata by Site.Id from script/db/multiportalinfo.yml."""
    id_re = re.compile(r"^\s*-\s*Id:\s*(-?\d+)\s*$")
    zone_re = re.compile(r"^\s*ZoneId:\s*(-?\d+)\s*$")
    desc_re = re.compile(r"^\s*DescId:\s*(-?\d+)\s*$")
    pos_re = re.compile(r"^\s*Position:\s*([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s*$")
    sites: dict[int, dict[str, int | float | None]] = {}
    in_site = False
    current_site_id: int | None = None

    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            if stripped == "Site:":
                in_site = True
                current_site_id = None
                continue
            if stripped == "Link:":
                break
            if not in_site:
                continue

            m_id = id_re.match(line)
            if m_id:
                try:
                    sid = int(m_id.group(1))
                except ValueError:
                    current_site_id = None
                    continue
                if sid < 0:
                    current_site_id = None
                    continue
                current_site_id = int(sid) & 0xFF
                sites[current_site_id] = {
                    "zone": None,
                    "desc": None,
                    "x": None,
                    "z": None,
                }
                continue

            if current_site_id is None:
                continue

            m_zone = zone_re.match(line)
            if m_zone:
                try:
                    zone_id = int(m_zone.group(1))
                except ValueError:
                    zone_id = None
                sites[current_site_id]["zone"] = zone_id
                continue

            m_desc = desc_re.match(line)
            if m_desc:
                try:
                    desc_id = int(m_desc.group(1))
                except ValueError:
                    desc_id = None
                sites[current_site_id]["desc"] = desc_id
                continue

            m_pos = pos_re.match(line)
            if m_pos:
                try:
                    px = float(m_pos.group(1))
                    pz = float(m_pos.group(3))
                except ValueError:
                    continue
                sites[current_site_id]["x"] = px
                sites[current_site_id]["z"] = pz
                continue

    return sites


def _load_server_multiportal_link_destinations(
    path: Path,
) -> dict[int, list[dict[str, int | float | None]]]:
    """Load GameServer MultiPortal link destinations from C:\\PriusServer\\Server_Bin\\data\\MultiPortalInfo.yaml.

    Server file uses:
      - Id: <MultiPortalId>
        Destinations:
          - Index: <n>
            ZoneId: <zone>
            Position: <x> <y> <z>
            DescId: <desc>
    """
    id_re = re.compile(r"^\s*-\s*Id:\s*(-?\d+)\s*$")
    destinations_re = re.compile(r"^\s*Destinations:\s*$")
    index_re = re.compile(r"^\s*-\s*Index:\s*(-?\d+)\s*$")
    zone_re = re.compile(r"^\s*ZoneId:\s*(-?\d+)\s*$")
    desc_re = re.compile(r"^\s*DescId:\s*(-?\d+)\s*$")
    pos_re = re.compile(r"^\s*Position:\s*([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s*$")

    links: dict[int, list[dict[str, int | float | None]]] = {}
    current_link_id: int | None = None
    in_destinations = False
    current_dest: dict[str, int | float | None] | None = None

    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")

            m_link_id = id_re.match(line)
            if m_link_id:
                try:
                    raw_link_id = int(m_link_id.group(1))
                except ValueError:
                    current_link_id = None
                    in_destinations = False
                    current_dest = None
                    continue
                if raw_link_id < 0:
                    current_link_id = None
                    in_destinations = False
                    current_dest = None
                    continue
                current_link_id = int(raw_link_id) & 0xFFFFFFFF
                links.setdefault(current_link_id, [])
                in_destinations = False
                current_dest = None
                continue

            if current_link_id is None:
                continue

            if destinations_re.match(line):
                in_destinations = True
                current_dest = None
                continue

            if not in_destinations:
                continue

            m_index = index_re.match(line)
            if m_index:
                try:
                    raw_index = int(m_index.group(1))
                except ValueError:
                    current_dest = None
                    continue
                if raw_index < 0:
                    current_dest = None
                    continue
                current_dest = {
                    "index": int(raw_index) & 0xFF,
                    "zone": None,
                    "desc": None,
                    "x": None,
                    "z": None,
                }
                links[current_link_id].append(current_dest)
                continue

            if current_dest is None:
                continue

            m_zone = zone_re.match(line)
            if m_zone:
                try:
                    current_dest["zone"] = int(m_zone.group(1))
                except ValueError:
                    current_dest["zone"] = None
                continue

            m_desc = desc_re.match(line)
            if m_desc:
                try:
                    current_dest["desc"] = int(m_desc.group(1))
                except ValueError:
                    current_dest["desc"] = None
                continue

            m_pos = pos_re.match(line)
            if m_pos:
                try:
                    current_dest["x"] = float(m_pos.group(1))
                    current_dest["z"] = float(m_pos.group(3))
                except ValueError:
                    current_dest["x"] = None
                    current_dest["z"] = None
                continue

    return links


def _build_transport_link_selector_maps_from_client_server(
    *,
    client_path: Path,
    server_path: Path,
) -> tuple[dict[tuple[int, int], int], dict[tuple[int, int], int], dict[int, list[int]], int, int]:
    """Build selector maps using client Site selectors mapped onto server destination indexes."""
    client_links = _load_transport_link_destinations_by_id(client_path)
    client_sites = _load_client_multiportal_site_meta(client_path)
    server_links = _load_server_multiportal_link_destinations(server_path)

    selector_map: dict[tuple[int, int], int] = {}
    desc_map: dict[tuple[int, int], int] = {}
    link_dests: dict[int, list[int]] = {}
    matched = 0
    unmatched = 0

    for link_id, dests in server_links.items():
        link_dests[int(link_id) & 0xFFFFFFFF] = [int(d.get("index", 0)) & 0xFF for d in dests]

    for link_id, site_ids in client_links.items():
        sid = int(link_id) & 0xFFFFFFFF
        server_dests = server_links.get(sid)
        if not server_dests:
            continue

        by_zone_desc: dict[tuple[int, int], list[dict[str, int | float | None]]] = {}
        by_zone: dict[int, list[dict[str, int | float | None]]] = {}
        for d in server_dests:
            zone = d.get("zone")
            desc = d.get("desc")
            if isinstance(zone, int):
                by_zone.setdefault(zone, []).append(d)
                if isinstance(desc, int):
                    by_zone_desc.setdefault((zone, desc), []).append(d)

        for site_id in site_ids:
            site_key = int(site_id) & 0xFF
            meta = client_sites.get(site_key)
            if not meta:
                continue

            zone = meta.get("zone")
            desc = meta.get("desc")
            x = meta.get("x")
            z = meta.get("z")
            chosen: dict[str, int | float | None] | None = None

            # Primary: exact zone+desc match (server authority for index positions).
            if isinstance(zone, int) and isinstance(desc, int):
                candidates = by_zone_desc.get((zone, desc), [])
                if len(candidates) == 1:
                    chosen = candidates[0]
                elif len(candidates) > 1 and isinstance(x, float) and isinstance(z, float):
                    chosen = min(
                        candidates,
                        key=lambda d: (
                            ((float(d.get("x")) - x) ** 2 + (float(d.get("z")) - z) ** 2)
                            if isinstance(d.get("x"), float) and isinstance(d.get("z"), float)
                            else 1e18
                        ),
                    )

            # Secondary: nearest coordinate in same zone.
            if chosen is None and isinstance(zone, int) and isinstance(x, float) and isinstance(z, float):
                zone_candidates = [
                    d
                    for d in by_zone.get(zone, [])
                    if isinstance(d.get("x"), float) and isinstance(d.get("z"), float)
                ]
                if zone_candidates:
                    best = min(
                        zone_candidates,
                        key=lambda d: (float(d.get("x")) - x) ** 2 + (float(d.get("z")) - z) ** 2,
                    )
                    dist2 = (float(best.get("x")) - x) ** 2 + (float(best.get("z")) - z) ** 2
                    if dist2 <= (450.0 * 450.0):
                        chosen = best

            # Tertiary: unique desc match within this link.
            if chosen is None and isinstance(desc, int):
                desc_candidates = [d for d in server_dests if d.get("desc") == desc]
                if len(desc_candidates) == 1:
                    chosen = desc_candidates[0]

            if chosen is None:
                unmatched += 1
                continue

            idx_raw = chosen.get("index")
            if not isinstance(idx_raw, int):
                unmatched += 1
                continue
            idx = int(idx_raw) & 0xFF
            selector_map[(sid, site_key)] = idx
            matched += 1

            if isinstance(desc, int) and 0 <= desc <= 0xFF:
                desc_key = (sid, int(desc) & 0xFF)
                if desc_key not in desc_map:
                    desc_map[desc_key] = idx

    return selector_map, desc_map, link_dests, matched, unmatched


def _load_transport_link_desc_selector_to_index_map(path: Path) -> dict[tuple[int, int], int]:
    """Load (MultiPortalId, client DescId selector) -> destination index from script/db/multiportalinfo.yml."""
    id_re = re.compile(r"^\s*-\s*Id:\s*(-?\d+)\s*$")
    desc_re = re.compile(r"^\s*DescId:\s*(-?\d+)\s*$")
    dest_re = re.compile(r"^\s*Destinations:\s*(.*)$")
    site_desc_map: dict[int, int] = {}
    mapping: dict[tuple[int, int], int] = {}

    in_site = False
    in_link = False
    current_site_id: int | None = None
    current_link_id: int | None = None

    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()

            if stripped == "Site:":
                in_site = True
                in_link = False
                current_site_id = None
                current_link_id = None
                continue
            if stripped == "Link:":
                in_link = True
                in_site = False
                current_site_id = None
                current_link_id = None
                continue

            if in_site:
                m_id = id_re.match(line)
                if m_id:
                    try:
                        current_site_id = int(m_id.group(1))
                    except ValueError:
                        current_site_id = None
                    continue

                if current_site_id is None:
                    continue

                m_desc = desc_re.match(line)
                if not m_desc:
                    continue
                try:
                    desc_id = int(m_desc.group(1))
                except ValueError:
                    continue
                if current_site_id >= 0 and desc_id >= 0:
                    site_desc_map[current_site_id & 0xFF] = desc_id & 0xFFFF
                continue

            if in_link:
                m_id = id_re.match(line)
                if m_id:
                    try:
                        current_link_id = int(m_id.group(1))
                    except ValueError:
                        current_link_id = None
                    continue

                if current_link_id is None:
                    continue

                m_dest = dest_re.match(line)
                if not m_dest:
                    continue
                tail = m_dest.group(1).strip()
                if not tail:
                    current_link_id = None
                    continue

                site_ids: list[int] = []
                for part in tail.split(","):
                    token = part.strip()
                    if not token:
                        continue
                    try:
                        site_id = int(token)
                    except ValueError:
                        continue
                    if site_id < 0:
                        continue
                    site_ids.append(site_id & 0xFF)

                if current_link_id >= 0:
                    link_id = int(current_link_id) & 0xFFFFFFFF
                    for idx, site_id in enumerate(site_ids):
                        if idx > 0xFF:
                            break
                        desc_id = site_desc_map.get(site_id)
                        if desc_id is None or not (0 <= desc_id <= 0xFF):
                            continue
                        mapping[(link_id, int(desc_id) & 0xFF)] = idx & 0xFF
                current_link_id = None

    return mapping


def _resolve_transport_popup_answer_selector(
    *,
    multiportal_id: int,
    answer_lo: int,
) -> tuple[int, str, int | None, int | None, int | None]:
    """Resolve popup selector into server destination index for one transport link.

    Returns:
      - emit_answer: value to send as payload[1] in compatibility 0x00E3
      - mapped_src: one of `index-keep`, `site-id`, `desc-id`, `none`
      - link_dest_count: number of destinations for this link if known
      - mapped_index_site: site-id remap result (for diagnostics)
      - mapped_index_desc: desc-id remap result (for diagnostics)

    Important behavior:
      - Prefer explicit Site.Id remap when available.
      - Then prefer DescId remap when available.
      - Only keep raw answer as destination index when no id-based remap matches.
    """
    link_id = int(multiportal_id) & 0xFFFFFFFF
    answer_u8 = int(answer_lo) & 0xFF
    mapped_index_site = _transport_link_selector_to_index_map.get((link_id, answer_u8))
    mapped_index_desc = _transport_link_desc_selector_to_index_map.get((link_id, answer_u8))
    dests = _transport_link_destinations_by_id.get(link_id)
    link_dest_count: int | None = None
    if dests is not None:
        link_dest_count = len(dests)

    if mapped_index_site is not None:
        return int(mapped_index_site) & 0xFF, "site-id", link_dest_count, mapped_index_site, mapped_index_desc
    if mapped_index_desc is not None:
        return int(mapped_index_desc) & 0xFF, "desc-id", link_dest_count, mapped_index_site, mapped_index_desc
    if link_dest_count is not None and 0 <= answer_u8 < link_dest_count:
        return answer_u8, "index-keep", link_dest_count, mapped_index_site, mapped_index_desc
    return answer_u8, "none", link_dest_count, mapped_index_site, mapped_index_desc


def _load_field_multiportal_hints(path: Path) -> list[_PortalMultiHint]:
    """Load source-portal positions (zone0 Field_Field) for mode-0 popup hinting."""
    name_re = re.compile(r"^\s*-\s*Name:\s*")
    trans_re = re.compile(r"^\s*Translation:\s*(.+)$")
    mid_re = re.compile(r"^\s*MultiPortalId:\s*(-?\d+)\s*$")
    hints: list[_PortalMultiHint] = []
    pending_translation: tuple[float, float, float] | None = None

    with path.open("r", encoding="utf-8-sig", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if name_re.match(line):
                pending_translation = None
                continue

            m_trans = trans_re.match(line)
            if m_trans:
                parts = m_trans.group(1).strip().split()
                if len(parts) >= 3:
                    try:
                        tx = float(parts[0])
                        ty = float(parts[1])
                        tz = float(parts[2])
                    except ValueError:
                        pending_translation = None
                    else:
                        pending_translation = (tx, ty, tz)
                else:
                    pending_translation = None
                continue

            m_mid = mid_re.match(line)
            if not m_mid or pending_translation is None:
                continue

            try:
                multiportal_id = int(m_mid.group(1))
            except ValueError:
                pending_translation = None
                continue
            if multiportal_id < 0:
                pending_translation = None
                continue
            tx, ty, tz = pending_translation
            hints.append(
                _PortalMultiHint(
                    multiportal_id=int(multiportal_id) & 0xFFFFFFFF,
                    x=float(tx),
                    y=float(ty),
                    z=float(tz),
                )
            )
            pending_translation = None

    return hints


def _lookup_cn(account: str) -> str | None:
    cn = _cn_map.get(account.lower())
    if cn:
        return cn
    return _cn_default


def _parse_word_string(payload: bytes, offset: int) -> tuple[bytes, int] | None:
    if offset + 2 > len(payload):
        return None
    length = struct.unpack_from("<H", payload, offset)[0]
    offset += 2
    if offset + length > len(payload):
        return None
    data = payload[offset:offset + length]
    return data, offset + length


def _looks_like_point4_bytes(payload: bytes, offset: int) -> bool:
    """Heuristic check for a plausible cPoint4 at payload[offset:]."""
    if offset + 16 > len(payload):
        return False
    try:
        x, y, z, w = struct.unpack_from("<ffff", payload, offset)
    except struct.error:
        return False
    for v in (x, y, z, w):
        if not math.isfinite(v):
            return False
        # Loose bounds: world/object coordinates can be large, but nonsense should be filtered out.
        if abs(v) > 1_000_000:
            return False
    return True


def _capture_identity_for_billing(payload: bytes) -> None:
    """Extract account/CN from PKTIdentity payload and store for billing inserts."""
    global _billing_account, _billing_cn
    if not _billing_insert:
        return
    parsed = _parse_word_string(payload, 0)
    if parsed is None:
        return
    account_raw, offset = parsed
    parsed = _parse_word_string(payload, offset)
    if parsed is None:
        return
    cn_raw, _ = parsed
    try:
        account = account_raw.decode("utf-8", errors="replace").rstrip("\x00")
        cn = cn_raw.decode("utf-8", errors="replace").rstrip("\x00")
    except Exception:
        return
    if account:
        _billing_account = account
    if cn:
        _billing_cn = cn
    if account or cn:
        print(f"[game-proxy] BILLING-IDENTITY: captured account={_billing_account!r} cn={_billing_cn!r}")


def _billing_lookup_cn(account_id: str) -> str:
    """Look up the real CN (Netmarble ID) from PRIUS_ACCOUNT for a given AccountId."""
    safe_account = account_id.replace("'", "''")[:50]
    sql = f"SET NOCOUNT ON; SELECT CN FROM PRIUS_ACCOUNT.dbo.Account WHERE AccountId = '{safe_account}'"
    try:
        result = subprocess.run(
            ["sqlcmd", "-S", "localhost", "-d", "PRIUS_ACCOUNT", "-Q", sql, "-W", "-h", "-1"],
            capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=10,
        )
        if result.returncode == 0:
            cn = result.stdout.strip().split("\n")[0].strip()
            if cn and cn != "NULL":
                print(f"[game-proxy] BILLING-CN-LOOKUP: account={safe_account} -> cn={cn!r}")
                return cn
    except Exception as e:
        print(f"[game-proxy] BILLING-CN-LOOKUP EXCEPTION: {e}")
    return ""


def _query_shop_template_rows(shop_id: int) -> list[tuple[int, int, int]]:
    sql = (
        "SET NOCOUNT ON; "
        "SELECT ItemClass, [Type], [Count] "
        "FROM PRIUS_MANAGEMENT.dbo.Shop_Template "
        f"WHERE ShopId={int(shop_id)}"
    )
    try:
        result = subprocess.run(
            ["sqlcmd", "-S", "localhost", "-d", "PRIUS_MANAGEMENT", "-Q", sql, "-W", "-h", "-1", "-s", "|"],
            capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=10,
        )
    except Exception as e:
        print(f"[game-proxy] PREMIUM-TEMPLATE-QUERY EXCEPTION: shop_id={shop_id} err={e}")
        return []

    if result.returncode != 0:
        print(
            f"[game-proxy] PREMIUM-TEMPLATE-QUERY FAIL: shop_id={shop_id} rc={result.returncode} "
            f"stderr={result.stderr.strip()}"
        )
        return []

    rows: list[tuple[int, int, int]] = []
    for line in result.stdout.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        try:
            item_class = int(parts[0])
            item_type = int(parts[1])
            item_count = int(parts[2])
        except ValueError:
            continue
        rows.append((item_class, item_type, item_count))
    return rows


def _sync_shop_template_for_shop_id(shop_id: int) -> bool:
    desired_rows = _premium_shop_item_templates_by_id.get(int(shop_id))
    if not desired_rows:
        return True

    with _premium_shop_template_sync_lock:
        if shop_id in _premium_shop_template_synced_ids:
            return True

        current_rows = _query_shop_template_rows(shop_id)
        if sorted(current_rows) == sorted(desired_rows):
            _premium_shop_template_synced_ids.add(shop_id)
            return True

        insert_values: list[str] = []
        for item_class, item_type, item_count in desired_rows:
            durability = 100 if item_class == 0 else 0
            insert_values.append(
                f"({int(shop_id)},{int(item_class)},{int(item_type)},{int(item_count)},"
                f"{int(durability)},0,0,'2050-01-01T01:01:01',0,0,0,0,'',0,0)"
            )

        sql = (
            "SET NOCOUNT ON; "
            "SET XACT_ABORT ON; "
            "BEGIN TRAN; "
            f"DELETE FROM PRIUS_MANAGEMENT.dbo.Shop_Template WHERE ShopId={int(shop_id)}; "
            "INSERT INTO PRIUS_MANAGEMENT.dbo.Shop_Template "
            "(ShopId, ItemClass, [Type], [Count], Durability, EnchantLevel, Rank, TimeLimitPoint, "
            "TimeLimitDuration, UseTimeLimit, MagicLevel, MagicCircle, [Options], Prefix, SealCount) "
            f"VALUES {','.join(insert_values)}; "
            "COMMIT TRAN;"
        )
        try:
            result = subprocess.run(
                ["sqlcmd", "-S", "localhost", "-d", "PRIUS_MANAGEMENT", "-Q", sql, "-W", "-h", "-1", "-b"],
                capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=15,
            )
        except Exception as e:
            print(f"[game-proxy] PREMIUM-TEMPLATE-SYNC EXCEPTION: shop_id={shop_id} err={e}")
            return False

        if result.returncode != 0:
            print(
                f"[game-proxy] PREMIUM-TEMPLATE-SYNC FAIL: shop_id={shop_id} rc={result.returncode} "
                f"stderr={result.stderr.strip()}"
            )
            return False

        verified_rows = _query_shop_template_rows(shop_id)
        if sorted(verified_rows) != sorted(desired_rows):
            print(
                f"[game-proxy] PREMIUM-TEMPLATE-SYNC VERIFY-FAIL: shop_id={shop_id} "
                f"desired={len(desired_rows)} actual={len(verified_rows)}"
            )
            return False

        _premium_shop_template_synced_ids.add(shop_id)
        msg = (
            f"PREMIUM-TEMPLATE-SYNC: shop_id={shop_id} rows={len(desired_rows)} "
            f"old_rows={len(current_rows)}"
        )
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return True


def _billing_insert_item_async(account_id: str, cn: str, shop_id: int) -> None:
    """Insert a BillingItem row via sqlcmd in a background thread."""
    def _do_insert():
        # Sanitize inputs to prevent SQL injection
        safe_account = account_id.replace("'", "''")[:50]
        # Look up real CN from Account table (PKTIdentity sends PC name, not CN)
        real_cn = _billing_lookup_cn(account_id)
        if not real_cn:
            print(f"[game-proxy] BILLING-INSERT: could not look up CN for {safe_account}, using fallback={cn!r}")
            real_cn = cn
        safe_cn = real_cn.replace("'", "''")[:12]
        if not _sync_shop_template_for_shop_id(shop_id):
            print(
                f"[game-proxy] BILLING-INSERT SKIP: shop_id={shop_id} "
                f"account={safe_account} cn={safe_cn} (failed to sync Shop_Template)"
            )
            return
        sql = (
            f"SET NOCOUNT ON; "
            f"IF EXISTS (SELECT 1 FROM PRIUS_MANAGEMENT.dbo.Shop_Template WHERE ShopId={int(shop_id)}) "
            f"BEGIN "
            f"  EXEC dbo.USP_BILLING_ITEM @Gu='A1', "
            f"  @AccountId='{safe_account}', @CN='{safe_cn}', "
            f"  @ItemId={int(shop_id)}, @Status=1, "
            f"  @BuyAccountId='{safe_account}', @BuyCN='{safe_cn}', "
            f"  @Service=0, @Price=0; "
            f"END "
            f"ELSE "
            f"BEGIN "
            f"  SELECT 0 AS Seq; "
            f"END"
        )
        try:
            result = subprocess.run(
                ["sqlcmd", "-S", "localhost", "-d", "PRIUS_BILLING", "-Q", sql, "-W"],
                capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=10,
            )
            stdout = result.stdout.strip()
            if result.returncode == 0:
                print(
                    f"[game-proxy] BILLING-INSERT OK: shop_id={shop_id} "
                    f"account={safe_account} cn={safe_cn} -> {stdout}"
                )
            else:
                print(
                    f"[game-proxy] BILLING-INSERT FAIL: rc={result.returncode} "
                    f"stderr={result.stderr.strip()}"
                )
            if _transform_logger:
                _transform_logger.log_note(
                    f"BILLING-INSERT: shop_id={shop_id} account={safe_account} "
                    f"cn={safe_cn} rc={result.returncode}"
                )
        except Exception as e:
            print(f"[game-proxy] BILLING-INSERT EXCEPTION: {e}")

    t = threading.Thread(target=_do_insert, daemon=True)
    t.start()


def _billing_insert_item_sync(account_id: str, cn: str, shop_id: int) -> int:
    """Insert a BillingItem row synchronously and return the new Seq number."""
    safe_account = account_id.replace("'", "''")[:50]
    real_cn = _billing_lookup_cn(account_id)
    if not real_cn:
        print(f"[game-proxy] BILLING-INSERT-SYNC: could not look up CN for {safe_account}, using fallback={cn!r}")
        real_cn = cn
    safe_cn = real_cn.replace("'", "''")[:12]
    if not _sync_shop_template_for_shop_id(shop_id):
        print(
            f"[game-proxy] BILLING-INSERT-SYNC SKIP: shop_id={shop_id} "
            f"account={safe_account} cn={safe_cn} (failed to sync Shop_Template)"
        )
        return 0
    sql = (
        f"SET NOCOUNT ON; "
        f"IF EXISTS (SELECT 1 FROM PRIUS_MANAGEMENT.dbo.Shop_Template WHERE ShopId={int(shop_id)}) "
        f"BEGIN "
        f"  EXEC dbo.USP_BILLING_ITEM @Gu='A1', "
        f"  @AccountId='{safe_account}', @CN='{safe_cn}', "
        f"  @ItemId={int(shop_id)}, @Status=1, "
        f"  @BuyAccountId='{safe_account}', @BuyCN='{safe_cn}', "
        f"  @Service=0, @Price=0; "
        f"END "
        f"ELSE "
        f"BEGIN "
        f"  SELECT 0 AS Seq; "
        f"END"
    )
    try:
        result = subprocess.run(
            ["sqlcmd", "-S", "localhost", "-d", "PRIUS_BILLING", "-Q", sql, "-W", "-h", "-1"],
            capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=10,
        )
        if result.returncode == 0:
            # USP_BILLING_ITEM @Gu='A1' returns: SELECT SCOPE_IDENTITY() AS Seq
            # With -h -1 and SET NOCOUNT ON, first line should be the Seq + RET line
            lines = [l.strip() for l in result.stdout.strip().split("\n") if l.strip()]
            seq = 0
            for line in lines:
                try:
                    seq = int(line)
                    break
                except ValueError:
                    continue
            if seq <= 0:
                print(
                    f"[game-proxy] BILLING-INSERT-SYNC SKIP: shop_id={shop_id} "
                    f"account={safe_account} cn={safe_cn} (no Shop_Template mapping)"
                )
                return 0
            print(
                f"[game-proxy] BILLING-INSERT-SYNC OK: shop_id={shop_id} "
                f"account={safe_account} cn={safe_cn} seq={seq}"
            )
            if _transform_logger:
                _transform_logger.log_note(
                    f"BILLING-INSERT-SYNC: shop_id={shop_id} account={safe_account} "
                    f"cn={safe_cn} seq={seq}"
                )
            return seq
        else:
            print(
                f"[game-proxy] BILLING-INSERT-SYNC FAIL: rc={result.returncode} "
                f"stderr={result.stderr.strip()}"
            )
    except Exception as e:
        print(f"[game-proxy] BILLING-INSERT-SYNC EXCEPTION: {e}")
    return 0


def _set_last_premium_buy_shop_id(shop_id: int) -> None:
    global _last_premium_buy_shop_id
    with _last_premium_buy_lock:
        _last_premium_buy_shop_id = shop_id


def _consume_last_premium_buy_shop_id() -> int:
    global _last_premium_buy_shop_id
    with _last_premium_buy_lock:
        shop_id = _last_premium_buy_shop_id
        _last_premium_buy_shop_id = 0
        return shop_id


def _billing_query_pending_items(account_id: str) -> list:
    """Query PRIUS_BILLING for pending BillingItems (Status=1).

    Returns a list of dicts: [{seq, item_id, buy_account_id, memo}, ...]
    Each dict has the fields needed to build cPremiumShoppingData.
    """
    real_cn = _billing_lookup_cn(account_id)
    if not real_cn:
        return []
    safe_account = account_id.replace("'", "''")[:50]
    safe_cn = real_cn.replace("'", "''")[:12]
    sql = (
        f"SET NOCOUNT ON; "
        f"SELECT Seq, ItemId, BuyAccountId, Memo "
        f"FROM dbo.BillingItem "
        f"WHERE AccountId='{safe_account}' AND CN='{safe_cn}' AND Status=1"
    )
    try:
        result = subprocess.run(
            ["sqlcmd", "-S", "localhost", "-d", "PRIUS_BILLING", "-Q", sql, "-W", "-h", "-1", "-s", "|"],
            capture_output=True, text=True, encoding="latin1", errors="ignore", timeout=10,
        )
        if result.returncode != 0:
            print(f"[game-proxy] BILLING-QUERY: sqlcmd failed rc={result.returncode}")
            return []
        items = []
        for line in result.stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            parts = line.split("|")
            if len(parts) < 2:
                continue
            try:
                seq = int(parts[0].strip())
                item_id = int(parts[1].strip())
                buy_acct = parts[2].strip() if len(parts) > 2 else ""
                memo = parts[3].strip() if len(parts) > 3 else ""
                if buy_acct == "NULL":
                    buy_acct = ""
                if memo == "NULL":
                    memo = ""
                items.append({"seq": seq, "item_id": item_id, "buy_account_id": buy_acct, "memo": memo})
            except (ValueError, IndexError):
                continue
        if items:
            synced_ids = 0
            sync_failures = 0
            for pending_shop_id in sorted({int(it.get("item_id", 0)) for it in items if int(it.get("item_id", 0)) > 0}):
                if _sync_shop_template_for_shop_id(pending_shop_id):
                    synced_ids += 1
                else:
                    sync_failures += 1
            print(f"[game-proxy] BILLING-QUERY: found {len(items)} pending items for {safe_account}")
            if sync_failures > 0:
                print(
                    "[game-proxy] BILLING-QUERY: Shop_Template sync issues for pending items "
                    f"(synced={synced_ids}, failed={sync_failures})"
                )
        return items
    except Exception as e:
        print(f"[game-proxy] BILLING-QUERY EXCEPTION: {e}")
        return []


def _build_shopping_data_bytes(items: list) -> bytes:
    """Build serialized cPremiumShoppingDataList bytes from billing items.

    Format: [u16 count] [item1] [item2] ...
    Each item (cPremiumShoppingData):
        [i64 serial_number] [u32 shop_id]
        [word-string buyer_account_id] [word-string buyer_pc_name] [word-string buyer_memo]
    """
    count = len(items)
    if count > 60000:
        count = 60000
        items = items[:60000]
    buf = struct.pack("<H", count)
    for item in items:
        serial = item["seq"]
        shop_id = item["item_id"]
        buyer_acct = item.get("buy_account_id", "").encode("utf-8", errors="replace")
        buyer_memo = item.get("memo", "").encode("utf-8", errors="replace")
        # serial_number (i64) + shop_id (u32)
        buf += struct.pack("<qI", serial, shop_id)
        # word-string buyer_account_id
        buf += struct.pack("<H", len(buyer_acct)) + buyer_acct
        # word-string buyer_pc_name (empty)
        buf += struct.pack("<H", 0)
        # word-string buyer_memo
        buf += struct.pack("<H", len(buyer_memo)) + buyer_memo
    return buf


def _rewrite_effect_add_packet_ids(payload: bytes) -> tuple[bytes, str] | None:
    """Rewrite S->C 0x0026 effect id (u16 @ offset 5) to client index space."""
    if len(payload) < 7:
        return None
    try:
        effect_id = struct.unpack_from("<H", payload, 5)[0]
    except struct.error:
        return None
    mapped_effect_id = _remap_effect_id_u16(effect_id)
    seeded_param_from = None
    seeded_param_to = None
    out = bytearray(payload)
    changed = False
    if mapped_effect_id != effect_id:
        struct.pack_into("<H", out, 5, mapped_effect_id)
        changed = True
    # Seed effect-param value for premium auto-recovery effects when legacy server
    # payload carries placeholder values (e.g. 0/0xFFFFFFFF/1000).
    # This is display-side only; gameplay logic remains server-side in Lua effects.
    seed = _effect_display_value_seed.get(effect_id)
    if seed is not None and len(out) >= 16:
        try:
            effect_param = struct.unpack_from("<I", out, 12)[0]
        except struct.error:
            effect_param = None
        if effect_param is not None and (
            effect_param == 0
            or effect_param == 0xFFFFFFFF
            or effect_param <= 1000
        ):
            struct.pack_into("<I", out, 12, int(seed) & 0xFFFFFFFF)
            seeded_param_from = effect_param
            seeded_param_to = int(seed) & 0xFFFFFFFF
            changed = True
    if not changed:
        return None
    try:
        obj_id = struct.unpack_from("<I", payload, 0)[0]
    except struct.error:
        obj_id = 0
    msg = (
        "REWRITE 0x0026 (PKTEffectAdd): "
        f"obj=0x{obj_id:08X}, effect_id={effect_id}->{mapped_effect_id}"
    )
    if seeded_param_to is not None:
        msg += f", effect_param={seeded_param_from}->{seeded_param_to}"
    return bytes(out), msg


def _rewrite_effect_remove_packet_ids(payload: bytes) -> tuple[bytes, str] | None:
    """Rewrite S->C 0x002A effect-id list (count u8 @ 4, u16 IDs @ 5..)."""
    if len(payload) < 7:
        return None
    count = int(payload[4]) & 0xFF
    max_count = max(0, (len(payload) - 5) // 2)
    if count <= 0 or max_count <= 0:
        return None
    if count > max_count:
        count = max_count

    out = bytearray(payload)
    remapped = 0
    mapped_pairs: list[str] = []
    for idx in range(count):
        ofs = 5 + (idx * 2)
        if ofs + 2 > len(payload):
            break
        try:
            effect_id = struct.unpack_from("<H", payload, ofs)[0]
        except struct.error:
            continue
        mapped_effect_id = _remap_effect_id_u16(effect_id)
        if mapped_effect_id == effect_id:
            continue
        struct.pack_into("<H", out, ofs, mapped_effect_id)
        remapped += 1
        if len(mapped_pairs) < 5:
            mapped_pairs.append(f"{effect_id}->{mapped_effect_id}")
    if remapped <= 0:
        return None

    try:
        obj_id = struct.unpack_from("<I", payload, 0)[0]
    except struct.error:
        obj_id = 0
    msg = (
        "REWRITE 0x002A (PKTEffectRemove): "
        f"obj=0x{obj_id:08X}, remapped={remapped}/{count}, "
        f"pairs={';'.join(mapped_pairs)}"
    )
    return bytes(out), msg


def _rewrite_simplepc_equipment_map_jp_to_kr(payload: bytes) -> tuple[bytes, str] | None:
    """Append the KR-only empty word-string to cSimplePCData equipment entries."""
    if len(payload) < 32:
        return None

    pos = 4  # obj_id
    parsed = _parse_word_string(payload, pos)
    if parsed is None:
        return None
    _, pos = parsed

    # cPCExterior(7) + state(u8) + level(u16)
    if pos + 7 + 1 + 2 + 1 > len(payload):
        return None
    pos += 7
    pos += 1
    pos += 2

    # Small preview map before the equipment map: [u8 count][count * (u8 key + u32 value)]
    preview_count = int(payload[pos]) & 0xFF
    pos += 1
    preview_len = preview_count * 5
    if pos + preview_len > len(payload):
        return None
    pos += preview_len

    equip_map_start = pos
    equip_count = int(payload[pos]) & 0xFF
    pos += 1
    if equip_count <= 0:
        return None

    out = bytearray(payload[: pos])
    for _ in range(equip_count):
        # Slot key (u16)
        if pos + 2 > len(payload):
            return None
        out += payload[pos : pos + 2]
        pos += 2

        # JP cSimpleItemData:
        #   u8 class, u16 type, 5x u8 scalars, u8 opt_count, opt_count * u32 option_ids
        item_start = pos
        if pos + 1 + 2 + 5 + 1 > len(payload):
            return None
        pos += 1 + 2 + 5 + 1
        opt_count = int(payload[pos - 1]) & 0xFF
        opt_bytes = opt_count * 4
        if pos + opt_bytes > len(payload):
            return None
        pos += opt_bytes

        out += payload[item_start:pos]
        out += b"\x00\x00"  # KR cSimpleItemData::Read expects a trailing word-string.

    # After cSimpleItemDataMap, cSimplePCData immediately carries cPoint4.
    if not _looks_like_point4_bytes(payload, pos):
        return None

    out += payload[pos:]
    delta = len(out) - len(payload)
    if delta <= 0:
        return None

    msg = (
        "pc equipment map "
        f"{equip_count} item(s), len={len(payload)}->{len(out)}"
    )
    return bytes(out), msg


def _build_simplepc_minimal_stub_from_server(payload: bytes) -> tuple[bytes, str] | None:
    """Build a minimal KR-safe cSimplePCData from a JP server payload."""
    if len(payload) < 16:
        return None

    parsed = _parse_word_string(payload, 4)
    if parsed is None:
        return None
    _, name_end = parsed
    if name_end + 7 + 1 + 2 > len(payload):
        return None

    appearance_block = payload[name_end : name_end + 7]
    state_byte = payload[name_end + 7 : name_end + 8]
    level_word = payload[name_end + 8 : name_end + 10]

    point4_off: int | None = None
    point4_raw = b"\x00" * 16
    point4_source = "zero"
    best_score: int | None = None
    for off in range(max(0, name_end + 10), max(0, len(payload) - 15)):
        if not _looks_like_point4_bytes(payload, off):
            continue
        try:
            x, y, z, w = struct.unpack_from("<ffff", payload, off)
        except struct.error:
            continue
        score = 0
        score += off
        score += sum(4 for v in (x, y, z) if abs(v) > 1.0)
        if abs(w) <= 1000:
            score += 2
        if (
            abs(x) <= 50000
            and abs(y) <= 50000
            and abs(z) <= 50000
        ):
            score += 2
        if best_score is None or score > best_score:
            best_score = score
            point4_off = off
            point4_raw = payload[off : off + 16]

    guessed_w = 0.0
    if len(point4_raw) == 16:
        try:
            guessed_w = float(struct.unpack_from("<ffff", point4_raw, 0)[3])
        except struct.error:
            guessed_w = 0.0

    with _transport_context_lock:
        move_pos = _last_move_pos_xyz
    if move_pos is not None:
        mx, my, mz = move_pos
        point4_raw = struct.pack("<ffff", float(mx), float(my), float(mz), float(guessed_w))
        point4_source = "last-move"
    elif point4_off is not None:
        point4_source = f"+0x{point4_off:X}"

    out = bytearray()
    out += payload[:4]       # obj_id
    out += payload[4:name_end]
    out += appearance_block  # trusted 7-byte appearance block
    out += state_byte
    out += level_word
    out += b"\x00"           # empty aux map
    out += b"\x00"           # empty equipment map
    out += point4_raw
    out += b"\x00"           # flag @ +0x68
    out += struct.pack("<I", 0)
    out += b"\x00\x00"       # empty word-string
    out += b"\x00\x00"       # empty word-string
    out += struct.pack("<I", 0)
    out += b"\x00"
    out += b"\x00\x00"       # empty word-string
    out += struct.pack("<H", 0)
    out += struct.pack("<H", 0)
    out += struct.pack("<I", 0)
    out += b"\x00"
    out += struct.pack("<H", 0)
    out += b"\x00"
    out += struct.pack("<H", 0xFFFF)
    out += struct.pack("<I", 1000)
    out += struct.pack("<I", 0)

    msg = (
        "pc minimal stub "
        f"{len(payload)}->{len(out)}"
    )
    msg += f", point4={point4_source}"
    return bytes(out), msg


def _rewrite_vehicle_summon_state_effect_ids(payload: bytes) -> tuple[bytes, str] | None:
    """Rewrite/normalize embedded cEffectDataList inside S->C 0x0120 (PKTNewVehicle)."""
    if len(payload) < 80:
        return None

    count_pos = -1
    effect_count = 0
    effect_entries_pos = -1

    # Observed 0x0120 (PKTNewVehicle) tail shape:
    #   [effect_count u8][count * cEffectData(11 bytes)]
    #   [u8 flag][u32][u32][word-string owner_name][72-byte fixed tail...]
    # Use backward shape checks to avoid false positives.
    for pos in range(max(0, len(payload) - 200), len(payload)):
        cnt = int(payload[pos]) & 0xFF
        if cnt > 64:
            continue
        entries_pos = pos + 1
        entries_len = cnt * ITEM_EFFECT_ENTRY_SIZE
        tail_pos = entries_pos + entries_len
        if tail_pos + 72 != len(payload):
            continue
        if tail_pos + 11 > len(payload):
            continue
        owner_len = struct.unpack_from("<H", payload, tail_pos + 9)[0]
        if owner_len > 32:
            continue
        if tail_pos + 11 + int(owner_len) > len(payload):
            continue
        count_pos = pos
        effect_count = cnt
        effect_entries_pos = entries_pos
        break

    if count_pos < 0 or effect_entries_pos < 0:
        return None

    observed_effect_ids: list[int] = []
    for idx in range(effect_count):
        ofs = effect_entries_pos + (idx * ITEM_EFFECT_ENTRY_SIZE)
        if ofs + 2 > len(payload):
            break
        try:
            effect_id = struct.unpack_from("<H", payload, ofs)[0]
        except struct.error:
            continue
        if len(observed_effect_ids) < 8:
            observed_effect_ids.append(int(effect_id) & 0xFFFF)

    out = bytearray(payload)
    changed = False
    notes: list[str] = []
    rewritten_count_pos = count_pos
    used_minimal_pc_stub = False

    # Wire layout confirmed from Prius.exe:
    #   u16 model
    #   cSimplePCData
    #   cEffectDataList
    #   bool
    #   cSimpleAnimaData
    #   cEffectDataList
    #   trailing 15-byte fixed block
    #
    # The backward shape probe above lands on the first effect list (the one after
    # cSimplePCData). The byte immediately after that list is the interstitial bool,
    # and the following bytes up to the final 15-byte block are exactly
    # `cSimpleAnimaData + cEffectDataList`.
    first_effect_end = effect_entries_pos + (effect_count * ITEM_EFFECT_ENTRY_SIZE)
    bool_off = first_effect_end
    anima_off = bool_off + 1
    fixed_tail_off = len(payload) - 15

    pc_bytes = payload[2:count_pos]
    first_effect_block = payload[count_pos:first_effect_end]
    bool_block = payload[bool_off:anima_off]
    embedded_anima = payload[anima_off:fixed_tail_off]
    fixed_tail = payload[fixed_tail_off:]

    rewritten_pc = _rewrite_simplepc_equipment_map_jp_to_kr(pc_bytes)
    if rewritten_pc is not None:
        pc_bytes, pc_note = rewritten_pc
        rewritten_count_pos = 2 + len(pc_bytes)
        changed = True
        notes.append(pc_note)
    else:
        minimal_pc = _build_simplepc_minimal_stub_from_server(pc_bytes)
        if minimal_pc is not None:
            pc_bytes, pc_note = minimal_pc
            rewritten_count_pos = 2 + len(pc_bytes)
            changed = True
            used_minimal_pc_stub = True
            notes.append(pc_note)

    if 0 <= anima_off < fixed_tail_off:
        orig_embedded_anima_len = len(embedded_anima)
        rewritten_anima = rewrite_pkt_newanima_jp_to_kr(
            embedded_anima,
            stub=_rewrite_newanima_stub,
        )
        if rewritten_anima != embedded_anima:
            embedded_anima = rewritten_anima
            changed = True
            notes.append(
                "embedded anima "
                + f"{orig_embedded_anima_len}->{len(rewritten_anima)}"
            )

    if changed:
        assembled = (
            payload[:2]
            + pc_bytes
            + first_effect_block
            + bool_block
            + embedded_anima
            + fixed_tail
        )
        out = bytearray(assembled)
    else:
        out = bytearray(payload)

    # Compatibility guard part 2:
    # cPKTNewVehicle trailing fixed fields are:
    #   <u16><u16><u32><u16><u16><u16><u8>
    # Keep embedded effect list unchanged (IDs in this packet are not item-buff
    # IDs), and only normalize the final legacy 7-byte trailer that is known to
    # trigger client instability in summon-finish flow.
    if len(out) >= 15:
        lead_off = len(out) - 15
        tail_off = len(out) - 7
        try:
            lead1, lead2 = struct.unpack_from("<HH", out, lead_off)
            tail1, tail2, tail3, tail4 = struct.unpack_from("<HHHB", out, tail_off)
        except struct.error:
            lead1 = lead2 = tail1 = tail2 = tail3 = tail4 = 0

        # Legacy packets can carry 0/0 in the first two words and only populate
        # the final tail words. Bridge without clamping so packet semantics stay
        # server-authored.
        if (int(lead1) <= 0 or int(lead2) <= 0) and (
            int(tail1) > 0 or int(tail2) > 0 or int(tail3) > 0 or int(tail4) > 0
        ):
            new_lead1 = int(lead1)
            new_lead2 = int(lead2)
            if new_lead1 <= 0:
                new_lead1 = max(1, int(tail1))
            if new_lead2 <= 0:
                new_lead2 = max(1, int(tail2))
            if new_lead1 != int(lead1) or new_lead2 != int(lead2):
                struct.pack_into("<HH", out, lead_off, new_lead1, new_lead2)
                changed = True
                notes.append(
                    f"lead bridge {int(lead1)}/{int(lead2)}->{new_lead1}/{new_lead2} "
                    f"from tail {int(tail1)}/{int(tail2)}"
                )

        trailer = bytes(out[tail_off:])
        if used_minimal_pc_stub:
            notes.append(f"tail preserve {trailer.hex()} under pc stub")
        elif trailer != b"\x00" * 7:
            out[tail_off:] = b"\x00" * 7
            changed = True
            notes.append(f"tail normalize {trailer.hex()}->00000000000000")

    if not changed:
        return None

    if effect_count > 0 and observed_effect_ids:
        notes.append(
            "keep effects "
            + f"{effect_count}, ids={','.join(str(x) for x in observed_effect_ids)}"
        )

    msg = (
        "REWRITE 0x0120 (PKTNewVehicle): "
        + ", ".join(notes)
        + f", len={len(payload)}->{len(out)}, count_pos={rewritten_count_pos}"
    )
    return bytes(out), msg

def _rewrite_vehicle_add_notify_packet(payload: bytes) -> tuple[bytes, str] | None:
    """Rewrite legacy JP 0x0246 payload (21-byte cVehicleData) into KR layout."""
    if len(payload) != 21:
        return None
    try:
        (
            model,
            speed_exp,
            hp_exp,
            summon_exp,
            speed_level,
            hp_level,
            summon_level,
            tiredness,
        ) = struct.unpack("<HIIIHHHB", payload)
    except struct.error:
        return None

    # KR client cVehicleData widens exp fields to u64 and appends two 8-byte
    # serializable fields (legacy JP payload does not include them).
    new_payload = struct.pack(
        "<HQQQHHHBQQ",
        int(model) & 0xFFFF,
        int(speed_exp) & 0xFFFFFFFF,
        int(hp_exp) & 0xFFFFFFFF,
        int(summon_exp) & 0xFFFFFFFF,
        int(speed_level) & 0xFFFF,
        int(hp_level) & 0xFFFF,
        int(summon_level) & 0xFFFF,
        int(tiredness) & 0xFF,
        0,
        0,
    )
    msg = (
        "REWRITE 0x0246 (PKTVehicleAddNotify): "
        f"legacy payload 21->{len(new_payload)} bytes "
        f"(model={model}, speedExp={speed_exp}, hpExp={hp_exp}, summonExp={summon_exp}, "
        f"levels={speed_level}/{hp_level}/{summon_level}, tiredness={tiredness})"
    )
    return new_payload, msg


def _extract_vehicle_model_from_add_notify_payload(payload: bytes) -> int | None:
    if len(payload) < 2:
        return None
    try:
        return int(struct.unpack_from("<H", payload, 0)[0]) & 0xFFFF
    except struct.error:
        return None


def _build_vehicle_add_notify_payload(
    *,
    model: int,
    speed_level: int,
    hp_level: int,
    summon_level: int,
) -> bytes:
    def _exp_for_level(level: int) -> int:
        # Match legacy server Vehicle table semantics:
        # exp at level L is cumulative sum of 50 * i for i in [1, L-1].
        l = max(1, int(level))
        return int((l - 1) * l * 25)

    speed_exp = _exp_for_level(speed_level)
    hp_exp = _exp_for_level(hp_level)
    summon_exp = _exp_for_level(summon_level)
    return struct.pack(
        "<HQQQHHHBQQ",
        int(model) & 0xFFFF,
        int(speed_exp) & 0xFFFFFFFFFFFFFFFF,
        int(hp_exp) & 0xFFFFFFFFFFFFFFFF,
        int(summon_exp) & 0xFFFFFFFFFFFFFFFF,
        int(speed_level) & 0xFFFF,
        int(hp_level) & 0xFFFF,
        int(summon_level) & 0xFFFF,
        0,
        0,
        0,
    )


def _queue_vehicle_add_notify_fallback_from_item_use(payload: bytes) -> str | None:
    """Fallback inject 0x0246 when vehicle tickets are consumed but server emits no notify."""
    global _last_injected_vehicle_model
    global _last_injected_vehicle_until
    global _last_server_vehicle_model
    global _last_server_vehicle_until
    global _vehicle_post_summon_drop_until
    global _last_selected_object_id
    global _last_selected_object_at
    global _vehicle_summon_state_drop_until
    global _vehicle_summon_drop_delobj_until
    global _vehicle_summon_drop_delobj_obj_id

    if len(payload) < 4 or not _vehicle_ticket_item_model_map:
        return None
    try:
        item_class = int(payload[1]) & 0xFF
        item_type = int(struct.unpack_from("<H", payload, 2)[0]) & 0xFFFF
    except struct.error:
        return None
    if item_class != 1:  # USEUP
        return None

    model = _vehicle_ticket_item_model_map.get(item_type)
    if model is None:
        return None
    model_u16 = int(model) & 0xFFFF
    now = time.monotonic()
    if _last_server_vehicle_until and now >= _last_server_vehicle_until:
        _last_server_vehicle_model = None
        _last_server_vehicle_until = 0.0
    if _last_server_vehicle_model is not None and now < _last_server_vehicle_until:
        if model_u16 == _last_server_vehicle_model:
            return (
                "SKIP INJECT S->C 0x0246 (PKTVehicleAddNotify): "
                f"server already sent model={model_u16} for item_type={item_type}"
            )

    speed_level, hp_level, summon_level = _vehicle_model_base_levels.get(
        model,
        (1, 1, 1),
    )
    notify_payload = _build_vehicle_add_notify_payload(
        model=model,
        speed_level=speed_level,
        hp_level=hp_level,
        summon_level=summon_level,
    )
    notify_packet = struct.pack("<H", PKT_VEHICLE_UPDATE_ID) + struct.pack("<I", len(notify_payload)) + notify_payload
    _pending_s2c_injected_packets.append(notify_packet)
    _last_injected_vehicle_model = model_u16
    _last_injected_vehicle_until = now + 2.0

    return (
        "INJECT S->C 0x0246 (PKTVehicleAddNotify): "
        f"fallback for vehicle ticket item_type={item_type}, model={model}, "
        f"levels={speed_level}/{hp_level}/{summon_level}"
    )


_CLIENT_KNOWN_OBJECT_PACKET_IDS: frozenset[int] = frozenset({
    0x0012,  # PKTNewPC
    0x0014,  # PKTNewNpc
    0x0015,  # PKTNewAnima
    0x0018,  # PKTNewGadget
    0x001C,
    0x001D,
    0x0026,
    0x002A,
    0x00EE,
    0x0124,
    PKT_VEHICLE_STATE_UPDATE_ID,
    PKT_VEHICLE_SUMMON_RESULT_ID,
})


def _rewrite_skill_update_notify_packet(payload: bytes) -> tuple[bytes, str] | None:
    """Convert and remap legacy PKTSkillUpdateNotify (0x00EA) skill slots.

    Server RE shows:
      u8   m_TargetType
      u16  m_GigasModel
      u8   count
      count * cSkillSlotData (22 bytes each)
    """
    if len(payload) < 4:
        return None

    target_type = payload[0]
    gigas_model = struct.unpack_from("<H", payload, 1)[0]
    count = int(payload[3])
    expected_len = 4 + (count * 22)
    if expected_len != len(payload):
        return None

    if count == 0:
        return None

    out = bytearray()
    out.extend(payload[0:4])
    remapped = 0
    for i in range(count):
        base = 4 + (i * 22)
        rec = payload[base : base + 22]
        server_skill_id = struct.unpack_from("<H", rec, 0)[0]
        client_skill_id = _remap_skill_id_u16(server_skill_id)
        if client_skill_id != server_skill_id:
            remapped += 1
            rec = struct.pack("<H", client_skill_id) + rec[2:]
        out.extend(_pack_client_skillslot_11_from_server_22(rec))

    msg = (
        "REWRITE S->C 0x00EA (PKTSkillUpdateNotify): converted cSkillSlotDataList 22->11 "
        f"(target_type={target_type}, gigas_model=0x{gigas_model:04X}, "
        f"count={count}, remapped={remapped}, {len(payload)}->{len(out)})"
    )
    return bytes(out), msg


def _rewrite_legacy_skill_result_packet(payload: bytes) -> tuple[bytes, str] | None:
    # Prius.exe maps 0x00DD to PKTSkillResult. Client RE shows a fixed 35-byte
    # prefix followed by cCombatDataListMap. Legacy GameServer packets share the
    # same fixed prefix but use an older tail format for the trailing map.
    # Build a client-valid scalar map for the common single-target hit shapes;
    # otherwise preserve the fixed prefix and fall back to an empty map.
    if len(payload) < SKILL_RESULT_FIXED_PREFIX_LEN:
        return None
    if len(payload) == SKILL_RESULT_FIXED_PREFIX_LEN + 1 and payload[-1] == 0:
        return None
    if _is_legacy_skill_result_nodmg_shape(payload):
        skill_key = struct.unpack_from("<H", payload, 0)[0]
        actor_obj = struct.unpack_from("<I", payload, 2)[0]
        target_obj = struct.unpack_from("<I", payload, 18)[0]
        detail = _describe_legacy_skill_result_tail(payload)
        msg = (
            "DROP S->C 0x00DD (PKTSkillResult): "
            f"suppress legacy nodmg shape {len(payload)}->0, "
            f"skill=0x{skill_key:04X}, "
            f"actor=0x{actor_obj:08X}, "
            f"target=0x{target_obj:08X}"
        )
        if detail:
            msg += f", {detail}"
        return b"", msg

    bridged = _build_client_skill_result_tail_from_legacy(payload)
    if bridged is not None:
        client_tail, bridge_detail = bridged
        new_payload = payload[:SKILL_RESULT_FIXED_PREFIX_LEN] + client_tail
        skill_key = struct.unpack_from("<H", payload, 0)[0]
        actor_obj = struct.unpack_from("<I", payload, 2)[0]
        target_obj = struct.unpack_from("<I", payload, 18)[0]
        detail = _describe_legacy_skill_result_tail(payload)
        msg = (
            "REWRITE 0x00DD (PKTSkillResult): "
            f"tail bridge {len(payload)}->{len(new_payload)}, "
            f"skill=0x{skill_key:04X}, "
            f"actor=0x{actor_obj:08X}, "
            f"target=0x{target_obj:08X}, "
            f"{bridge_detail}"
        )
        if detail:
            msg += f", {detail}"
        return new_payload, msg

    new_payload = payload[:SKILL_RESULT_FIXED_PREFIX_LEN] + b"\x00"
    skill_key = struct.unpack_from("<H", payload, 0)[0]
    actor_obj = struct.unpack_from("<I", payload, 2)[0]
    target_obj = struct.unpack_from("<I", payload, 18)[0]
    detail = _describe_legacy_skill_result_tail(payload)
    msg = (
        "REWRITE 0x00DD (PKTSkillResult): "
        f"tail normalize {len(payload)}->36, "
        f"skill=0x{skill_key:04X}, "
        f"actor=0x{actor_obj:08X}, "
        f"target=0x{target_obj:08X}, "
        f"drop_legacy_tail={len(payload) - SKILL_RESULT_FIXED_PREFIX_LEN}"
    )
    if detail:
        msg += f", {detail}"
    return new_payload, msg


def _build_motion_change_notify_packet(obj_id: int, motion_id: int) -> bytes:
    payload = struct.pack("<IH", int(obj_id) & 0xFFFFFFFF, int(motion_id) & 0xFFFF)
    return struct.pack("<H", PKT_MOTION_CHANGE_NOTIFY_ID) + struct.pack("<I", len(payload)) + payload


def _normalize_legacy_combat_motion_id(motion_id: int) -> int:
    motion_id = int(motion_id) & 0xFFFF
    # Legacy 0x003D uses a compact combat-motion range that does not line up
    # with the low-id 0x00EE motions observed in client-safe captures.
    # Normalize those legacy-only values into the closest known-good group.
    if 0x0049 <= motion_id <= 0x004F:
        return 0x004F
    if motion_id in (0x0050, 0x0051, 0x0052):
        return 0x0052
    if motion_id in (0x0053, 0x0054):
        return 0x0054
    if 0x0055 <= motion_id <= 0x005B:
        return 0x0056
    return motion_id


def _build_client_skill_result_tail_from_legacy(payload: bytes) -> tuple[bytes, str] | None:
    tail = payload[SKILL_RESULT_FIXED_PREFIX_LEN:]
    if not tail:
        return None
    count = tail[0]

    # Client RE:
    #   cCombatDataListMap = u8 count, repeated (u32 key + cCombatDataList)
    #   cCombatDataList    = u8 count, repeated cCombatData
    #   cTraitData         = u8 count, repeated (u8 trait_id + i32 value)
    #   cCombatData type 2 = u8 type, cTraitData, u8, u32, u16
    #
    # The common 55-byte JP hit tail lines up with client type-2 except for the
    # legacy subtype byte and the result-mode semantics. Normalize it to the
    # client shape but keep the original source+skill fields intact.
    if count == 1 and len(payload) == 55 and len(tail) >= 20:
        entry_target = struct.unpack_from("<I", tail, 1)[0]
        trait_id = tail[8]
        amount = struct.unpack_from("<I", tail, 9)[0]
        legacy_mode = tail[13]
        # The live 72-byte multi-entry tail (which is closer to the client
        # layout even though it is still not safe to forward raw) uses mode
        # 0x03 for the trait-delta entry. Using constructor default 0x04
        # suppresses the floating damage text; 0x00 produced MISS/BLOCK.
        client_mode = 3 if legacy_mode in (1, 2) else legacy_mode
        entry_source = struct.unpack_from("<I", tail, 14)[0]
        entry_skill = struct.unpack_from("<H", tail, 18)[0]
        client_tail = (
            struct.pack("<B", 1)
            + struct.pack("<I", entry_target)
            + struct.pack("<B", 1)
            + struct.pack("<B", 2)
            + struct.pack("<B", 1)
            + struct.pack("<B", trait_id)
            + struct.pack("<i", int(amount))
            + struct.pack("<B", client_mode)
            + struct.pack("<I", entry_source)
            + struct.pack("<H", entry_skill)
        )
        return (
            client_tail,
            "bridge[count=1,type=2,"
            f"map_key=0x{entry_target:08X},"
            f"trait_id=0x{trait_id:02X},"
            f"entry_skill=0x{entry_skill:04X},"
            f"entry_value={amount},"
            f"entry_mode=0x{client_mode:02X},"
            f"raw_mode=0x{legacy_mode:02X},"
            f"entry_source=0x{entry_source:08X}]",
        )

    # Do not bridge the legacy 72-byte multi tail yet.
    # The target-side half is effect-driven, and the server/client effect IDs do
    # not line up. Experimental type-5 bridging applied the wrong client buff and
    # could lock character control, so keep the outer safe fallback for now.

    if count == 1 and len(payload) == 50 and len(tail) >= 15:
        return None

    return None


def _is_legacy_skill_result_nodmg_shape(payload: bytes) -> bool:
    if len(payload) != 50:
        return False
    if len(payload) < SKILL_RESULT_FIXED_PREFIX_LEN + 15:
        return False
    tail = payload[SKILL_RESULT_FIXED_PREFIX_LEN:]
    if tail[0] != 1:
        return False
    if len(tail) < 15:
        return False
    # Legacy no-damage shape:
    # count=1, key=u32, kind=0x01, flags=01 00 00, source=u32, skill=u16
    return tail[5] == 0x01 and tail[6:9] == b"\x01\x00\x00"


def _describe_legacy_skill_result_tail(payload: bytes) -> str:
    tail = payload[SKILL_RESULT_FIXED_PREFIX_LEN:]
    if not tail:
        return ""
    count = tail[0]
    if len(payload) == 50 and len(tail) >= 15 and count == 1:
        target_obj = struct.unpack_from("<I", tail, 1)[0]
        kind = tail[5]
        flags = tail[6:9].hex()
        source_obj = struct.unpack_from("<I", tail, 9)[0]
        skill_u16 = struct.unpack_from("<H", tail, 13)[0]
        return (
            "legacy[count=1,type=nodmg,"
            f"entry_target=0x{target_obj:08X},"
            f"kind=0x{kind:02X},"
            f"flags={flags},"
            f"entry_source=0x{source_obj:08X},"
            f"entry_skill=0x{skill_u16:04X}]"
        )
    if len(payload) == 55 and len(tail) >= 20 and count == 1:
        target_obj = struct.unpack_from("<I", tail, 1)[0]
        kind = tail[5]
        flags = tail[6:9].hex()
        amount = struct.unpack_from("<I", tail, 9)[0]
        mode = tail[13]
        source_obj = struct.unpack_from("<I", tail, 14)[0]
        skill_u16 = struct.unpack_from("<H", tail, 18)[0]
        return (
            "legacy[count=1,type=damage,"
            f"entry_target=0x{target_obj:08X},"
            f"kind=0x{kind:02X},"
            f"flags={flags},"
            f"amount={amount},"
            f"mode=0x{mode:02X},"
            f"entry_source=0x{source_obj:08X},"
            f"entry_skill=0x{skill_u16:04X}]"
        )
    if len(payload) == 72 and len(tail) >= 37 and count == 2:
        first_obj = struct.unpack_from("<I", tail, 1)[0]
        last_skill = struct.unpack_from("<H", tail, len(tail) - 2)[0]
        return (
            "legacy[count=2,type=multi,"
            f"first_obj=0x{first_obj:08X},"
            f"tail_last_skill=0x{last_skill:04X},"
            f"tail={tail.hex()}]"
        )
    return f"legacy[count={count},tail={tail.hex()}]"


def _remember_client_known_object_id(packet_id: int, payload: bytes) -> None:
    """Track object IDs the client has plausibly instantiated or referenced."""
    if packet_id not in _CLIENT_KNOWN_OBJECT_PACKET_IDS or len(payload) < 4:
        return
    try:
        obj_id = struct.unpack_from("<I", payload, 0)[0]
    except struct.error:
        return
    if obj_id == 0:
        return
    _client_known_object_ids.add(int(obj_id) & 0xFFFFFFFF)


def transform_pkt_identity(payload: bytes) -> bytes:
    """Best-effort CN injection into PKTIdentity (0x000F).

    Assumes payload starts with:
      - account: word-string
      - cn/netmarbleId: word-string
      - remaining bytes: unchanged (session key / etc.)

    If this assumption is wrong for your build, keep --transform disabled.
    """
    parsed = _parse_word_string(payload, 0)
    if parsed is None:
        return payload
    account_raw, offset = parsed

    parsed = _parse_word_string(payload, offset)
    if parsed is None:
        return payload
    cn_raw, offset = parsed

    try:
        account = account_raw.decode("utf-8", errors="replace").rstrip("\x00")
    except Exception:
        return payload

    desired_cn = _lookup_cn(account)
    if not desired_cn:
        return payload

    if cn_raw:
        return payload

    print(f"[game-proxy] injecting CN for account={account} cn={desired_cn}")

    cn_bytes = desired_cn.encode("utf-8")
    rebuilt = bytearray()
    rebuilt += struct.pack("<H", len(account_raw)) + account_raw
    rebuilt += struct.pack("<H", len(cn_bytes)) + cn_bytes
    rebuilt += payload[offset:]
    return bytes(rebuilt)


def transform_pkt_pclist(payload: bytes) -> bytes:
    """Sanitize non-ASCII (JP) word-strings inside PKTPCList.

    KR client builds often choke on invalid multibyte sequences when the server sends JP strings.
    This keeps packet structure identical while replacing high-byte characters with '?'.
    """
    # Heuristic: only touch word-strings that look like multibyte text (no NULs, many bytes >= 0x80).
    # This avoids corrupting numeric fields.
    MAX_CANDIDATE_LEN = 60
    MIN_HIGH_RATIO = 0.50

    out = bytearray(payload)
    replaced = 0
    i = 0
    while i + 2 <= len(out):
        length = struct.unpack_from("<H", out, i)[0]
        if length == 0 or length > MAX_CANDIDATE_LEN:
            i += 1
            continue
        end = i + 2 + length
        if end > len(out):
            break
        segment = out[i + 2:end]
        if 0 in segment:
            i += 1
            continue
        high = sum(1 for b in segment if b >= 0x80)
        if high == 0 or (high / length) < MIN_HIGH_RATIO:
            i += 1
            continue

        for j in range(i + 2, end):
            if out[j] >= 0x80:
                out[j] = 0x3F  # '?'
        replaced += 1
        i = end

    if replaced:
        print(f"[game-proxy] sanitized {replaced} string(s) in PKTPCList")
    return bytes(out)


def _sanitize_bytes_ascii(data: bytes, *, replacement: int = 0x3F) -> bytes:
    """Replace bytes >= 0x80 with a single-byte replacement (default '?')."""
    if not data:
        return data
    if all(b < 0x80 for b in data):
        return data
    return bytes((b if b < 0x80 else replacement) for b in data)


def _build_word_string(data: bytes) -> bytes:
    if len(data) > 0xFFFF:
        raise ValueError("word-string too long")
    return struct.pack("<H", len(data)) + data


def transform_pkt_reconnect(payload: bytes, new_ip: str, new_port: int) -> bytes:
    """Rewrite IP:Port in PKTReconnect-style packets (0x000D).

    Observed payload format (login + entry):
      - code: 1 byte
      - ip: 4 bytes (big-endian dotted-quad)
      - port: 2 bytes LE
      - key: 4 bytes (opaque)
    """
    if len(payload) < 7:
        return payload

    code = payload[0]
    orig_ip_bytes = payload[1:5]
    orig_ip = ".".join(str(b) for b in orig_ip_bytes)
    orig_port = struct.unpack_from("<H", payload, 5)[0]

    new_ip_bytes = bytes(int(x) for x in new_ip.split("."))
    new_port_bytes = struct.pack("<H", new_port)

    new_payload = bytes([code]) + new_ip_bytes + new_port_bytes + payload[7:]
    if new_payload != payload:
        print(f"[game-proxy] REWRITE 0x000D: {orig_ip}:{orig_port} -> {new_ip}:{new_port} (code={code})")
    return new_payload


def rewrite_pkt_newnpc_jp_to_kr(payload: bytes) -> bytes:
    """Best-effort rewrite of JP GameServer PKTNewNpc (0x0014) to KR client format.

    KR Prius.exe expects:
      - cSimpleNpcData
        - u32
        - u16
        - u16
        - cTraitData (u8 count + count*(u8 + u32))
        - cPoint4 (4 floats)
        - cLootOwnerData (u8 + u32)
        - u32
        - u8
      - cEffectDataList (u8 count + ...)
      - u8 (bool)

    JP server payload observed is 51 bytes and does not match KR parsing (KR reads trait-count at byte 8).
    This rewrite keeps object/model/level + position, and maps the JP HP/MP scalar block
    into KR cTraitData entries so NPC stat displays remain meaningful.
    """
    # Guard: KR client expects cSimpleNpcData + cEffectDataList + bool.
    # JP server payloads observed so far are:
    #   51 bytes = base tail + empty effect list
    #   62 bytes = same base tail + 1 serialized cEffectData entry
    # More generally, the JP shape is:
    #   40-byte fixed prefix
    #   loot-owner(5) + hp(4) + effect_count(1) + count*11 + trailing_bool(1)
    if len(payload) < 51:
        return payload
    if len(payload) < 8:
        return payload

    npc_u32 = struct.unpack_from("<I", payload, 0)[0]
    npc_u16_1 = struct.unpack_from("<H", payload, 4)[0]
    npc_u16_2 = struct.unpack_from("<H", payload, 6)[0]

    # Observed JP layout has HP/MP scalar block at +8 and point4 at +24.
    current_hp = max_hp = current_mp = max_mp = 0
    try:
        current_hp, max_hp, current_mp, max_mp = struct.unpack_from("<IIII", payload, 8)
    except struct.error:
        pass

    traits: list[tuple[int, int]] = []
    if (
        max_hp >= current_hp
        and max_mp >= current_mp
        and max_hp <= 10_000_000
        and max_mp <= 10_000_000
    ):
        # Trait ids are shared with cTraitData usage across entities.
        traits = [
            (_TRAIT_CURRENT_HP, int(current_hp)),
            (_TRAIT_MAX_HP, int(max_hp)),
            (_TRAIT_CURRENT_MP, int(current_mp)),
            (_TRAIT_MAX_MP, int(max_mp)),
        ]

    if len(payload) >= 24 + 16:
        x, y, z, w = struct.unpack_from("<ffff", payload, 24)
    else:
        x = y = z = w = 0.0

    # JP tail after point4:
    #   +40: cLootOwnerData.flag (u8)
    #   +41: cLootOwnerData.owner_obj_id (u32)
    #   +45: master_obj_id (u32)
    #   +49: cEffectDataList.count (u8)
    #   +50: count * cEffectData(11 bytes)
    #   +50 + count*11: trailing bool
    #
    # KR expects an extra npc-state byte after hp. JP variant does not provide it, so
    # synthesize state from npc metadata (model -> MONSTER/NPC-like hint).
    loot_flag_u8 = 0
    loot_owner_u32 = 0
    hp_u32 = int(current_hp) if current_hp else 1000
    tail_flag_u8 = 0
    effect_count_u8 = 0
    effect_entries_raw = b""
    trailing_bool_u8 = 0
    if len(payload) >= 51:
        loot_flag_u8 = payload[40]
        loot_owner_u32 = struct.unpack_from("<I", payload, 41)[0]
        raw_hp_u32 = struct.unpack_from("<I", payload, 45)[0]
        if current_hp > 0:
            hp_u32 = int(current_hp)
        else:
            hp_u32 = raw_hp_u32
        tail_flag_u8 = _infer_newnpc_state_u8(npc_u16_1, fallback=0)
        # KR cEffectDataList.count + entries + trailing bool.
        effect_count_u8 = payload[49]
        expected_len = 51 + (int(effect_count_u8) * ITEM_EFFECT_ENTRY_SIZE)
        if expected_len == len(payload):
            entry_start = 50
            entry_end = entry_start + (int(effect_count_u8) * ITEM_EFFECT_ENTRY_SIZE)
            if entry_end <= len(payload):
                effect_entries_raw = payload[entry_start:entry_end]
                trailing_bool_u8 = payload[entry_end]
        elif len(payload) == 51:
            # Legacy no-effect variant.
            effect_count_u8 = 0
            trailing_bool_u8 = payload[50]
        else:
            # Unknown tail variant: keep the packet stable by dropping the opaque
            # effect block rather than forwarding an unparseable JP layout.
            effect_count_u8 = 0
            effect_entries_raw = b""
            trailing_bool_u8 = payload[-1]

    out = bytearray()

    # cSimpleNpcData
    out += struct.pack("<I", npc_u32)
    out += struct.pack("<H", npc_u16_1)
    out += struct.pack("<H", npc_u16_2)

    # cTraitData
    out += struct.pack("<B", len(traits) & 0xFF)
    for trait_id, trait_value in traits:
        out += struct.pack("<B", trait_id & 0xFF)
        out += struct.pack("<I", int(trait_value) & 0xFFFFFFFF)

    # cPoint4
    out += struct.pack("<ffff", float(x), float(y), float(z), float(w))

    # cLootOwnerData
    out += struct.pack("<B", loot_flag_u8 & 0xFF)
    out += struct.pack("<I", loot_owner_u32 & 0xFFFFFFFF)

    # u32 + u8 tail of cSimpleNpcData
    out += struct.pack("<I", hp_u32)
    out += struct.pack("<B", tail_flag_u8)

    # cEffectDataList
    out += struct.pack("<B", effect_count_u8 & 0xFF)
    if effect_count_u8:
        effect_entries = bytearray(effect_entries_raw)
        for idx in range(int(effect_count_u8)):
            ofs = idx * ITEM_EFFECT_ENTRY_SIZE
            if ofs + 2 > len(effect_entries):
                break
            try:
                effect_id = struct.unpack_from("<H", effect_entries, ofs)[0]
            except struct.error:
                continue
            mapped_effect_id = _remap_effect_id_u16(effect_id)
            if mapped_effect_id != effect_id:
                struct.pack_into("<H", effect_entries, ofs, mapped_effect_id)
        out += effect_entries

    # trailing bool
    out += struct.pack("<B", trailing_bool_u8 & 0xFF)

    return bytes(out)


def rewrite_pkt_newanima_jp_to_kr(payload: bytes, *, stub: bool = False) -> bytes:
    """Best-effort rewrite of JP GameServer PKTNewAnima (0x0015) to KR client format.

    KR Prius.exe parses PKTNewAnima as:
      - cSimpleAnimaData
      - cEffectDataList

    JP server payload we observed begins with two u32 values before the first word-string, so the KR client
    mis-parses the second u32 as the word-string length and disconnects.
    """
    def _find_after_field59(buf: bytes) -> int | None:
        """Return offset where KR client expects `cTraitData.count` (right after `field_59`)."""
        if len(buf) < 4 + 2:
            return None

        pos = 0
        pos += 4  # obj_id u32

        parsed = _parse_word_string(buf, pos)
        if parsed is None:
            return None
        _, pos = parsed  # type_name word-string

        if pos + 4 > len(buf):
            return None
        pos += 4  # master_obj_id u32

        parsed = _parse_word_string(buf, pos)
        if parsed is None:
            return None
        _, pos = parsed  # anima name word-string

        # Fixed tail (from Prius.exe `cSimpleAnimaData::Read`, FUN_007A1AD0):
        #   u32 field_44
        #   u8  field_48
        #   u16 field_4A
        #   cAnimaExterior (u8 + u16 + u8 + u16 = 6 bytes)
        #   u8  field_58
        #   u8  field_59
        need = 4 + 1 + 2 + 6 + 1 + 1
        if pos + need > len(buf):
            return None
        pos += need
        return pos

    def _looks_like_valid_point4(buf: bytes, pos: int) -> bool:
        if pos + 16 > len(buf):
            return False
        try:
            x, y, z, w = struct.unpack_from("<ffff", buf, pos)
        except struct.error:
            return False
        for v in (x, y, z, w):
            if not math.isfinite(v):
                return False
            if abs(v) > 1_000_000:
                return False
        return True

    def _fix_jp_tail_variant(buf: bytes) -> bytes:
        """Fix a common JP->KR mismatch right after `field_59`.

        Observed JP payload layout (after reordering the first fields) looks like:
          [u32 field_84][cPoint4 pos][field80 u8][bool u8][item_count u8][effect_count u8]

        KR Prius.exe expects:
          [cTraitData.count u8][cTraitData entries...][cPoint4 pos][field80 u8][bool u8][u32 field_84]
          [item_count u8][item_map...][effect_count u8][effects...]

        The simplest stable translation for our captures:
          - treat the JP `field_84` as the 4 bytes right after `field_59`
          - insert an empty trait list count (0)
          - keep the point4 position (so anima spawns correctly)
          - move `field_84` to the KR location (after point4 + field80/bool)
          - preserve item/effect counts when they are already 0
        """
        trait_pos = _find_after_field59(buf)
        if trait_pos is None:
            return buf

        remaining = len(buf) - trait_pos

        # If this already looks like KR-tail framing (trait_count + optional traits + point4),
        # avoid touching it.
        trait_cnt = buf[trait_pos]
        pos_kr = trait_pos + 1 + int(trait_cnt) * 5
        if pos_kr + 16 + 1 + 1 + 4 + 1 + 1 <= len(buf) and _looks_like_valid_point4(buf, pos_kr):
            return buf

        # JP tail variant: [field84_u32][point4][field80][bool][item_count][effect_count]
        # Only rewrite the exact 24-byte suffix variant we captured.
        if remaining != 24:
            return buf
        if not _looks_like_valid_point4(buf, trait_pos + 4):
            return buf

        jp_field84 = buf[trait_pos : trait_pos + 4]
        point4_raw = buf[trait_pos + 4 : trait_pos + 4 + 16]
        tail4 = buf[trait_pos + 20 : trait_pos + 24]

        field80 = tail4[0] if len(tail4) >= 1 else 0
        bool_byte = tail4[1] if len(tail4) >= 2 else 0
        item_count = tail4[2] if len(tail4) >= 3 else 0
        effect_count = tail4[3] if len(tail4) >= 4 else 0

        if item_count != 0 or effect_count != 0:
            # With a fixed 24-byte suffix there are no serialized map/effect entries available.
            item_count = 0
            effect_count = 0

        new_buf = (
            buf[:trait_pos]
            + b"\x00"  # cTraitData.count = 0
            + point4_raw
            + bytes([field80, bool_byte])
            + jp_field84
            + bytes([item_count, effect_count])
        )

        msg = "REWRITE 0x0015: fixed JP tail (moved field_84; inserted empty cTraitData)"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return new_buf

    def _sanitize_kr_payload(buf: bytes) -> bytes:
        """Zero only exterior + field_84 while preserving the rest of the packet."""
        # Parse prefix to find the fixed-position fields, then sanitize only the documented subset.
        try:
            pos = 0
            if len(buf) < 4:
                return buf
            pos += 4  # obj_id
            parsed = _parse_word_string(buf, pos)
            if parsed is None:
                return buf
            _, pos = parsed  # type_name
            if pos + 4 > len(buf):
                return buf
            pos += 4  # master_obj_id
            parsed = _parse_word_string(buf, pos)
            if parsed is None:
                return buf
            _, pos = parsed  # name

            # field_44/u8/u16 + exterior + field_58/field_59
            if pos + 4 + 1 + 2 + 6 + 1 + 1 > len(buf):
                return buf
            pos += 4
            pos += 1
            pos += 2
            exterior_ofs = pos
            pos += 6
            pos += 1 + 1  # field_58/field_59

            # After field_59: cTraitData (u8 count + count*5), cPoint4 (16), u8, bool, u32 field_84
            if pos + 1 > len(buf):
                return buf
            trait_cnt = buf[pos]
            pos += 1 + trait_cnt * 5
            if pos + 16 + 1 + 1 + 4 > len(buf):
                return buf
            pos += 16  # cPoint4
            pos += 1 + 1  # field_80 + bool
            field84_ofs = pos

            out = bytearray(buf)
            changed = False

            if any(out[exterior_ofs:exterior_ofs + 6]):
                out[exterior_ofs:exterior_ofs + 6] = b"\x00" * 6
                changed = True
            if any(out[field84_ofs:field84_ofs + 4]):
                out[field84_ofs:field84_ofs + 4] = b"\x00" * 4
                changed = True

            if changed:
                msg = "REWRITE 0x0015: sanitized exterior + field_84 only"
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                return bytes(out)
            return buf
        except Exception:
            return buf

    if len(payload) < 8:
        return payload

    def _rewrite_observed_jp_fixed(buf: bytes) -> bytes | None:
        """Convert the observed JP fixed block into KR stream order for 0x0015."""
        # JP prefix:
        #   u32 anima_obj_id
        #   u32 master_obj_id
        #   word-string anima_type
        #   word-string anima_name
        parsed_type = _parse_word_string(buf, 8)
        if parsed_type is None:
            return None
        _, type_end = parsed_type

        parsed_name = _parse_word_string(buf, type_end)
        if parsed_name is None:
            return None
        _, name_end = parsed_name

        base = name_end
        # Observed JP fixed segment:
        #   job(u8), level(u16), exterior(6), shape(u8), state(u8), hp(u32), hp_max(u32)
        jp_fixed_len = 1 + 2 + 6 + 1 + 1 + 4 + 4
        if base + jp_fixed_len > len(buf):
            return None

        job = buf[base]
        level = struct.unpack_from("<H", buf, base + 1)[0]
        exterior = buf[base + 3 : base + 9]
        shape = buf[base + 9]
        state = buf[base + 10]
        current_hp = struct.unpack_from("<I", buf, base + 11)[0]
        _max_hp = struct.unpack_from("<I", buf, base + 15)[0]

        tail_pos = base + jp_fixed_len
        remaining = len(buf) - tail_pos

        # Defaults for short/unknown tails.
        field84 = current_hp
        point4_raw = b"\x00" * 16
        field80 = 0
        bool81 = 0
        item_count = 0
        effect_count = 0

        if remaining == 24 and _looks_like_valid_point4(buf, tail_pos + 4):
            # Observed JP tail:
            #   field84(u32), point4(16), field80(u8), bool(u8), item_count(u8), effect_count(u8)
            field84 = struct.unpack_from("<I", buf, tail_pos)[0]
            point4_raw = buf[tail_pos + 4 : tail_pos + 20]
            tail4 = buf[tail_pos + 20 : tail_pos + 24]
            field80 = tail4[0]
            bool81 = tail4[1]
            item_count = tail4[2]
            effect_count = tail4[3]
        elif remaining == 20 and _looks_like_valid_point4(buf, tail_pos):
            # Common JP fixed variant:
            #   point4(16), field80(u8), bool(u8), item_count(u8), effect_count(u8)
            # In this form there is no separate field84 in the tail.
            point4_raw = buf[tail_pos : tail_pos + 16]
            tail4 = buf[tail_pos + 16 : tail_pos + 20]
            field80 = tail4[0]
            bool81 = tail4[1]
            item_count = tail4[2]
            effect_count = tail4[3]
        elif remaining == 16 and _looks_like_valid_point4(buf, tail_pos):
            point4_raw = buf[tail_pos : tail_pos + 16]
        elif remaining != 0:
            return None

        # This fixed JP variant does not carry serialized item/effect entries after count bytes.
        if item_count != 0:
            item_count = 0
        if effect_count != 0:
            effect_count = 0

        # Build KR stream order:
        #   obj, type_name, master_obj, name, field44, field48, field4A, exterior, field58, field59,
        #   trait_count(0), point4, field80, bool, field84, item_count, effect_count
        out = bytearray()
        out += buf[0:4]
        out += buf[8:type_end]
        out += buf[4:8]
        out += buf[type_end:name_end]
        out += struct.pack("<I", current_hp)
        out += struct.pack("<B", job)
        out += struct.pack("<H", level)
        out += exterior
        out += struct.pack("<B", shape)
        out += struct.pack("<B", state)
        out += b"\x00"  # cTraitData.count
        out += point4_raw
        out += bytes([field80 & 0xFF])
        out += bytes([bool81 & 0xFF])
        out += struct.pack("<I", field84)
        out += bytes([item_count & 0xFF])
        out += bytes([effect_count & 0xFF])
        return bytes(out)

    def _looks_like_ascii_token(data: bytes) -> bool:
        # In all observed builds, `type_name` is an ASCII token like "ANIMA".
        if not (1 <= len(data) <= 0x40):
            return False
        for b in data:
            # [A-Z0-9_]
            if 0x41 <= b <= 0x5A:
                continue
            if 0x30 <= b <= 0x39:
                continue
            if b == 0x5F:
                continue
            return False
        return True

    def _looks_like_kr_format(buf: bytes) -> bool:
        # Validate enough of the KR stream order to avoid false positives when a JP `master_obj_id`
        # happens to have low 16 bits that look like a small word-string length.
        if len(buf) < 4 + 2:
            return False
        pos = 0
        pos += 4  # obj_id
        parsed = _parse_word_string(buf, pos)
        if parsed is None:
            return False
        type_raw, _ = parsed
        if not _looks_like_ascii_token(type_raw):
            return False
        return _find_after_field59(buf) is not None

    # If this already looks like KR format, keep it, but still apply tail sanity fixes.
    if _looks_like_kr_format(payload):
        out = _fix_jp_tail_variant(payload)
        return _sanitize_kr_payload(out) if stub else out

    rewritten_observed = _rewrite_observed_jp_fixed(payload)
    if rewritten_observed is not None:
        msg = "REWRITE 0x0015: remapped observed JP fixed block to KR field order"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return _sanitize_kr_payload(rewritten_observed) if stub else rewritten_observed

    # Expected JP layout (observed):
    #   u32 anima_obj_id
    #   u32 master_obj_id
    #   word-string anima_type
    #   ...
    #
    # KR client expects:
    #   u32 anima_obj_id
    #   word-string anima_type
    #   u32 master_obj_id
    #   ...
    parsed = _parse_word_string(payload, 8)
    if parsed is None:
        return payload
    _, ws1_end = parsed

    anima_obj_id_raw = payload[0:4]
    master_obj_id_raw = payload[4:8]
    ws1_raw = payload[8:ws1_end]  # includes u16 length + bytes

    reordered = anima_obj_id_raw + ws1_raw + master_obj_id_raw + payload[ws1_end:]
    out = _fix_jp_tail_variant(reordered)
    return _sanitize_kr_payload(out) if stub else out


def rewrite_pkt_newgadget_jp_to_kr(payload: bytes) -> bytes:
    """Best-effort PKTNewGadget (0x0018) layout normalization.

    Ghidra (Prius.exe KR build) shows cPKTNewGadget::Read reading:
      u32 object_id
      cPoint4 pos
      u32/word scalar block (model at +0x20, scale at +0x24)
      u8 flag

    So the canonical wire order is:
      u32 object_id + cPoint4 pos + u16 model_id + f32 scale + u8 flag

    Historically we reordered this packet to:
      u32 + u16 + cPoint4 + f32 + u8
    which can corrupt spawn semantics if the incoming payload is already canonical.

    Strategy:
      1) If payload already looks canonical, keep it unchanged.
      2) Only if canonical looks implausible but the legacy-swapped layout looks plausible,
         convert legacy-swapped -> canonical.
      3) Otherwise, keep original bytes (fail-safe).
    """
    if len(payload) != 27:
        return payload

    try:
        # Canonical (as read by KR client): u32 + cPoint4 + u16 + f32 + u8
        model_id_can = struct.unpack_from("<H", payload, 20)[0]
        x_can, y_can, z_can, w_can = struct.unpack_from("<ffff", payload, 4)
        scale_can = struct.unpack_from("<f", payload, 22)[0]

        # Legacy-swapped variant: u32 + u16 + cPoint4 + f32 + u8
        object_id_alt = struct.unpack_from("<I", payload, 0)[0]
        model_id_alt = struct.unpack_from("<H", payload, 4)[0]
        x_alt, y_alt, z_alt, w_alt = struct.unpack_from("<ffff", payload, 6)
        scale_alt = struct.unpack_from("<f", payload, 22)[0]
        flag_alt = payload[26]
    except struct.error:
        return payload

    canonical_plausible = _looks_like_point4_bytes(payload, 4) and math.isfinite(scale_can)
    alt_plausible = _looks_like_point4_bytes(payload, 6) and math.isfinite(scale_alt)

    if canonical_plausible:
        # Prefer the variant with stronger semantic signals.
        score_can = 0
        score_alt = 0

        score_can += 2
        if model_id_can != 0:
            score_can += 2
        if 0.01 <= abs(scale_can) <= 100.0:
            score_can += 1
        if abs(w_can) <= 10_000:
            score_can += 1

        if alt_plausible:
            score_alt += 2
            if model_id_alt != 0:
                score_alt += 2
            if 0.01 <= abs(scale_alt) <= 100.0:
                score_alt += 1
            if abs(w_alt) <= 10_000:
                score_alt += 1

        # Keep canonical payload unless the alternative is clearly better.
        if score_alt <= score_can:
            return payload

    if not alt_plausible:
        return payload

    out = bytearray()
    out += struct.pack("<I", object_id_alt)
    out += struct.pack("<ffff", float(x_alt), float(y_alt), float(z_alt), float(w_alt))
    out += struct.pack("<H", model_id_alt)
    out += struct.pack("<f", float(scale_alt))
    out += struct.pack("<B", int(flag_alt))

    msg = (
        "REWRITE 0x0018: normalized legacy-swapped gadget layout to "
        "KR canonical order (obj+pos+model+scale+flag)"
    )
    print(f"[game-proxy] {msg}")
    if _transform_logger:
        _transform_logger.log_note(msg)
    return bytes(out)


def _parse_newanima_seed_jp(payload: bytes) -> tuple[int, _AnimaSeed] | None:
    """Best-effort extract level/HP seed from JP PKTNewAnima payload."""
    if len(payload) < 8 + 2:
        return None
    try:
        obj_id = struct.unpack_from("<I", payload, 0)[0]
        pos = 8  # skip object_id + master_object_id

        parsed = _parse_word_string(payload, pos)
        if parsed is None:
            return None
        _, pos = parsed

        parsed = _parse_word_string(payload, pos)
        if parsed is None:
            return None
        _, pos = parsed

        # JP cSimpleAnimaData fixed segment after the two strings:
        #   u8 job, u16 level, cAnimaExterior(6), u8 shape, u8 state,
        #   u32 current_hp, u32 max_hp, ...
        if pos + (1 + 2 + 6 + 1 + 1 + 4 + 4) > len(payload):
            return None

        level = struct.unpack_from("<H", payload, pos + 1)[0]
        current_hp = struct.unpack_from("<I", payload, pos + 1 + 2 + 6 + 1 + 1)[0]
        max_hp = struct.unpack_from("<I", payload, pos + 1 + 2 + 6 + 1 + 1 + 4)[0]
        return obj_id, _AnimaSeed(level=level, current_hp=current_hp, max_hp=max_hp)
    except struct.error:
        return None


def _cache_newanima_seed(payload: bytes) -> None:
    parsed = _parse_newanima_seed_jp(payload)
    if parsed is None:
        return
    obj_id, seed = parsed
    _anima_seed_by_obj[obj_id] = seed
    # Bound cache growth during long sessions.
    if len(_anima_seed_by_obj) > 1024:
        try:
            oldest = next(iter(_anima_seed_by_obj))
            _anima_seed_by_obj.pop(oldest, None)
        except StopIteration:
            pass


def _rewrite_animaupdate_expand_scalars(payload: bytes, owner_end: int) -> bytes | None:
    """Expand JP cAnimaData pre-list scalars to the KR fixed-width block.

    Observed server-side cAnimaData after owner_name:
      job(1) + exterior(6) + shape(1) + panel(4) + advice/char/combat(3)
      + intimacy(2) + summon_enabled(1) + summon_gauge(4)  => 22 bytes

    KR client expects a 40-byte block before the first item list.
    We insert the missing 18 bytes (level + two unknown scalar groups) and
    convert the first item list count from u8 -> u16 to keep list framing aligned.
    """
    jp_fixed_len = 22
    kr_fixed_len = _ANIMAUPDATE_AFTER_OWNER_FIXED_LEN
    if len(payload) < owner_end + jp_fixed_len + 1:
        return None

    try:
        obj_id = struct.unpack_from("<I", payload, 0)[0]

        base = owner_end
        job = payload[base]
        exterior = payload[base + 1 : base + 7]
        shape = payload[base + 7]
        panel_x, panel_y = struct.unpack_from("<HH", payload, base + 8)
        advice = payload[base + 12]
        char_type = payload[base + 13]
        combat_type = payload[base + 14]
        intimacy = struct.unpack_from("<H", payload, base + 15)[0]
        summon_enabled = payload[base + 17]
        summon_gauge = struct.unpack_from("<I", payload, base + 18)[0]

        seed = _anima_seed_by_obj.get(obj_id)
        level = seed.level if seed is not None else 0
        # Unknown KR-only scalar fields before exterior.
        # Do not map HP here: those values are provided later by tail conversion,
        # and injecting HP in this block corrupts anima skill-point/UI counters.
        field_u64 = 0
        field_u32_a = 0
        field_u32_b = 0

        kr_fixed = bytearray()
        kr_fixed += struct.pack("<B", job)
        kr_fixed += struct.pack("<H", int(level) & 0xFFFF)
        kr_fixed += struct.pack("<Q", field_u64)
        kr_fixed += struct.pack("<I", field_u32_a)
        kr_fixed += struct.pack("<I", field_u32_b)
        kr_fixed += exterior
        kr_fixed += struct.pack("<B", shape)
        kr_fixed += struct.pack("<H", panel_x)
        kr_fixed += struct.pack("<H", panel_y)
        kr_fixed += struct.pack("<B", advice)
        kr_fixed += struct.pack("<B", char_type)
        kr_fixed += struct.pack("<B", combat_type)
        kr_fixed += struct.pack("<H", intimacy)
        kr_fixed += struct.pack("<B", summon_enabled)
        kr_fixed += struct.pack("<I", summon_gauge)
        if len(kr_fixed) != kr_fixed_len:
            return None

        # First list in JP stream is cItemDataList with u8 count; KR expects u16.
        jp_item_count = payload[base + jp_fixed_len]
        jp_tail_after_item_count = payload[base + jp_fixed_len + 1 :]

        out = bytearray()
        out += payload[:owner_end]
        out += kr_fixed
        out += struct.pack("<H", int(jp_item_count))
        out += jp_tail_after_item_count
        return bytes(out)
    except struct.error:
        return None


def _parse_itemdata_server_end(payload: bytes, pos: int) -> int | None:
    """Parse one JP/server cItemData entry and return the end offset."""
    try:
        # key(3) + serial(8) + u16*3(6) + u8*5(5)
        pos += 3 + 8 + 6 + 5
        if pos > len(payload):
            return None

        # options: u8 count + count * 5 bytes
        opt_count = payload[pos]
        pos += 1
        pos += int(opt_count) * ITEM_OPTION_ENTRY_SIZE
        if pos > len(payload):
            return None

        # effects: u8 count + count * 11 bytes
        eff_count = payload[pos]
        pos += 1
        pos += int(eff_count) * ITEM_EFFECT_ENTRY_SIZE
        if pos > len(payload):
            return None

        # u32 + timestamp(8)
        pos += 4 + 8
        if pos > len(payload):
            return None
        return pos
    except (IndexError, struct.error):
        return None


def _parse_itemdata_client_end(payload: bytes, pos: int) -> int | None:
    """Parse one KR/client cItemData entry and return the end offset."""
    try:
        # key(3) + serial(8) + u16*3(6) + u8*6(6)
        pos += 3 + 8 + 6 + 6
        if pos > len(payload):
            return None

        # options: u8 count + count * 5 bytes
        opt_count = payload[pos]
        pos += 1
        pos += int(opt_count) * ITEM_OPTION_ENTRY_SIZE
        if pos > len(payload):
            return None

        # effects: u8 count + count * 11 bytes
        eff_count = payload[pos]
        pos += 1
        pos += int(eff_count) * ITEM_EFFECT_ENTRY_SIZE
        if pos > len(payload):
            return None

        # u32 + timestamp(8)
        pos += 4 + 8
        if pos > len(payload):
            return None

        # trailing word-string
        parsed = _parse_word_string(payload, pos)
        if parsed is None:
            return None
        _, pos = parsed
        return pos
    except (IndexError, struct.error):
        return None


def _transform_itemdata_server_to_client(
    payload: bytes,
    pos: int,
) -> tuple[bytes, int] | None:
    """Convert one JP/server cItemData entry into KR/client wire layout."""
    try:
        # key(3)
        if pos + 3 > len(payload):
            return None
        key = payload[pos : pos + 3]
        pos += 3

        # serial(8)
        if pos + 8 > len(payload):
            return None
        serial = payload[pos : pos + 8]
        pos += 8

        # u16*3 (6)
        if pos + 6 > len(payload):
            return None
        u16s = payload[pos : pos + 6]
        pos += 6

        # u8*5 (5)
        if pos + 5 > len(payload):
            return None
        u8s5 = payload[pos : pos + 5]
        pos += 5

        # option list
        if pos + 1 > len(payload):
            return None
        opt_count = payload[pos]
        pos += 1
        opt_bytes_len = int(opt_count) * ITEM_OPTION_ENTRY_SIZE
        if pos + opt_bytes_len > len(payload):
            return None
        opt_bytes = payload[pos : pos + opt_bytes_len]
        pos += opt_bytes_len

        # effect list
        if pos + 1 > len(payload):
            return None
        eff_count = payload[pos]
        pos += 1
        eff_bytes_len = int(eff_count) * ITEM_EFFECT_ENTRY_SIZE
        if pos + eff_bytes_len > len(payload):
            return None
        eff_bytes = payload[pos : pos + eff_bytes_len]
        pos += eff_bytes_len

        # trailing fixed server fields: u32 + timestamp(8)
        if pos + 12 > len(payload):
            return None
        rest = payload[pos : pos + 12]
        pos += 12

        out = bytearray()
        out += key
        out += serial
        out += u16s
        out += u8s5
        out += b"\x00"  # KR-only missing u8 field
        out += struct.pack("<B", int(opt_count) & 0xFF)
        out += opt_bytes
        out += struct.pack("<B", int(eff_count) & 0xFF)
        out += eff_bytes
        out += rest
        out += b"\x00\x00"  # KR trailing empty word-string
        return bytes(out), pos
    except (IndexError, struct.error, ValueError):
        return None


def _parse_itemmoveresult_end(
    payload: bytes,
    *,
    item_end_parser,
) -> int | None:
    """Parse PKTItemMoveResult payload and return end offset for a given cItemData parser."""
    if len(payload) < 1:
        return None
    pos = 1  # result byte
    try:
        for _ in range(2):
            # cItemPosition (4 bytes) + has_item(bool/u8)
            if pos + 5 > len(payload):
                return None
            pos += 4
            has_item = payload[pos]
            pos += 1
            if has_item not in (0, 1):
                return None
            if has_item:
                nxt = item_end_parser(payload, pos)
                if nxt is None:
                    return None
                pos = nxt
        return pos
    except (IndexError, struct.error):
        return None


def _parse_itemmoveresult_end_fixed_items(
    payload: bytes,
    *,
    item_end_parser,
) -> int | None:
    """Parse PKTItemMoveResult variant where both cItemData blobs are always serialized.

    Observed JP/server variant still includes the per-slot `has_item` bytes, but the packet
    always serializes both item objects (empty item is encoded as a zeroed cItemData blob).
    """
    if len(payload) < 1:
        return None
    pos = 1  # result byte
    try:
        for _ in range(2):
            # cItemPosition (4 bytes) + has_item(bool/u8)
            if pos + 5 > len(payload):
                return None
            pos += 4
            has_item = payload[pos]
            pos += 1
            if has_item not in (0, 1):
                return None
            nxt = item_end_parser(payload, pos)
            if nxt is None:
                return None
            pos = nxt
        return pos
    except (IndexError, struct.error):
        return None


def _parse_shopbuyresult_end(
    payload: bytes,
    *,
    item_end_parser,
    gold_size: int,
) -> int | None:
    """Parse PKTShopBuyResult payload and return end offset for a given cItemData parser."""
    if gold_size not in (4, 8):
        return None
    if len(payload) < (1 + gold_size):
        return None
    pos = 0
    try:
        pos += 1  # result byte
        pos += gold_size  # gold (JP: u32, KR: u64 low/high)
        nxt = item_end_parser(payload, pos)
        if nxt is None:
            return None
        pos = nxt
        pos += 4  # cItemPosition
        if pos > len(payload):
            return None
        return pos
    except (IndexError, struct.error):
        return None


def rewrite_pkt_itemmoveresult_jp_to_kr(
    payload: bytes,
) -> tuple[bytes, tuple[int, int, int]] | None:
    """Rewrite JP PKTItemMoveResult (0x0034) embedded cItemData entries into KR layout."""
    if len(payload) < 1:
        return None

    # Already KR/client layout: keep payload untouched.
    kr_end = _parse_itemmoveresult_end(payload, item_end_parser=_parse_itemdata_client_end)
    if kr_end == len(payload):
        return None

    # Also accept a KR-compatible variant where both item blobs are always serialized.
    kr_fixed_end = _parse_itemmoveresult_end_fixed_items(
        payload,
        item_end_parser=_parse_itemdata_client_end,
    )
    if kr_fixed_end == len(payload):
        return None

    # Must fully parse as JP/server layout before rewriting.
    server_end = _parse_itemmoveresult_end(payload, item_end_parser=_parse_itemdata_server_end)
    server_fixed_end = _parse_itemmoveresult_end_fixed_items(
        payload,
        item_end_parser=_parse_itemdata_server_end,
    )
    use_fixed_items_variant = False
    if server_end != len(payload):
        if server_fixed_end != len(payload):
            return None
        use_fixed_items_variant = True

    out = bytearray()
    pos = 0
    out += payload[pos : pos + 1]  # result byte
    pos += 1
    converted_items = 0

    for _ in range(2):
        out += payload[pos : pos + 4]  # cItemPosition
        pos += 4
        has_item = payload[pos]
        out += payload[pos : pos + 1]
        pos += 1
        if has_item or use_fixed_items_variant:
            converted = _transform_itemdata_server_to_client(payload, pos)
            if converted is None:
                return None
            item_blob, pos = converted
            out += item_blob
            converted_items += 1

    if pos != len(payload):
        return None

    rebuilt = bytes(out)
    if rebuilt == payload:
        return None
    return rebuilt, (converted_items, len(payload), len(rebuilt))


def rewrite_pkt_itemacquired_jp_to_kr(
    payload: bytes,
) -> tuple[bytes, tuple[int, int, int]] | None:
    """Rewrite JP PKTItemAcquired (0x003F) embedded cItemData into KR layout.

    Observed layout:
      [cItemData][cItemStorageKey]

    JP/server cItemData and KR/client cItemData differ in size/shape.
    Preserve trailing storage key bytes verbatim.
    """
    if len(payload) < 3:
        return None

    # Already KR/client layout: keep payload untouched.
    kr_item_end = _parse_itemdata_client_end(payload, 0)
    if kr_item_end is not None:
        kr_storage_len = len(payload) - kr_item_end
        if 1 <= kr_storage_len <= 8:
            return None

    # Must parse as JP/server layout before rewriting.
    server_item_end = _parse_itemdata_server_end(payload, 0)
    if server_item_end is None:
        return None

    storage_len = len(payload) - server_item_end
    if not (1 <= storage_len <= 8):
        return None

    converted = _transform_itemdata_server_to_client(payload, 0)
    if converted is None:
        return None
    item_blob, consumed = converted
    if consumed != server_item_end:
        return None

    rebuilt = item_blob + payload[server_item_end:]
    if rebuilt == payload:
        return None
    return rebuilt, (storage_len, len(payload), len(rebuilt))


def rewrite_pkt_shopbuyresult_jp_to_kr(
    payload: bytes,
) -> tuple[bytes, tuple[int, int, int, int]] | None:
    """Rewrite JP PKTShopBuyResult (0x0053) embedded cItemData into KR layout."""
    if len(payload) < 5:
        return None

    # Already KR/client layout: keep payload untouched.
    kr_end = _parse_shopbuyresult_end(
        payload,
        item_end_parser=_parse_itemdata_client_end,
        gold_size=8,
    )
    if kr_end == len(payload):
        return None

    # Must fully parse as JP/server layout before rewriting.
    server_end = _parse_shopbuyresult_end(
        payload,
        item_end_parser=_parse_itemdata_server_end,
        gold_size=4,
    )
    if server_end != len(payload):
        return None

    try:
        result_code = int(payload[0]) & 0xFF
        gold_u32 = struct.unpack_from("<I", payload, 1)[0]
    except (IndexError, struct.error):
        return None

    out = bytearray()
    pos = 0
    out += payload[pos : pos + 1]  # result
    pos += 1
    out += struct.pack("<II", gold_u32, 0)  # KR client reads 64-bit gold (low/high)
    pos += 4  # consumed JP gold u32

    converted = _transform_itemdata_server_to_client(payload, pos)
    if converted is None:
        return None
    item_blob, pos = converted
    out += item_blob

    # trailing cItemPosition (4 bytes)
    if pos + 4 > len(payload):
        return None
    out += payload[pos : pos + 4]
    pos += 4

    if pos != len(payload):
        return None

    rebuilt = bytes(out)
    if rebuilt == payload:
        return None
    return rebuilt, (result_code, gold_u32, len(payload), len(rebuilt))


def rewrite_pkt_shopsellresult_jp_to_kr(
    payload: bytes,
) -> tuple[bytes, tuple[int, int, int, int]] | None:
    """Convert JP/server PKTShopSellResult (0x0055) gold field to KR/client layout.

    Observed JP payload shape is 11 bytes:
      u8 result + u32 gold + 6 trailing bytes

    KR client reads the gold as u64 (low/high dword), so expand to:
      u8 result + u32 gold_low + u32 gold_high(=0) + trailing bytes
    """
    # Already KR/client-shaped (observed fixed-length form).
    if len(payload) == 15:
        return None

    # Expected JP/server short form.
    if len(payload) != 11:
        return None

    try:
        result_code = int(payload[0]) & 0xFF
        gold_u32 = struct.unpack_from("<I", payload, 1)[0]
    except (IndexError, struct.error):
        return None

    out = bytearray()
    out += payload[0:1]  # result
    out += struct.pack("<II", gold_u32, 0)  # KR client reads 64-bit gold (low/high)
    out += payload[5:]  # preserve trailing fields verbatim (6 bytes in observed JP form)

    rebuilt = bytes(out)
    if rebuilt == payload:
        return None
    return rebuilt, (result_code, gold_u32, len(payload), len(rebuilt))


def _rewrite_animaupdate_skillslot_22_to_11(
    payload: bytes,
    owner_end: int,
    *,
    map_mode: str = "current",
) -> tuple[bytes, tuple[int, int, str, int]] | None:
    """Convert JP/server 22-byte skill-slot records to KR/client 11-byte records.

    JP variant observed in 0x0059:
      cSkillSlotDataList.count (u8)
      count * 22-byte records

    KR client cSkillSlotData::Read expects:
      cSkillSlotDataList.count (u8)
      count * 11-byte records (cSkillKey + u32 + u32)
    """
    pos = owner_end + _ANIMAUPDATE_AFTER_OWNER_FIXED_LEN
    if pos + 2 > len(payload):
        return None

    item_count = struct.unpack_from("<H", payload, pos)[0]
    pos += 2

    # ItemDataList entries are still JP/server wire form at this stage.
    for _ in range(int(item_count)):
        nxt = _parse_itemdata_server_end(payload, pos)
        if nxt is None:
            return None
        pos = nxt

    if pos + 1 > len(payload):
        return None
    skill_count_pos = pos
    skill_count = payload[skill_count_pos]
    entries_pos = skill_count_pos + 1

    if skill_count == 0:
        return None

    server_entry_len = 22
    client_entry_len = 11
    server_entries_total = int(skill_count) * server_entry_len
    if entries_pos + server_entries_total > len(payload):
        return None

    # Signature check for the observed JP-22 layout to avoid false positives.
    sig_ok = 0
    for i in range(int(skill_count)):
        start = entries_pos + i * server_entry_len
        end = start + server_entry_len
        rec = payload[start:end]
        if rec[14:22] == b"\x00" * 8:
            sig_ok += 1
    if sig_ok < max(1, int(skill_count) // 2):
        return None

    mode = (map_mode or "current").strip().lower()
    if mode not in {"current", "packed", "align4", "zero"}:
        mode = "current"

    def _map_record(rec: bytes, sel_mode: str) -> bytes:
        if sel_mode == "packed":
            out_rec = bytearray()
            out_rec += rec[0:3]
            out_rec += rec[3:7]
            out_rec += rec[7:11]
            return bytes(out_rec)
        elif sel_mode == "align4":
            out_rec = bytearray()
            out_rec += rec[0:3]
            out_rec += rec[4:8]
            out_rec += rec[8:12]
            return bytes(out_rec)
        elif sel_mode == "zero":
            out_rec = bytearray()
            out_rec += rec[0:3]
            out_rec += b"\x00" * 8
            return bytes(out_rec)
        return _pack_client_skillslot_11_from_server_22(rec)

    source_records: list[bytes] = []
    skill_ids_remapped = 0
    for i in range(int(skill_count)):
        start = entries_pos + i * server_entry_len
        end = start + server_entry_len
        rec = payload[start:end]
        skill_id = struct.unpack_from("<H", rec, 0)[0]
        mapped_skill_id = _remap_skill_id_u16(skill_id)
        if mapped_skill_id != skill_id:
            rec = struct.pack("<H", mapped_skill_id) + rec[2:]
            skill_ids_remapped += 1
        source_records.append(rec)

    # Build once with requested mode.
    mapped_records: list[bytes] = [_map_record(rec, mode) for rec in source_records]

    # Safety net:
    # Some captures show packed/align4 producing endian-shifted u32_2 values
    # (e.g. 0x01000000 / 0x00010000) that break skill behavior/UI.
    # If detected, transparently fall back to the legacy "current" mapping.
    if mode in {"packed", "align4"}:
        shifted_like = 0
        nonzero = 0
        for rec in mapped_records:
            v2 = struct.unpack_from("<I", rec, 7)[0]
            if v2 == 0:
                continue
            nonzero += 1
            if (v2 & 0x00FFFFFF) == 0 or (v2 & 0x0000FFFF) == 0:
                shifted_like += 1
        if nonzero > 0 and shifted_like >= max(1, (nonzero * 3) // 4):
            fallback_mode = "current"
            mapped_records = [_map_record(rec, fallback_mode) for rec in source_records]
            mode = fallback_mode
            msg = (
                "REWRITE 0x0059: skill-slot map-mode auto-fallback "
                f"(requested={map_mode}, using={fallback_mode})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    out = bytearray()
    out += payload[:entries_pos]
    for rec in mapped_records:
        out += rec
    out += payload[entries_pos + server_entries_total :]

    saved = int(skill_count) * (server_entry_len - client_entry_len)
    return bytes(out), (int(skill_count), saved, mode, skill_ids_remapped)


def _locate_animaupdate_recipe_tail(payload: bytes) -> tuple[int, int] | None:
    """Locate the variable recipe list that precedes the fixed 11-byte tail in 0x0059.

    Layout tail (from KR client cAnimaData read order):
      cRecipeIdList (u16 count + count*u16 ids)
      u32 field_234
      u8  field_238
      u32 field_23c
      u8  field_240
      u8  field_241
    """
    if len(payload) < (2 + 11):
        return None
    tail_len = 11
    tail_off = len(payload) - tail_len
    candidates: list[tuple[int, int]] = []
    max_count = max(0, (tail_off - 2) // 2)
    for count in range(max_count + 1):
        list_off = tail_off - 2 - (count * 2)
        if list_off < 0:
            continue
        wire_count = struct.unpack_from("<H", payload, list_off)[0]
        if wire_count == count:
            candidates.append((list_off, count))
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    # Ambiguous matches can occur when earlier payload bytes coincidentally satisfy
    # the (count == distance/2) relation. The recipe list is the block immediately
    # before the fixed 11-byte tail, so prefer the candidate nearest the tail.
    candidates.sort(key=lambda it: it[0], reverse=True)
    return candidates[0]


# From KR client cAnimaData::Read (FUN_007C4E00):
# bytes after owner_name before cItemDataList:
#   u8 + u16 + u64 + u32 + u32 + cAnimaExterior(6) + u8 + u16 + u16 + u8 + u8 + u8 + u16 + bool + u32
# = 40 bytes total.
_ANIMAUPDATE_AFTER_OWNER_FIXED_LEN = 40
_ANIMAUPDATE_EMOTION_BLOCK_LEN = 64  # 8 * cEmotionData(7) + cTimeStamp(8)
_ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN = 14  # JP/server: u8 + u32 + cTimeStamp(8) + bool
_ANIMAUPDATE_CLIENT_PROFESSION_ENTRY_LEN = 18  # KR/client: u8 + u64 + cTimeStamp(8) + bool
_ANIMAUPDATE_PROFESSION_COUNT = 6
_ANIMAUPDATE_GIGAS_ENTRY_LEN = 0x48  # cGigasData wire/object size (KR client)
_ANIMAUPDATE_SERVER_HP_BLOCK_LEN = 17  # u32 hp/u32 hp_max/u32 mp/u32 mp_max/u8 state
# TraitType ids from game server table at 0x0117c478 (LEVEL index base).
_TRAIT_CURRENT_HP = 0x0D
_TRAIT_MAX_HP = 0x0E
_TRAIT_CURRENT_MP = 0x10
_TRAIT_MAX_MP = 0x11
_ANIMAUPDATE_CORE_BLOCK_LEN = (
    _ANIMAUPDATE_EMOTION_BLOCK_LEN
    + 4
    + (_ANIMAUPDATE_CLIENT_PROFESSION_ENTRY_LEN * _ANIMAUPDATE_PROFESSION_COUNT)
)


def _score_animaupdate_profession_block(payload: bytes, off: int, entry_len: int) -> int:
    """Heuristic score for server/client profession block candidates."""
    total = entry_len * _ANIMAUPDATE_PROFESSION_COUNT
    if off < 0 or (off + total) > len(payload):
        return -1

    score = 0
    for i in range(_ANIMAUPDATE_PROFESSION_COUNT):
        rec = payload[off + i * entry_len : off + (i + 1) * entry_len]
        if len(rec) != entry_len:
            return -1

        prof_type = rec[0]
        if prof_type <= 0x20:
            score += 1

        if entry_len == _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN:
            ts = rec[5:13]
            enabled = rec[13]
        else:
            # u64 profession value sits at [1:9]; in observed captures the high dword is small/zero.
            value_hi = struct.unpack_from("<I", rec, 5)[0]
            if value_hi == 0:
                score += 1
            ts = rec[9:17]
            enabled = rec[17]

        if enabled in (0, 1):
            score += 3

        if len(ts) == 8:
            ts_hi = struct.unpack_from("<I", ts, 4)[0]
            if ts_hi <= 0x001FFFFF:
                score += 1
            if ts != b"\x00" * 8:
                score += 1
    return score


def _rewrite_animaupdate_profession_14_to_18(payload: bytes) -> tuple[bytes, tuple[int, int, int, int]] | None:
    """Expand JP/server cProfessionData records (14 bytes) into KR/client records (18 bytes)."""
    located = _locate_animaupdate_recipe_tail(payload)
    if located is None:
        return None

    recipe_off, _ = located
    if recipe_off < (1 + _ANIMAUPDATE_SERVER_HP_BLOCK_LEN):
        return None

    gigas_count = payload[recipe_off - 1]
    gigas_off = recipe_off - 1 - (int(gigas_count) * _ANIMAUPDATE_GIGAS_ENTRY_LEN)
    if not (0 <= gigas_off < recipe_off and payload[gigas_off] == gigas_count):
        if payload[recipe_off - 1] != 0:
            return None
        gigas_count = 0
        gigas_off = recipe_off - 1

    hp_off = gigas_off - _ANIMAUPDATE_SERVER_HP_BLOCK_LEN
    if hp_off < 0:
        return None

    server_total = _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN * _ANIMAUPDATE_PROFESSION_COUNT
    client_total = _ANIMAUPDATE_CLIENT_PROFESSION_ENTRY_LEN * _ANIMAUPDATE_PROFESSION_COUNT
    server_off = hp_off - server_total
    client_off = hp_off - client_total

    server_score = _score_animaupdate_profession_block(
        payload, server_off, _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN
    )
    client_score = _score_animaupdate_profession_block(
        payload, client_off, _ANIMAUPDATE_CLIENT_PROFESSION_ENTRY_LEN
    )

    # Already KR-shaped (or conversion signal too weak): keep as-is.
    if client_score >= max(18, server_score):
        return None
    if server_score < 18:
        return None

    out = bytearray()
    out += payload[:server_off]
    for i in range(_ANIMAUPDATE_PROFESSION_COUNT):
        rec = payload[
            server_off + i * _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN :
            server_off + (i + 1) * _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN
        ]
        prof_type = rec[0]
        prof_value32 = struct.unpack_from("<I", rec, 1)[0]
        ts = rec[5:13]
        enabled = rec[13]

        out += bytes([prof_type & 0xFF])
        out += struct.pack("<Q", int(prof_value32) & 0xFFFFFFFF)
        out += ts
        out += bytes([enabled & 0xFF])
    out += payload[hp_off:]

    rebuilt = bytes(out)
    if _locate_animaupdate_recipe_tail(rebuilt) is None:
        return None
    return rebuilt, (_ANIMAUPDATE_PROFESSION_COUNT, server_total, client_total, client_total - server_total)


def rewrite_pkt_animaprofessionupdate_jp_to_kr(
    payload: bytes,
) -> tuple[bytes, tuple[int, int, int, int]] | None:
    """Expand JP/server PKTAnimaProfessionUpdate (0x00CB) records from 14 bytes to KR 18 bytes.

    On-wire payload is a fixed array of 6 cProfessionData entries.
      JP/server entry: u8 + u32 + cTimeStamp(8) + bool  (14 bytes)
      KR/client entry: u8 + u64 + cTimeStamp(8) + bool  (18 bytes)
    """
    server_total = _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN * _ANIMAUPDATE_PROFESSION_COUNT
    client_total = _ANIMAUPDATE_CLIENT_PROFESSION_ENTRY_LEN * _ANIMAUPDATE_PROFESSION_COUNT

    # Already KR-shaped.
    if len(payload) == client_total:
        return None

    # Unexpected variant: keep bytes untouched.
    if len(payload) != server_total:
        return None

    out = bytearray()
    for i in range(_ANIMAUPDATE_PROFESSION_COUNT):
        rec = payload[
            i * _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN :
            (i + 1) * _ANIMAUPDATE_SERVER_PROFESSION_ENTRY_LEN
        ]
        prof_type = rec[0]
        prof_value32 = struct.unpack_from("<I", rec, 1)[0]
        ts = rec[5:13]
        enabled = rec[13]

        out += bytes([prof_type & 0xFF])
        out += struct.pack("<Q", int(prof_value32) & 0xFFFFFFFF)
        out += ts
        out += bytes([enabled & 0xFF])

    if len(out) != client_total:
        return None

    return bytes(out), (
        _ANIMAUPDATE_PROFESSION_COUNT,
        server_total,
        client_total,
        client_total - server_total,
    )


def rewrite_pkt_modifyremainexp_u32_to_u8_u64(payload: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Convert JP/server PKTModifyRemainExp (0x0049) payload to KR/client layout.

    KR cPKTModifyRemainExp on-wire size is 9 bytes:
      - u8 flag/type
      - u64 remain_exp

    Some JP server paths emit only a 4-byte value. Expand it conservatively.
    """
    # Already KR-shaped.
    if len(payload) == 9:
        return None

    # Expected JP short form.
    if len(payload) != 4:
        return None

    remain_exp_u32 = struct.unpack_from("<I", payload, 0)[0]
    # cPKTModifyRemainExp constructor initializes the leading byte to 0.
    # Preserve server value as low 32 bits in the KR u64 field.
    out = bytes([0]) + struct.pack("<Q", int(remain_exp_u32) & 0xFFFFFFFF)
    return out, (remain_exp_u32, 0)


def rewrite_pkt_modifygold_u32_to_u64(payload: bytes) -> tuple[bytes, int] | None:
    """Convert JP/server PKTModifyGold (0x0048) short payload to KR/client layout.

    KR cPKTModifyGold stores one 8-byte scalar. Some JP server paths send only
    a 4-byte value.
    """
    # Already KR-shaped.
    if len(payload) == 8:
        return None

    # Expected JP short form.
    if len(payload) != 4:
        return None

    gold_u32 = struct.unpack_from("<I", payload, 0)[0]
    out = struct.pack("<Q", int(gold_u32) & 0xFFFFFFFF)
    return out, gold_u32


def rewrite_pkt_dialoginterface_short_11_to_33(
    payload: bytes,
) -> tuple[bytes, tuple[int, int, int, int]] | None:
    """Expand JP short PKTDialogInterface (0x0032) payload to KR client layout.

    RE-confirmed KR client cPKTDialogInterface size is 0x21 (33) bytes:
      u8 mode
      u32 field_0c
      u32 field_10
      u32 field_14
      u32 field_18
      u64 field_20
      u32 field_28
      u32 field_2c

    Legacy JP short form observed in logs is 11 bytes:
      u8 mode + u16 arg + u32 arg_a + u32 arg_b
    """
    # Already KR-shaped.
    if len(payload) == 0x21:
        return None

    # Expected legacy short form.
    if len(payload) != 11:
        return None

    mode = payload[0]
    short_arg = struct.unpack_from("<H", payload, 1)[0]
    arg_a = struct.unpack_from("<I", payload, 3)[0]
    arg_b = struct.unpack_from("<I", payload, 7)[0]

    # Keep the short arg visible from both low/high 16-bit views used by
    # different dialog-interface branches in the client.
    field_0c = (int(short_arg) & 0xFFFF) | ((int(short_arg) & 0xFFFF) << 16)
    field_10 = int(arg_a) & 0xFFFFFFFF
    field_14 = int(arg_b) & 0xFFFFFFFF
    field_18 = 0
    field_20 = 0
    # Preserve JP short-form dwords in KR tail fields as well.
    # RE (FUN_00991f60, case mode=8) shows KR transit handling consumes:
    #   - word at +0x0C (short_arg), and
    #   - dword at +0x28.
    # The legacy 11-byte JP packet has no dedicated +0x28 field, so map arg_a
    # there instead of forcing ctor default(1000).
    field_28 = int(arg_a) & 0xFFFFFFFF
    field_2c = int(arg_b) & 0xFFFFFFFF

    out = struct.pack(
        "<BIIIIQII",
        int(mode) & 0xFF,
        field_0c,
        field_10,
        field_14,
        field_18,
        field_20,
        field_28,
        field_2c,
    )
    return out, (int(mode) & 0xFF, int(short_arg) & 0xFFFF, field_10, field_14)


def _rewrite_animaupdate_convert_server_hp_block(payload: bytes) -> tuple[bytes, tuple[int, int, int, int, int, int, int]] | None:
    """Map JP server post-profession HP/MP block into KR trait/state framing.

    Server tail after profession:
      u32 current_hp, u32 max_hp, u32 current_mp, u32 max_mp, u8 state,
      cGigasDataList, cRecipeIdList, fixed 11-byte tail.

    KR client expects:
      cTraitData, u8 state, cGigasDataList, cRecipeIdList, fixed 11-byte tail.

    We emit cTraitData entries for current/max HP/MP and preserve
    state/gigas/recipe/fixed-tail.
    """
    located = _locate_animaupdate_recipe_tail(payload)
    if located is None:
        return None

    recipe_off, recipe_count = located
    if recipe_off < (1 + _ANIMAUPDATE_SERVER_HP_BLOCK_LEN):
        return None

    # cGigasDataList uses u8 count followed by fixed-size entries.
    gigas_count = payload[recipe_off - 1]
    gigas_off = recipe_off - 1 - (int(gigas_count) * _ANIMAUPDATE_GIGAS_ENTRY_LEN)
    if not (0 <= gigas_off < recipe_off and payload[gigas_off] == gigas_count):
        # Fallback: many captures have an empty gigas list directly before recipes.
        if payload[recipe_off - 1] != 0:
            return None
        gigas_count = 0
        gigas_off = recipe_off - 1

    hp_off = gigas_off - _ANIMAUPDATE_SERVER_HP_BLOCK_LEN
    if hp_off < 0:
        return None

    try:
        current_hp, max_hp, current_mp, max_mp = struct.unpack_from("<IIII", payload, hp_off)
    except struct.error:
        return None
    state = payload[hp_off + 16]

    # Reject implausible matches to avoid rewriting already-KR payloads by accident.
    if max_hp < current_hp or max_mp < current_mp:
        return None
    if max_hp > 10_000_000 or max_mp > 10_000_000:
        return None

    out = bytearray()
    out += payload[:hp_off]
    traits = (
        (_TRAIT_CURRENT_HP, current_hp),
        (_TRAIT_MAX_HP, max_hp),
        (_TRAIT_CURRENT_MP, current_mp),
        (_TRAIT_MAX_MP, max_mp),
    )
    out += bytes([len(traits) & 0xFF])
    for trait_id, trait_value in traits:
        out += bytes([trait_id & 0xFF])
        out += struct.pack("<I", int(trait_value) & 0xFFFFFFFF)
    out += bytes([state & 0xFF])
    out += payload[gigas_off:]
    rebuilt = bytes(out)

    if _locate_animaupdate_recipe_tail(rebuilt) is None:
        return None

    return rebuilt, (current_hp, max_hp, current_mp, max_mp, state, int(gigas_count), recipe_count)


def _rewrite_animaupdate_minimal_safe(payload: bytes, owner_end: int) -> bytes | None:
    """Rebuild 0x0059 tail blocks with conservative KR-safe defaults.

    Keeps:
      - object_id
      - type_name/state/owner_name
      - fixed 40-byte scalar/appearance block after owner_name

    Replaces crash-prone nested blocks with conservative defaults:
      - empty cItemDataList / cSkillSlotDataList
      - keep one best-effort "core" data window for emotion/u8/profession (fallback: zeroed)
      - empty cTraitData / cGigasDataList / cRecipeIdList
      - KR-safe tail mode bytes (preserve raw u32 state fields when available)
    """
    fixed_end = owner_end + _ANIMAUPDATE_AFTER_OWNER_FIXED_LEN
    if len(payload) < fixed_end:
        return None

    out = bytearray(payload[:fixed_end])

    # cItemDataList (u16 count), cSkillSlotDataList (u8 count)
    out += b"\x00\x00"
    out += b"\x00"

    # Preserve a dense non-zero core block when possible.
    # Candidate A: canonical KR offset (after empty item/skill counts).
    core_block = b""
    core_off = fixed_end + 3
    if (core_off + _ANIMAUPDATE_CORE_BLOCK_LEN) <= len(payload):
        core_block = payload[core_off : core_off + _ANIMAUPDATE_CORE_BLOCK_LEN]

    # Candidate B: tail-anchored (right before trait/field_200/gigas_count/recipe_count).
    located = _locate_animaupdate_recipe_tail(payload)
    if located is not None:
        recipe_off, _ = located
        tail_anchor_off = recipe_off - 3 - _ANIMAUPDATE_CORE_BLOCK_LEN
        if 0 <= tail_anchor_off and (tail_anchor_off + _ANIMAUPDATE_CORE_BLOCK_LEN) <= len(payload):
            anchored = payload[tail_anchor_off : tail_anchor_off + _ANIMAUPDATE_CORE_BLOCK_LEN]
            # Prefer the richer block (usually carries more non-zero gameplay data).
            if anchored.count(0) < core_block.count(0) if core_block else True:
                core_block = anchored

    if len(core_block) != _ANIMAUPDATE_CORE_BLOCK_LEN:
        core_block = b"\x00" * _ANIMAUPDATE_CORE_BLOCK_LEN
    out += core_block

    field_200 = 0
    tail_234 = 0
    tail_23c = 0
    tail_240 = 0
    if located is not None:
        recipe_off, _ = located
        if recipe_off >= 2:
            field_200 = payload[recipe_off - 2]
    if len(payload) >= 11:
        try:
            tail_234, _, tail_23c, tail_240, _ = struct.unpack_from("<IBIBB", payload, len(payload) - 11)
        except struct.error:
            pass

    # cTraitData count(u8), field_200(u8), cGigasDataList count(u8), cRecipeIdList count(u16)
    out += b"\x00"
    out += bytes([field_200 & 0xFF])
    out += b"\x00"
    out += b"\x00\x00"

    # Keep raw u32 state fields but force KR-safe mode bytes.
    #   field_238=3, field_241=8
    out += struct.pack("<IBIBB", tail_234, 3, tail_23c, tail_240, 8)
    return bytes(out)


def _rewrite_animaupdate_drop_skills(payload: bytes, owner_end: int) -> tuple[bytes, tuple[int, int, int]] | None:
    """Drop cSkillSlotDataList entries in 0x0059 while preserving subsequent blocks."""
    pos = owner_end + _ANIMAUPDATE_AFTER_OWNER_FIXED_LEN
    if pos + 2 + 1 > len(payload):
        return None

    item_count = struct.unpack_from("<H", payload, pos)[0]
    pos += 2
    for _ in range(int(item_count)):
        nxt = _parse_itemdata_server_end(payload, pos)
        if nxt is None:
            return None
        pos = nxt

    if pos + 1 > len(payload):
        return None
    skill_count_pos = pos
    skill_count = int(payload[skill_count_pos])
    entries_pos = skill_count_pos + 1
    if skill_count == 0:
        return None

    # Prefer KR 11-byte records; accept legacy JP 22-byte records for fallback paths.
    rec_len = None
    for candidate in (11, 22):
        end = entries_pos + (skill_count * candidate)
        if end > len(payload):
            continue
        min_tail_need = 64 + 4 + 84 + 1 + 1 + 1 + 2 + 11
        if (len(payload) - end) >= min_tail_need:
            rec_len = candidate
            break
    if rec_len is None:
        return None

    end = entries_pos + (skill_count * rec_len)
    out = bytearray()
    out += payload[:skill_count_pos]
    out += b"\x00"  # skill_count = 0
    out += payload[end:]
    return bytes(out), (skill_count, rec_len, skill_count * rec_len)


def _rewrite_animaupdate_drop_recipes(payload: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Drop cRecipeIdList entries in 0x0059 while preserving fixed tail."""
    located = _locate_animaupdate_recipe_tail(payload)
    if located is None:
        return None
    recipe_off, recipe_count = located
    if recipe_count == 0:
        return None

    tail_off = len(payload) - 11
    out = bytearray()
    out += payload[:recipe_off]
    out += b"\x00\x00"  # recipe_count = 0
    out += payload[tail_off:]
    return bytes(out), (recipe_count, recipe_count * 2)


def rewrite_pkt_animaupdate_jp_to_kr(
    payload: bytes,
    *,
    stub_tail: bool = False,
    normalize_tail: bool = False,
    minimal_safe: bool = False,
    expand_scalars: bool = False,
    skip_skillslot_convert: bool = False,
    skillslot_map_mode: str = "current",
    drop_skills: bool = False,
    drop_recipes: bool = False,
) -> bytes:
    """Best-effort JP->KR compatibility for PKTAnimaUpdate (0x0059).

    The KR client reads `PKTAnimaUpdate` as:
      u32 object_id
      cAnimaData anima_data

    `cAnimaData` begins with:
      word-string type_name
      u8         state/flag
      word-string owner_name

    Some server builds may insert an *extra* 0x00 padding byte after `type_name`, shifting the `state`
    byte and corrupting the following `owner_name` word-string framing.

    Strategy:
      - First, validate the stream as-is by parsing `owner_name` at (after type_name + 1 byte).
      - Only if that fails / is implausible, try stripping a single 0x00 right after `type_name`.
      - Optional `expand_scalars`: insert JP->KR cAnimaData scalar compatibility block,
        convert first item-list count (`u8 -> u16`), optionally convert JP 22-byte
        skill-slot records to KR 11-byte records, and map JP HP/MP tail block to KR trait/state framing.
      - Optional `skip_skillslot_convert`: when expanding scalars, keep the raw skill-slot
        region bytes instead of applying 22->11 conversion (bisect/compat mode).
      - Optional `skillslot_map_mode`: choose JP-22 -> KR-11 field mapping
        (`current` | `packed` | `align4` | `zero`) for bisecting server variants.
      - Optional `drop_skills`: clear cSkillSlotDataList entries after scalar/list alignment.
      - Optional `drop_recipes`: clear cRecipeIdList entries before the fixed 11-byte tail.
      - Optional `stub_tail`: zero every byte after `owner_name` while preserving packet size.
      - Optional `minimal_safe`: rebuild JP-variant nested blocks to conservative KR-safe defaults.
    """
    if len(payload) < 4 + 2:
        return payload

    def _owner_parse_ok(buf: bytes, offset: int) -> tuple[bytes, int] | None:
        parsed_owner = _parse_word_string(buf, offset)
        if parsed_owner is None:
            return None
        owner_raw, owner_end = parsed_owner
        if len(owner_raw) > 0x80:
            return None
        return owner_raw, owner_end

    out_payload = payload

    pos = 4  # skip object_id
    parsed = _parse_word_string(out_payload, pos)
    if parsed is None:
        return out_payload
    type_name_raw, pos = parsed

    # Validate "KR-style" framing: after type_name comes a single u8, then a word-string owner_name.
    # If this already parses to a plausible owner_name length, keep as-is.
    owner_name_info = None
    if pos + 1 < len(out_payload):
        owner_name_info = _owner_parse_ok(out_payload, pos + 1)

    # Otherwise, try stripping exactly one 0x00 byte right after type_name, and validate again.
    if owner_name_info is None and pos < len(out_payload) and out_payload[pos] == 0 and (pos + 2) < len(out_payload):
        parsed_owner2 = _owner_parse_ok(out_payload, pos + 2)
        if parsed_owner2 is not None:
            # Drop one stray pad byte and re-parse owner_name in canonical position.
            out_payload = out_payload[:pos] + out_payload[pos + 1 :]
            parsed2 = _parse_word_string(out_payload, 4)
            if parsed2 is not None:
                _, pos2 = parsed2
                owner_name_info = _owner_parse_ok(out_payload, pos2 + 1)
            if owner_name_info is None:
                owner_name_info = (parsed_owner2[0], max(0, parsed_owner2[1] - 1))

            owner_name_raw, _ = owner_name_info
            try:
                type_name = type_name_raw.decode("utf-8", errors="replace")
                owner_name = owner_name_raw.decode("utf-8", errors="replace")
                msg = (
                    "REWRITE 0x0059: stripped extra pad byte after type_name "
                    f"(type={type_name!r}, owner={owner_name!r})"
                )
            except Exception:
                msg = "REWRITE 0x0059: stripped extra pad byte after type_name"

            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    if owner_name_info is None:
        return out_payload

    if expand_scalars:
        _, owner_end = owner_name_info
        expanded = _rewrite_animaupdate_expand_scalars(out_payload, owner_end)
        if expanded is not None and expanded != out_payload:
            obj_id = struct.unpack_from("<I", out_payload, 0)[0]
            seed = _anima_seed_by_obj.get(obj_id)
            level = seed.level if seed is not None else 0
            msg = (
                "REWRITE 0x0059: expanded JP scalar block "
                f"(obj={obj_id}, level={level}, {len(out_payload)} -> {len(expanded)} bytes)"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            out_payload = expanded

        if skip_skillslot_convert:
            msg = "REWRITE 0x0059: skipped JP skill-slot 22->11 conversion (compat mode)"
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
        else:
            skills_converted = _rewrite_animaupdate_skillslot_22_to_11(
                out_payload,
                owner_end,
                map_mode=skillslot_map_mode,
            )
            if skills_converted is not None:
                converted_payload, info = skills_converted
                if converted_payload != out_payload:
                    skill_count, saved_bytes, mode_used, remapped_ids = info
                    msg = (
                        "REWRITE 0x0059: converted JP skill-slot records 22->11 bytes "
                        f"(count={skill_count}, mode={mode_used}, saved={saved_bytes}, "
                        f"remapped_ids={remapped_ids}, "
                        f"{len(out_payload)} -> {len(converted_payload)} bytes)"
                    )
                    print(f"[game-proxy] {msg}")
                    if _transform_logger:
                        _transform_logger.log_note(msg)
                    out_payload = converted_payload

        profession_converted = _rewrite_animaupdate_profession_14_to_18(out_payload)
        if profession_converted is not None:
            converted_payload, info = profession_converted
            if converted_payload != out_payload:
                entry_count, server_total, client_total, added_bytes = info
                msg = (
                    "REWRITE 0x0059: converted JP profession records 14->18 bytes "
                    f"(count={entry_count}, {server_total}->{client_total}, +{added_bytes} bytes, "
                    f"{len(out_payload)} -> {len(converted_payload)} bytes)"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                out_payload = converted_payload

        converted = _rewrite_animaupdate_convert_server_hp_block(out_payload)
        if converted is not None:
            converted_payload, stats = converted
            if converted_payload != out_payload:
                current_hp, max_hp, current_mp, max_mp, state, gigas_count, recipe_count = stats
                msg = (
                    "REWRITE 0x0059: mapped server HP/MP tail to KR trait/state framing "
                    f"(hp={current_hp}/{max_hp}, mp={current_mp}/{max_mp}, state={state}, "
                    f"gigas={gigas_count}, recipes={recipe_count}, "
                    f"{len(out_payload)} -> {len(converted_payload)} bytes)"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                out_payload = converted_payload

    if drop_skills:
        _, owner_end = owner_name_info
        dropped = _rewrite_animaupdate_drop_skills(out_payload, owner_end)
        if dropped is not None:
            dropped_payload, info = dropped
            if dropped_payload != out_payload:
                skill_count, rec_len, removed_bytes = info
                msg = (
                    "REWRITE 0x0059: dropped skill-slot list entries "
                    f"(count={skill_count}, rec_len={rec_len}, removed={removed_bytes}, "
                    f"{len(out_payload)} -> {len(dropped_payload)} bytes)"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                out_payload = dropped_payload

    if drop_recipes:
        dropped = _rewrite_animaupdate_drop_recipes(out_payload)
        if dropped is not None:
            dropped_payload, info = dropped
            if dropped_payload != out_payload:
                recipe_count, removed_bytes = info
                msg = (
                    "REWRITE 0x0059: dropped recipe list entries "
                    f"(count={recipe_count}, removed={removed_bytes}, "
                    f"{len(out_payload)} -> {len(dropped_payload)} bytes)"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                out_payload = dropped_payload

    if minimal_safe:
        _, owner_end = owner_name_info
        rebuilt = _rewrite_animaupdate_minimal_safe(out_payload, owner_end)
        if rebuilt is not None:
            msg = (
                "REWRITE 0x0059: rebuilt minimal-safe cAnimaData tail "
                f"(preserved {owner_end + _ANIMAUPDATE_AFTER_OWNER_FIXED_LEN} bytes prefix)"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return rebuilt

        msg = "REWRITE 0x0059: minimal-safe rebuild skipped (payload shorter than fixed scalar block)"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)

    if stub_tail:
        _, owner_end = owner_name_info
        if owner_end < len(out_payload):
            out_bytes = bytearray(out_payload)
            tail_len = len(out_bytes) - owner_end
            out_bytes[owner_end:] = b"\x00" * tail_len
            out_payload = bytes(out_bytes)
            msg = f"REWRITE 0x0059: tail-stubbed {tail_len} bytes after owner_name"
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    if normalize_tail:
        located = _locate_animaupdate_recipe_tail(out_payload)
        if located is not None:
            recipe_off, recipe_count = located
            tail_off = len(out_payload) - 11
            out_bytes = bytearray(out_payload)
            old_mode = out_bytes[tail_off + 4]
            old_rev = out_bytes[tail_off + 10]
            changed = False
            # Constructor defaults in KR client (cAnimaData):
            #   field_238 = 3, field_241 = 8
            if old_mode != 3:
                out_bytes[tail_off + 4] = 3
                changed = True
            if old_rev != 8:
                out_bytes[tail_off + 10] = 8
                changed = True
            if changed:
                out_payload = bytes(out_bytes)
                msg = (
                    "REWRITE 0x0059: normalized tail bytes "
                    f"(recipe_count={recipe_count}, field_238 {old_mode}->3, field_241 {old_rev}->8)"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
        else:
            msg = "REWRITE 0x0059: tail normalize skipped (unable to locate unique recipe/tail boundary)"
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    return out_payload


def _describe_newzone_payload(payload: bytes) -> str:
    """Best-effort decode of PKTNewZone payload for logging."""
    try:
        if len(payload) == 21:
            zone_u32 = struct.unpack_from("<I", payload, 0)[0]
            jp_flag = payload[4]
            x, y, z, w = struct.unpack_from("<ffff", payload, 5)
            return (
                f"JP zone={zone_u32} flag={jp_flag} "
                f"pos=({x:.3f},{y:.3f},{z:.3f},{w:.3f})"
            )

        if len(payload) < 22:
            return f"len={len(payload)}"

        zone_u16 = struct.unpack_from("<H", payload, 0)[0]
        flag1 = payload[2]
        channel_count = payload[3]
        expected_len = 22 + 9 * int(channel_count)
        if len(payload) < expected_len:
            return (
                f"KR? zone={zone_u16} flag1={flag1} channels={channel_count} "
                f"(len={len(payload)} expected>={expected_len})"
            )

        offset = 4
        first_channel = None
        if channel_count:
            ch_no = payload[offset]
            ch_u16_1 = struct.unpack_from("<H", payload, offset + 1)[0]
            ch_u16_2 = struct.unpack_from("<H", payload, offset + 3)[0]
            ch_u32 = struct.unpack_from("<I", payload, offset + 5)[0]
            first_channel = (ch_no, ch_u16_1, ch_u16_2, ch_u32)
            offset += 9 * int(channel_count)

        flag2 = payload[offset]
        x, y, z, w = struct.unpack_from("<ffff", payload, offset + 1)
        flag3 = payload[offset + 1 + 16]

        extra = ""
        if len(payload) != expected_len:
            extra = f" (len={len(payload)} expected={expected_len})"

        if first_channel is None:
            return (
                f"KR zone={zone_u16} flag1={flag1} channels=0 flag2={flag2} "
                f"pos=({x:.3f},{y:.3f},{z:.3f},{w:.3f}) flag3={flag3}{extra}"
            )

        ch_no, ch_u16_1, ch_u16_2, ch_u32 = first_channel
        return (
            f"KR zone={zone_u16} flag1={flag1} channels={channel_count} "
            f"ch0=(no={ch_no} u16_1={ch_u16_1} u16_2={ch_u16_2} u32={ch_u32}) "
            f"flag2={flag2} pos=({x:.3f},{y:.3f},{z:.3f},{w:.3f}) flag3={flag3}{extra}"
        )
    except Exception:
        return f"len={len(payload)}"


def rewrite_pkt_newzone_jp_to_kr(payload: bytes, *, mode: str, missing_flag3: int = 0) -> bytes:
    """Rewrite JP GameServer PKTNewZone (0x0051) into KR client format.

    JP payload observed (21 bytes):
      - u32 zone_id
      - u8  flag
      - cPoint4 (4 floats)

    KR Prius.exe expects:
      - u16 zone_id
      - u8  flag1
      - cZoneChannelDataList (u8 count + entries)
      - u8  flag2
      - cPoint4 (4 floats)
      - u8  flag3
    """
    mode = (mode or "append").strip().lower()
    missing_flag3 &= 0xFF

    # Variant A: short JP format (u32 zone + u8 flag + point4).
    if len(payload) == 21:

    # Original heuristic: treat the JP bytes as already matching KR up through cPoint4 when the
    # ZoneChannel list is empty, and append the missing trailing flag3.
        if mode == "append":
            # Only rewrite the empty-list variant we observed (high byte of zone_id is 0).
            if payload[3] != 0:
                return payload
            return payload + bytes([missing_flag3])

        zone_u32 = struct.unpack_from("<I", payload, 0)[0]
        jp_flag = payload[4]
        x, y, z, w = struct.unpack_from("<ffff", payload, 5)

        zone_u16 = zone_u32 & 0xFFFF
        flag1 = 0
        flag2 = 0
        flag3 = missing_flag3

        if mode == "flag1":
            flag1 = jp_flag
        elif mode == "flag2":
            flag2 = jp_flag
        elif mode == "flag3":
            flag3 = jp_flag
        elif mode == "ch1":
            # Build a 1-entry channel list for KR clients that expect at least one channel.
            # cZoneChannelData serialization is 9 bytes: u8, u16, u16, u32.
            #
            # Defaults:
            #   - channel no: 1
            #   - u16_1: 0
            #   - u16_2: 1  (avoid divide-by-zero style logic in UI)
            #   - u32:   0
            flag1 = jp_flag
            channel_entry = struct.pack("<BHHI", 1, 0, 1, 0)
            return (
                struct.pack("<H", zone_u16)
                + struct.pack("<B", flag1)
                + struct.pack("<B", 1)
                + channel_entry
                + struct.pack("<B", 0)
                + struct.pack("<ffff", float(x), float(y), float(z), float(w))
                + struct.pack("<B", flag3)
            )
        else:
            return payload

        # Empty channel list (count=0).
        return (
            struct.pack("<H", zone_u16)
            + struct.pack("<B", flag1)
            + struct.pack("<B", 0)
            + struct.pack("<B", flag2)
            + struct.pack("<ffff", float(x), float(y), float(z), float(w))
            + struct.pack("<B", flag3)
        )

    # Variant B: server already sends (mostly) KR layout but is missing the final trailing flag3.
    # Observed in captures: payload_len=48 where channel_count=3 would imply expected_len=49.
    #
    # Important: in this variant, honor --newzone-mode ch1 as well. Earlier logic only appended
    # flag3 and ignored mode, which left potentially incompatible channel lists untouched.
    try:
        if len(payload) >= 4:
            channel_count = payload[3]
            expected_len = 2 + 1 + 1 + channel_count * 9 + 1 + 16 + 1
            if len(payload) == expected_len - 1:
                # Common path: only append the missing trailing flag3.
                if mode != "ch1":
                    return payload + bytes([missing_flag3])

                # Safe-channel mode for already-KR-shaped packets:
                # preserve zone/flags/position, replace channel list with 1 deterministic entry.
                if len(payload) < 2 + 1 + 1 + int(channel_count) * 9 + 1 + 16:
                    return payload + bytes([missing_flag3])

                zone_u16 = struct.unpack_from("<H", payload, 0)[0]
                flag1 = payload[2]

                offset = 4 + int(channel_count) * 9
                flag2 = payload[offset]
                x, y, z, w = struct.unpack_from("<ffff", payload, offset + 1)

                channel_entry = struct.pack("<BHHI", 1, 0, 1, 0)
                return (
                    struct.pack("<H", zone_u16)
                    + struct.pack("<B", flag1)
                    + struct.pack("<B", 1)
                    + channel_entry
                    + struct.pack("<B", flag2)
                    + struct.pack("<ffff", float(x), float(y), float(z), float(w))
                    + struct.pack("<B", missing_flag3)
                )
    except Exception:
        pass

    return payload


def rewrite_pkt_pclist_minimal(payload: bytes) -> bytes:
    """Rewrite JP server PKTPCList into a KR-client-compatible structure.

    Rationale: KR client disconnects when parsing JP PKTPCList due to structure incompatibility.
    We preserve the *prefix* of each character entry that matches the KR layout (slot/name/id/exterior/early scalars),
    then emit safe defaults for the diverging tail so the client can still reach the character UI.
    """

    # Preferred path: parse EntryServerRelease.exe wire format (JP) and rebuild a KR-friendly layout
    # while preserving equipment/anima data for character preview.
    #
    # Server-side reference (EntryServerRelease.exe):
    #   cPCSummaryData::Marshall @ 0x20067250
    #     slot(u8), name(word), serial(u64), exterior(7), job(u8), level(u16),
    #     equip_map(u8 count + entries), zone_id(u16), pos(cPoint2), gold(u32),
    #     arena_faction(u8), guild_name(word), flag(u32), tutorial_status(u8),
    #     anima_summary, deletion_pending_expire(u32)
    try:
        @dataclass(frozen=True)
        class _ItemKey:
            item_class: int
            item_type: int

        @dataclass(frozen=True)
        class _SimpleItemData:
            key: _ItemKey
            magic_circle: int
            magic_level: int
            prefix: int
            rank: int
            enchant_level: int
            option_ids: list[int]

        @dataclass(frozen=True)
        class _AnimaSummary:
            name_raw: bytes
            state: int
            face: int
            face_color: int
            hair: int
            hair_color: int
            equipment: list[tuple[int, _SimpleItemData]]
            gigas: list[tuple[int, int, int]]  # (model u16, slot u8, active u8)

        @dataclass(frozen=True)
        class _PCSummary:
            slot: int
            name_raw: bytes
            serial: int
            exterior: bytes
            job: int
            level: int
            equipment: list[tuple[int, _SimpleItemData]]  # (equip_slot u16, item)
            zone_id: int
            pos_x: float
            pos_y: float
            gold: int
            arena_faction: int
            guild_name_raw: bytes
            flag: int
            tutorial_status: int
            anima: _AnimaSummary
            deletion_pending_expire: int

        def _need(buf: bytes, offset: int, size: int) -> None:
            if offset + size > len(buf):
                raise ValueError("truncated")

        def _read_u8(buf: bytes, offset: int) -> tuple[int, int]:
            _need(buf, offset, 1)
            return buf[offset], offset + 1

        def _read_u16(buf: bytes, offset: int) -> tuple[int, int]:
            _need(buf, offset, 2)
            return struct.unpack_from("<H", buf, offset)[0], offset + 2

        def _read_u32(buf: bytes, offset: int) -> tuple[int, int]:
            _need(buf, offset, 4)
            return struct.unpack_from("<I", buf, offset)[0], offset + 4

        def _read_u64(buf: bytes, offset: int) -> tuple[int, int]:
            _need(buf, offset, 8)
            return struct.unpack_from("<Q", buf, offset)[0], offset + 8

        def _read_f32(buf: bytes, offset: int) -> tuple[float, int]:
            _need(buf, offset, 4)
            return struct.unpack_from("<f", buf, offset)[0], offset + 4

        def _read_word(buf: bytes, offset: int) -> tuple[bytes, int]:
            parsed = _parse_word_string(buf, offset)
            if parsed is None:
                raise ValueError("bad word-string")
            return parsed

        def _read_item_key(buf: bytes, offset: int) -> tuple[_ItemKey, int]:
            item_class, offset = _read_u8(buf, offset)
            item_type, offset = _read_u16(buf, offset)
            return _ItemKey(item_class=item_class, item_type=item_type), offset

        def _read_simple_item_data(buf: bytes, offset: int) -> tuple[_SimpleItemData, int]:
            key, offset = _read_item_key(buf, offset)
            magic_circle, offset = _read_u8(buf, offset)
            magic_level, offset = _read_u8(buf, offset)
            prefix, offset = _read_u8(buf, offset)
            rank, offset = _read_u8(buf, offset)
            enchant_level, offset = _read_u8(buf, offset)

            opt_count, offset = _read_u8(buf, offset)
            option_ids: list[int] = []
            for _ in range(opt_count):
                opt_id, offset = _read_u32(buf, offset)
                option_ids.append(opt_id)

            return (
                _SimpleItemData(
                    key=key,
                    magic_circle=magic_circle,
                    magic_level=magic_level,
                    prefix=prefix,
                    rank=rank,
                    enchant_level=enchant_level,
                    option_ids=option_ids,
                ),
                offset,
            )

        def _read_equipment_map(buf: bytes, offset: int) -> tuple[list[tuple[int, _SimpleItemData]], int]:
            count, offset = _read_u8(buf, offset)
            items: list[tuple[int, _SimpleItemData]] = []
            for _ in range(count):
                equip_slot, offset = _read_u16(buf, offset)
                item, offset = _read_simple_item_data(buf, offset)
                items.append((equip_slot, item))
            return items, offset

        def _read_anima_summary(buf: bytes, offset: int) -> tuple[_AnimaSummary, int]:
            name_raw, offset = _read_word(buf, offset)
            state, offset = _read_u8(buf, offset)

            face, offset = _read_u8(buf, offset)
            face_color, offset = _read_u16(buf, offset)
            hair, offset = _read_u8(buf, offset)
            hair_color, offset = _read_u16(buf, offset)

            equipment, offset = _read_equipment_map(buf, offset)

            gigas_count, offset = _read_u8(buf, offset)
            gigas: list[tuple[int, int, int]] = []
            for _ in range(gigas_count):
                model, offset = _read_u16(buf, offset)
                slot, offset = _read_u8(buf, offset)
                active, offset = _read_u8(buf, offset)
                gigas.append((model, slot, active))

            return (
                _AnimaSummary(
                    name_raw=name_raw,
                    state=state,
                    face=face,
                    face_color=face_color,
                    hair=hair,
                    hair_color=hair_color,
                    equipment=equipment,
                    gigas=gigas,
                ),
                offset,
            )

        def _read_pc_summary(buf: bytes, offset: int) -> tuple[_PCSummary, int]:
            slot, offset = _read_u8(buf, offset)
            name_raw, offset = _read_word(buf, offset)
            serial, offset = _read_u64(buf, offset)
            _need(buf, offset, 7)
            exterior = bytes(buf[offset:offset + 7])
            offset += 7

            # JP EntryServer layout (EntryServerRelease.exe cPCSummaryData::Marshall):
            #   job(u8), level(u16), equipment_map, zone_id(u16), pos_x(f32), pos_y(f32),
            #   gold(u32), arena_faction(u8), guild_name(word), flag(u32), tutorial_status(u8),
            #   anima_summary, deletion_pending_expire(u32)
            job, offset = _read_u8(buf, offset)
            level, offset = _read_u16(buf, offset)
            equipment, offset = _read_equipment_map(buf, offset)
            zone_id, offset = _read_u16(buf, offset)
            pos_x, offset = _read_f32(buf, offset)
            pos_y, offset = _read_f32(buf, offset)
            gold, offset = _read_u32(buf, offset)
            arena_faction, offset = _read_u8(buf, offset)
            guild_name_raw, offset = _read_word(buf, offset)
            flag, offset = _read_u32(buf, offset)
            tutorial_status, offset = _read_u8(buf, offset)
            anima, offset = _read_anima_summary(buf, offset)
            deletion_pending_expire, offset = _read_u32(buf, offset)

            return (
                _PCSummary(
                    slot=slot,
                    name_raw=name_raw,
                    serial=serial,
                    exterior=exterior,
                    job=job,
                    level=level,
                    equipment=equipment,
                    zone_id=zone_id,
                    pos_x=pos_x,
                    pos_y=pos_y,
                    gold=gold,
                    arena_faction=arena_faction,
                    guild_name_raw=guild_name_raw,
                    flag=flag,
                    tutorial_status=tutorial_status,
                    anima=anima,
                    deletion_pending_expire=deletion_pending_expire,
                ),
                offset,
            )

        def _write_equipment_map(items: list[tuple[int, _SimpleItemData]]) -> bytes:
            out = bytearray()
            items = list(items)[:20]
            out += struct.pack("<B", len(items))
            for equip_slot, item in items:
                out += struct.pack("<H", equip_slot)
                out += struct.pack("<B", item.key.item_class)
                out += struct.pack("<H", item.key.item_type)
                out += struct.pack(
                    "<BBBBB",
                    item.magic_circle,
                    item.magic_level,
                    item.prefix,
                    item.rank,
                    item.enchant_level,
                )
                option_ids = list(item.option_ids)[:10]
                out += struct.pack("<B", len(option_ids))
                for opt_id in option_ids:
                    out += struct.pack("<I", int(opt_id))
                # KR client cSimpleItemData::Read includes a trailing word-string after option ids.
                # Keep it empty to avoid needing server-side text.
                out += _build_word_string(b"")
            return bytes(out)

        def _write_anima_summary(anima: _AnimaSummary) -> bytes:
            out = bytearray()
            out += _build_word_string(_sanitize_bytes_ascii(anima.name_raw))
            out += struct.pack("<B", anima.state)
            out += struct.pack("<BHBH", anima.face, anima.face_color, anima.hair, anima.hair_color)
            out += _write_equipment_map(anima.equipment)
            out += struct.pack("<B", len(anima.gigas))
            for model, slot, active in anima.gigas:
                out += struct.pack("<HBB", model & 0xFFFF, slot & 0xFF, active & 0xFF)
            return bytes(out)

        parsed = _parse_word_string(payload, 0)
        if parsed is None:
            raise ValueError("missing account")
        account_raw, offset = parsed
        if offset >= len(payload):
            raise ValueError("missing pc_count")

        pc_count = payload[offset]
        offset += 1
        if pc_count > 24:
            raise ValueError(f"pc_count too large: {pc_count}")

        pcs: list[_PCSummary] = []
        for _ in range(int(pc_count)):
            pc, offset = _read_pc_summary(payload, offset)
            pcs.append(pc)

        # Keep UI stable by ordering by slot.
        pcs.sort(key=lambda pc: pc.slot)

        out = bytearray()
        out += _build_word_string(account_raw)
        out += struct.pack("<B", len(pcs))

        # Emit KR client cPCSummaryData in the same layout as the proven "minimal" rewrite,
        # but fill equipment/anima so preview works.
        for pc in pcs:
            out += struct.pack("<B", pc.slot)
            out += _build_word_string(_sanitize_bytes_ascii(pc.name_raw))
            # qword-ish ID
            out += struct.pack("<Q", pc.serial)

            # cPCExterior::Read: u8,u8,u16,u8,u16 (7 bytes).
            out += pc.exterior

            # Remaining fixed fields (same shape as minimal rewrite)
            out += struct.pack("<B", pc.job)                 # u8_3c
            out += struct.pack("<H", pc.level)               # u16_3e
            out += struct.pack("<H", pc.zone_id)             # u16_40
            out += struct.pack("<ff", float(pc.pos_x), float(pc.pos_y))  # +0x44 (2 floats)
            # q50: KR client reads a u64 here before the u32 gold field.
            # Setting non-zero crashes the client; keep 0.
            out += struct.pack("<Q", 0)  # q50
            out += struct.pack("<I", int(pc.gold) & 0xFFFFFFFF)  # u32_58
            out += struct.pack("<f", 0.0)                    # f5c (safe default)
            out += struct.pack("<B", pc.arena_faction)       # u8_60
            out += _build_word_string(_sanitize_bytes_ascii(pc.guild_name_raw))  # +0x64 (guild name)

            # KR client reads a u8 at +0x80; JP EntryServer provides tutorial_status.
            # Passing this through avoids triggering the prologue prompt (CLIENTSYSMSG 10013900) for existing chars.
            tutorial_status = pc.tutorial_status
            if _pclist_tutorial_override is not None:
                tutorial_status = _pclist_tutorial_override
            out += struct.pack("<B", int(tutorial_status) & 0xFF)   # +0x80
            out += struct.pack("<I", int(pc.deletion_pending_expire) & 0xFFFFFFFF)  # +0x84
            out += struct.pack("<I", int(pc.flag) & 0xFFFFFFFF)     # +0x88

            # cSimpleItemDataMap (equipment preview).
            #
            # Some client+resource+script combinations crash if we send equipment entries (models not found / bad IDs).
            # Allow dropping equipment for stability while keeping the rest of PKTPCList in KR layout.
            if _pclist_drop_equipment:
                out += _write_equipment_map([])
            else:
                equip_items = list(pc.equipment)
                if _pclist_equip_limit is not None and _pclist_equip_limit > 0:
                    equip_items = equip_items[:_pclist_equip_limit]
                if equip_items:
                    print(f"[entry-proxy] pclist: slot={pc.slot} PC equipment ({len(equip_items)}/{len(pc.equipment)} items):")
                    for eslot, eitem in equip_items:
                        print(f"  equip_slot={eslot} class={eitem.key.item_class} type=0x{eitem.key.item_type:04X}"
                              f" mc={eitem.magic_circle} ml={eitem.magic_level} pfx={eitem.prefix}"
                              f" rank={eitem.rank} ench={eitem.enchant_level} opts={eitem.option_ids}")
                else:
                    print(f"[entry-proxy] pclist: slot={pc.slot} PC equipment: 0 items"
                          + (f" (limited from {len(pc.equipment)})" if (_pclist_equip_limit is not None and _pclist_equip_limit > 0) else ""))
                out += _write_equipment_map(equip_items)

            # Keep anima base appearance fields, but clear anima equipment/gigas for stability.
            # This matches older runs that reached character selection while still allowing
            # non-naked PC preview via the PC equipment map above.
            anima_for_kr = _AnimaSummary(
                name_raw=pc.anima.name_raw,
                state=pc.anima.state,
                face=pc.anima.face,
                face_color=pc.anima.face_color,
                hair=pc.anima.hair,
                hair_color=pc.anima.hair_color,
                equipment=[],
                gigas=[],
            )
            out += _write_anima_summary(anima_for_kr)

        # KR client expects a trailing cZoneChannelDataList (u8 count + entries) followed by 2 bytes.
        # The JP server tail does not match the rebuilt KR layout and can crash the client, so emit a safe default.
        out += struct.pack("<B", 0)
        out += struct.pack("<BB", 0, 0)

        return bytes(out)
    except Exception as exc:
        print(f"[game-proxy] rewrite-pclist(full): {exc}; falling back to legacy minimal")

    @dataclass(frozen=True)
    class _PCSummaryPrefix:
        slot: int
        name_raw: bytes
        id8: bytes
        exterior_f1: int
        exterior_f2: int
        exterior_f3: int
        exterior_f4: int
        exterior_f5: int
        u8_3c: int
        u16_3e: int
        u16_40: int
        f44_a: float
        f44_b: float
        q50: int
        u32_58: int
        f5c: float
        u8_60: int

    def _try_parse_pcsummary_prefix(buf: bytes, start: int) -> tuple[_PCSummaryPrefix, int] | None:
        if start >= len(buf):
            return None

        slot = buf[start]
        parsed_name = _parse_word_string(buf, start + 1)
        if parsed_name is None:
            return None
        name_raw, after_name = parsed_name

        id8_start = after_name
        id8_end = id8_start + 8
        fixed_end = id8_end + 37  # bytes from exterior..u8_60 inclusive (KR layout)
        if fixed_end > len(buf):
            return None

        id8 = buf[id8_start:id8_end]

        exterior_f1, exterior_f2, exterior_f3, exterior_f4, exterior_f5 = struct.unpack_from("<BBHBH", buf, id8_end)
        offset = id8_end + 7

        u8_3c = buf[offset]
        offset += 1
        u16_3e = struct.unpack_from("<H", buf, offset)[0]
        offset += 2
        u16_40 = struct.unpack_from("<H", buf, offset)[0]
        offset += 2
        f44_a, f44_b = struct.unpack_from("<ff", buf, offset)
        offset += 8
        q50 = struct.unpack_from("<Q", buf, offset)[0]
        offset += 8
        u32_58 = struct.unpack_from("<I", buf, offset)[0]
        offset += 4
        f5c = struct.unpack_from("<f", buf, offset)[0]
        offset += 4
        u8_60 = buf[offset]

        return (
            _PCSummaryPrefix(
                slot=slot,
                name_raw=name_raw,
                id8=id8,
                exterior_f1=exterior_f1,
                exterior_f2=exterior_f2,
                exterior_f3=exterior_f3,
                exterior_f4=exterior_f4,
                exterior_f5=exterior_f5,
                u8_3c=u8_3c,
                u16_3e=u16_3e,
                u16_40=u16_40,
                f44_a=f44_a,
                f44_b=f44_b,
                q50=q50,
                u32_58=u32_58,
                f5c=f5c,
                u8_60=u8_60,
            ),
            fixed_end,
        )
    parsed = _parse_word_string(payload, 0)
    if parsed is None:
        return payload
    account_raw, offset = parsed

    if offset >= len(payload):
        return payload
    server_pc_count = payload[offset]
    offset += 1

    pcs: list[_PCSummaryPrefix] = []
    if server_pc_count:
        if offset >= len(payload):
            return payload

        first_parsed = _try_parse_pcsummary_prefix(payload, offset)
        if first_parsed is None:
            print("[game-proxy] rewrite-pclist: could not parse first character prefix; leaving packet unchanged")
            return payload
        first_pc, scan_offset = first_parsed
        pcs.append(first_pc)
        seen_slots = {first_pc.slot}

        for _ in range(int(server_pc_count) - 1):
            found = False
            # Need: slot(1) + name_len(2) + id8(8) + fixed(37) at minimum.
            min_size = 1 + 2 + 8 + 37
            for candidate_start in range(scan_offset, len(payload) - min_size):
                slot = payload[candidate_start]
                if slot in seen_slots or slot > 0x0F:
                    continue
                name_len = struct.unpack_from("<H", payload, candidate_start + 1)[0]
                if name_len < 2 or name_len > 0x40:
                    continue
                name_start = candidate_start + 3
                name_end = name_start + name_len
                id8_start = name_end
                id8_end = id8_start + 8
                fixed_end = id8_end + 37
                if fixed_end > len(payload):
                    continue
                id8 = payload[id8_start:id8_end]
                # Most observed IDs fit in 32 bits; upper 4 bytes are 0.
                if id8[4:8] != b"\x00\x00\x00\x00":
                    continue
                name_raw = payload[name_start:name_end]
                if b"\x00" in name_raw:
                    continue

                parsed = _try_parse_pcsummary_prefix(payload, candidate_start)
                if parsed is None:
                    continue
                pc, fixed_end = parsed
                pcs.append(pc)
                seen_slots.add(slot)
                scan_offset = fixed_end
                found = True
                break

            if not found:
                break

    if server_pc_count and len(pcs) != server_pc_count:
        print(f"[game-proxy] rewrite-pclist: server_pc_count={server_pc_count} -> parsed={len(pcs)} (will emit parsed only)")

    # For UI consistency, order by slot.
    pcs.sort(key=lambda pc: pc.slot)

    out = bytearray()
    out += _build_word_string(account_raw)
    out += struct.pack("<B", len(pcs))

    # Minimal cPCSummaryData compatible with Prius.exe (KR) Read() order.
    for pc in pcs:
        out += struct.pack("<B", pc.slot)
        out += _build_word_string(_sanitize_bytes_ascii(pc.name_raw))

        # qword-ish ID (8 bytes) read by reader vtable+0x10
        out += pc.id8

        # cPCExterior::Read: u8,u8,u16,u8,u16 (7 bytes).
        out += struct.pack("<BBHBH", pc.exterior_f1, pc.exterior_f2, pc.exterior_f3, pc.exterior_f4, pc.exterior_f5)

        # Remaining fixed fields
        out += struct.pack("<B", pc.u8_3c)  # +0x3c
        out += struct.pack("<H", pc.u16_3e)  # +0x3e
        out += struct.pack("<H", pc.u16_40)  # +0x40
        out += struct.pack("<ff", float(pc.f44_a), float(pc.f44_b))  # +0x44 (2 floats)
        out += struct.pack("<Q", 0)  # +0x50 (always zero; non-zero crashes KR client)
        out += struct.pack("<I", pc.u32_58)  # +0x58
        out += struct.pack("<f", float(pc.f5c))  # +0x5c
        out += struct.pack("<B", pc.u8_60)  # +0x60
        out += _build_word_string(b"")   # +0x64
        # Best-effort: fill the u8 at +0x80 (tutorial/prologue status).
        # This controls the prologue prompt (CLIENTSYSMSG 10013900) in many builds.
        tutorial_status = 0 if pc.u16_3e <= 1 else 2
        if _pclist_tutorial_override is not None:
            tutorial_status = _pclist_tutorial_override
        out += struct.pack("<B", int(tutorial_status) & 0xFF)  # +0x80
        out += struct.pack("<I", 0)      # +0x84
        out += struct.pack("<I", 0)      # +0x88

        # cSimpleItemDataMap (empty)
        out += struct.pack("<B", 0)

        # Complex object at +0x9c: string, byte, sub-obj, sub-map, sub-list (all empty/default)
        out += _build_word_string(b"")
        out += struct.pack("<B", 0)
        out += struct.pack("<B", 0) + struct.pack("<H", 0) + struct.pack("<B", 0) + struct.pack("<H", 0)
        out += struct.pack("<B", 0)  # sub-map count
        out += struct.pack("<B", 0)  # sub-list count

    # cZoneChannelDataList: count byte + entries; keep empty
    out += struct.pack("<B", 0)

    # trailing 2 bytes read by cPKTPCList::Read
    out += struct.pack("<BB", 0, 0)

    return bytes(out)


def _rewrite_initgame_quickslot_skill_ids(payload: bytes) -> tuple[bytes, tuple[int, int, int, bool, int, int]] | None:
    """Best-effort remap of skill IDs inside PKTInitGame cQuickSlotDataList entries.

    cQuickSlotDataList entry size on this build is 18 bytes. For slot types that hold
    skill references (observed: type 1 player skill, type 4 anima skill), the skill id is
    stored as a u32 at +2.
    """
    if not _skill_id_remap_ready:
        return None
    if len(payload) < 64:
        return None

    QUEST_COUNTER_ENTRY_SIZE = 10
    QUEST_ID_ENTRY_SIZE = 4
    COMPLETED_QUEST_ENTRY_SIZE = 14
    QUICK_SLOT_ENTRY_SIZE = 18
    TRIGGER_DATA_SIZE = 0x40

    def _need(buf: bytes, pos: int, n: int) -> None:
        if pos < 0 or n < 0 or pos + n > len(buf):
            raise ValueError("EOF")

    def _read_u8(buf: bytes, pos: int) -> tuple[int, int]:
        _need(buf, pos, 1)
        return buf[pos], pos + 1

    def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
        _need(buf, pos, 2)
        return struct.unpack_from("<H", buf, pos)[0], pos + 2

    def _read_u32(buf: bytes, pos: int) -> tuple[int, int]:
        _need(buf, pos, 4)
        return struct.unpack_from("<I", buf, pos)[0], pos + 4

    def _skip(buf: bytes, pos: int, n: int) -> int:
        _need(buf, pos, n)
        return pos + n

    def _parse_item_server(buf: bytes, pos: int) -> int:
        pos = _skip(buf, pos, 3 + 8 + 6 + 5)
        opt_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
        mod_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
        pos = _skip(buf, pos, 4 + 8)
        return pos

    def _parse_item_client(buf: bytes, pos: int) -> int:
        pos = _skip(buf, pos, 3 + 8 + 6 + 6)
        opt_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
        mod_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
        pos = _skip(buf, pos, 4 + 8)
        ws_len, pos = _read_u16(buf, pos)
        pos = _skip(buf, pos, ws_len)
        return pos

    def _parse_itemlists(buf: bytes, pos: int, *, counts_are_u16: bool) -> int:
        if counts_are_u16:
            for _ in range(7):
                cnt, pos = _read_u16(buf, pos)
                for _ in range(cnt):
                    pos = _parse_item_client(buf, pos)
            return pos

        for _ in range(6):
            cnt, pos = _read_u8(buf, pos)
            for _ in range(cnt):
                pos = _parse_item_server(buf, pos)
        return pos

    def _parse_skillslots(buf: bytes, pos: int, *, entry_size: int) -> int:
        cnt, pos = _read_u8(buf, pos)
        return _skip(buf, pos, cnt * entry_size)

    def _parse_questdatalist(buf: bytes, pos: int) -> int:
        qcnt, pos = _read_u8(buf, pos)
        for _ in range(qcnt):
            pos = _skip(buf, pos, 4)
            pos = _skip(buf, pos, 1)
            ccnt, pos = _read_u8(buf, pos)
            pos = _skip(buf, pos, ccnt * QUEST_COUNTER_ENTRY_SIZE)
            pos = _skip(buf, pos, 2)
            pos = _skip(buf, pos, 4)
        return pos

    def _parse_questidlist(buf: bytes, pos: int) -> int:
        cnt, pos = _read_u16(buf, pos)
        return _skip(buf, pos, cnt * QUEST_ID_ENTRY_SIZE)

    def _parse_completedquestlist(buf: bytes, pos: int) -> int:
        cnt, pos = _read_u16(buf, pos)
        return _skip(buf, pos, cnt * COMPLETED_QUEST_ENTRY_SIZE)

    try:
        pos = 0
        _, pos = _read_u32(payload, pos)
        name_len, pos = _read_u16(payload, pos)
        pos = _skip(payload, pos, name_len)
        pos = _skip(payload, pos, 7)  # cPCExterior
        pos = _skip(payload, pos, 1)  # job
        trait_count, pos = _read_u8(payload, pos)
        pos = _skip(payload, pos, trait_count * 5)
        after_traits_pos = pos
    except Exception:
        return None

    layout_candidates: list[tuple[bool, int]] = []
    if _fix_initgame_v3:
        layout_candidates.append((True, 54 if _initgame_v3_expand_scalars else 23))
    for candidate in ((True, 23), (True, 54), (False, 23), (False, 54)):
        if candidate not in layout_candidates:
            layout_candidates.append(candidate)

    candidates: list[tuple[int, int, bool, int, int]] = []
    skill_entry_candidates = (11, 22, 14, 18)

    for counts_are_u16, scalar_len in layout_candidates:
        for skill_entry_size in skill_entry_candidates:
            try:
                pos = after_traits_pos
                pos = _skip(payload, pos, scalar_len)
                pos = _parse_itemlists(payload, pos, counts_are_u16=counts_are_u16)
                pos = _parse_skillslots(payload, pos, entry_size=skill_entry_size)
                pos = _parse_questdatalist(payload, pos)
                pos = _parse_questidlist(payload, pos)
                pos = _parse_completedquestlist(payload, pos)
                quickslot_count, pos = _read_u8(payload, pos)
                quickslot_entries_pos = pos
                quickslot_end = quickslot_entries_pos + (int(quickslot_count) * QUICK_SLOT_ENTRY_SIZE)
                if quickslot_end > len(payload):
                    continue
                if quickslot_count > 64:
                    continue
                slot_sanity_n = min(int(quickslot_count), 10)
                if slot_sanity_n > 0:
                    slot_match = 0
                    for idx in range(slot_sanity_n):
                        slot_val = payload[quickslot_entries_pos + idx * QUICK_SLOT_ENTRY_SIZE]
                        if slot_val == (idx & 0xFF):
                            slot_match += 1
                    if slot_match < max(1, slot_sanity_n // 2):
                        continue
                # Trigger data follows quickslot list and should fit for a valid parse.
                _skip(payload, quickslot_end, TRIGGER_DATA_SIZE)
                candidates.append(
                    (
                        quickslot_entries_pos,
                        int(quickslot_count),
                        counts_are_u16,
                        scalar_len,
                        skill_entry_size,
                    )
                )
            except Exception:
                continue

    if not candidates:
        return None

    quickslot_entries_pos, quickslot_count, counts_are_u16, scalar_len, skill_entry_size = max(
        candidates,
        key=lambda it: it[0] + (it[1] * QUICK_SLOT_ENTRY_SIZE),
    )

    out = bytearray(payload)
    remapped = 0
    for idx in range(quickslot_count):
        base = quickslot_entries_pos + idx * QUICK_SLOT_ENTRY_SIZE
        slot_type = out[base + 1]
        if slot_type not in (1, 4):
            continue
        skill_id = struct.unpack_from("<I", out, base + 2)[0]
        mapped_skill_id = _remap_skill_id_u32(skill_id)
        if mapped_skill_id != skill_id:
            struct.pack_into("<I", out, base + 2, mapped_skill_id)
            remapped += 1

    if remapped <= 0:
        return None

    return bytes(out), (
        quickslot_count,
        remapped,
        quickslot_entries_pos,
        counts_are_u16,
        scalar_len,
        skill_entry_size,
    )


def _build_client_skill_update_notify_from_initgame(payload: bytes) -> tuple[bytes, tuple[int, int, bool, int, int]] | None:
    """Build a client-form PKTSkillUpdateNotify from PKTInitGame's embedded skill list.

    The BA skill panel does not appear to initialize its visible learned levels from
    PKTInitGame alone on this compatibility mix. Synthesizing one post-login 0x00EA
    with the same client-form skill entries gives the panel an explicit skill-state
    refresh without changing the server protocol.
    """
    if len(payload) < 64:
        return None

    QUEST_COUNTER_ENTRY_SIZE = 10
    QUEST_ID_ENTRY_SIZE = 4
    COMPLETED_QUEST_ENTRY_SIZE = 14
    QUICK_SLOT_ENTRY_SIZE = 18
    TRIGGER_DATA_SIZE = 0x40

    def _need(buf: bytes, pos: int, n: int) -> None:
        if pos < 0 or n < 0 or pos + n > len(buf):
            raise ValueError("EOF")

    def _read_u8(buf: bytes, pos: int) -> tuple[int, int]:
        _need(buf, pos, 1)
        return buf[pos], pos + 1

    def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
        _need(buf, pos, 2)
        return struct.unpack_from("<H", buf, pos)[0], pos + 2

    def _read_u32(buf: bytes, pos: int) -> tuple[int, int]:
        _need(buf, pos, 4)
        return struct.unpack_from("<I", buf, pos)[0], pos + 4

    def _skip(buf: bytes, pos: int, n: int) -> int:
        _need(buf, pos, n)
        return pos + n

    def _parse_item_server(buf: bytes, pos: int) -> int:
        pos = _skip(buf, pos, 3 + 8 + 6 + 5)
        opt_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
        mod_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
        pos = _skip(buf, pos, 4 + 8)
        return pos

    def _parse_item_client(buf: bytes, pos: int) -> int:
        pos = _skip(buf, pos, 3 + 8 + 6 + 6)
        opt_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
        mod_cnt, pos = _read_u8(buf, pos)
        pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
        pos = _skip(buf, pos, 4 + 8)
        ws_len, pos = _read_u16(buf, pos)
        pos = _skip(buf, pos, ws_len)
        return pos

    def _parse_itemlists(buf: bytes, pos: int, *, counts_are_u16: bool) -> int:
        if counts_are_u16:
            for _ in range(7):
                cnt, pos = _read_u16(buf, pos)
                for _ in range(cnt):
                    pos = _parse_item_client(buf, pos)
            return pos

        for _ in range(6):
            cnt, pos = _read_u8(buf, pos)
            for _ in range(cnt):
                pos = _parse_item_server(buf, pos)
        return pos

    def _parse_skillslots(buf: bytes, pos: int, *, entry_size: int) -> tuple[int, int, int]:
        cnt, pos = _read_u8(buf, pos)
        start = pos
        end = _skip(buf, pos, cnt * entry_size)
        return cnt, start, end

    def _parse_questdatalist(buf: bytes, pos: int) -> int:
        qcnt, pos = _read_u8(buf, pos)
        for _ in range(qcnt):
            pos = _skip(buf, pos, 4)
            pos = _skip(buf, pos, 1)
            ccnt, pos = _read_u8(buf, pos)
            pos = _skip(buf, pos, ccnt * QUEST_COUNTER_ENTRY_SIZE)
            pos = _skip(buf, pos, 2)
            pos = _skip(buf, pos, 4)
        return pos

    def _parse_questidlist(buf: bytes, pos: int) -> int:
        cnt, pos = _read_u16(buf, pos)
        return _skip(buf, pos, cnt * QUEST_ID_ENTRY_SIZE)

    def _parse_completedquestlist(buf: bytes, pos: int) -> int:
        cnt, pos = _read_u16(buf, pos)
        return _skip(buf, pos, cnt * COMPLETED_QUEST_ENTRY_SIZE)

    try:
        pos = 0
        _, pos = _read_u32(payload, pos)
        name_len, pos = _read_u16(payload, pos)
        pos = _skip(payload, pos, name_len)
        pos = _skip(payload, pos, 7)
        pos = _skip(payload, pos, 1)
        trait_count, pos = _read_u8(payload, pos)
        pos = _skip(payload, pos, trait_count * 5)
        after_traits_pos = pos
    except Exception:
        return None

    layout_candidates: list[tuple[bool, int]] = []
    if _fix_initgame_v3:
        layout_candidates.append((True, 54 if _initgame_v3_expand_scalars else 23))
    for candidate in ((True, 23), (True, 54), (False, 23), (False, 54)):
        if candidate not in layout_candidates:
            layout_candidates.append(candidate)

    candidates: list[tuple[int, int, bool, int, int, int]] = []
    skill_entry_candidates = (11, 22, 14, 18)

    for counts_are_u16, scalar_len in layout_candidates:
        for skill_entry_size in skill_entry_candidates:
            try:
                pos = after_traits_pos
                pos = _skip(payload, pos, scalar_len)
                pos = _parse_itemlists(payload, pos, counts_are_u16=counts_are_u16)
                skill_count, skill_entries_pos, pos = _parse_skillslots(payload, pos, entry_size=skill_entry_size)
                pos = _parse_questdatalist(payload, pos)
                pos = _parse_questidlist(payload, pos)
                pos = _parse_completedquestlist(payload, pos)
                quickslot_count, pos = _read_u8(payload, pos)
                quickslot_entries_pos = pos
                quickslot_end = quickslot_entries_pos + (int(quickslot_count) * QUICK_SLOT_ENTRY_SIZE)
                if quickslot_end > len(payload):
                    continue
                if quickslot_count > 64:
                    continue
                slot_sanity_n = min(int(quickslot_count), 10)
                if slot_sanity_n > 0:
                    slot_match = 0
                    for idx in range(slot_sanity_n):
                        slot_val = payload[quickslot_entries_pos + idx * QUICK_SLOT_ENTRY_SIZE]
                        if slot_val == (idx & 0xFF):
                            slot_match += 1
                    if slot_match < max(1, slot_sanity_n // 2):
                        continue
                _skip(payload, quickslot_end, TRIGGER_DATA_SIZE)
                candidates.append(
                    (
                        quickslot_entries_pos,
                        int(skill_count),
                        counts_are_u16,
                        scalar_len,
                        skill_entry_size,
                        skill_entries_pos,
                    )
                )
            except Exception:
                continue

    if not candidates:
        return None

    quickslot_entries_pos, skill_count, counts_are_u16, scalar_len, skill_entry_size, skill_entries_pos = max(
        candidates,
        key=lambda it: it[0],
    )
    if skill_count <= 0:
        return None

    out_payload = bytearray()
    out_payload += struct.pack("<B", 0)  # target_type: player
    out_payload += struct.pack("<H", 0)  # gigas_model: none
    out_payload += struct.pack("<B", skill_count)

    if skill_entry_size == 11:
        total = skill_count * 11
        if skill_entries_pos + total > len(payload):
            return None
        out_payload += payload[skill_entries_pos : skill_entries_pos + total]
    elif skill_entry_size == 22:
        total = skill_count * 22
        if skill_entries_pos + total > len(payload):
            return None
        for i in range(skill_count):
            rec = payload[skill_entries_pos + i * 22 : skill_entries_pos + (i + 1) * 22]
            skill_id = struct.unpack_from("<H", rec, 0)[0]
            mapped_skill_id = _remap_skill_id_u16(skill_id)
            if mapped_skill_id != skill_id:
                rec = struct.pack("<H", mapped_skill_id) + rec[2:]
            out_payload += _pack_client_skillslot_11_from_server_22(rec)
    else:
        return None

    pkt = struct.pack("<H", PKT_SKILL_UPDATE_NOTIFY_ID) + struct.pack("<I", len(out_payload)) + bytes(out_payload)
    return pkt, (
        skill_count,
        quickslot_entries_pos,
        counts_are_u16,
        scalar_len,
        skill_entry_size,
    )


def _build_client_skill_learn_result_replay_from_skill_update(skill_update_pkt: bytes) -> tuple[bytes, int] | None:
    """Build a batch of synthetic PKTSkillLearnResult packets from a client-form 0x00EA packet."""
    if len(skill_update_pkt) < 10:
        return None
    packet_id = struct.unpack_from("<H", skill_update_pkt, 0)[0]
    payload_size = struct.unpack_from("<I", skill_update_pkt, 2)[0]
    if packet_id != PKT_SKILL_UPDATE_NOTIFY_ID:
        return None
    if len(skill_update_pkt) != HEADER_SIZE + payload_size:
        return None

    payload = skill_update_pkt[HEADER_SIZE:]
    if len(payload) < 4:
        return None

    skill_count = int(payload[3])
    expected_len = 4 + (skill_count * 11)
    if skill_count <= 0 or len(payload) != expected_len:
        return None

    virtual_skill_points = _compat_client_skill_point_value(0)
    out = bytearray()
    replayed = 0
    for i in range(skill_count):
        base = 4 + (i * 11)
        rec = payload[base : base + 11]
        skill_id = struct.unpack_from("<H", rec, 0)[0]
        if skill_id == 0:
            continue
        skill_level = max(1, int(rec[2]) & 0xFF)
        result_payload = bytearray()
        result_payload += struct.pack("<B", 0)  # success
        result_payload += struct.pack("<H", skill_id)
        result_payload += struct.pack("<B", skill_level)
        result_payload += struct.pack("<B", 0)  # improvement
        result_payload += struct.pack("<B", 0)  # proficiency
        result_payload += struct.pack("<B", 0)  # understanding
        result_payload += struct.pack("<I", virtual_skill_points)
        out += struct.pack("<H", PKT_SKILL_LEARN_RESULT_ID)
        out += struct.pack("<I", len(result_payload))
        out += result_payload
        replayed += 1

    if replayed <= 0:
        return None
    return bytes(out), replayed


def transform_packet_c2s(packet_data: bytes) -> bytes:
    if len(packet_data) < HEADER_SIZE:
        return packet_data

    global _vehicle_post_summon_drop_until

    packet_id = struct.unpack_from("<H", packet_data, 0)[0]
    payload_size = struct.unpack_from("<I", packet_data, 2)[0]
    total_size = HEADER_SIZE + payload_size

    if len(packet_data) < total_size:
        return packet_data

    payload = packet_data[HEADER_SIZE:total_size]

    if packet_id == PKT_OBJECT_SELECT_ID and len(payload) >= 4:
        try:
            _last_selected_object_id = struct.unpack_from("<I", payload, 0)[0]
            _last_selected_object_at = time.monotonic()
        except struct.error:
            _last_selected_object_id = 0
            _last_selected_object_at = 0.0

    # BA Prius.exe emits a dedicated zero-payload deselect packet (0x02ED).
    # Legacy server paths use PKTObjectSelect (0x00D7) with the sentinel target 1000
    # for the same "clear current selection" action.
    if packet_id == PKT_OBJECT_DESELECT_ID and len(payload) == 0:
        _last_selected_object_id = 0
        _last_selected_object_at = 0.0
        new_payload = struct.pack("<I", OBJECT_SELECT_NONE_ID)
        msg = (
            "REWRITE C->S 0x02ED (PKTObjectDeselect): "
            "-> 0x00D7 (PKTObjectSelect) target=1000"
        )
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        new_header = struct.pack("<H", PKT_OBJECT_SELECT_ID) + struct.pack("<I", len(new_payload))
        return new_header + new_payload

    if packet_id in _drop_c2s_ids:
        if packet_id == PKT_OBJECT_DESELECT_ID:
            detail = ""
            if _last_selected_object_id:
                age_s = max(0.0, time.monotonic() - _last_selected_object_at)
                detail = (
                    f" (last_select=0x{_last_selected_object_id:08X}, "
                    f"+{age_s:.1f}s)"
                )
            msg = (
                "DROP C->S PacketID=0x02ED (PKTObjectDeselect) "
                f"PayloadSize={payload_size}{detail}"
            )
        else:
            msg = f"DROP C->S PacketID={_fmt_packet_id(packet_id)} PayloadSize={payload_size}"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return b""

    # KR client sends an extra post-summon follow-up (0x02F7) after 0x0248 success.
    # Legacy server closes on this packet; drop it only inside a short summon-result window.
    if packet_id == PKT_VEHICLE_POST_SUMMON_FOLLOWUP_ID:
        now = time.monotonic()
        if _vehicle_post_summon_drop_until and now < _vehicle_post_summon_drop_until:
            _vehicle_post_summon_drop_until = 0.0
            msg = (
                "DROP C->S 0x02F7: "
                "post-vehicle-summon compatibility guard (legacy server reset prevention)"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return b""

    if packet_id == PKT_DIALOG_END_ID:
        _clear_active_shop_model("C->S PKTDialogEnd")

    if packet_id == PKT_SHOP_BUY_ID:
        converted_shopbuy = _rewrite_pkt_shopbuy_itemtype_to_server_slot(payload)
        if converted_shopbuy is not None:
            new_payload, msg = converted_shopbuy
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_TRANSIT_ON_ID and len(payload) >= 2:
        route_u16 = struct.unpack_from("<H", payload, 0)[0]
        _note_native_transit_on(route_u16)
        msg = f"OBSERVE C->S 0x0122 (PKTTransitOn): route_u16={route_u16}"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)

    if packet_id == PKT_MOVE_ID:
        _note_last_move_position(payload)
        drop_move, dropped_count = _should_drop_move_after_popup_question()
        if drop_move:
            if dropped_count <= 3 or (dropped_count % 10) == 0:
                msg = (
                    "DROP C->S PKTMove in post-PKTPopupQuestion guard window "
                    f"(count={dropped_count})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
            return b""

    if packet_id == PKT_ANIMA_MODE_REQUEST_ID:
        _arm_newpc_drop_after_anima_mode_request()
        _arm_animaupdate_drop_after_anima_mode_request()
        if _drop_newpc_after_anima_mode_request:
            msg = (
                "ARM S->C drop window for PKTNewPC/PKTAnimaUpdate after "
                "C->S PKTAnimaModeRequest (0x00DB)"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    # Old GameServer uses PKTSkillLearn (0x0022) as:
    #   [u16 skill_id][u8 learn_type]
    # and only learn_type=0 (base learn) avoids skill-bonus checks.
    # Force base-learn mode for old-version compatibility, and reverse-map
    # the client skill id back to the pre-BA server id.
    if packet_id == PKT_SKILL_LEARN_ID and len(payload) >= 2:
        out = bytearray(payload)
        notes: list[str] = []
        client_skill_id = struct.unpack_from("<H", out, 0)[0]
        if _skill_id_remap_ready:
            server_skill_id = _remap_skill_id_u16_client_to_server(client_skill_id)
            if server_skill_id != client_skill_id:
                struct.pack_into("<H", out, 0, server_skill_id)
                notes.append(f"skill_id {client_skill_id}->{server_skill_id}")
        if len(out) == 2:
            out.append(0)
            notes.append("learn_type missing->0")
        else:
            learn_type = out[2]
            if learn_type != 0:
                out[2] = 0
                notes.append(f"learn_type {learn_type}->0")
        if notes:
            new_payload = bytes(out)
            msg = "REWRITE C->S 0x0022 (PKTSkillLearn): " + ", ".join(notes)
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    # BA Prius.exe sends PKTSkillCast (0x0020) in a 23-byte payload layout.
    # This pre-BA server rejects it as "too large packet size". Convert to legacy
    # 20-byte form and reverse-map BA client skill IDs back to server IDs.
    if packet_id == 0x0020 and len(payload) >= 3:
        new_payload = payload
        notes: list[str] = []
        if _skill_id_remap_ready:
            client_skill_id = struct.unpack_from("<H", new_payload, 0)[0]
            server_skill_id = _remap_skill_id_u16_client_to_server(client_skill_id)
            if server_skill_id != client_skill_id:
                out = bytearray(new_payload)
                struct.pack_into("<H", out, 0, server_skill_id)
                new_payload = bytes(out)
                notes.append(f"skill_id {client_skill_id}->{server_skill_id}")
        client_skill_level = new_payload[2]
        server_skill_level = _compat_server_skill_level_from_client(client_skill_level)
        if server_skill_level != client_skill_level:
            out = bytearray(new_payload)
            out[2] = server_skill_level
            new_payload = bytes(out)
            notes.append(f"skill_level {client_skill_level}->{server_skill_level}")
        if len(new_payload) == 23:
            # Keep [cSkillKey(3) + u32(4) + cPoint3(12) + first control byte(1)].
            # Drop BA-only trailing 3 control bytes at offsets 20..22.
            new_payload = new_payload[:20]
            notes.append("size 23->20 drop_tail[20..22]")
        if new_payload != payload:
            msg = (
                "REWRITE C->S 0x0020 (PKTSkillCast): "
                + ", ".join(notes)
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    # Reverse-map BA client skill IDs in quickslot change/use packet.
    # Observed wire shape: [u8 slot_or_key][u8 type][u32 param1][u32 param2][u32 param3][u32 param4]
    # Skill-bearing types on this build: 1 (player skill), 4 (anima skill); skill id is param1.
    if packet_id == 0x006B and len(payload) >= 6 and _skill_id_remap_ready:
        slot_type = payload[1]
        if slot_type in (1, 4):
            client_skill_id = struct.unpack_from("<I", payload, 2)[0]
            server_skill_id = _remap_skill_id_u32_client_to_server(client_skill_id)
            if server_skill_id != client_skill_id:
                out = bytearray(payload)
                struct.pack_into("<I", out, 2, server_skill_id)
                new_payload = bytes(out)
                msg = (
                    "REWRITE C->S 0x006B: skill_id client->server "
                    f"(type={slot_type}, {client_skill_id} -> {server_skill_id})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
                return new_header + new_payload

    if packet_id == PKT_IDENTITY_ID:
        _capture_identity_for_billing(payload)
        new_payload = transform_pkt_identity(payload)
        if new_payload != payload:
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    # Premium shop buy query (C->S 0x022B): optional client->server id remap, then billing tracking.
    # Payload: u32 shopItemId + 6 zero bytes (10 bytes total).
    if packet_id == PKT_PREMIUM_SHOP_BUY_QUERY_ID and len(payload) >= 4:
        requested_shop_id = struct.unpack_from("<I", payload, 0)[0]
        remapped_shop_id = _premium_shop_buy_id_remap.get(requested_shop_id, requested_shop_id)

        rewritten_payload = payload
        if remapped_shop_id != requested_shop_id:
            out = bytearray(payload)
            struct.pack_into("<I", out, 0, remapped_shop_id)
            rewritten_payload = bytes(out)
            msg = (
                "REWRITE C->S 0x022B (PKTPremiumShopBuyQuery): "
                f"shopItemId {requested_shop_id}->{remapped_shop_id}"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
        else:
            if (
                requested_shop_id not in _premium_shop_supported_ids
                and requested_shop_id not in _premium_shop_buy_id_remap
                and requested_shop_id not in _premium_shop_buy_warned_unmapped_ids
            ):
                _premium_shop_buy_warned_unmapped_ids.add(requested_shop_id)
                msg = (
                    "WARN 0x022B (PKTPremiumShopBuyQuery): unsupported shopItemId on server "
                    f"(id={requested_shop_id}); forwarding unchanged"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)

        if _billing_insert:
            _set_last_premium_buy_shop_id(remapped_shop_id)
            if remapped_shop_id != requested_shop_id:
                msg = (
                    f"BILLING-TRACK: 0x022B shopItemId(requested={requested_shop_id}, "
                    f"server={remapped_shop_id})"
                )
            else:
                msg = f"BILLING-TRACK: 0x022B shopItemId={remapped_shop_id}"
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

        if rewritten_payload != payload:
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(rewritten_payload))
            return new_header + rewritten_payload

    # Track TakeOut requests (C->S 0x022D): payload is i64 serialNumber (8 bytes).
    if packet_id == PKT_PREMIUM_SHOP_TAKEOUT_ID:
        if len(payload) >= 8:
            serial = struct.unpack_from("<q", payload, 0)[0]
            with _last_takeout_lock:
                global _last_takeout_serial
                _last_takeout_serial = serial
            print(f"[game-proxy] TAKEOUT-REQUEST: C->S 0x022D serial={serial}")
        else:
            print(f"[game-proxy] TAKEOUT-REQUEST: C->S 0x022D payload={payload.hex(' ')}")

    # JP GameServer expects a smaller PKTPopupAnswer payload on some paths.
    # KR client sends 3 bytes as [mode, answer_lo, answer_hi], e.g. 02 14 00.
    # Keep this fix opt-in and conservative: only trim during the transport popup guard window.
    # Server-side (cGSPopupAnswerHandler::Execute) uses the second payload byte
    # as the destination selector, so compatibility form must preserve [mode, answer_lo].
    if packet_id == PKT_POPUP_ANSWER_ID:
        popup_guard_active = _has_transport_popup_guard_context_for_answer(payload)
        popup_guard_token = _get_transport_popup_guard_token_for_answer(payload)
        reason = f"popup-answer bytes={payload.hex(' ')}"
        if _fix_popupanswer_size:
            # JP GameServer path is sensitive to 0x00E3 payload size and expects
            # a 2-byte compatibility form [mode, answer_lo].
            # When transport popup guard is active, also remap selector to per-link index.
            if len(payload) == 3 and popup_guard_active:
                mode_u8 = payload[0]
                answer_lo = payload[1]
                answer_u16 = struct.unpack_from("<H", payload, 1)[0]
                answer_hi = payload[2]
                multiportal_id = int(popup_guard_token if popup_guard_token is not None else mode_u8) & 0xFFFFFFFF
                emit_answer, mapped_src, link_dest_count, mapped_index_site, mapped_index_desc = (
                    _resolve_transport_popup_answer_selector(
                        multiportal_id=multiportal_id,
                        answer_lo=answer_lo,
                    )
                )
                emit_kind = "mode+answer_lo"
                if mapped_src != "none":
                    emit_kind = f"mode+{mapped_src}"
                new_payload = bytes((mode_u8, emit_answer))
                inject_reason = "disabled-for-transport-gate"

                msg = (
                    "REWRITE C->S 0x00E3 (PKTPopupAnswer): 3 -> 2 bytes "
                    "(transport popup guard active, "
                    f"mode={mode_u8}, multiportal_id={multiportal_id}, "
                    f"answer_lo={answer_lo}, answer_hi={answer_hi}, "
                    f"answer_u16={answer_u16}, "
                    f"emit_answer={emit_answer}, link_dest_count={link_dest_count}, "
                    f"mapped_index_site={mapped_index_site}, mapped_index_desc={mapped_index_desc}, "
                    f"mapped_src={mapped_src}, "
                    f"emit={emit_kind}, inject_0x0122=0, "
                    f"inject_reason={inject_reason})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                _arm_animaupdate_drop_after_transport(count=1, window_s=3.0)
                new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
                _disarm_move_drop_after_popup_question(reason=reason)
                if mode_u8 == 0:
                    _clear_mode0_popup_multiportal_hint()
                return new_header + new_payload
            if len(payload) == 3:
                mode_u8 = payload[0]
                answer_lo = payload[1]
                answer_u16 = struct.unpack_from("<H", payload, 1)[0]
                answer_hi = payload[2]
                emit_answer = answer_lo
                hint_multiportal_id: int | None = None
                resolved_multiportal_id: int | None = None
                mapped_index_site: int | None = None
                mapped_index_desc: int | None = None
                link_dest_count: int | None = None
                mapped_src = "none"
                if mode_u8 == 0:
                    hint_multiportal_id = _get_mode0_popup_multiportal_hint()
                    if hint_multiportal_id is not None:
                        resolved_multiportal_id = int(hint_multiportal_id) & 0xFFFFFFFF
                        emit_answer, mapped_src, link_dest_count, mapped_index_site, mapped_index_desc = (
                            _resolve_transport_popup_answer_selector(
                                multiportal_id=resolved_multiportal_id,
                                answer_lo=answer_lo,
                            )
                        )
                elif mode_u8 in _transport_multiportal_ids:
                    resolved_multiportal_id = int(mode_u8) & 0xFFFFFFFF
                    emit_answer, mapped_src, link_dest_count, mapped_index_site, mapped_index_desc = (
                        _resolve_transport_popup_answer_selector(
                            multiportal_id=resolved_multiportal_id,
                            answer_lo=answer_lo,
                        )
                    )

                new_payload = bytes((mode_u8, emit_answer))
                msg = (
                    "REWRITE C->S 0x00E3 (PKTPopupAnswer): 3 -> 2 bytes "
                    "(no active transport popup guard, "
                    f"mode={mode_u8}, answer_lo={answer_lo}, answer_hi={answer_hi}, "
                    f"answer_u16={answer_u16}, emit_answer={emit_answer}, "
                    f"mode0_hint_multiportal_id={hint_multiportal_id}, "
                    f"resolved_multiportal_id={resolved_multiportal_id}, "
                    f"link_dest_count={link_dest_count}, "
                    f"mapped_index_site={mapped_index_site}, mapped_index_desc={mapped_index_desc}, "
                    f"mapped_src={mapped_src})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
                _disarm_move_drop_after_popup_question(reason=reason)
                if mode_u8 == 0:
                    _clear_mode0_popup_multiportal_hint()
                return new_header + new_payload
        if len(payload) >= 1 and (payload[0] & 0xFF) == 0:
            _clear_mode0_popup_multiportal_hint()
        _disarm_move_drop_after_popup_question(reason=reason)

    return packet_data


def transform_packet_s2c(packet_data: bytes) -> bytes:
    global _warned_short_dialog_interface, _takeout_trace_until
    global _pending_legacy_combat_motion_id, _pending_legacy_combat_motion_aux
    global _pending_legacy_combat_motion_until
    global _last_injected_vehicle_model, _last_injected_vehicle_until
    global _last_server_vehicle_model, _last_server_vehicle_until
    global _vehicle_post_summon_drop_until
    global _vehicle_summon_state_drop_until
    global _vehicle_summon_drop_delobj_until
    global _vehicle_summon_drop_delobj_obj_id
    global _vehicle_update_unknown_delete_guard_until
    global _vehicle_update_unknown_delete_guard_remaining
    if len(packet_data) < HEADER_SIZE:
        return packet_data

    packet_id = struct.unpack_from("<H", packet_data, 0)[0]
    payload_size = struct.unpack_from("<I", packet_data, 2)[0]
    total_size = HEADER_SIZE + payload_size

    if len(packet_data) < total_size:
        return packet_data

    payload = packet_data[HEADER_SIZE:total_size]

    _remember_client_known_object_id(packet_id, payload)

    if packet_id == 0x001C and len(payload) >= 4:
        now = time.monotonic()
        ready_seen = _client_game_ready_seen.is_set()
        ready_at = _client_game_ready_seen_at
        try:
            obj_id = struct.unpack_from("<I", payload, 0)[0]
        except struct.error:
            obj_id = None
        if (
            obj_id is not None
            and obj_id < _LOAD_COMBAT_GUARD_MOB_UPDATE_MAX_OBJ_ID
            and (
                (not ready_seen)
                or (ready_at > 0.0 and now < (ready_at + _LOAD_COMBAT_GUARD_AFTER_READY_S))
            )
        ):
            state = "pre-ready" if not ready_seen else "post-ready-grace"
            msg = (
                "DROP S->C 0x001C: "
                f"load mob-update guard ({state}, obj=0x{obj_id:08X})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return b""
        if obj_id is not None and len(payload) >= 22:
            state_until = _legacy_combat_move_state_until_by_obj.get(obj_id)
            if state_until is not None:
                if now >= state_until:
                    _legacy_combat_move_state_until_by_obj.pop(obj_id, None)
                else:
                    _legacy_combat_move_state_until_by_obj.pop(obj_id, None)
                    old_flag0 = payload[20]
                    old_flag1 = payload[21]
                    if (old_flag0, old_flag1) != (0x01, 0x00):
                        new_payload = payload[:20] + b"\x01\x00" + payload[22:]
                        msg = (
                            "REWRITE 0x001C (PKTMoveNotify): "
                            f"combat-state bridge obj=0x{obj_id:08X}, "
                            f"flags=0x{old_flag0:02X}{old_flag1:02X}->0x0100"
                        )
                        print(f"[game-proxy] {msg}")
                        if _transform_logger:
                            _transform_logger.log_note(msg)
                        new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
                        return new_header + new_payload

    if packet_id in _LOAD_COMBAT_GUARD_PACKET_IDS:
        now = time.monotonic()
        ready_seen = _client_game_ready_seen.is_set()
        ready_at = _client_game_ready_seen_at
        if (not ready_seen) or (
            ready_at > 0.0 and now < (ready_at + _LOAD_COMBAT_GUARD_AFTER_READY_S)
        ):
            drop_packet = False
            detail = f"payload={len(payload)} bytes"
            if packet_id == 0x003D:
                drop_packet = True
            elif packet_id == 0x00D8 and len(payload) >= 8:
                try:
                    obj_a = struct.unpack_from("<I", payload, 0)[0]
                    obj_b = struct.unpack_from("<I", payload, 4)[0]
                except struct.error:
                    obj_a = None
                    obj_b = None
                if (
                    (obj_a is not None and obj_a < _LOAD_COMBAT_GUARD_MOB_UPDATE_MAX_OBJ_ID)
                    or (obj_b is not None and obj_b < _LOAD_COMBAT_GUARD_MOB_UPDATE_MAX_OBJ_ID)
                ):
                    drop_packet = True
                    detail = (
                        f"objA=0x{int(obj_a or 0):08X}, "
                        f"objB=0x{int(obj_b or 0):08X}"
                    )
            elif len(payload) >= 4:
                try:
                    obj_id = struct.unpack_from("<I", payload, 0)[0]
                except struct.error:
                    obj_id = None
                if (
                    obj_id is not None
                    and obj_id < _LOAD_COMBAT_GUARD_MOB_UPDATE_MAX_OBJ_ID
                ):
                    drop_packet = True
                    detail = f"obj=0x{obj_id:08X}"

            if drop_packet:
                state = "pre-ready" if not ready_seen else "post-ready-grace"
                msg = (
                    f"DROP S->C 0x{packet_id:04X}: "
                    f"load combat guard ({state}, {detail})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                return b""

    # ---- Post-TakeOut S???packet trace (diagnostic) ----
    if _takeout_trace_until and time.monotonic() < _takeout_trace_until:
        _payload_preview = packet_data[HEADER_SIZE:min(total_size, HEADER_SIZE + 32)]
        hex_head = _payload_preview.hex() if _payload_preview else "(empty)"
        pname = _KNOWN_PACKET_NAMES.get(packet_id, "")
        label = f" ({pname})" if pname else ""
        print(
            f"[game-proxy] TAKEOUT-TRACE: S->C 0x{packet_id:04X}{label} "
            f"payload={payload_size}b head={hex_head}"
        )

    # JP server emits legacy 0x0246 payloads (21-byte cVehicleData) while the KR
    # client expects a wider modern layout. Rewrite legacy shape when observed.
    #
    # Client RE mapping (Prius.exe):
    #   0x0245 = PKTVehicleUpdate
    #   0x0246 = PKTVehicleAddNotify
    if packet_id == PKT_VEHICLE_STATE_UPDATE_ID:
        _vehicle_update_unknown_delete_guard_until = time.monotonic() + 0.35
        _vehicle_update_unknown_delete_guard_remaining = 8

    if packet_id == PKT_VEHICLE_UPDATE_ID:
        now = time.monotonic()
        server_model = _extract_vehicle_model_from_add_notify_payload(payload)
        if _last_server_vehicle_until and now >= _last_server_vehicle_until:
            _last_server_vehicle_model = None
            _last_server_vehicle_until = 0.0
        if _last_injected_vehicle_until and now >= _last_injected_vehicle_until:
            _last_injected_vehicle_model = None
            _last_injected_vehicle_until = 0.0
        if _last_injected_vehicle_model is not None and now < _last_injected_vehicle_until:
            if server_model is not None and server_model == _last_injected_vehicle_model:
                msg = (
                    "DROP S->C 0x0246 (PKTVehicleAddNotify): "
                    f"duplicate after fallback inject (model={server_model})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                _last_injected_vehicle_model = None
                _last_injected_vehicle_until = 0.0
                return b""
        converted = _rewrite_vehicle_add_notify_packet(payload)
        if converted is not None:
            new_payload, msg = converted
            if server_model is not None:
                _last_server_vehicle_model = int(server_model) & 0xFFFF
                _last_server_vehicle_until = now + 1.0
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload
        # Forward already-modern payloads. Keep dropping unknown short variants
        # that are known to disconnect the KR client.
        if len(payload) < 49:
            msg = (
                "DROP S->C 0x0246 (PKTVehicleAddNotify): "
                f"unsupported payload={len(payload)} bytes, head={payload[:16].hex()}"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return b""
        if server_model is not None:
            _last_server_vehicle_model = int(server_model) & 0xFFFF
            _last_server_vehicle_until = now + 1.0

    if packet_id == PKT_VEHICLE_SUMMON_RESULT_ID and len(payload) >= 5:
        now = time.monotonic()
        result_code = int(payload[4]) & 0xFF
        if result_code == 0:
            _vehicle_post_summon_drop_until = now + 2.0
            try:
                model = struct.unpack_from("<H", payload, 5)[0] if len(payload) >= 7 else 0
            except struct.error:
                model = 0
            msg = (
                "ARM C->S 0x02F7 drop window after successful 0x0248 "
                f"(result={result_code}, model={model}, window=2.0s)"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
        # Second-phase summon result is followed by 0x0120 in this server build.
        # KR client disconnects on that packet in current compatibility mix.
        # Drop one immediate 0x0120 after phase=1 to keep session alive.
        if result_code == 1:
            _vehicle_summon_state_drop_until = now + 2.0
            target_del_obj_id = None
            try:
                target_del_obj_id = (struct.unpack_from("<I", payload, 0)[0] + 1) & 0xFFFFFFFF
            except struct.error:
                target_del_obj_id = None
            _vehicle_summon_drop_delobj_obj_id = target_del_obj_id
            _vehicle_summon_drop_delobj_until = now + 2.0
            try:
                model2 = struct.unpack_from("<H", payload, 5)[0] if len(payload) >= 7 else 0
            except struct.error:
                model2 = 0
            msg = (
                "ARM S->C 0x0120 drop window after summon phase=1 0x0248 "
                f"(phase={result_code}, model={model2}, window=2.0s)"
            )
            if target_del_obj_id is not None:
                msg += f", drop_delobj=0x{target_del_obj_id:08X}"
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    if packet_id == 0x001A and len(payload) >= 4:
        now = time.monotonic()
        if _vehicle_summon_drop_delobj_until and now >= _vehicle_summon_drop_delobj_until:
            _vehicle_summon_drop_delobj_until = 0.0
            _vehicle_summon_drop_delobj_obj_id = None
        if (
            _vehicle_update_unknown_delete_guard_until
            and now >= _vehicle_update_unknown_delete_guard_until
        ):
            _vehicle_update_unknown_delete_guard_until = 0.0
            _vehicle_update_unknown_delete_guard_remaining = 0
        target_del_obj_id = _vehicle_summon_drop_delobj_obj_id
        try:
            del_obj_id = struct.unpack_from("<I", payload, 0)[0]
        except struct.error:
            del_obj_id = None
        if (
            _vehicle_summon_drop_delobj_until
            and now < _vehicle_summon_drop_delobj_until
            and target_del_obj_id is not None
        ):
            if del_obj_id == target_del_obj_id:
                _vehicle_summon_drop_delobj_until = 0.0
                _vehicle_summon_drop_delobj_obj_id = None
                msg = (
                    "DROP S->C 0x001A: "
                    f"post-summon anima delete guard (obj=0x{del_obj_id:08X})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                return b""
        if del_obj_id is not None and del_obj_id in _client_known_object_ids:
            _client_known_object_ids.discard(del_obj_id)
        elif (
            del_obj_id is not None
            and _vehicle_update_unknown_delete_guard_until
            and now < _vehicle_update_unknown_delete_guard_until
            and _vehicle_update_unknown_delete_guard_remaining > 0
        ):
            _vehicle_update_unknown_delete_guard_remaining -= 1
            if _vehicle_update_unknown_delete_guard_remaining <= 0:
                _vehicle_update_unknown_delete_guard_until = 0.0
                _vehicle_update_unknown_delete_guard_remaining = 0
            msg = (
                "DROP S->C 0x001A: "
                f"post-0x0245 unknown delete guard (obj=0x{del_obj_id:08X})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return b""

    # Some legacy server paths consume vehicle tickets but do not emit 0x0246.
    # Use 0x003A item-use notify as a fallback trigger for known ticket item IDs.
    if packet_id == 0x003A:
        injected_msg = _queue_vehicle_add_notify_fallback_from_item_use(payload)
        if injected_msg:
            print(f"[game-proxy] {injected_msg}")
            if _transform_logger:
                _transform_logger.log_note(injected_msg)

    if packet_id == PKT_VEHICLE_SUMMON_STATE_ID:
        converted = _rewrite_vehicle_summon_state_effect_ids(payload)
        converted_payload = converted[0] if converted is not None else payload
        converted_msg = converted[1] if converted is not None else None
        now = time.monotonic()
        if _vehicle_summon_state_drop_until and now < _vehicle_summon_state_drop_until:
            if converted is not None:
                _vehicle_summon_state_drop_until = 0.0
                msg = "FORWARD S->C 0x0120 under summon guard after sanitize"
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                print(f"[game-proxy] {converted_msg}")
                if _transform_logger:
                    _transform_logger.log_note(converted_msg)
                new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(converted_payload))
                return new_header + converted_payload
            else:
                # If packet is already in the known-safe trailer shape, forward it
                # unchanged instead of suppressing summon completion.
                if len(payload) >= 7 and payload[-7:] == b"\x00" * 7:
                    _vehicle_summon_state_drop_until = 0.0
                    msg = "FORWARD S->C 0x0120 under summon guard (already-safe tail)"
                    print(f"[game-proxy] {msg}")
                    if _transform_logger:
                        _transform_logger.log_note(msg)
                    return packet_data
                _vehicle_summon_state_drop_until = 0.0
                msg = (
                    "DROP S->C 0x0120 (PKTNewVehicle): "
                    "post-summon compatibility guard"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                return b""
        if _vehicle_summon_state_drop_until and now >= _vehicle_summon_state_drop_until:
            _vehicle_summon_state_drop_until = 0.0
        if converted is not None:
            print(f"[game-proxy] {converted_msg}")
            if _transform_logger:
                _transform_logger.log_note(converted_msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(converted_payload))
            return new_header + converted_payload

    # BA Prius.exe expects BA skill ids in PKTSkillLearnResult (0x0023).
    # Server RE shows:
    # [u8 result][u16 skill_id][u8 level][u8 improvement][u8 proficiency]
    # [u8 understanding][u32 skill_bonus]
    # Keep a client-only nonzero skill-point budget so the BA panel remains
    # usable while the old server still processes learn_type=0 as base learn.
    if packet_id == PKT_SKILL_LEARN_RESULT_ID and len(payload) >= 11:
        out = bytearray(payload)
        notes: list[str] = []

        server_skill_id = struct.unpack_from("<H", out, 1)[0]
        if _skill_id_remap_ready:
            client_skill_id = _remap_skill_id_u16(server_skill_id)
            if client_skill_id != server_skill_id:
                struct.pack_into("<H", out, 1, client_skill_id)
                notes.append(f"skill_id {server_skill_id}->{client_skill_id}")

        server_skill_level = out[3]
        client_skill_level = _compat_client_skill_level_from_server(server_skill_level)
        if client_skill_level != server_skill_level:
            out[3] = client_skill_level
            notes.append(f"skill_level {server_skill_level}->{client_skill_level}")

        server_skill_bonus = struct.unpack_from("<I", out, 7)[0]
        client_skill_bonus = _compat_client_skill_point_value(server_skill_bonus)
        if client_skill_bonus != server_skill_bonus:
            struct.pack_into("<I", out, 7, client_skill_bonus)
            notes.append(f"skill_bonus {server_skill_bonus}->{client_skill_bonus}")

        if notes:
            new_payload = bytes(out)
            msg = "REWRITE S->C 0x0023 (PKTSkillLearnResult): " + ", ".join(notes)
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_SKILL_UPDATE_NOTIFY_ID:
        converted = _rewrite_skill_update_notify_packet(payload)
        if converted is not None:
            new_payload, msg = converted
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    # Legacy GameServer uses an older PKTSkillResult tail layout. Keep the
    # conservative normalized form for the full session until the trailing
    # cCombatData map is translated correctly. Raw live-combat 0x00DD still
    # crashes this client immediately (confirmed in 20260302-201108).
    if packet_id == PKT_SKILL_RESULT_ID:
        inject_prefix = b""
        now = time.monotonic()
        if _pending_legacy_combat_motion_until and now >= _pending_legacy_combat_motion_until:
            _pending_legacy_combat_motion_id = None
            _pending_legacy_combat_motion_aux = None
            _pending_legacy_combat_motion_until = 0.0

        suppress_nodmg = _is_legacy_skill_result_nodmg_shape(payload)

        if (
            _pending_legacy_combat_motion_id is not None
            and len(payload) >= 6
        ):
            actor_obj = struct.unpack_from("<I", payload, 2)[0]
            if actor_obj != 0:
                raw_motion_id = _pending_legacy_combat_motion_id
                motion_id = _normalize_legacy_combat_motion_id(raw_motion_id)
                if actor_obj < _LOAD_COMBAT_GUARD_MOB_UPDATE_MAX_OBJ_ID:
                    _legacy_combat_move_state_until_by_obj[actor_obj] = (
                        now + _LEGACY_COMBAT_MOVE_STATE_WINDOW_S
                    )
                inject_prefix += _build_motion_change_notify_packet(actor_obj, motion_id)
                msg = (
                    "INJECT S->C 0x00EE (PKTMotionChangeNotify): "
                    f"legacy 0x003D bridge actor=0x{actor_obj:08X}, "
                    f"motion=0x{motion_id:04X}, "
                    f"raw_motion=0x{raw_motion_id:04X}, "
                    f"aux={_pending_legacy_combat_motion_aux or 0}"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
        if _pending_legacy_combat_motion_id is not None:
            _pending_legacy_combat_motion_id = None
            _pending_legacy_combat_motion_aux = None
            _pending_legacy_combat_motion_until = 0.0

        converted = _rewrite_legacy_skill_result_packet(payload)
        if converted is not None:
            new_payload, msg = converted
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            if new_payload == b"":
                return inject_prefix
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return inject_prefix + new_header + new_payload

        head = payload[:16].hex()
        msg = (
            "DROP S->C 0x00DD (PKTSkillResult): "
            f"fallback compatibility guard (payload={len(payload)} bytes, head={head})"
        )
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return b""

    # ---- Effect-id compatibility remap (server index -> client index) ----
    if packet_id == PKT_EFFECT_ADD_ID:
        converted = _rewrite_effect_add_packet_ids(payload)
        if converted is not None:
            new_payload, msg = converted
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_EFFECT_REMOVE_ID:
        converted = _rewrite_effect_remove_packet_ids(payload)
        if converted is not None:
            new_payload, msg = converted
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    # ---- Premium service update: JP 0x0228 ??KR 0x0228 ----
    # JP payload has 3 serializable sections:
    #   cPremiumFeatureDataList + cPremiumShoppingDataList + cPremiumCashData
    # KR client expects 4 sections (same 3 + trailing cSerializableList<uint,u8,200>).
    # The JP server omits the 4th section, causing KR client disconnect.
    # Fix: append an empty 4th list (u8 count=0 ??single 0x00 byte) and forward as 0x0228.
    #
    # Additionally, when --billing-insert is active and the server returns shop=0,
    # the proxy queries PRIUS_BILLING for pending BillingItems and injects them
    # into the shopping list.  This bypasses the QueryServer's LoadPremiumShopping
    # which fails to return items in this server build.
    if packet_id == PKT_PREMIUM_SERVICE_UPDATE_ID and _rewrite_premium_cash:
        payload = packet_data[HEADER_SIZE:total_size]
        if len(payload) >= 11:
            feature_count = payload[0]
            shopping_count = struct.unpack_from("<H", payload, 1)[0]

            # --- Billing injection: if server returned shop=0, inject from DB ---
            if shopping_count == 0 and _billing_insert and _billing_account:
                pending = _billing_query_pending_items(_billing_account)
                if pending:
                    # Rebuild payload: feature_list + injected_shopping_list + cash_data
                    # Original layout: [u8 feat_count][feat_data...][u16 shop_count=0][cash u32+u32]
                    # Feature data starts at byte 0, length = 1 + (feature_count * feat_item_size)
                    # With feat_count=0: feature section is just byte 0 (the count byte)
                    # Shopping section starts at offset 1 (after feature section)
                    # Original shopping: 2 bytes (u16 count=0)
                    # Cash data: 8 bytes (u32 + u32) immediately after shopping
                    feat_section = bytes([feature_count])  # u8 count (+ data if count>0, but usually 0)
                    # Skip past feature section to find where shopping starts
                    # For feat_count=0, shopping starts at offset 1
                    # For feat_count>0, we'd need to parse feature items, but keep it simple
                    if feature_count == 0:
                        cash_data = payload[3:11]  # bytes 3-10: u32 cash + u32 coupon
                    else:
                        # Feature items unknown size; fall back to no injection
                        cash_data = None

                    if cash_data is not None and len(cash_data) == 8:
                        shopping_bytes = _build_shopping_data_bytes(pending)
                        new_payload = feat_section + shopping_bytes + cash_data + b"\x00"
                        new_pkt = (
                            struct.pack("<H", PKT_PREMIUM_SERVICE_UPDATE_ID)
                            + struct.pack("<I", len(new_payload))
                            + new_payload
                        )
                        injected_count = len(pending)
                        cash_val = struct.unpack_from("<I", cash_data, 0)[0]
                        coupon_val = struct.unpack_from("<I", cash_data, 4)[0]
                        msg = (
                            f"REWRITE-PREMIUM-0x0228: INJECTED {injected_count} billing items, "
                            f"Cash={cash_val} Coupon={coupon_val} "
                            f"payload {len(payload)}->{len(new_payload)}"
                        )
                        print(f"[game-proxy] {msg}")
                        if _transform_logger:
                            _transform_logger.log_note(msg)
                        return new_pkt

            # --- Normal path: just append empty 4th list ---
            new_payload = payload + b"\x00"
            new_pkt = (
                struct.pack("<H", PKT_PREMIUM_SERVICE_UPDATE_ID)
                + struct.pack("<I", len(new_payload))
                + new_payload
            )
            # Log cash values for debugging (cash is after feature/shopping data)
            if feature_count == 0 and shopping_count == 0 and len(payload) >= 11:
                cash_val = struct.unpack_from("<I", payload, 3)[0]
                coupon_val = struct.unpack_from("<I", payload, 7)[0]
                print(
                    f"[game-proxy] REWRITE-PREMIUM-0x0228: appended empty 4th list, "
                    f"feat={feature_count} shop={shopping_count} "
                    f"Cash={cash_val} Coupon={coupon_val} "
                    f"payload {len(payload)}->{len(new_payload)} bytes"
                )
            else:
                print(
                    f"[game-proxy] REWRITE-PREMIUM-0x0228: appended empty 4th list, "
                    f"feat={feature_count} shop={shopping_count} "
                    f"payload {len(payload)}->{len(new_payload)} bytes"
                )
            if _transform_logger:
                _transform_logger.log_note(
                    f"REWRITE-PREMIUM-0x0228: feat={feature_count} shop={shopping_count} "
                    f"payload {len(payload)}->{len(new_payload)}"
                )
            return new_pkt
        else:
            print(
                f"[game-proxy] REWRITE-PREMIUM-0x0228: payload too short "
                f"({len(payload)} < 11), dropping"
            )
            return b""

    # ---- Post-buy handling: billing insert + cash update on successful 0x022C ----
    # Keep 0x022C payload server-authoritative. Do not forge shopping item/serial data.
    if packet_id == PKT_PREMIUM_SHOP_BUY_RESULT_ID and _rewrite_premium_cash:
        if len(payload) >= 1:
            result_code = payload[0]
            shop_id = _consume_last_premium_buy_shop_id() if _billing_insert else 0
            if result_code == 0:
                if _billing_insert and _billing_account and shop_id > 0:
                    cn = _billing_cn or "0"
                    new_seq = _billing_insert_item_sync(_billing_account, cn, shop_id)
                    print(
                        f"[game-proxy] BILLING-INSERT: shop_id={shop_id} "
                        f"account={_billing_account} cn={cn} -> seq={new_seq}"
                    )
                elif _billing_insert and _billing_account and shop_id <= 0:
                    print("[game-proxy] BILLING-INSERT: missing tracked shopItemId for 0x022C success")

                cash_val = 999999
                coupon_val = 0
                cash_data = struct.pack("<II", cash_val, coupon_val)
                inject_pkt = (
                    struct.pack("<H", PKT_PREMIUM_CASH_UPDATE_ID)
                    + struct.pack("<I", 8)
                    + cash_data
                )
                print(
                    f"[game-proxy] POST-BUY-CASH-INJECT: buy result=0 (success), "
                    f"injecting 0x022A Cash={cash_val}"
                )
                if _transform_logger:
                    _transform_logger.log_note(
                        f"POST-BUY-CASH-INJECT: 0x022C result=0, injecting 0x022A Cash={cash_val}"
                    )
                return packet_data[:total_size] + inject_pkt
            else:
                print(
                    f"[game-proxy] PREMIUM-BUY-RESULT: result={result_code} (not success), "
                    f"no cash injection"
                )


    # ---- TakeOut result: JP 0x022E ??KR 0x022E ----
    # JP server sends: [u8 resultCode] (1 byte total).
    # On success the GameServer immediately queues cPlayerEventChangeServiceStatus
    # which sends a full 0x0228 refresh (features + shopping + cash) on the next
    # heartbeat, so the client gets updated data via 0x0228 ??no need to rewrite
    # 0x022E itself.  We just log and enable a post-TakeOut S???packet trace so
    # that any subsequent disconnect can be diagnosed from the console output.
    if packet_id == PKT_PREMIUM_SHOP_TAKEOUT_RESULT_ID and _rewrite_premium_cash:
        if len(payload) >= 1:
            result_code = payload[0]
            result_names = {0: "SUCCESS", 1: "SHOP_NOT_FOUND", 2: "STATE_ERROR", 3: "SERIAL_NOT_FOUND"}
            rname = result_names.get(result_code, f"UNKNOWN({result_code})")
            print(f"[game-proxy] TAKEOUT-RESULT: S->C 0x022E result={result_code} ({rname}) payload={len(payload)}b")

            if result_code == 0:
                # Enable post-TakeOut S???packet trace for 30 seconds
                _takeout_trace_until = time.monotonic() + 30.0
                print(f"[game-proxy] TAKEOUT-TRACE: enabled for 30s ??logging ALL S->C packets")
                if _transform_logger:
                    _transform_logger.log_note("TAKEOUT-TRACE: enabled for 30s")

    # Legacy GameServer combat path uses 0x003D with a 6-byte tuple immediately
    # before hit results. On this client, 0x003D is unrelated, so consume the
    # legacy packet and reuse its motion hint to synthesize 0x00EE once the next
    # PKTSkillResult exposes the source actor ID.
    if packet_id == 0x003D and len(payload) == 6:
        legacy_kind, legacy_aux, legacy_motion = struct.unpack_from("<HHH", payload, 0)
        if legacy_kind == 1 and legacy_motion != 0:
            _pending_legacy_combat_motion_id = int(legacy_motion) & 0xFFFF
            _pending_legacy_combat_motion_aux = int(legacy_aux) & 0xFFFF
            _pending_legacy_combat_motion_until = time.monotonic() + 0.75
            msg = (
                "ARM S->C 0x003D combat-motion bridge "
                f"(aux={legacy_aux}, motion=0x{legacy_motion:04X})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return b""


    if packet_id in _drop_s2c_ids:
        print(f"[game-proxy] DROP S->C PacketID={_fmt_packet_id(packet_id)} PayloadSize={payload_size}")
        return b""

    if packet_id == PKT_NEWPC_ID and _consume_newpc_drop_after_anima_mode_request():
        msg = "DROP S->C PKTNewPC in post-0x00DB guard window (F11 crash workaround)"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return b""

    if packet_id == PKT_ANIMA_UPDATE_ID and _consume_animaupdate_drop_after_anima_mode_request():
        msg = "DROP S->C PKTAnimaUpdate in post-0x00DB guard window (mode-switch crash workaround)"
        print(f"[game-proxy] {msg}")
        if _transform_logger:
            _transform_logger.log_note(msg)
        return b""

    if packet_id == PKT_ANIMA_UPDATE_ID:
        drop_au, seq = _consume_animaupdate_drop_after_transport()
        if drop_au:
            msg = (
                "DROP S->C PKTAnimaUpdate immediately after transport confirm "
                f"(remaining-before-drop={seq})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            return b""

    newnpc_model_changed = False

    if packet_id == PKT_DIALOG_END_ID:
        _clear_active_shop_model("S->C PKTDialogEnd")

    if packet_id == PKT_POPUP_QUESTION_ID:
        _remember_mode0_popup_multiportal_hint(payload)
        _arm_move_drop_after_popup_question(payload)

    if packet_id == PKT_NEWANIMA_ID:
        _cache_newanima_seed(payload)

    if packet_id == PKT_DIALOG_INTERFACE_ID:
        converted = rewrite_pkt_dialoginterface_short_11_to_33(payload)
        if converted is not None:
            new_payload, info = converted
            mode, short_arg, arg_a, arg_b = info
            _note_dialoginterface_shop_context(
                mode_u8=int(mode) & 0xFF,
                short_arg_u16=int(short_arg) & 0xFFFF,
                arg_a_u32=int(arg_a) & 0xFFFFFFFF,
                arg_b_u32=int(arg_b) & 0xFFFFFFFF,
            )
            msg = (
                "REWRITE 0x0032 (PKTDialogInterface): converted JP short payload 11->33 bytes "
                f"(mode={mode}, short=0x{short_arg:04X}, arg_a=0x{arg_a:08X}, arg_b=0x{arg_b:08X})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

        # Keep a one-time warning for unexpected non-KR variants.
        if len(payload) != 0x21 and not _warned_short_dialog_interface:
            _warned_short_dialog_interface = True
            msg = (
                "WARN 0x0032 (PKTDialogInterface): observed non-0x21 payload variant; "
                "forwarding raw bytes"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)

    if packet_id == PKT_ITEM_MOVE_RESULT_ID:
        converted = rewrite_pkt_itemmoveresult_jp_to_kr(payload)
        if converted is not None:
            new_payload, info = converted
            converted_items, old_len, new_len = info
            delta = new_len - old_len
            msg = (
                "REWRITE 0x0034 (PKTItemMoveResult): converted embedded JP cItemData to KR layout "
                f"(items={converted_items}, payload={old_len}->{new_len}, delta={delta:+d})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_ITEM_ACQUIRED_ID:
        converted = rewrite_pkt_itemacquired_jp_to_kr(payload)
        if converted is not None:
            new_payload, info = converted
            storage_len, old_len, new_len = info
            delta = new_len - old_len
            msg = (
                "REWRITE 0x003F (PKTItemAcquired): converted embedded JP cItemData to KR layout "
                f"(storage={storage_len}b, payload={old_len}->{new_len}, delta={delta:+d})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_SHOP_BUY_RESULT_ID:
        converted = rewrite_pkt_shopbuyresult_jp_to_kr(payload)
        if converted is not None:
            new_payload, info = converted
            result_code, gold_u32, old_len, new_len = info
            delta = new_len - old_len
            msg = (
                "REWRITE 0x0053 (PKTShopBuyResult): inserted missing gold-high u32 and converted "
                "embedded JP cItemData to KR layout "
                f"(result=0x{result_code:02X}, gold_low={gold_u32}, gold_high=0, payload={old_len}->{new_len}, "
                f"delta={delta:+d})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_SHOP_SELL_RESULT_ID:
        converted = rewrite_pkt_shopsellresult_jp_to_kr(payload)
        if converted is not None:
            new_payload, info = converted
            result_code, gold_u32, old_len, new_len = info
            delta = new_len - old_len
            msg = (
                "REWRITE 0x0055 (PKTShopSellResult): inserted missing gold-high u32 "
                f"(result=0x{result_code:02X}, gold_low={gold_u32}, gold_high=0, payload={old_len}->{new_len}, "
                f"delta={delta:+d})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_INITGAME_ID and (
        _pad_initgame
        or _fix_initgame_itemlists
        or _fix_initgame_strings
        or _fix_initgame_v2
        or _fix_initgame_v3
        or _fix_initgame_v4
        or _fix_initgame_bind
        or _fix_initgame_itemcase
        or _fix_initgame_contract
        or _fix_initgame_tail_stub
    ):
        new_payload = payload
        initgame_tail_present: bool | None = None
        inserted_itemlists = False
        itemlists_ofs: int | None = None
        initgame_stubbed = False
        initgame_v3_pre_skill_payload: bytes | None = None

        if _fix_initgame_itemlists:
            # KR Prius.exe cPCData::Read expects a block of per-character lists/data after the fixed preamble:
            #   - 7x cItemDataList (u16 count + items)
            #   - cSkillSlotDataList (u8 count + slots)
            #   - cQuestDataList (u8 count + quests)
            #   - cQuestIdList (u16 count + u32 ids)
            #   - cCompletedQuestDataList (u16 count + entries)
            #   - cQuickSlotDataList (u8 count + entries)
            #   - cTriggerData (0x40 raw bytes)
            #
            # In our JP server captures, this whole block appears to be omitted; the stream continues with
            # the later scalar fields. That makes the KR client mis-parse and disconnect.
            #
            # We detect this by computing the stream offset where the first cItemDataList should begin
            # (after fixed-size preamble + variable name/traits), and validating that the next u16 count
            # would be impossibly large given remaining bytes.
            try:
                ofs = 0
                if len(new_payload) < 4 + 2:
                    raise ValueError
                ofs += 4  # objectId
                name_len = struct.unpack_from("<H", new_payload, ofs)[0]
                ofs += 2 + name_len
                ofs += 7  # cPCExterior (on-wire 7 bytes)
                ofs += 1  # job/class byte
                trait_count = new_payload[ofs]
                ofs += 1 + trait_count * 5  # u8 count + (u8,u32)*N
                ofs += 8  # u64
                ofs += 4 * 3  # 3x f32 (or dword)
                ofs += 8 * 2  # 2x u64
                ofs += 4 * 2  # 2x u32
                ofs += 1  # byte at 0x78
                ofs += 2 * 4  # 4x u16
                ofs += 1  # byte at 0x82

                remaining = len(new_payload) - ofs
                if remaining >= 2:
                    item_count = struct.unpack_from("<H", new_payload, ofs)[0]
                    # A real cItemDataList element is much larger than 10 bytes even in minimal form.
                    # If count is so large that even 10 bytes/item can't fit, treat it as missing.
                    if item_count != 0 and item_count * 10 > max(0, remaining - 2):
                        insert = (
                            b"\x00\x00" * 7  # 7x cItemDataList (u16 count)
                            + b"\x00"        # cSkillSlotDataList (u8 count)
                            + b"\x00"        # cQuestDataList (u8 count)
                            + b"\x00\x00"    # cQuestIdList (u16 count)
                            + b"\x00\x00"    # cCompletedQuestDataList (u16 count)
                            + b"\x00"        # cQuickSlotDataList (u8 count)
                            + b"\x00" * 0x40 # cTriggerData (64 bytes)
                        )
                        new_payload = new_payload[:ofs] + insert + new_payload[ofs:]
                        inserted_itemlists = True
                        itemlists_ofs = ofs
                        print(
                            f"[game-proxy] FIX 0x000C (PKTInitGame): insert missing cPCData lists at +0x{ofs:X} (+{len(insert)} bytes)"
                        )
            except (IndexError, struct.error, ValueError):
                pass

        if _fix_initgame_strings and inserted_itemlists and itemlists_ofs is not None:
            # KR cPCData::Read expects two consecutive word-strings after the per-character list block.
            # Some JP captures appear to only include one, so the KR client reads the next field as a
            # string length (often huge) and disconnects. If the second length doesn't fit, rewrite
            # it to an empty word-string (u16=0) to realign the stream.
            try:
                # After inserting the missing list block, the next scalar field begins.
                pos = itemlists_ofs + (2 * 7) + 1 + 1 + 2 + 2 + 1 + 0x40
                if pos + 4 > len(new_payload):
                    raise ValueError
                pos += 4  # u32/f32 at +0x1E8

                # word-string #1
                if pos + 2 > len(new_payload):
                    raise ValueError
                ws1_len = struct.unpack_from("<H", new_payload, pos)[0]
                if ws1_len > len(new_payload) - (pos + 2):
                    new_payload = new_payload[:pos] + b"\x00\x00" + new_payload[pos:]
                    ws1_len = 0
                    print(f"[game-proxy] FIX 0x000C (PKTInitGame): insert empty word-string #1 at +0x{pos:X}")
                pos += 2 + ws1_len

                # word-string #2
                if pos + 2 > len(new_payload):
                    raise ValueError
                ws2_len = struct.unpack_from("<H", new_payload, pos)[0]
                remaining_after_ws2 = len(new_payload) - (pos + 2)
                if ws2_len > remaining_after_ws2:
                    out = bytearray(new_payload)
                    struct.pack_into("<H", out, pos, 0)
                    new_payload = bytes(out)
                    print(f"[game-proxy] FIX 0x000C (PKTInitGame): rewrite word-string #2 len to 0 at +0x{pos:X}")
            except (IndexError, struct.error, ValueError):
                pass

        if _fix_initgame_v2:
            # V2 transformation based on RE analysis of actual server packet structure
            # Server cPCData structure (discovered via analysis):
            #   objectId (u32=4), name (u16+chars), exterior (7), job (u8=1)
            #   traits (u8 count + count*5), scalars (u32*4 + u16*3 + u8 = 23)
            #   extra_u64 (8), then 6 ItemDataLists with u8 counts
            try:
                ofs = 0
                ofs += 4  # objectId
                name_len = struct.unpack_from("<H", new_payload, ofs)[0]
                ofs += 2 + name_len
                ofs += 7  # cPCExterior (7 bytes on wire)
                ofs += 1  # job
                trait_count = new_payload[ofs]
                ofs += 1 + trait_count * 5  # traits
                # Scalars: RemainExp(u32), unk(u32), SkillBonus(u32), Gold(u32),
                #          InvSize(u16), StashSize(u16), EventCount(u16), Grade(u8)
                ofs += 4 + 4 + 4 + 4 + 2 + 2 + 2 + 1  # = 23 bytes
                ofs += 8  # extra u64 before ItemDataLists

                print(f"[game-proxy] FIX-V2 0x000C: ItemDataLists start at +0x{ofs:X}")
                print(f"[game-proxy] FIX-V2 0x000C: bytes at offset: {new_payload[ofs:ofs+20].hex(' ')}")

                # Parse 6 ItemDataLists with u8 counts
                list_counts = []
                list_start = ofs
                for i in range(6):
                    if ofs >= len(new_payload):
                        break
                    count = new_payload[ofs]
                    list_counts.append(count)
                    ofs += 1
                    if count > 0:
                        # Has items - we can't easily skip them without parsing
                        # For now, just report and don't transform
                        print(f"[game-proxy] FIX-V2 0x000C: list[{i}] has {count} items - skipping transform")
                        break
                else:
                    # All 6 lists were empty, can insert 7th empty list
                    # Insert an empty u8 count (0x00) after the 6 existing counts
                    print(f"[game-proxy] FIX-V2 0x000C: all 6 lists empty, inserting 7th empty list")
                    insert_pos = list_start + 6
                    new_payload = new_payload[:insert_pos] + b"\x00" + new_payload[insert_pos:]
                    print(f"[game-proxy] FIX-V2 0x000C: inserted empty list count at +0x{insert_pos:X}")

            except (IndexError, struct.error, ValueError) as e:
                print(f"[game-proxy] FIX-V2 0x000C: error during transform: {e}")

        if _fix_initgame_v3:
            # V3 transformation: Fix cPCData ItemDataLists inside PKTInitGame.
            #
            # Root causes (RE from KR client Prius.exe):
            # - Server uses cSerializableList<cItemData,unsigned_char,...> => u8 counts
            #   Client uses cSerializableList<cItemData,unsigned_short,...> => u16 counts
            # - Server's cItemData records are smaller:
            #     * missing one u8 field before cItemOptionDataList
            #     * missing trailing word-string (u16 length + bytes)
            #
            # Without fixing both, KR client mis-parses the first item and disconnects.
            def _log_v3(msg: str) -> None:
                print(f"[game-proxy] FIX-V3 0x000C: {msg}")
                if _transform_logger:
                    _transform_logger.log_note(f"FIX-V3 0x000C: {msg}")

            v3_success = False
            try:
                ofs = 0
                ofs += 4  # objectId
                obj_id = struct.unpack_from("<I", new_payload, 0)[0]
                name_len = struct.unpack_from("<H", new_payload, ofs)[0]
                ofs += 2 + name_len
                ofs += 7  # cPCExterior (7 bytes on wire)
                ofs += 1  # job
                trait_count = new_payload[ofs]
                ofs += 1 + trait_count * 5  # traits
                # JP server scalar block is 23 bytes immediately after traits:
                #   u64 remain_exp
                #   u32 u32_a
                #   u32 gold_u32
                #   u16 inv_size
                #   u16 stash_size
                #   u16 event_count
                #   u8  grade
                #
                # KR client cPCData::Read expects a larger scalar block (54 bytes) before ItemDataLists.
                scalars_pos = ofs
                if scalars_pos + 23 > len(new_payload):
                    raise ValueError(f"EOF scalars: need 23 bytes at +0x{scalars_pos:X} (len={len(new_payload)})")
                remain_exp = struct.unpack_from("<Q", new_payload, scalars_pos)[0]
                u32_a = struct.unpack_from("<I", new_payload, scalars_pos + 8)[0]
                gold_u32 = struct.unpack_from("<I", new_payload, scalars_pos + 12)[0]
                inv_size = struct.unpack_from("<H", new_payload, scalars_pos + 16)[0]
                stash_size = struct.unpack_from("<H", new_payload, scalars_pos + 18)[0]
                event_count = struct.unpack_from("<H", new_payload, scalars_pos + 20)[0]
                grade = new_payload[scalars_pos + 22]
                compat_skill_points = _compat_client_skill_point_value(u32_a)

                server_itemlists_pos = scalars_pos + 23

                _log_v3(f"objectId=0x{obj_id:08X}, name_len={name_len}, trait_count={trait_count}")
                _log_v3(
                    "server scalars: "
                    f"remain_exp={remain_exp} u32_a={u32_a} gold_u32={gold_u32} "
                    f"inv={inv_size} stash={stash_size} event={event_count} grade={grade}"
                )
                if compat_skill_points != u32_a:
                    _log_v3(
                        "client skill-point compatibility: "
                        f"u32_a {u32_a}->{compat_skill_points}"
                    )
                _log_v3(f"JP ItemDataLists start at payload +0x{server_itemlists_pos:X} ({server_itemlists_pos} bytes)")
                _log_v3(f"first bytes at +0x{server_itemlists_pos:X}: {new_payload[server_itemlists_pos:server_itemlists_pos+20].hex(' ')}")

                # Keep legacy behavior by default: preserve the original 23-byte scalar block.
                # This matches older "working" V4 runs and avoids shifting the rest of cPCData by +31 bytes.
                out = bytearray(new_payload[:scalars_pos])
                if _initgame_v3_expand_scalars:
                    # Optional KR scalar expansion (23 -> 54 bytes).
                    # Enable only for explicit experiments.
                    kr_scalars = bytearray()
                    kr_scalars += struct.pack("<Q", remain_exp)       # u64 remain_exp
                    kr_scalars += struct.pack("<i", compat_skill_points)  # s32 field_50 / client skill points
                    kr_scalars += struct.pack("<i", 0)                # s32 field_54
                    kr_scalars += struct.pack("<i", 0)                # s32 field_58
                    kr_scalars += struct.pack("<Q", int(gold_u32) & 0xFFFFFFFF)  # u64 gold
                    kr_scalars += struct.pack("<Q", 0)                # u64 field_68
                    kr_scalars += struct.pack("<I", 0)                # u32 field_70
                    kr_scalars += struct.pack("<I", 0)                # u32 field_74
                    kr_scalars += struct.pack("<B", 0)                # bool field_78
                    kr_scalars += struct.pack("<H", int(inv_size) & 0xFFFF)      # u16 inv_size
                    kr_scalars += struct.pack("<H", int(stash_size) & 0xFFFF)    # u16 stash_size
                    kr_scalars += struct.pack("<H", int(event_count) & 0xFFFF)   # u16 event_count
                    kr_scalars += struct.pack("<H", 0)                # u16 field_80
                    kr_scalars += struct.pack("<B", int(grade) & 0xFF)           # u8 grade
                    if len(kr_scalars) != 54:
                        raise ValueError(f"BUG: expected kr_scalars=54, got {len(kr_scalars)}")
                    out += kr_scalars
                    _log_v3("KR scalar expansion enabled: 23 -> 54 bytes (+31)")
                else:
                    scalar_block = bytearray(new_payload[scalars_pos:server_itemlists_pos])
                    struct.pack_into("<I", scalar_block, 8, compat_skill_points)
                    out += scalar_block
                    _log_v3("keeping JP scalar block (23 bytes); KR scalar expansion disabled")

                # Convert 6 ItemDataList u8 counts to u16, starting after the server scalar block.
                src_ofs = server_itemlists_pos
                list_counts = []
                total_items = 0
                total_item_bytes_added = 0

                def _need(buf: bytes, pos: int, n: int) -> None:
                    if pos < 0 or n < 0 or pos + n > len(buf):
                        raise ValueError(f"EOF at +0x{pos:X} need {n} bytes (len={len(buf)})")

                def _parse_u8(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 1)
                    return buf[pos], pos + 1

                def _parse_u16(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 2)
                    return struct.unpack_from("<H", buf, pos)[0], pos + 2

                # Server item format (JP GameServer):
                #   key(3) + serial(8) + u16*3(6) + u8*5(5) +
                #   opt(u8 + 5*cnt) + mod(u8 + 4*cnt) + u32(4) + timestamp(8)
                # Client item format (KR Prius.exe):
                #   key(3) + serial(8) + u16*3(6) + u8*6(6) +
                #   opt(...) + mod(...) + u32(4) + timestamp(8) + wordstr(u16+bytes)
                #
                # Transformation adds:
                #   - missing u8 (0) before opt-count
                #   - missing word-string length (u16=0) after timestamp
                def _transform_item_server_to_client(buf: bytes, pos: int) -> tuple[bytes, int]:
                    start = pos

                    # key(3)
                    _need(buf, pos, 3)
                    key = buf[pos:pos + 3]
                    pos += 3

                    # serial(8)
                    _need(buf, pos, 8)
                    serial = buf[pos:pos + 8]
                    pos += 8

                    # u16*3 (6)
                    _need(buf, pos, 6)
                    u16s = buf[pos:pos + 6]
                    pos += 6

                    # u8*5 (5)
                    _need(buf, pos, 5)
                    u8s5 = buf[pos:pos + 5]
                    pos += 5

                    # opt list
                    opt_cnt, pos = _parse_u8(buf, pos)
                    opt_bytes_len = opt_cnt * ITEM_OPTION_ENTRY_SIZE
                    _need(buf, pos, opt_bytes_len)
                    opt_bytes = buf[pos:pos + opt_bytes_len]
                    pos += opt_bytes_len

                    # mod list
                    mod_cnt, pos = _parse_u8(buf, pos)
                    mod_bytes_len = mod_cnt * ITEM_EFFECT_ENTRY_SIZE
                    _need(buf, pos, mod_bytes_len)
                    mod_bytes = buf[pos:pos + mod_bytes_len]
                    pos += mod_bytes_len

                    # u32 + timestamp(8)
                    _need(buf, pos, 4 + 8)
                    rest = buf[pos:pos + 12]
                    pos += 12

                    # Build client item
                    out_item = bytearray()
                    out_item += key
                    out_item += serial
                    out_item += u16s
                    out_item += u8s5
                    if _initgame_v3_item_insert_u8:
                        out_item += b"\x00"  # missing 6th u8
                    out_item += struct.pack("<B", opt_cnt)
                    out_item += opt_bytes
                    out_item += struct.pack("<B", mod_cnt)
                    out_item += mod_bytes
                    out_item += rest  # u32 + timestamp
                    if _initgame_v3_item_insert_wordstr:
                        out_item += b"\x00\x00"  # missing word-string (len=0)

                    src_consumed = pos - start
                    if src_consumed < 0:
                        raise ValueError("negative item size")
                    return bytes(out_item), src_consumed

                for i in range(6):
                    if src_ofs >= len(new_payload):
                        _log_v3(f"ERROR: EOF at list[{i}], src_ofs={src_ofs}, payload_len={len(new_payload)}")
                        break
                    count_u8 = new_payload[src_ofs]
                    list_counts.append(count_u8)
                    src_ofs += 1
                    # Write as u16
                    out.extend(struct.pack("<H", count_u8))

                    # Rewrite each item from server-format to client-format (+3 bytes/item)
                    list_items_added = 0
                    list_src_start = src_ofs
                    for item_idx in range(count_u8):
                        try:
                            transformed_item, src_consumed = _transform_item_server_to_client(new_payload, src_ofs)
                        except ValueError as e:
                            raise ValueError(
                                f"list[{i}] item[{item_idx}] parse failed at src_ofs=0x{src_ofs:X}: {e}"
                            ) from e

                        out.extend(transformed_item)
                        src_ofs += src_consumed
                        total_items += 1
                        list_items_added += len(transformed_item) - src_consumed
                        total_item_bytes_added += len(transformed_item) - src_consumed

                    list_src_bytes = src_ofs - list_src_start
                    _log_v3(
                        f"list[{i}]: count u8={count_u8} -> u16, src={list_src_bytes} bytes, added={list_items_added} bytes, src_ofs now 0x{src_ofs:X}"
                    )
                else:
                    # All 6 lists processed successfully
                    # KR client cPCData::Read expects 7x cItemDataList here, but the JP server payload
                    # only contains 6 lists (the next byte is the SkillSlotDataList count). Insert an
                    # empty 7th list (u16 count=0) to realign the stream.
                    if _initgame_v3_insert_list7:
                        out.extend(b"\x00\x00")
                        _log_v3(f"inserted missing list[6]: count u16=0 at out+0x{len(out)-2:X}")

                    # Keep a pre-skill-conversion snapshot for tail-stub compatibility fallback.
                    # This corresponds to the prior stable V3 shape before cSkillSlot 22->11 conversion.
                    initgame_v3_pre_skill_payload = bytes(out) + new_payload[src_ofs:]

                    # Convert JP cSkillSlotDataList entries 22->11.
                    # Use [3:7] + [10:14] mapping for player-skill records.
                    # The packed [7:11] variant yields endian-shifted field_b values
                    # (0x01000000 / 0x00010000) in live captures, which breaks
                    # skill usability/UI despite parse alignment being valid.
                    skills_converted = False
                    if src_ofs + 1 <= len(new_payload):
                        skill_count = new_payload[src_ofs]
                        skill_entries_pos = src_ofs + 1
                        server_skill_len = 22
                        client_skill_len = 11
                        server_skill_total = int(skill_count) * server_skill_len
                        if skill_count > 0 and (skill_entries_pos + server_skill_total) <= len(new_payload):
                            shifted_like = 0
                            valid_ids = 0
                            remapped_skill_ids = 0
                            for i in range(int(skill_count)):
                                rec = new_payload[
                                    skill_entries_pos + i * server_skill_len :
                                    skill_entries_pos + (i + 1) * server_skill_len
                                ]
                                sid = struct.unpack_from("<H", rec, 0)[0]
                                if sid != 0:
                                    valid_ids += 1
                                v7 = struct.unpack_from("<I", rec, 7)[0]
                                v10 = struct.unpack_from("<I", rec, 10)[0]
                                if v7 in (0x01000000, 0x00010000) and v10 in (0, 1):
                                    shifted_like += 1

                            # Require basic plausibility before rewriting to avoid corrupting
                            # already-client-form packets.
                            if valid_ids >= max(1, int(skill_count) // 2):
                                out.append(skill_count)
                                src_ofs = skill_entries_pos
                                for i in range(int(skill_count)):
                                    rec = new_payload[
                                        src_ofs + i * server_skill_len :
                                        src_ofs + (i + 1) * server_skill_len
                                    ]
                                    skill_id = struct.unpack_from("<H", rec, 0)[0]
                                    mapped_skill_id = _remap_skill_id_u16(skill_id)
                                    if mapped_skill_id != skill_id:
                                        remapped_skill_ids += 1
                                        rec = struct.pack("<H", mapped_skill_id) + rec[2:]
                                    out.extend(_pack_client_skillslot_11_from_server_22(rec))
                                src_ofs += server_skill_total
                                skills_converted = True
                                saved = int(skill_count) * (server_skill_len - client_skill_len)
                                _log_v3(
                                    "skills: converted cSkillSlotDataList 22->11 "
                                    f"(count={skill_count}, saved={saved}, shifted_like={shifted_like}, "
                                    f"remapped_ids={remapped_skill_ids})"
                                )

                    if not skills_converted:
                        _log_v3("skills: kept source cSkillSlotDataList bytes (no 22->11 conversion)")

                    remaining = len(new_payload) - src_ofs
                    out.extend(new_payload[src_ofs:])
                    _log_v3(
                        f"all 6 lists converted: counts={list_counts}, items={total_items}, item_bytes_added={total_item_bytes_added}, remaining={remaining} bytes"
                    )
                    v3_success = True

                new_payload = bytes(out)
                _log_v3(f"V3 result: {len(payload)} -> {len(new_payload)} bytes (delta=+{len(new_payload)-len(payload)})")

                # Write both original and transformed packets for debugging
                try:
                    debug_dir = getattr(_transform_logger, "out_dir", None) or Path(__file__).parent
                    orig_path = debug_dir / "initgame_original.bin"
                    trans_path = debug_dir / "initgame_transformed.bin"
                    orig_path.write_bytes(payload)
                    trans_path.write_bytes(new_payload)
                    _log_v3(f"wrote debug files to {debug_dir}")
                except Exception as e:
                    _log_v3(f"failed to write debug: {e}")

            except (IndexError, struct.error, ValueError) as e:
                _log_v3(f"EXCEPTION during transform: {type(e).__name__}: {e}")
                import traceback
                _log_v3(f"traceback: {traceback.format_exc()}")

        if _fix_initgame_strings:
            # Some JP captures omit the second word-string after the per-character list block inside cPCData.
            # KR client expects 2 word-strings and will interpret the next field as a huge length, then disconnect.
            #
            # This fix parses the list block and inserts an empty word-string (u16=0) if the 2nd string length
            # doesn't fit in the remaining payload.
            def _log_ws(msg: str) -> None:
                print(f"[game-proxy] FIX-STR 0x000C: {msg}")
                if _transform_logger:
                    _transform_logger.log_note(f"FIX-STR 0x000C: {msg}")

            def _try_fix_ws2(payload_in: bytes) -> tuple[bytes, bool]:
                QUEST_COUNTER_ENTRY_SIZE = 10
                QUEST_ID_ENTRY_SIZE = 4
                COMPLETED_QUEST_ENTRY_SIZE = 14
                QUICK_SLOT_ENTRY_SIZE = 18
                TRIGGER_DATA_SIZE = 0x40

                def read_u8(buf: bytes, pos: int) -> tuple[int, int]:
                    if pos + 1 > len(buf):
                        raise ValueError("EOF u8")
                    return buf[pos], pos + 1

                def read_u16(buf: bytes, pos: int) -> tuple[int, int]:
                    if pos + 2 > len(buf):
                        raise ValueError("EOF u16")
                    return struct.unpack_from("<H", buf, pos)[0], pos + 2

                def read_u32(buf: bytes, pos: int) -> tuple[int, int]:
                    if pos + 4 > len(buf):
                        raise ValueError("EOF u32")
                    return struct.unpack_from("<I", buf, pos)[0], pos + 4

                def skip(buf: bytes, pos: int, n: int) -> int:
                    end = pos + n
                    if end > len(buf):
                        raise ValueError("EOF skip")
                    return end

                def parse_itemlists(buf: bytes, pos: int, *, counts_are_u16: bool) -> int:
                    def parse_item_server(buf2: bytes, pos2: int) -> int:
                        # key(3) + serial(8) + u16*3(6) + u8*5(5)
                        pos2 = skip(buf2, pos2, 3 + 8 + 6 + 5)
                        opt_cnt, pos2 = read_u8(buf2, pos2)
                        pos2 = skip(buf2, pos2, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
                        mod_cnt, pos2 = read_u8(buf2, pos2)
                        pos2 = skip(buf2, pos2, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
                        # u32 + timestamp(8)
                        pos2 = skip(buf2, pos2, 4 + 8)
                        return pos2

                    def parse_item_client(buf2: bytes, pos2: int) -> int:
                        # key(3) + serial(8) + u16*3(6) + u8*6(6)
                        pos2 = skip(buf2, pos2, 3 + 8 + 6 + 6)
                        opt_cnt, pos2 = read_u8(buf2, pos2)
                        pos2 = skip(buf2, pos2, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
                        mod_cnt, pos2 = read_u8(buf2, pos2)
                        pos2 = skip(buf2, pos2, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
                        # u32 + timestamp(8)
                        pos2 = skip(buf2, pos2, 4 + 8)
                        # word-string
                        ws_len, pos2 = read_u16(buf2, pos2)
                        pos2 = skip(buf2, pos2, ws_len)
                        return pos2

                    if counts_are_u16:
                        for _ in range(7):
                            cnt, pos = read_u16(buf, pos)
                            for _ in range(cnt):
                                pos = parse_item_client(buf, pos)
                        return pos

                    # JP original: 6 lists with u8 counts
                    for _ in range(6):
                        cnt, pos = read_u8(buf, pos)
                        for _ in range(cnt):
                            pos = parse_item_server(buf, pos)
                    return pos

                def parse_skillslots(buf: bytes, pos: int, *, entry_size: int) -> int:
                    cnt, pos = read_u8(buf, pos)
                    return skip(buf, pos, cnt * entry_size)

                def parse_questdatalist(buf: bytes, pos: int) -> int:
                    qcnt, pos = read_u8(buf, pos)
                    for _ in range(qcnt):
                        pos = skip(buf, pos, 4)  # u32
                        pos = skip(buf, pos, 1)  # u8
                        ccnt, pos = read_u8(buf, pos)  # quest counter list
                        pos = skip(buf, pos, ccnt * QUEST_COUNTER_ENTRY_SIZE)
                        pos = skip(buf, pos, 2)  # u16
                        pos = skip(buf, pos, 4)  # u32
                        # fixed fields (u32+u8) + counter list (u8 + N*10) + u16 + u32
                        # already accounted for in the skips above.
                    return pos

                def parse_questidlist(buf: bytes, pos: int) -> int:
                    cnt, pos = read_u16(buf, pos)
                    return skip(buf, pos, cnt * QUEST_ID_ENTRY_SIZE)

                def parse_completedquestlist(buf: bytes, pos: int) -> int:
                    cnt, pos = read_u16(buf, pos)
                    return skip(buf, pos, cnt * COMPLETED_QUEST_ENTRY_SIZE)

                def parse_quickslotlist(buf: bytes, pos: int) -> int:
                    cnt, pos = read_u8(buf, pos)
                    return skip(buf, pos, cnt * QUICK_SLOT_ENTRY_SIZE)

                # Locate the per-character list block inside cPCData.
                # Preamble (from RE): objectId + name + exterior(7) + job + traits + scalar block.
                # - JP server uses a 23-byte scalar block.
                # - KR client uses a 54-byte scalar block.
                pos = 0
                _, pos = read_u32(payload_in, pos)  # objectId
                name_len, pos = read_u16(payload_in, pos)
                pos = skip(payload_in, pos, name_len)
                pos = skip(payload_in, pos, 7)  # cPCExterior on-wire
                pos = skip(payload_in, pos, 1)  # job
                trait_count, pos = read_u8(payload_in, pos)
                pos = skip(payload_in, pos, trait_count * 5)
                after_traits_pos = pos

                # Try plausible combinations of (list count width, scalar block size).
                # Important: V3 commonly uses u16 list counts while still keeping JP 23-byte scalars.
                layout_candidates: list[tuple[bool, int]] = []
                if _fix_initgame_v3:
                    layout_candidates.append((True, 54 if _initgame_v3_expand_scalars else 23))
                for candidate in ((True, 23), (True, 54), (False, 23), (False, 54)):
                    if candidate not in layout_candidates:
                        layout_candidates.append(candidate)

                # JP 0x000C captures commonly serialize 22-byte skill-slot entries while KR
                # paths can use 11-byte entries. Probe both and choose the most complete parse.
                skill_entry_candidates = (22, 11, 14, 18)
                valid_candidates: list[tuple[int, bool, int, int]] = []
                ws2_insert_candidates: list[tuple[int, bool, int, int]] = []

                for counts_are_u16, scalar_len in layout_candidates:
                    for skill_entry_size in skill_entry_candidates:
                        try:
                            pos = after_traits_pos
                            pos = skip(payload_in, pos, scalar_len)
                            pos = parse_itemlists(payload_in, pos, counts_are_u16=counts_are_u16)
                            pos = parse_skillslots(payload_in, pos, entry_size=skill_entry_size)
                            pos = parse_questdatalist(payload_in, pos)
                            pos = parse_questidlist(payload_in, pos)
                            pos = parse_completedquestlist(payload_in, pos)
                            pos = parse_quickslotlist(payload_in, pos)
                            pos = skip(payload_in, pos, TRIGGER_DATA_SIZE)

                            # u32/f32
                            _, pos = read_u32(payload_in, pos)

                            # word-string #1
                            ws1_len, _ = read_u16(payload_in, pos)
                            remaining_after_ws1_len = len(payload_in) - (pos + 2)
                            if ws1_len > remaining_after_ws1_len:
                                continue
                            pos = skip(payload_in, pos + 2, ws1_len)

                            # word-string #2
                            ws2_pos = pos
                            ws2_len, _ = read_u16(payload_in, ws2_pos)
                            remaining_after_ws2_len = len(payload_in) - (ws2_pos + 2)
                            if ws2_len > remaining_after_ws2_len:
                                ws2_insert_candidates.append((ws2_pos, counts_are_u16, scalar_len, skill_entry_size))
                                continue

                            end_pos = skip(payload_in, ws2_pos + 2, ws2_len)
                            valid_candidates.append((end_pos, counts_are_u16, scalar_len, skill_entry_size))
                        except (ValueError, struct.error):
                            continue

                if valid_candidates:
                    # Prefer the parse that reaches furthest into payload (smallest tail),
                    # which avoids early false-positives from mis-sized skill entries.
                    best_end, best_counts, best_scalar, best_skill_entry = max(valid_candidates, key=lambda x: x[0])
                    _log_ws(
                        "ws2 locator: "
                        f"selected counts={'u16' if best_counts else 'u8'}, "
                        f"scalar={best_scalar}, skill_entry={best_skill_entry}, "
                        f"after_ws2=+0x{best_end:X}"
                    )
                    return payload_in, False

                if ws2_insert_candidates:
                    ws2_pos, best_counts, best_scalar, best_skill_entry = max(
                        ws2_insert_candidates,
                        key=lambda x: x[0],
                    )
                    out = payload_in[:ws2_pos] + b"\x00\x00" + payload_in[ws2_pos:]
                    _log_ws(
                        "inserted missing ws2 using fallback locator: "
                        f"counts={'u16' if best_counts else 'u8'}, "
                        f"scalar={best_scalar}, skill_entry={best_skill_entry}, "
                        f"ws2_pos=+0x{ws2_pos:X}"
                    )
                    return out, True

                return payload_in, False

            try:
                fixed, changed = _try_fix_ws2(new_payload)
                if changed:
                    _log_ws(f"inserted missing word-string (u16=0); {len(new_payload)} -> {len(fixed)} bytes")
                    new_payload = fixed
            except Exception as e:
                _log_ws(f"EXCEPTION: {type(e).__name__}: {e}")

        if _fix_initgame_tail_stub:
            # Last-resort: rebuild the entire cPCData tail after ws2 with KR-compatible empty/default
            # values, then force an empty cNamedItemDataListMap + trailing bool+u32.
            #
            # Rationale: some JP server builds serialize the post-ws2 tail in an incompatible layout
            # (e.g., bind list entries missing word-strings), causing an immediate disconnect after
            # PKTInitGame. Stubbing these sections keeps the client parsing aligned so it can enter
            # the world for further debugging.
            def _log_stub(msg: str) -> None:
                print(f"[game-proxy] FIX-TAIL-STUB 0x000C: {msg}")
                if _transform_logger:
                    _transform_logger.log_note(f"FIX-TAIL-STUB 0x000C: {msg}")

            try:
                tail_stub_jp_source_override: bytes | None = None

                # Reuse the ws2 locator from the tail-fix parser by re-parsing the same cPCData prefix.
                # This logic mirrors the known KR cPCData::Read layout up through (ws1, ws2).
                QUEST_COUNTER_ENTRY_SIZE = 10
                QUEST_ID_ENTRY_SIZE = 4
                COMPLETED_QUEST_ENTRY_SIZE = 14
                QUICK_SLOT_ENTRY_SIZE = 18
                TRIGGER_DATA_SIZE = 0x40

                def _need(buf: bytes, pos: int, n: int) -> None:
                    if pos < 0 or n < 0 or pos + n > len(buf):
                        raise ValueError(f"EOF at +0x{pos:X} need {n} bytes (len={len(buf)})")

                def _read_u8(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 1)
                    return buf[pos], pos + 1

                def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 2)
                    return struct.unpack_from("<H", buf, pos)[0], pos + 2

                def _read_u32(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 4)
                    return struct.unpack_from("<I", buf, pos)[0], pos + 4

                def _skip(buf: bytes, pos: int, n: int) -> int:
                    _need(buf, pos, n)
                    return pos + n

                def _skip_word_or_insert(buf: bytes, pos: int) -> tuple[bytes, int, bool]:
                    ln, pos2 = _read_u16(buf, pos)
                    remaining = len(buf) - pos2
                    if ln > remaining:
                        fixed = buf[:pos] + b"\x00\x00" + buf[pos:]
                        return fixed, pos + 2, True
                    return buf, pos2 + ln, False

                def _parse_item_server(buf: bytes, pos: int) -> int:
                    # key(3) + serial(8) + u16*3(6) + u8*5(5)
                    pos = _skip(buf, pos, 3 + 8 + 6 + 5)
                    opt_cnt, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
                    mod_cnt, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
                    # u32 + timestamp(8)
                    pos = _skip(buf, pos, 4 + 8)
                    return pos

                def _parse_item_client(buf: bytes, pos: int) -> int:
                    # key(3) + serial(8) + u16*3(6) + u8*6(6)
                    pos = _skip(buf, pos, 3 + 8 + 6 + 6)
                    opt_cnt, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
                    mod_cnt, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
                    # u32 + timestamp(8)
                    pos = _skip(buf, pos, 4 + 8)
                    ws_len, pos = _read_u16(buf, pos)
                    pos = _skip(buf, pos, ws_len)
                    return pos

                def _parse_itemlists(buf: bytes, pos: int, *, counts_are_u16: bool) -> int:
                    if counts_are_u16:
                        for _ in range(7):
                            cnt, pos = _read_u16(buf, pos)
                            for _ in range(cnt):
                                pos = _parse_item_client(buf, pos)
                        return pos
                    for _ in range(6):
                        cnt, pos = _read_u8(buf, pos)
                        for _ in range(cnt):
                            pos = _parse_item_server(buf, pos)
                    return pos

                def _parse_skills(buf: bytes, pos: int, *, entry_size: int) -> int:
                    cnt, pos = _read_u8(buf, pos)
                    return _skip(buf, pos, cnt * entry_size)

                def _parse_questdata(buf: bytes, pos: int) -> int:
                    qcnt, pos = _read_u8(buf, pos)
                    for _ in range(qcnt):
                        pos = _skip(buf, pos, 4)  # u32
                        pos = _skip(buf, pos, 1)  # u8
                        ccnt, pos = _read_u8(buf, pos)
                        pos = _skip(buf, pos, ccnt * QUEST_COUNTER_ENTRY_SIZE)
                        pos = _skip(buf, pos, 2)  # u16
                        pos = _skip(buf, pos, 4)  # u32
                    return pos

                def _parse_questids(buf: bytes, pos: int) -> int:
                    cnt, pos = _read_u16(buf, pos)
                    return _skip(buf, pos, cnt * QUEST_ID_ENTRY_SIZE)

                def _parse_completed(buf: bytes, pos: int) -> int:
                    cnt, pos = _read_u16(buf, pos)
                    return _skip(buf, pos, cnt * COMPLETED_QUEST_ENTRY_SIZE)

                def _parse_quickslots(buf: bytes, pos: int) -> int:
                    cnt, pos = _read_u8(buf, pos)
                    return _skip(buf, pos, cnt * QUICK_SLOT_ENTRY_SIZE)

                def _locate_after_ws2(buf: bytes) -> tuple[bytes, int, bool]:
                    nonlocal tail_stub_jp_source_override
                    pos = 0
                    _, pos = _read_u32(buf, pos)  # objectId
                    name_len, pos = _read_u16(buf, pos)
                    pos = _skip(buf, pos, name_len)
                    pos = _skip(buf, pos, 7)  # cPCExterior
                    pos = _skip(buf, pos, 1)  # job
                    trait_count, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, trait_count * 5)
                    after_traits_pos = pos

                    layout_candidates: list[tuple[bool, int]] = []
                    if _fix_initgame_v3:
                        layout_candidates.append((True, 54 if _initgame_v3_expand_scalars else 23))
                    for candidate in ((True, 23), (True, 54), (False, 23), (False, 54)):
                        if candidate not in layout_candidates:
                            layout_candidates.append(candidate)

                    def _locate_after_ws2_legacy(buf_in: bytes) -> tuple[bytes, int, bool] | None:
                        # Legacy behavior (known-stable in prior runs): fixed 11-byte skill entries
                        # plus permissive ws1/ws2 insertion when lengths look invalid.
                        for counts_are_u16, scalar_len in layout_candidates:
                            try:
                                p = after_traits_pos
                                p = _skip(buf_in, p, scalar_len)
                                p = _parse_itemlists(buf_in, p, counts_are_u16=counts_are_u16)
                                p = _parse_skills(buf_in, p, entry_size=11)
                                p = _parse_questdata(buf_in, p)
                                p = _parse_questids(buf_in, p)
                                p = _parse_completed(buf_in, p)
                                p = _parse_quickslots(buf_in, p)
                                p = _skip(buf_in, p, TRIGGER_DATA_SIZE)
                                p = _skip(buf_in, p, 4)  # u32/f32

                                inserted_any = False
                                buf2, p, inserted = _skip_word_or_insert(buf_in, p)
                                if inserted:
                                    return buf2, p, True
                                buf2, p, inserted = _skip_word_or_insert(buf2, p)
                                if inserted:
                                    return buf2, p, True
                                return buf2, p, inserted_any
                            except ValueError:
                                continue
                        return None

                    skill_entry_candidates = (22, 11, 14, 18)
                    valid_candidates: list[tuple[int, bool, int, int]] = []
                    ws2_insert_candidates: list[tuple[int, bool, int, int]] = []

                    for counts_are_u16, scalar_len in layout_candidates:
                        for skill_entry_size in skill_entry_candidates:
                            try:
                                pos = after_traits_pos
                                pos = _skip(buf, pos, scalar_len)
                                pos = _parse_itemlists(buf, pos, counts_are_u16=counts_are_u16)
                                pos = _parse_skills(buf, pos, entry_size=skill_entry_size)
                                pos = _parse_questdata(buf, pos)
                                pos = _parse_questids(buf, pos)
                                pos = _parse_completed(buf, pos)
                                pos = _parse_quickslots(buf, pos)
                                pos = _skip(buf, pos, TRIGGER_DATA_SIZE)
                                pos = _skip(buf, pos, 4)  # u32/f32

                                ws1_len, ws1_pos = _read_u16(buf, pos)
                                if ws1_len > (len(buf) - ws1_pos):
                                    continue
                                pos = _skip(buf, ws1_pos, ws1_len)

                                ws2_pos = pos
                                ws2_len, ws2_data_pos = _read_u16(buf, ws2_pos)
                                if ws2_len > (len(buf) - ws2_data_pos):
                                    ws2_insert_candidates.append(
                                        (ws2_pos, counts_are_u16, scalar_len, skill_entry_size)
                                    )
                                    continue

                                end_pos = _skip(buf, ws2_data_pos, ws2_len)
                                valid_candidates.append(
                                    (end_pos, counts_are_u16, scalar_len, skill_entry_size)
                                )
                            except ValueError:
                                continue

                    if valid_candidates:
                        end_pos, best_counts, best_scalar, best_skill_entry = max(
                            valid_candidates,
                            key=lambda x: x[0],
                        )
                        strict_tail_len = len(buf) - end_pos
                        if strict_tail_len <= 256:
                            legacy = _locate_after_ws2_legacy(buf)
                            if legacy is not None:
                                legacy_buf, legacy_pos, legacy_inserted = legacy
                                legacy_tail_len = len(legacy_buf) - legacy_pos
                                if legacy_tail_len > strict_tail_len + 512:
                                    tail_stub_jp_source_override = legacy_buf[legacy_pos:]
                                    _log_stub(
                                        "ws2 strict locator produced short tail; "
                                        f"using legacy tail source after_ws2=+0x{legacy_pos:X} "
                                        f"(legacy_tail={legacy_tail_len}, strict_tail={strict_tail_len})"
                                    )

                            # Also try the pre-skill-conversion V3 payload, which often retains the
                            # long JP tail shape needed for stable tail-stub reconstruction.
                            if initgame_v3_pre_skill_payload is not None and initgame_v3_pre_skill_payload is not buf:
                                legacy_alt = _locate_after_ws2_legacy(initgame_v3_pre_skill_payload)
                                if legacy_alt is not None:
                                    alt_buf, alt_pos, _alt_inserted = legacy_alt
                                    alt_tail_len = len(alt_buf) - alt_pos
                                    if alt_tail_len > strict_tail_len + 512:
                                        tail_stub_jp_source_override = alt_buf[alt_pos:]
                                        _log_stub(
                                            "ws2 strict locator produced short tail; "
                                            f"using pre-skill legacy tail source after_ws2=+0x{alt_pos:X} "
                                            f"(legacy_tail={alt_tail_len}, strict_tail={strict_tail_len})"
                                        )

                        _log_stub(
                            "ws2 locator selected "
                            f"counts={'u16' if best_counts else 'u8'} "
                            f"scalar={best_scalar} skill_entry={best_skill_entry} "
                            f"after_ws2=+0x{end_pos:X}"
                        )
                        return buf, end_pos, False

                    if ws2_insert_candidates:
                        ws2_pos, best_counts, best_scalar, best_skill_entry = max(
                            ws2_insert_candidates,
                            key=lambda x: x[0],
                        )
                        fixed = buf[:ws2_pos] + b"\x00\x00" + buf[ws2_pos:]
                        _log_stub(
                            "inserted missing ws2 during tail locate "
                            f"(counts={'u16' if best_counts else 'u8'} "
                            f"scalar={best_scalar} skill_entry={best_skill_entry} "
                            f"ws2_pos=+0x{ws2_pos:X})"
                        )
                        return fixed, ws2_pos + 2, True

                    raise ValueError("failed to locate ws2")

                fixed_payload, after_ws2_pos, inserted = _locate_after_ws2(new_payload)
                if inserted:
                    _log_stub(f"inserted missing word-string(s); {len(new_payload)} -> {len(fixed_payload)} bytes")
                    new_payload = fixed_payload

                # Use strict ws2 tail as primary source.
                # If legacy pre-skill source exists, keep it only as parse fallback.
                jp_tail_source = new_payload[after_ws2_pos:]
                jp_tail_source_fallback = tail_stub_jp_source_override

                # The first 4 bytes after ws2 in the JP payload come from the JP
                # server's tail structure which is different from KR. Keep for logs
                # but do not map it directly into the KR tail-stub u32 field.
                if len(jp_tail_source) >= 4:
                    jp_raw = struct.unpack_from("<I", jp_tail_source, 0)[0]
                    _log_stub(f"JP raw u32 after ws2 = 0x{jp_raw:08X} (ignored; using 0)")

                def _build_tail_stub(jp_tail: bytes, jp_tail_fallback: bytes | None = None) -> bytes:
                    def _need(buf: bytes, pos: int, n: int) -> None:
                        if pos < 0 or n < 0 or pos + n > len(buf):
                            raise ValueError(f"EOF at +0x{pos:X}, need {n} bytes (len={len(buf)})")

                    def _read_u8(buf: bytes, pos: int) -> tuple[int, int]:
                        _need(buf, pos, 1)
                        return buf[pos], pos + 1

                    def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
                        _need(buf, pos, 2)
                        return struct.unpack_from("<H", buf, pos)[0], pos + 2

                    def _skip_word_string(buf: bytes, pos: int) -> int:
                        ln, pos = _read_u16(buf, pos)
                        _need(buf, pos, ln)
                        return pos + ln

                    def _default_late_blob() -> bytes:
                        out = bytearray()
                        out += struct.pack("<H", 0)  # cGameHistoryDataList count (u16)
                        out += struct.pack("<Q", 0x0000010000000000)  # cFellowshipData::u64
                        out += b"\x00\x00"  # fellowship word-string (empty)
                        out += struct.pack("<B", 0)
                        out += struct.pack("<H", 0)
                        out += struct.pack("<B", 0)
                        out += struct.pack("<II", 0, 0x2117bc00)
                        out += struct.pack("<B", 0)  # cFellowshipDataList count (u8)
                        out += struct.pack("<B", 0)  # cServiceGaugeDataList count (u8)
                        out += struct.pack("<H", 48128)  # u16 @ +0x358
                        out += struct.pack("<B", 0)  # cItemCaseDataListMap count
                        out += bytes.fromhex("2104c11b0000000000000000")  # cKarmaData (12 bytes)
                        out += struct.pack("<B", 0)  # cContractDataList count (u8)
                        out += struct.pack("<H", 0)  # u16 @ +0x394
                        return bytes(out)

                    itemcase_entry_size = 5

                    def _known_vehicle_models() -> set[int]:
                        if _vehicle_model_base_levels:
                            return {int(mid) & 0xFFFF for mid in _vehicle_model_base_levels.keys()}
                        return set()

                    def _convert_vehicle_entries_to_kr(
                        *,
                        src_entries: bytes,
                        vehicle_count: int,
                        source_entry_size: int,
                    ) -> tuple[bytes, list[int], bool]:
                        """Convert JP/KR vehicle entry bytes into KR 49-byte cVehicleData entries."""
                        out = bytearray()
                        models: list[int] = []
                        sane = True

                        for idx in range(vehicle_count):
                            off = idx * source_entry_size
                            if source_entry_size == 49:
                                _need(src_entries, off, 49)
                                model = struct.unpack_from("<H", src_entries, off)[0]
                                speed_level = struct.unpack_from("<H", src_entries, off + 26)[0]
                                hp_level = struct.unpack_from("<H", src_entries, off + 28)[0]
                                summon_level = struct.unpack_from("<H", src_entries, off + 30)[0]
                                tiredness = src_entries[off + 32]
                                out += src_entries[off : off + 49]
                            elif source_entry_size == 21:
                                _need(src_entries, off, 21)
                                (
                                    model,
                                    speed_exp_u32,
                                    hp_exp_u32,
                                    summon_exp_u32,
                                    speed_level,
                                    hp_level,
                                    summon_level,
                                    tiredness,
                                ) = struct.unpack_from("<HIIIHHHB", src_entries, off)
                                # Expand JP legacy 21-byte vehicle entries to KR 49-byte shape.
                                out += struct.pack(
                                    "<HQQQHHHBQQ",
                                    int(model) & 0xFFFF,
                                    int(speed_exp_u32) & 0xFFFFFFFF,
                                    int(hp_exp_u32) & 0xFFFFFFFF,
                                    int(summon_exp_u32) & 0xFFFFFFFF,
                                    int(speed_level) & 0xFFFF,
                                    int(hp_level) & 0xFFFF,
                                    int(summon_level) & 0xFFFF,
                                    int(tiredness) & 0xFF,
                                    0,
                                    0,
                                )
                            else:
                                raise ValueError(f"unsupported vehicle entry size: {source_entry_size}")

                            model_u16 = int(model) & 0xFFFF
                            models.append(model_u16)

                            # Basic sanity to avoid accepting random false-positive slices.
                            if model_u16 == 0 or model_u16 > 0x0FFF:
                                sane = False
                            if speed_level > 300 or hp_level > 300 or summon_level > 300:
                                sane = False
                            if tiredness > 100:
                                sane = False

                        return bytes(out), models, sane

                    def _select_vehicle_blob_candidate(
                        *,
                        raw_tail: bytes,
                        vehicle_count: int,
                        entries_pos: int,
                    ) -> tuple[bytes, int, str]:
                        """Choose best vehicle entry-size candidate (KR49 or JP21) for this tail."""
                        known_models = _known_vehicle_models()
                        best: tuple[int, bytes, int, str] | None = None

                        for entry_size in (49, 21):
                            need = int(vehicle_count) * entry_size + 2
                            if len(raw_tail) < entries_pos + need:
                                continue

                            src_entries = raw_tail[entries_pos : entries_pos + (int(vehicle_count) * entry_size)]
                            try:
                                kr_entries, models, sane = _convert_vehicle_entries_to_kr(
                                    src_entries=src_entries,
                                    vehicle_count=int(vehicle_count),
                                    source_entry_size=entry_size,
                                )
                            except Exception:
                                continue

                            zone_pos = entries_pos + (int(vehicle_count) * entry_size)
                            zone_count = struct.unpack_from("<H", raw_tail, zone_pos)[0]
                            remaining = len(raw_tail) - (zone_pos + 2)
                            zone_shape_ok = (
                                zone_count == 0
                                or remaining >= zone_count * 9
                                or remaining >= zone_count * 12
                            )

                            known_hits = sum(1 for m in models if m in known_models) if known_models else 0
                            nonzero_models = sum(1 for m in models if m != 0)

                            score = 0
                            if zone_shape_ok:
                                score += 1000
                            if sane:
                                score += 200
                            score += known_hits * 100
                            score += nonzero_models * 10
                            if vehicle_count > 0 and nonzero_models == 0:
                                score -= 500
                            if zone_count > 400:
                                score -= 300

                            model_preview = ",".join(str(m) for m in models[:6])
                            if len(models) > 6:
                                model_preview += ",..."
                            note = (
                                "vehicle parse candidate: "
                                f"entry={entry_size}, count={vehicle_count}, "
                                f"zone_count={zone_count}, zone_ok={zone_shape_ok}, "
                                f"known_hits={known_hits}, sane={sane}, models=[{model_preview}]"
                            )
                            candidate = (score, struct.pack("<B", vehicle_count) + kr_entries, zone_pos, note)
                            if best is None or candidate[0] > best[0]:
                                best = candidate

                        if best is None:
                            raise ValueError(f"no vehicle-entry candidate for count={vehicle_count}")
                        return best[1], best[2], best[3]

                    def _salvage_vehicle_blob_from_jp_tail(raw_tail: bytes) -> tuple[bytes, str] | None:
                        """Best-effort salvage of JP vehicle list when full tail parse fails.

                        Scan for legacy JP tail anchors and salvage the strongest non-zero
                        vehicle candidate (supports both 49-byte and 21-byte entry variants).
                        """
                        min_header = 4 + 1 + 0x20 + 25 + 2 + 1 + 2
                        best: tuple[int, bytes, str] | None = None

                        for base in range(0, max(0, len(raw_tail) - min_header + 1)):
                            for shift in (0, 2):
                                pos = base + shift
                                if len(raw_tail) < pos + min_header:
                                    continue
                                pos += 4  # JP tail u32
                                buddy_count = int(raw_tail[pos]) & 0xFF
                                if buddy_count > 8:
                                    continue
                                pos += 1  # buddy count
                                pos += 0x20  # transit
                                pos += 25  # arena
                                pos += 2  # u16_284

                                vehicle_count = int(raw_tail[pos]) & 0xFF
                                pos += 1
                                if vehicle_count > 64:
                                    continue

                                # Prefer non-zero vehicle lists. Zero-count is only a last fallback.
                                if vehicle_count == 0:
                                    score = 1
                                    candidate = (
                                        score,
                                        b"\x00",
                                        (
                                            "tail fallback salvaged vehicle list: "
                                            f"base={base}, shift={shift}, count=0"
                                        ),
                                    )
                                    if best is None or candidate[0] > best[0]:
                                        best = candidate
                                    continue

                                try:
                                    vehicle_blob_candidate, _zone_pos, vehicle_note = _select_vehicle_blob_candidate(
                                        raw_tail=raw_tail,
                                        vehicle_count=vehicle_count,
                                        entries_pos=pos,
                                    )
                                except Exception:
                                    continue

                                score = 1000 + (vehicle_count * 5)
                                note = (
                                    "tail fallback salvaged vehicle list: "
                                    f"base={base}, shift={shift}, {vehicle_note}"
                                )
                                candidate = (score, vehicle_blob_candidate, note)
                                if best is None or candidate[0] > best[0]:
                                    best = candidate

                        if best is not None:
                            return best[1], best[2]
                        return None

                    def _parse_late_blob(buf: bytes, start_pos: int) -> tuple[bytes, int]:
                        # Layout after cBindListDataList:
                        # cGameHistoryDataList + cFellowshipData + cFellowshipDataList +
                        # cServiceGaugeDataList + u16 + cItemCaseDataListMap + cKarmaData +
                        # cContractDataList + u16
                        pos = start_pos

                        gh_cnt, pos = _read_u16(buf, pos)
                        pos += gh_cnt * (2 + 8 + 2 + 8 + 8)
                        _need(buf, pos, 0)

                        # cFellowshipData
                        _need(buf, pos, 8)
                        pos += 8
                        pos = _skip_word_string(buf, pos)
                        _need(buf, pos, 1 + 2 + 1 + 8)
                        pos += 1 + 2 + 1 + 8

                        # cFellowshipDataList
                        fs_cnt, pos = _read_u8(buf, pos)
                        for _ in range(fs_cnt):
                            _need(buf, pos, 8)
                            pos += 8
                            pos = _skip_word_string(buf, pos)
                            _need(buf, pos, 1 + 2 + 1 + 8)
                            pos += 1 + 2 + 1 + 8

                        # cServiceGaugeDataList (fixed 14-byte entries)
                        sg_cnt, pos = _read_u8(buf, pos)
                        _need(buf, pos, sg_cnt * (2 + 8 + 4))
                        pos += sg_cnt * (2 + 8 + 4)

                        _need(buf, pos, 2)
                        pos += 2  # u16 @ +0x358

                        # cItemCaseDataListMap
                        ic_cnt, pos = _read_u8(buf, pos)
                        for _ in range(ic_cnt):
                            _need(buf, pos, 8 + 1)  # key + header + at least u8 count
                            pos += 8

                            # Count may be u16 (client) or u8 (server).
                            cnt_u16 = struct.unpack_from("<H", buf, pos)[0]
                            rem_after_u16 = len(buf) - (pos + 2)
                            if cnt_u16 <= rem_after_u16 // itemcase_entry_size and cnt_u16 <= 60000:
                                cnt = cnt_u16
                                pos += 2
                            else:
                                cnt, pos = _read_u8(buf, pos)

                            _need(buf, pos, cnt * itemcase_entry_size)
                            pos += cnt * itemcase_entry_size

                        _need(buf, pos, 12)  # cKarmaData
                        pos += 12

                        # cContractDataList
                        ct_cnt, pos = _read_u8(buf, pos)
                        for _ in range(ct_cnt):
                            _need(buf, pos, 4)
                            pos += 4
                            pos = _skip_word_string(buf, pos)
                            _need(buf, pos, 8 + 8 + 4 + 8 + 8 + 1 + 1 + 4 + 2)
                            pos += 8 + 8 + 4 + 8 + 8 + 1 + 1 + 4 + 2

                        _need(buf, pos, 2)  # u16 @ +0x394
                        pos += 2

                        return buf[start_pos:pos], pos

                    def _parse_tail_variant(variant_tail: bytes) -> tuple[bytes, bytes, int, bytes, int, bytes, bytes, bytes, int, str]:
                        pos = 0
                        _need(variant_tail, pos, 4)
                        pos += 4  # JP tail u32 (ignored in stub)

                        # JP captures for this path consistently carry an empty buddy list.
                        buddy_cnt, pos = _read_u8(variant_tail, pos)
                        if buddy_cnt != 0:
                            raise ValueError(f"non-empty buddy list not supported in stub parser: {buddy_cnt}")

                        _need(variant_tail, pos, 0x20 + 25 + 2 + 1 + 2)
                        transit_v = variant_tail[pos:pos + 0x20]
                        pos += 0x20
                        arena_v = variant_tail[pos:pos + 25]
                        pos += 25

                        u16_284_v, pos = _read_u16(variant_tail, pos)

                        vehicle_count, pos = _read_u8(variant_tail, pos)
                        vehicle_blob_v, zone_pos, vehicle_note = _select_vehicle_blob_candidate(
                            raw_tail=variant_tail,
                            vehicle_count=vehicle_count,
                            entries_pos=pos,
                        )
                        pos = zone_pos

                        zone_history_count_v, pos = _read_u16(variant_tail, pos)
                        remaining = len(variant_tail) - pos

                        # JP zone-history entries are 9 bytes; KR client expects 12-byte entries.
                        if zone_history_count_v == 0:
                            zone_history_blob_v = b""
                        elif remaining >= zone_history_count_v * 9:
                            jp_zone_blob = variant_tail[pos:pos + zone_history_count_v * 9]
                            pos += zone_history_count_v * 9
                            kr_zone_blob = bytearray(zone_history_count_v * 12)
                            for i in range(zone_history_count_v):
                                src_ofs = i * 9
                                dst_ofs = i * 12
                                kr_zone_blob[dst_ofs:dst_ofs + 9] = jp_zone_blob[src_ofs:src_ofs + 9]
                            zone_history_blob_v = bytes(kr_zone_blob)
                        elif remaining >= zone_history_count_v * 12:
                            # Defensive path: if tail already looks KR-sized, keep as-is.
                            zone_history_blob_v = variant_tail[pos:pos + zone_history_count_v * 12]
                            pos += zone_history_count_v * 12
                        else:
                            raise ValueError(
                                f"zone history truncated: count={zone_history_count_v}, remaining={remaining}"
                            )

                        # Try two variants for the late tail:
                        # 1) bind-list exists (KR-like)
                        # 2) bind-list omitted (common in JP captures)
                        bind_start = pos
                        late_end = pos
                        bind_blob_v = b"\x00"
                        late_blob_v = _default_late_blob()
                        bind_note = vehicle_note

                        if pos < len(variant_tail):
                            try:
                                # Variant A (legacy parser): u8 bind-count.
                                bind_count_u8, pos2 = _read_u8(variant_tail, pos)
                                for _ in range(bind_count_u8):
                                    name_len, pos2 = _read_u16(variant_tail, pos2)
                                    _need(variant_tail, pos2, name_len + 12 + 4)
                                    pos2 += name_len + 12 + 4

                                late_blob_candidate, late_end = _parse_late_blob(variant_tail, pos2)
                                bind_blob_v = variant_tail[bind_start:pos2]
                                late_blob_v = late_blob_candidate
                                bind_note = (
                                    f"{vehicle_note}; bind parse: u8-count={bind_count_u8}"
                                )
                            except Exception as bind_ex_u8:
                                try:
                                    # Variant B: some server tails appear to carry u16 bind-count.
                                    bind_count_u16, pos2 = _read_u16(variant_tail, pos)
                                    for _ in range(bind_count_u16):
                                        name_len, pos2 = _read_u16(variant_tail, pos2)
                                        _need(variant_tail, pos2, name_len + 12 + 4)
                                        pos2 += name_len + 12 + 4

                                    late_blob_candidate, late_end = _parse_late_blob(variant_tail, pos2)
                                    bind_blob_v = variant_tail[bind_start:pos2]
                                    late_blob_v = late_blob_candidate
                                    bind_note = (
                                        f"{vehicle_note}; bind parse: u16-count={bind_count_u16}"
                                    )
                                except Exception as bind_ex_u16:
                                    late_blob_candidate, late_end = _parse_late_blob(variant_tail, pos)
                                    bind_blob_v = b"\x00"
                                    late_blob_v = late_blob_candidate
                                    bind_note = (
                                        f"{vehicle_note}; bind parse skipped (assume absent): "
                                        f"u8={type(bind_ex_u8).__name__}: {bind_ex_u8}; "
                                        f"u16={type(bind_ex_u16).__name__}: {bind_ex_u16}"
                                    )

                        return (
                            transit_v,
                            arena_v,
                            u16_284_v,
                            vehicle_blob_v,
                            zone_history_count_v,
                            zone_history_blob_v,
                            bind_blob_v,
                            late_blob_v,
                            late_end,
                            bind_note,
                        )

                    # Safe defaults if JP tail parsing fails.
                    transit = bytes.fromhex("00000000010000000000000000000000ba000105000000000000010000000000")
                    arena = bytes.fromhex("000000000000bb000100000000000000010000000000000000")
                    u16_284 = 0
                    vehicle_blob = b"\x00"
                    zone_history_count = 0
                    zone_history_blob = b""
                    bind_blob = b"\x00"
                    late_blob = _default_late_blob()

                    parse_sources: list[tuple[str, bytes]] = [("primary", jp_tail)]
                    if jp_tail_fallback is not None and jp_tail_fallback is not jp_tail:
                        parse_sources.append(("fallback", jp_tail_fallback))

                    parsed = False
                    parse_errors_all: list[tuple[str, int, Exception]] = []
                    for source_tag, source_tail in parse_sources:
                        for shift in (0, 2):
                            if len(source_tail) < shift + 4:
                                continue
                            try:
                                (
                                    transit,
                                    arena,
                                    u16_284,
                                    vehicle_blob,
                                    zone_history_count,
                                    zone_history_blob,
                                    bind_blob,
                                    late_blob,
                                    late_end,
                                    bind_note,
                                ) = _parse_tail_variant(source_tail[shift:])
                                parsed = True
                                if source_tag != "primary":
                                    _log_stub(
                                        "tail source fallback selected: "
                                        f"{source_tag}, bytes={len(source_tail)}"
                                    )
                                if shift != 0:
                                    _log_stub(
                                        "tail realign: "
                                        f"source={source_tag}, skipped leading {shift} bytes before JP tail u32"
                                    )
                                if bind_note:
                                    _log_stub(bind_note)
                                consumed = shift + late_end
                                if consumed < len(source_tail):
                                    _log_stub(
                                        "dropped trailing JP bytes after cPCData tail: "
                                        f"source={source_tag}, dropped={len(source_tail) - consumed}"
                                    )
                                break
                            except Exception as ex:
                                parse_errors_all.append((source_tag, shift, ex))
                                continue
                        if parsed:
                            break

                    if not parsed:
                        for source_tag, shift, ex in parse_errors_all:
                            _log_stub(
                                "tail parse variant failed "
                                f"(source={source_tag}, shift={shift}): {type(ex).__name__}: {ex}"
                            )
                        _log_stub("tail parse fallback to defaults: ValueError: all tail parse variants failed")

                        salvaged_vehicle = None
                        salvage_source_tag = ""
                        for source_tag, source_tail in parse_sources:
                            salvaged_vehicle = _salvage_vehicle_blob_from_jp_tail(source_tail)
                            if salvaged_vehicle is not None:
                                salvage_source_tag = source_tag
                                break
                        if salvaged_vehicle is not None:
                            vehicle_blob, salvage_note = salvaged_vehicle
                            _log_stub(f"{salvage_note}, source={salvage_source_tag}")

                    out = bytearray()
                    # Keep a neutral value expected by KR parser in this stub path.
                    out += struct.pack("<I", 0x100)
                    out += struct.pack("<B", 0)  # cBuddyDataList count
                    out += transit  # cTransitHistoryData (0x20 bytes)
                    out += arena    # cArenaPointData
                    out += struct.pack("<H", u16_284 & 0xFFFF)
                    out += vehicle_blob
                    out += struct.pack("<H", zone_history_count & 0xFFFF)
                    out += zone_history_blob
                    out += bind_blob
                    out += late_blob
                    return bytes(out)
                jp_tail_len = len(jp_tail_source)
                jp_tail_preview = jp_tail_source[:32].hex(' ') if jp_tail_len > 0 else "(empty)"
                _log_stub(
                    f"after_ws2=+0x{after_ws2_pos:X}, JP tail source={jp_tail_len} bytes, preview: {jp_tail_preview}"
                )
                before = len(new_payload)
                prefix = new_payload[:after_ws2_pos]
                if jp_tail_source_fallback is not None and jp_tail_source_fallback is not jp_tail_source:
                    _log_stub(
                        f"legacy JP tail fallback available: {len(jp_tail_source_fallback)} bytes"
                    )

                tail_stub = _build_tail_stub(jp_tail_source, jp_tail_source_fallback)

                # After cPCData, KR cPKTInitGame::Read expects: cNamedItemDataListMap + bool + u32.
                suffix_blob = b"\x00" + b"\x00" + struct.pack("<I", 0)
                new_payload = prefix + tail_stub + suffix_blob
                initgame_tail_present = True
                initgame_stubbed = True
                _log_stub(
                    "rewrote post-ws2 cPCData tail + map; "
                    f"{before} -> {len(new_payload)} bytes "
                    f"(prefix={len(prefix)}, stub={len(tail_stub)}, suffix={len(suffix_blob)})"
                )
            except Exception as e:
                _log_stub(f"EXCEPTION: {type(e).__name__}: {e}")

        # Tail fixes for later cPCData mismatches (beyond the list block / ws2).
        #
        # These are optional because they touch deeper structures and are still being validated.
        if (not initgame_stubbed) and (_fix_initgame_bind or _fix_initgame_itemcase or _fix_initgame_contract):
            def _log_tail(tag: str, msg: str) -> None:
                print(f"[game-proxy] {tag} 0x000C: {msg}")
                if _transform_logger:
                    _transform_logger.log_note(f"{tag} 0x000C: {msg}")

            def _need(buf: bytes, pos: int, n: int) -> None:
                if pos < 0 or n < 0 or pos + n > len(buf):
                    raise ValueError(f"EOF at +0x{pos:X} need {n} bytes (len={len(buf)})")

            def _read_u8(buf: bytes, pos: int) -> tuple[int, int]:
                _need(buf, pos, 1)
                return buf[pos], pos + 1

            def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
                _need(buf, pos, 2)
                return struct.unpack_from("<H", buf, pos)[0], pos + 2

            def _read_u32(buf: bytes, pos: int) -> tuple[int, int]:
                _need(buf, pos, 4)
                return struct.unpack_from("<I", buf, pos)[0], pos + 4

            def _read_u64(buf: bytes, pos: int) -> tuple[int, int]:
                _need(buf, pos, 8)
                return struct.unpack_from("<Q", buf, pos)[0], pos + 8

            def _skip(buf: bytes, pos: int, n: int) -> int:
                _need(buf, pos, n)
                return pos + n

            def _skip_word_string(buf: bytes, pos: int) -> int:
                ln, pos = _read_u16(buf, pos)
                return _skip(buf, pos, ln)

            # cItemCaseData on-wire appears to be cItemKey(u8+u16) + u16 (5 bytes total).
            _ITEMCASE_ENTRY_SIZE = 5

            def _parse_item_server(buf: bytes, pos: int) -> int:
                # key(3) + serial(8) + u16*3(6) + u8*5(5)
                pos = _skip(buf, pos, 3 + 8 + 6 + 5)
                opt_cnt, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
                mod_cnt, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
                # u32 + timestamp(8)
                pos = _skip(buf, pos, 4 + 8)
                return pos

            def _parse_item_client(buf: bytes, pos: int) -> int:
                # key(3) + serial(8) + u16*3(6) + u8*6(6)
                pos = _skip(buf, pos, 3 + 8 + 6 + 6)
                opt_cnt, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, opt_cnt * ITEM_OPTION_ENTRY_SIZE)
                mod_cnt, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, mod_cnt * ITEM_EFFECT_ENTRY_SIZE)
                # u32 + timestamp(8)
                pos = _skip(buf, pos, 4 + 8)
                # trailing word-string
                pos = _skip_word_string(buf, pos)
                return pos

            def _locate_after_ws2(buf: bytes) -> int:
                # Locate cPCData position right after the 2 word-strings (ws1/ws2) that follow the list block.
                QUEST_COUNTER_ENTRY_SIZE = 10
                QUEST_ID_ENTRY_SIZE = 4
                COMPLETED_QUEST_ENTRY_SIZE = 14
                QUICK_SLOT_ENTRY_SIZE = 18
                TRIGGER_DATA_SIZE = 0x40

                def parse_itemlists(pos: int, *, counts_are_u16: bool) -> int:
                    if counts_are_u16:
                        for _ in range(7):
                            cnt, pos = _read_u16(buf, pos)
                            for _ in range(cnt):
                                pos = _parse_item_client(buf, pos)
                        return pos

                    # JP original: 6 lists with u8 counts
                    for _ in range(6):
                        cnt, pos = _read_u8(buf, pos)
                        for _ in range(cnt):
                            pos = _parse_item_server(buf, pos)
                    return pos

                def parse_skillslots(pos: int, *, entry_size: int) -> int:
                    cnt, pos = _read_u8(buf, pos)
                    return _skip(buf, pos, cnt * entry_size)

                def parse_questdatalist(pos: int) -> int:
                    qcnt, pos = _read_u8(buf, pos)
                    for _ in range(qcnt):
                        pos = _skip(buf, pos, 4)  # u32
                        pos = _skip(buf, pos, 1)  # u8
                        ccnt, pos = _read_u8(buf, pos)  # quest counter list
                        pos = _skip(buf, pos, ccnt * QUEST_COUNTER_ENTRY_SIZE)
                        pos = _skip(buf, pos, 2)  # u16
                        pos = _skip(buf, pos, 4)  # u32
                    return pos

                def parse_questidlist(pos: int) -> int:
                    cnt, pos = _read_u16(buf, pos)
                    return _skip(buf, pos, cnt * QUEST_ID_ENTRY_SIZE)

                def parse_completedquestlist(pos: int) -> int:
                    cnt, pos = _read_u16(buf, pos)
                    return _skip(buf, pos, cnt * COMPLETED_QUEST_ENTRY_SIZE)

                def parse_quickslotlist(pos: int) -> int:
                    cnt, pos = _read_u8(buf, pos)
                    return _skip(buf, pos, cnt * QUICK_SLOT_ENTRY_SIZE)

                # Locate the per-character list block inside cPCData.
                # Preamble (from RE): objectId + name + exterior(7) + job + traits + scalar block.
                # - JP server uses a 23-byte scalar block.
                # - KR client uses a 54-byte scalar block.
                pos = 0
                _, pos = _read_u32(buf, pos)  # objectId
                name_len, pos = _read_u16(buf, pos)
                pos = _skip(buf, pos, name_len)
                pos = _skip(buf, pos, 7)  # cPCExterior on-wire
                pos = _skip(buf, pos, 1)  # job
                trait_count, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, trait_count * 5)
                after_traits_pos = pos

                # Try plausible combinations of (list count width, scalar block size).
                # Important: V3 commonly uses u16 list counts while still keeping JP 23-byte scalars.
                layout_candidates: list[tuple[bool, int]] = []
                if _fix_initgame_v3:
                    layout_candidates.append((True, 54 if _initgame_v3_expand_scalars else 23))
                for candidate in ((True, 23), (True, 54), (False, 23), (False, 54)):
                    if candidate not in layout_candidates:
                        layout_candidates.append(candidate)

                skill_entry_candidates = (22, 11, 14, 18)
                valid_candidates: list[tuple[int, bool, int, int]] = []

                for counts_are_u16, scalar_len in layout_candidates:
                    for skill_entry_size in skill_entry_candidates:
                        try:
                            pos = after_traits_pos
                            pos = _skip(buf, pos, scalar_len)
                            pos = parse_itemlists(pos, counts_are_u16=counts_are_u16)
                            pos = parse_skillslots(pos, entry_size=skill_entry_size)
                            pos = parse_questdatalist(pos)
                            pos = parse_questidlist(pos)
                            pos = parse_completedquestlist(pos)
                            pos = parse_quickslotlist(pos)
                            pos = _skip(buf, pos, TRIGGER_DATA_SIZE)
                            _, pos = _read_u32(buf, pos)  # u32/f32
                            pos = _skip_word_string(buf, pos)  # ws1
                            pos = _skip_word_string(buf, pos)  # ws2
                            valid_candidates.append((pos, counts_are_u16, scalar_len, skill_entry_size))
                        except ValueError:
                            continue

                if valid_candidates:
                    best_pos, best_counts, best_scalar, best_skill_entry = max(
                        valid_candidates,
                        key=lambda x: x[0],
                    )
                    _log_tail(
                        "LOCATE",
                        "ws2 selected "
                        f"counts={'u16' if best_counts else 'u8'} "
                        f"scalar={best_scalar} skill_entry={best_skill_entry} "
                        f"after_ws2=+0x{best_pos:X}",
                    )
                    return best_pos

                raise ValueError("failed to locate ws2 in cPCData")

            def _locate_bind_pos(buf: bytes) -> int:
                # After ws2, KR client reads: u32 + cBuddyDataList + cTransitHistoryData(0x20) + cArenaPointData + u16 + cVehicleDataList + cZoneHistoryDataList + cBindListDataList
                pos = _locate_after_ws2(buf)
                pos = _skip(buf, pos, 4)  # u32 @ +0x224
                buddy_cnt, pos = _read_u8(buf, pos)
                if buddy_cnt != 0:
                    raise ValueError(f"buddy_cnt={buddy_cnt} (parser not implemented for non-empty buddy list)")
                pos = _skip(buf, pos, 0x20)  # transit history
                pos = _skip(buf, pos, 1 + 6 * 4)  # arena point data
                pos = _skip(buf, pos, 2)  # u16 @ +0x284
                veh_cnt, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, veh_cnt * (2 + 3 * 8 + 3 * 2 + 1 + 8 + 8))  # cVehicleData
                zh_cnt, pos = _read_u16(buf, pos)
                pos = _skip(buf, pos, zh_cnt * 12)  # cZoneHistoryData (observed 12 bytes)
                return pos

            def _locate_itemcase_map_pos(buf: bytes) -> int:
                pos = _locate_bind_pos(buf)
                bind_cnt, pos = _read_u8(buf, pos)
                if bind_cnt != 0:
                    raise ValueError(f"bind_cnt={bind_cnt} (expected 0 after bind fix)")
                gh_cnt, pos = _read_u16(buf, pos)
                pos = _skip(buf, pos, gh_cnt * (2 + 8 + 2 + 8 + 8))  # cGameHistoryData (fixed 28 bytes)

                # cFellowshipData
                pos = _skip(buf, pos, 8)  # u64
                pos = _skip_word_string(buf, pos)
                pos = _skip(buf, pos, 1)  # u8
                pos = _skip(buf, pos, 2)  # u16
                pos = _skip(buf, pos, 1)  # bool (u8)
                pos = _skip(buf, pos, 8)  # cTimeStamp

                # cFellowshipDataList (u8 count, entries similar shape)
                fs_cnt, pos = _read_u8(buf, pos)
                for _ in range(fs_cnt):
                    pos = _skip(buf, pos, 8)
                    pos = _skip_word_string(buf, pos)
                    pos = _skip(buf, pos, 1 + 2 + 1 + 8)

                # cServiceGaugeDataList (u8 count, fixed 14 bytes each)
                sg_cnt, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, sg_cnt * (2 + 8 + 4))

                pos = _skip(buf, pos, 2)  # u16 @ +0x358
                return pos

            def _locate_contract_pos(buf: bytes) -> int:
                pos = _locate_itemcase_map_pos(buf)
                ic_cnt, pos = _read_u8(buf, pos)
                for _ in range(ic_cnt):
                    pos = _skip(buf, pos, 4 + 4)  # key + u32 header
                    # count may be u16 (client) or u8 (server); decide by plausibility
                    cnt_u16, _ = _read_u16(buf, pos)
                    remaining_after_u16 = len(buf) - (pos + 2)
                    if cnt_u16 <= remaining_after_u16 // _ITEMCASE_ENTRY_SIZE:
                        cnt = cnt_u16
                        pos = _skip(buf, pos, 2)
                    else:
                        cnt, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, cnt * _ITEMCASE_ENTRY_SIZE)
                pos = _skip(buf, pos, 12)  # cKarmaData (3*u32)
                return pos

            if _fix_initgame_bind:
                try:
                    bind_pos = _locate_bind_pos(new_payload)
                    _need(new_payload, bind_pos, 3)
                    bind_cnt = new_payload[bind_pos]
                    next2 = new_payload[bind_pos + 1:bind_pos + 3]
                    if bind_cnt >= 100 and next2 == b"\x00\x01":
                        before = len(new_payload)
                        new_payload = new_payload[:bind_pos] + b"\x00" + new_payload[bind_pos + 3:]
                        _log_tail(
                            "FIX-BIND",
                            f"bind_cnt {bind_cnt}->0 and dropped 2 bytes at +0x{bind_pos:X}; {before}->{len(new_payload)}",
                        )
                    else:
                        _log_tail("FIX-BIND", f"skip (bind_cnt={bind_cnt}, next2={next2.hex(' ')})")
                except Exception as e:
                    _log_tail("FIX-BIND", f"EXCEPTION: {type(e).__name__}: {e}")

            if _fix_initgame_itemcase:
                try:
                    itemcase_pos = _locate_itemcase_map_pos(new_payload)
                    ic_cnt, _ = _read_u8(new_payload, itemcase_pos)
                    src = itemcase_pos + 1
                    out = bytearray(new_payload[:itemcase_pos])
                    out.append(ic_cnt)
                    added = 0
                    for entry_idx in range(ic_cnt):
                        _need(new_payload, src, 8 + 1)
                        out.extend(new_payload[src:src + 8])  # key(u32)+header(u32)
                        src += 8

                        # After header, server may send list-count as u8 while client expects u16.
                        cnt_u16 = struct.unpack_from("<H", new_payload, src)[0]
                        remaining_after_u16 = len(new_payload) - (src + 2)
                        if cnt_u16 <= remaining_after_u16 // _ITEMCASE_ENTRY_SIZE and cnt_u16 <= 60000:
                            cnt = cnt_u16
                            out.extend(struct.pack("<H", cnt))
                            src += 2
                        else:
                            cnt_u8 = new_payload[src]
                            out.extend(struct.pack("<H", cnt_u8))
                            src += 1
                            cnt = cnt_u8
                            added += 1

                        _need(new_payload, src, cnt * _ITEMCASE_ENTRY_SIZE)
                        out.extend(new_payload[src:src + cnt * _ITEMCASE_ENTRY_SIZE])
                        src += cnt * _ITEMCASE_ENTRY_SIZE

                    out.extend(new_payload[src:])
                    before = len(new_payload)
                    new_payload = bytes(out)
                    _log_tail(
                        "FIX-ITEMCASE",
                        f"converted {added} list counts u8->u16 at +0x{itemcase_pos:X}; {before}->{len(new_payload)}",
                    )
                except Exception as e:
                    _log_tail("FIX-ITEMCASE", f"EXCEPTION: {type(e).__name__}: {e}")

            if _fix_initgame_contract:
                try:
                    contract_pos = _locate_contract_pos(new_payload)
                    ct_cnt, _ = _read_u8(new_payload, contract_pos)
                    src = contract_pos + 1
                    out = bytearray(new_payload[:contract_pos])
                    out.append(ct_cnt)
                    inserted = 0

                    for entry_idx in range(ct_cnt):
                        entry_start = src
                        _need(new_payload, src, 8 + 8 + 2)  # at least u64 + u64 + u16

                        # Heuristic: some server builds appear to omit the u8 field after the first u64.
                        # If so, the word-string length is located at +16 (u64+u64) rather than +17 (u64+u8+u64).
                        len_client = struct.unpack_from("<H", new_payload, entry_start + 17)[0] if entry_start + 19 <= len(new_payload) else 0xFFFF
                        len_server = struct.unpack_from("<H", new_payload, entry_start + 16)[0] if entry_start + 18 <= len(new_payload) else 0xFFFF
                        client_ok = entry_start + 19 + len_client <= len(new_payload)
                        server_ok = entry_start + 18 + len_server <= len(new_payload)

                        if (not client_ok) and server_ok:
                            # Server layout: u64 + u64 + wordstr...
                            out.extend(new_payload[src:src + 8])  # u64
                            src += 8
                            out.append(0)  # inserted u8
                            inserted += 1
                            out.extend(new_payload[src:src + 8])  # u64
                            src += 8
                        else:
                            # Assume already in client layout: u64 + u8 + u64 + ...
                            out.extend(new_payload[src:src + 8])
                            src += 8
                            out.extend(new_payload[src:src + 1])  # u8
                            src += 1
                            out.extend(new_payload[src:src + 8])  # u64
                            src += 8

                        # word-string (u16 len + bytes)
                        _need(new_payload, src, 2)
                        ws_len = struct.unpack_from("<H", new_payload, src)[0]
                        _need(new_payload, src, 2 + ws_len)
                        out.extend(new_payload[src:src + 2 + ws_len])
                        src += 2 + ws_len

                        # u8 + u8 + ts1(8) + ts2(8) + u64 + u32
                        _need(new_payload, src, 2 + 8 + 8 + 8 + 4)
                        out.extend(new_payload[src:src + (2 + 8 + 8 + 8 + 4)])
                        src += 2 + 8 + 8 + 8 + 4

                    out.extend(new_payload[src:])
                    before = len(new_payload)
                    new_payload = bytes(out)
                    _log_tail(
                        "FIX-CONTRACT",
                        f"inserted {inserted} missing u8 fields at +0x{contract_pos:X}; {before}->{len(new_payload)}",
                    )
                except Exception as e:
                    _log_tail("FIX-CONTRACT", f"EXCEPTION: {type(e).__name__}: {e}")

        if (not initgame_stubbed) and _fix_initgame_v4:
            # FIX-V4: cNamedItemDataListMap mismatch handling.
            #
            # KR client (Prius.exe) reads in PKTInitGame:
            #   cPCData + cNamedItemDataListMap + bool + u32
            #
            # Some JP captures appear to contain a "legacy" map-like blob near the end that looks like:
            #   count(u8) + entries of (word-string + u8 + u8 + 5-byte records)
            #
            # If the client tries to parse that blob as cNamedItemDataListMap, it will disconnect.
            #
            # Strategy:
            # - First try to locate a map that cleanly parses as a u64-keyed map ending at payload end or end-5.
            # - If that fails but we can locate the legacy word-keyed blob (contains '+Lucia+'), strip it by forcing
            #   map_count=0 and splicing out its entries so the following bool+u32 fields realign.
            def _log_v4(msg: str) -> None:
                print(f"[game-proxy] FIX-V4 0x000C: {msg}")
                if _transform_logger:
                    _transform_logger.log_note(f"FIX-V4 0x000C: {msg}")

            try:
                def _need(buf: bytes, pos: int, n: int) -> None:
                    if pos < 0 or n < 0 or pos + n > len(buf):
                        raise ValueError(f"EOF at +0x{pos:X} need {n} bytes (len={len(buf)})")

                def _u8(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 1)
                    return buf[pos], pos + 1

                def _u16(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 2)
                    return struct.unpack_from("<H", buf, pos)[0], pos + 2

                def _u64(buf: bytes, pos: int) -> tuple[int, int]:
                    _need(buf, pos, 8)
                    return struct.unpack_from("<Q", buf, pos)[0], pos + 8

                def _wordstr(buf: bytes, pos: int) -> tuple[bytes, int]:
                    _need(buf, pos, 2)
                    n = struct.unpack_from("<H", buf, pos)[0]
                    _need(buf, pos, 2 + n)
                    return buf[pos:pos + 2 + n], pos + 2 + n

                def _parse_item_server(buf: bytes, pos: int) -> tuple[bytes, int]:
                    # cNamedItemDataList uses a fixed-size per-item record on the wire:
                    #   u32 id + u8 flag  (5 bytes)
                    _need(buf, pos, 5)
                    return buf[pos:pos + 5], pos + 5

                def _parse_item_client(buf: bytes, pos: int) -> tuple[bytes, int]:
                    # Same 5-byte record in KR client.
                    _need(buf, pos, 5)
                    return buf[pos:pos + 5], pos + 5

                def _try_parse_map_wordkeys(buf: bytes, start: int) -> tuple[dict, str] | None:
                    """Parse the TESTING_3 variant which uses word-string keys.

                    Returns (info, mode) where mode is 'word_server_u8' or 'word_client_u16'.
                    """
                    if start < 0 or start >= len(buf):
                        return None
                    map_count = buf[start]
                    if map_count == 0 or map_count > 16:
                        return None

                    for mode in ("word_server_u8", "word_client_u16"):
                        pos = start + 1
                        entries: list[dict] = []
                        try:
                            for _ in range(map_count):
                                key_ws, pos = _wordstr(buf, pos)
                                key_len = struct.unpack_from("<H", key_ws, 0)[0] if len(key_ws) >= 2 else 0
                                if key_len == 0 or key_len > 64:
                                    raise ValueError(f"key_len out of range: {key_len}")
                                unk0, pos = _u8(buf, pos)
                                if unk0 != 0:
                                    raise ValueError(f"unk0 not zero: {unk0}")
                                if mode == "word_server_u8":
                                    count, pos = _u8(buf, pos)
                                else:
                                    count, pos = _u16(buf, pos)
                                if int(count) > 64:
                                    raise ValueError(f"count too large: {int(count)}")

                                blobs: list[bytes] = []
                                if count == 0:
                                    blob, pos = _parse_item_server(buf, pos)
                                    blobs.append(blob)
                                    extra_when_zero = True
                                else:
                                    extra_when_zero = False
                                    for _i in range(int(count)):
                                        blob, pos = _parse_item_server(buf, pos)
                                        blobs.append(blob)

                                entries.append(
                                    {
                                        "key_ws": key_ws,
                                        "unk0": unk0,
                                        "count": int(count),
                                        "count_width": "u8" if mode == "word_server_u8" else "u16",
                                        "blobs": blobs,
                                        "extra_when_zero": extra_when_zero,
                                    }
                                )

                            # Strong signal: at least one key contains 'Lucia'
                            if not any(b"Lucia" in e["key_ws"][2:] for e in entries):
                                continue

                            return {"start": start, "end": pos, "count": map_count, "entries": entries}, mode
                        except Exception:
                            continue
                    return None

                def _try_parse_map(buf: bytes, start: int, end: int) -> tuple[dict, str] | None:
                    if start < 0 or start >= end:
                        return None
                    map_count = buf[start]
                    if map_count > 32:
                        return None

                    for mode in ("server_u8", "server_u16", "client"):
                        pos = start + 1
                        entries: list[dict] = []
                        try:
                            for _ in range(map_count):
                                key_u64, pos = _u64(buf, pos)
                                inner_u64, pos = _u64(buf, pos)
                                ws_bytes, pos = _wordstr(buf, pos)
                                u16_field, pos = _u16(buf, pos)

                                if mode == "server_u8":
                                    item_count_u8, pos = _u8(buf, pos)
                                    item_blobs: list[bytes] = []
                                    for _i in range(item_count_u8):
                                        blob, pos = _parse_item_server(buf, pos)
                                        item_blobs.append(blob)
                                    entries.append(
                                        {"key": key_u64, "inner": inner_u64, "ws": ws_bytes, "u16": u16_field, "count": item_count_u8, "count_width": "u8", "items": item_blobs, "item_mode": "server"}
                                    )
                                elif mode == "server_u16":
                                    item_count_u16, pos = _u16(buf, pos)
                                    item_blobs3: list[bytes] = []
                                    for _i in range(item_count_u16):
                                        blob, pos = _parse_item_server(buf, pos)
                                        item_blobs3.append(blob)
                                    entries.append(
                                        {"key": key_u64, "inner": inner_u64, "ws": ws_bytes, "u16": u16_field, "count": item_count_u16, "count_width": "u16", "items": item_blobs3, "item_mode": "server"}
                                    )
                                else:  # client
                                    item_count_u16, pos = _u16(buf, pos)
                                    item_blobs2: list[bytes] = []
                                    for _i in range(item_count_u16):
                                        blob, pos = _parse_item_client(buf, pos)
                                        item_blobs2.append(blob)
                                    entries.append(
                                        {"key": key_u64, "inner": inner_u64, "ws": ws_bytes, "u16": u16_field, "count": item_count_u16, "count_width": "u16", "items": item_blobs2, "item_mode": "client"}
                                    )

                            if pos == end:
                                return {"start": start, "end": end, "count": map_count, "entries": entries}, mode
                        except Exception:
                            continue

                    return None

                def _find_map(buf: bytes) -> tuple[dict, str] | None:
                    # Try map ending at end (tail missing), then map ending at end-5 (tail present).
                    ends: list[tuple[int, int]] = []
                    if len(buf) >= 5:
                        ends.append((len(buf) - 5, 5))
                    ends.append((len(buf), 0))

                    def _score(info: dict, mode: str, *, tail_len: int) -> int:
                        # Prefer non-zero entry maps and reasonable-looking keys/strings.
                        cnt = int(info.get("count", 0))
                        if cnt <= 0:
                            return -10_000
                        score = 0
                        score += cnt * 100
                        if tail_len == 5:
                            score += 50

                        for e in info.get("entries", []):
                            ws = e.get("ws", b"")
                            if len(ws) >= 2:
                                n = struct.unpack_from("<H", ws, 0)[0]
                                s = ws[2:]
                                # Basic sanity: the stored length should match bytes available.
                                if n == len(s) and n <= 64:
                                    score += 20
                                # Encourage printable-ish names.
                                printable = sum(1 for b in s if 0x20 <= b <= 0x7E)
                                score += printable
                                if b"Lucia" in s:
                                    score += 10_000
                                if b"ANIMA" in s:
                                    score += 5_000

                            # Item counts should be small-ish in this map.
                            c = int(e.get("count", 0))
                            if 0 <= c <= 64:
                                score += 10

                        # Mode is unknown; don't strongly bias, but slightly prefer "server"
                        # since this fix is intended for JP->KR conversion.
                        if mode.startswith("server"):
                            score += 5
                        return score

                    best: tuple[int, dict, str] | None = None
                    for end, tail_len in ends:
                        window = min(4096, end)
                        start_min = end - window
                        for start in range(start_min, end):
                            # Map count is almost always small and non-zero; skipping 0 avoids trivial false positives.
                            b0 = buf[start]
                            if b0 == 0 or b0 > 10:
                                continue
                            parsed = _try_parse_map(buf, start, end)
                            if not parsed:
                                continue
                            info, mode = parsed
                            info["tail_len"] = tail_len
                            sc = _score(info, mode, tail_len=tail_len)
                            if best is None or sc > best[0]:
                                best = (sc, info, mode)

                    if best is None:
                        # Fallback: try to locate the legacy word-keyed blob (does not necessarily end at end).
                        best_word: tuple[int, dict, str] | None = None
                        window = min(4096, len(buf))
                        start_min = len(buf) - window
                        for start in range(start_min, len(buf)):
                            b0 = buf[start]
                            if b0 == 0 or b0 > 10:
                                continue
                            parsed = _try_parse_map_wordkeys(buf, start)
                            if not parsed:
                                continue
                            info, mode = parsed
                            # Prefer maps that end later (closer to end), and with entry count near 3.
                            score = 10_000 - (len(buf) - int(info["end"]))
                            score += 100 - abs(int(info.get("count", 0)) - 3) * 10
                            if best_word is None or score > best_word[0]:
                                best_word = (score, info, mode)

                        if best_word is None:
                            return None
                        info, mode = best_word[1], best_word[2]
                        info["tail_len"] = 0
                        return info, mode
                    return best[1], best[2]

                found = _find_map(new_payload)
                if not found:
                    _log_v4("ERROR: failed to locate cNamedItemDataListMap (skipping V4)")
                else:
                    info, mode = found
                    map_start = info["start"]
                    map_end = info["end"]
                    tail_len = info["tail_len"]
                    # For the word-keyed variant, we don't know whether the final bool+u32 tail exists.
                    # Keep tail presence "unknown" so PAD logic doesn't blindly append bytes.
                    if mode.startswith("word_"):
                        initgame_tail_present = None
                    else:
                        initgame_tail_present = tail_len == 5
                    map_count = info["count"]
                    _log_v4(
                        f"cNamedItemDataListMap located at +0x{map_start:X}..+0x{map_end:X} (tail_len={tail_len}), entries={map_count}, mode={mode}"
                    )

                    if mode.startswith("word_"):
                        strip_word_map = _fix_initgame_v4_word_mode == "strip"

                        if strip_word_map:
                            # Most stable mode from previous runs:
                            # force legacy word-keyed map to empty and keep only trailing bytes.
                            before = len(new_payload)
                            removed = map_end - (map_start + 1)
                            tail = bytearray(new_payload[map_end:])
                            if len(tail) >= 5:
                                tail[0:5] = b"\x00\x00\x00\x00\x00"
                            else:
                                tail.extend(b"\x00" * (5 - len(tail)))
                            new_payload = new_payload[:map_start] + b"\x00" + bytes(tail)
                            initgame_tail_present = True
                            _log_v4(
                                f"STRIP result: forced empty map, removed {removed} bytes of legacy entries; {before}->{len(new_payload)}"
                            )
                        else:
                            # Preserve mode: convert per-entry item counts from u8->u16 and keep entries.
                            before = len(new_payload)
                            out = bytearray(new_payload[:map_start])
                            out.append(map_count & 0xFF)

                            converted_counts = 0
                            for idx, entry in enumerate(info.get("entries", [])):
                                key_ws = bytes(entry.get("key_ws", b""))
                                unk0 = int(entry.get("unk0", 0)) & 0xFF
                                count = int(entry.get("count", 0)) & 0xFFFF
                                count_width = str(entry.get("count_width", "u8"))
                                blobs = list(entry.get("blobs", []))
                                extra_when_zero = bool(entry.get("extra_when_zero", False))

                                try:
                                    key_name = key_ws[2:].decode("shift_jis", errors="replace")
                                except Exception:
                                    key_name = "<?>"

                                out.extend(key_ws)
                                out.append(unk0)
                                out.extend(struct.pack("<H", count))

                                if count_width == "u8":
                                    converted_counts += 1
                                    _log_v4(f'entry[{idx}] "{key_name}": item count u8={count} -> u16')
                                else:
                                    _log_v4(f'entry[{idx}] "{key_name}": item count already u16={count}')

                                if count == 0 and extra_when_zero:
                                    if blobs:
                                        out.extend(bytes(blobs[0]))
                                        _log_v4(f'  entry[{idx}] count=0, copying {len(bytes(blobs[0]))} extra bytes')
                                else:
                                    for blob in blobs:
                                        out.extend(bytes(blob))

                            tail = bytes(new_payload[map_end:])
                            tail_len_after_map = len(tail)
                            if tail_len_after_map == 1:
                                out.extend(tail)
                                out.extend(b"\x00\x00\x00\x00")
                                initgame_tail_present = True
                                _log_v4("tail had bool-only marker; appended missing u32 (4 bytes)")
                            else:
                                if tail_len_after_map >= 5:
                                    tail_mut = bytearray(tail)
                                    tail_mut[0:5] = b"\x00\x00\x00\x00\x00"
                                    out.extend(tail_mut)
                                    initgame_tail_present = True
                                    _log_v4("tail had bool+u32 marker; normalized to zeros")
                                elif tail_len_after_map == 0:
                                    out.extend(tail)
                                    initgame_tail_present = False
                                else:
                                    out.extend(tail)
                                    initgame_tail_present = None

                            new_payload = bytes(out)
                            delta = len(new_payload) - before
                            _log_v4(f"PRESERVE result: converted {converted_counts} item counts, {delta:+d} bytes")
                    else:
                        # Safe mode: do not rewrite parsed u64-keyed map entries.
                        # Older V4 logic treated nested cItemData payloads as fixed-size blobs, which can
                        # corrupt PKTInitGame for this client build. Keep payload untouched here.
                        _log_v4(
                            "map appears u64-keyed; skipping entry rewrite (unsafe legacy V4 converter disabled)"
                        )

            except (IndexError, struct.error, ValueError) as e:
                _log_v4(f"EXCEPTION: {type(e).__name__}: {e}")
                import traceback
                _log_v4(f"traceback: {traceback.format_exc()}")

        if (not initgame_stubbed) and _pad_initgame:
            # KR Prius.exe cPKTInitGame::Read expects:
            #   cPCData + cNamedItemDataListMap + bool + u32
            #
            # Many JP server builds appear to omit the trailing bool+u32 that KR expects, so pad both.
            if initgame_tail_present is True:
                pad_msg = "PAD 0x000C: tail already present, skipping"
                print(f"[game-proxy] {pad_msg}")
                if _transform_logger:
                    _transform_logger.log_note(pad_msg)
            elif initgame_tail_present is False:
                before_pad = len(new_payload)
                new_payload = new_payload + b"\x00" + b"\x00\x00\x00\x00"
                pad_msg = f"PAD 0x000C: {before_pad} -> {len(new_payload)} bytes (+1 bool +4 u32)"
                print(f"[game-proxy] {pad_msg}")
                if _transform_logger:
                    _transform_logger.log_note(pad_msg)
            else:
                pad_msg = "PAD 0x000C: tail presence unknown, skipping (enable V4 detection to decide)"
                print(f"[game-proxy] {pad_msg}")
                if _transform_logger:
                    _transform_logger.log_note(pad_msg)

        quickslot_skill_remap = _rewrite_initgame_quickslot_skill_ids(new_payload)
        if quickslot_skill_remap is not None:
            converted_payload, info = quickslot_skill_remap
            if converted_payload != new_payload:
                (
                    quickslot_count,
                    remapped_count,
                    quickslot_entries_pos,
                    counts_are_u16,
                    scalar_len,
                    skill_entry_size,
                ) = info
                msg = (
                    "REWRITE 0x000C: remapped quickslot skill IDs "
                    f"(quickslots={quickslot_count}, remapped={remapped_count}, "
                    f"qs_pos=+0x{quickslot_entries_pos:X}, counts={'u16' if counts_are_u16 else 'u8'}, "
                    f"scalar={scalar_len}, skill_entry={skill_entry_size})"
                )
                print(f"[game-proxy] {msg}")
                if _transform_logger:
                    _transform_logger.log_note(msg)
                new_payload = converted_payload

        if new_payload != payload:
            total_delta = len(new_payload) - len(payload)
            summary = f"PKTInitGame FINAL: {len(payload)} -> {len(new_payload)} bytes (total delta=+{total_delta})"
            print(f"[game-proxy] {summary}")
            if _transform_logger:
                _transform_logger.log_note(summary)
            try:
                debug_dir = getattr(_transform_logger, "out_dir", None)
                if debug_dir is not None:
                    (debug_dir / "initgame_final.bin").write_bytes(new_payload)
            except Exception:
                pass
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_NEWNPC_ID and len(payload) >= 8:
        obj_id = struct.unpack_from("<I", payload, 0)[0]
        model_id = struct.unpack_from("<H", payload, 4)[0]
        level = struct.unpack_from("<H", payload, 6)[0]

        if model_id in _drop_newnpc_models:
            print(f"[game-proxy] DROP 0x0014 NewNpc obj={obj_id} model={model_id} lvl={level}")
            return b""

        desired_model: int | None = None
        if _newnpc_force_model is not None:
            desired_model = _newnpc_force_model
        elif _newnpc_model_map:
            desired_model = _newnpc_model_map.get(model_id)

        if desired_model is not None and desired_model != model_id:
            print(f"[game-proxy] REWRITE 0x0014 NewNpc model: obj={obj_id} {model_id} -> {desired_model} (lvl={level})")
            out = bytearray(payload)
            struct.pack_into("<H", out, 4, desired_model)
            payload = bytes(out)
            newnpc_model_changed = True

    if packet_id == PKT_RECONNECT_ID and _rewrite_ip:
        new_payload = transform_pkt_reconnect(payload, _rewrite_ip[0], _rewrite_ip[1])
        if new_payload != payload:
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_PCLIST_ID:
        new_payload = payload
        if _rewrite_pclist:
            new_payload = rewrite_pkt_pclist_minimal(payload)
        elif _sanitize_pclist:
            new_payload = transform_pkt_pclist(payload)

        if new_payload != payload:
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_NEWZONE_ID and _rewrite_newzone:
        new_payload = rewrite_pkt_newzone_jp_to_kr(payload, mode=_newzone_mode, missing_flag3=_newzone_flag3)
        if new_payload != payload:
            summary = _describe_newzone_payload(new_payload)
            print(f"[game-proxy] REWRITE 0x0051 ({_newzone_mode}): {len(payload)} -> {len(new_payload)} bytes ({summary})")
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_NEWNPC_ID and _rewrite_newnpc:
        new_payload = rewrite_pkt_newnpc_jp_to_kr(payload)
        if new_payload != payload:
            print(f"[game-proxy] REWRITE 0x0014: {len(payload)} -> {len(new_payload)} bytes")
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_NEWANIMA_ID and _rewrite_newanima:
        new_payload = rewrite_pkt_newanima_jp_to_kr(payload, stub=_rewrite_newanima_stub)
        if new_payload != payload:
            print(f"[game-proxy] REWRITE 0x0015: {len(payload)} -> {len(new_payload)} bytes")
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_NEWGADGET_ID and _rewrite_newgadget:
        new_payload = rewrite_pkt_newgadget_jp_to_kr(payload)
        if new_payload != payload:
            print(f"[game-proxy] REWRITE 0x0018: {len(payload)} -> {len(new_payload)} bytes")
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_ANIMA_UPDATE_ID and (
        _rewrite_animaupdate
        or _rewrite_animaupdate_stub_tail
        or _rewrite_animaupdate_stub_tail_until_ready
        or _rewrite_animaupdate_fix_tail
        or _rewrite_animaupdate_minimal_safe_enabled
        or _rewrite_animaupdate_drop_skills_enabled
        or _rewrite_animaupdate_drop_recipes_enabled
    ):
        stub_tail_active = _rewrite_animaupdate_stub_tail or (
            _rewrite_animaupdate_stub_tail_until_ready and not _client_game_ready_seen.is_set()
        )
        new_payload = rewrite_pkt_animaupdate_jp_to_kr(
            payload,
            stub_tail=stub_tail_active,
            normalize_tail=_rewrite_animaupdate_fix_tail,
            minimal_safe=_rewrite_animaupdate_minimal_safe_enabled,
            expand_scalars=_rewrite_animaupdate_expand_scalars_enabled,
            skip_skillslot_convert=_rewrite_animaupdate_skip_skillslot_convert_enabled,
            skillslot_map_mode=_rewrite_animaupdate_skillslot_map_mode,
            drop_skills=_rewrite_animaupdate_drop_skills_enabled,
            drop_recipes=_rewrite_animaupdate_drop_recipes_enabled,
        )
        if new_payload != payload:
            print(f"[game-proxy] REWRITE 0x0059: {len(payload)} -> {len(new_payload)} bytes")
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_ANIMA_PROFESSION_UPDATE_ID and _rewrite_animaupdate:
        converted = rewrite_pkt_animaprofessionupdate_jp_to_kr(payload)
        if converted is not None:
            new_payload, info = converted
            rec_count, old_len, new_len, delta = info
            msg = (
                "REWRITE 0x00CB: converted JP profession records 14->18 bytes "
                f"(count={rec_count}, payload={old_len}->{new_len}, +{delta})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_MODIFY_GOLD_ID:
        converted = rewrite_pkt_modifygold_u32_to_u64(payload)
        if converted is not None:
            new_payload, gold_u32 = converted
            msg = (
                "REWRITE 0x0048 (PKTModifyGold): converted JP short payload 4->8 bytes "
                f"(gold_u32={gold_u32})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_MODIFY_REMAIN_EXP_ID:
        converted = rewrite_pkt_modifyremainexp_u32_to_u8_u64(payload)
        if converted is not None:
            new_payload, info = converted
            remain_exp_u32, mode = info
            msg = (
                "REWRITE 0x0049 (PKTModifyRemainExp): converted JP short payload 4->9 bytes "
                f"(mode={mode}, remain_exp_u32={remain_exp_u32})"
            )
            print(f"[game-proxy] {msg}")
            if _transform_logger:
                _transform_logger.log_note(msg)
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    if packet_id == PKT_NEWNPC_ID and newnpc_model_changed:
        new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(payload))
        return new_header + payload

    return packet_data


def transform_stream(
    buffer: bytearray,
    direction: str,
    transform: bool,
) -> tuple[bytes, bytearray]:
    output = bytearray()

    while len(buffer) >= HEADER_SIZE:
        payload_size = struct.unpack_from("<I", buffer, 2)[0]
        if payload_size > MAX_PAYLOAD_SIZE:
            # Framing looks invalid; avoid buffering unboundedly.
            output.extend(buffer)
            buffer.clear()
            break
        total_size = HEADER_SIZE + payload_size
        if len(buffer) < total_size:
            break

        packet_data = bytes(buffer[:total_size])
        del buffer[:total_size]

        if transform and direction == "C->S":
            output.extend(transform_packet_c2s(packet_data))
        else:
            output.extend(packet_data)

    return bytes(output), buffer


def transform_stream_s2c(buffer: bytearray) -> tuple[bytes, bytearray, list[tuple[bytes, bytes]]]:
    packets, buffer, logs = transform_stream_s2c_packets(buffer)
    return b"".join(packets), buffer, logs


def transform_stream_s2c_packets(buffer: bytearray) -> tuple[list[bytes], bytearray, list[tuple[bytes, bytes]]]:
    output = bytearray()
    packets_out: list[bytes] = []
    logs: list[tuple[bytes, bytes]] = []

    while len(buffer) >= HEADER_SIZE:
        payload_size = struct.unpack_from("<I", buffer, 2)[0]
        total_size = HEADER_SIZE + payload_size
        if len(buffer) < total_size:
            break

        packet_data = bytes(buffer[:total_size])
        del buffer[:total_size]

        try:
            transformed = transform_packet_s2c(packet_data)
        except Exception as exc:
            # Don't let a single transform failure kill the relay ??pass through
            pid = struct.unpack_from("<H", packet_data, 0)[0] if len(packet_data) >= 2 else 0
            print(
                f"[game-proxy] TRANSFORM-EXCEPTION S->C 0x{pid:04X}: "
                f"{type(exc).__name__}: {exc} ??passing through unchanged"
            )
            transformed = packet_data

        if transformed != packet_data:
            logs.append((packet_data, transformed))
        if transformed:
            packets_out.append(transformed)
            output.extend(transformed)
        if _pending_s2c_injected_packets:
            for injected_packet in _pending_s2c_injected_packets:
                packets_out.append(injected_packet)
                output.extend(injected_packet)
            _pending_s2c_injected_packets.clear()

    return packets_out, buffer, logs


def transform_stream_until_identity(
    buffer: bytearray,
    *,
    direction: str,
) -> tuple[bytes, bytearray, bool, tuple[bytes, bytes] | None, bool]:
    """Transform only until the first PKTIdentity is seen, then stop.

    Returns (data_to_send, remaining_buffer, saw_identity, transform_log, gave_up).
    """
    output = bytearray()
    saw_identity = False
    transform_log: tuple[bytes, bytes] | None = None
    gave_up = False

    while len(buffer) >= HEADER_SIZE:
        payload_size = struct.unpack_from("<I", buffer, 2)[0]
        if payload_size > MAX_PAYLOAD_SIZE:
            gave_up = True
            output.extend(buffer)
            buffer.clear()
            break

        total_size = HEADER_SIZE + payload_size
        if len(buffer) < total_size:
            break

        packet_data = bytes(buffer[:total_size])
        del buffer[:total_size]

        packet_id = struct.unpack_from("<H", packet_data, 0)[0]
        if packet_id == PKT_IDENTITY_ID:
            transformed_packet = transform_packet_c2s(packet_data)
            if transformed_packet != packet_data:
                transform_log = (packet_data, transformed_packet)
            output.extend(transformed_packet)
            saw_identity = True
            break

        output.extend(packet_data)

    return bytes(output), buffer, saw_identity, transform_log, gave_up


def parse_packets(buffer: bytearray) -> tuple[list[PacketInfo], bytearray]:
    """Parse complete packets from buffer. Returns (packets, remaining_buffer)."""
    packets: list[PacketInfo] = []

    while len(buffer) >= HEADER_SIZE:
        packet_id = struct.unpack_from("<H", buffer, 0)[0]
        payload_size = struct.unpack_from("<I", buffer, 2)[0]
        total_size = HEADER_SIZE + payload_size

        if len(buffer) < total_size:
            break  # Incomplete packet

        payload = bytes(buffer[HEADER_SIZE:total_size])
        packets.append(PacketInfo(
            packet_id=packet_id,
            payload_size=payload_size,
            total_size=total_size,
            payload=payload
        ))

        del buffer[:total_size]

    return packets, buffer


def format_packet_info(pkt: PacketInfo, direction: str) -> str:
    """Format packet information for logging."""
    lines = [f"[{direction}] PacketID=0x{pkt.packet_id:04X} PayloadSize={pkt.payload_size}"]
    return "\n".join(lines)


class _Logger:
    def __init__(self, out_dir: Path) -> None:
        self._lock = threading.Lock()
        self.out_dir = out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        self._text = (out_dir / "proxy.log").open("w", encoding="utf-8", newline="\n")
        self._c2s = (out_dir / "c2s.bin").open("wb")
        self._s2c = (out_dir / "s2c.bin").open("wb")
        # Forwarded (post-transform) packet streams.
        # These are packet-framed (header+payload) and can be fed to tools/prius_packet_dump.py.
        self._c2s_fwd = (out_dir / "c2s_forwarded.bin").open("wb")
        self._s2c_fwd = (out_dir / "s2c_forwarded.bin").open("wb")

    def close(self) -> None:
        with self._lock:
            self._text.close()
            self._c2s.close()
            self._s2c.close()
            self._c2s_fwd.close()
            self._s2c_fwd.close()

    def log_note(self, message: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        with self._lock:
            self._text.write(f"[{ts}] {message}\n\n")
            self._text.flush()

    def log_transform(self, direction: str, original: bytes, transformed: bytes) -> None:
        """Log packet transformation."""
        if original == transformed:
            return  # No change at all

        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        with self._lock:
            self._text.write(f"[{ts}] {direction} TRANSFORM: {len(original)} -> {len(transformed)} bytes\n")
            self._text.write(f"  Original:\n")
            for line in _hexdump(original).split('\n'):
                self._text.write(f"    {line}\n")
            self._text.write(f"  Transformed:\n")
            for line in _hexdump(transformed).split('\n'):
                self._text.write(f"    {line}\n")
            self._text.write("\n")
            self._text.flush()

    def log_chunk(self, direction: str, data: bytes, buffer: bytearray, try_parse: bool) -> bytearray:
        """Log data chunk and parse packets. Returns updated buffer."""
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

        # Add data to buffer for packet parsing
        buffer.extend(data)

        with self._lock:
            self._text.write(f"[{ts}] {direction} {len(data)} bytes (raw)\n")
            self._text.write(_hexdump(data) + "\n")

            if try_parse:
                # Parse complete packets from buffer
                packets, buffer = parse_packets(bytearray(buffer))

                for pkt in packets:
                    self._text.write(f"\n{format_packet_info(pkt, direction)}\n")
                    self._text.write(f"  Payload hex:\n")
                    for line in _hexdump(pkt.payload).split('\n'):
                        self._text.write(f"    {line}\n")

                if buffer:
                    self._text.write(f"  (remaining {len(buffer)} bytes in buffer)\n")

            self._text.write("\n")
            self._text.flush()

            if direction == "C->S":
                self._c2s.write(data)
                self._c2s.flush()
            else:
                self._s2c.write(data)
                self._s2c.flush()

        return buffer

    def log_forwarded_packet(self, direction: str, pkt_bytes: bytes) -> None:
        """Persist forwarded packet bytes (post-transform) for offline inspection."""
        with self._lock:
            if direction == "C->S":
                self._c2s_fwd.write(pkt_bytes)
                self._c2s_fwd.flush()
            else:
                self._s2c_fwd.write(pkt_bytes)
                self._s2c_fwd.flush()


def _pipe(
    src: socket.socket,
    dst: socket.socket,
    *,
    logger: _Logger,
    direction: str,
    try_parse: bool,
    signals: _SessionSignals | None = None,
) -> None:
    buffer = bytearray()
    transform_buffer = bytearray()
    pending_mileage: list[bytes] = []
    pending_assetconfig: list[bytes] = []
    pending_animaupdate: list[bytes] = []
    defer_mileage_until_zone = _defer_mileage_until_zone and direction == "S->C"
    defer_assetconfig_until_zone = _defer_assetconfig_until_zone and direction == "S->C"
    defer_animaupdate_until_ready = _defer_animaupdate_until_ready and direction == "S->C"
    defer_animaupdate_until_input = _defer_animaupdate_until_input and direction == "S->C"
    transform_active = bool(_cn_map or _cn_default) and direction == "C->S"
    transform_s2c_active = (
        _sanitize_pclist
        or _rewrite_pclist
        or _rewrite_ip
        or _rewrite_newnpc
        or _rewrite_newanima
        or _rewrite_newgadget
        or _rewrite_newzone
        or _rewrite_animaupdate
        or _rewrite_animaupdate_stub_tail
        or _rewrite_animaupdate_stub_tail_until_ready
        or _defer_animaupdate_until_ready
        or _defer_animaupdate_until_input
        or _pad_initgame
        or _fix_initgame_itemlists
        or _fix_initgame_strings
        or _fix_initgame_v2
        or _fix_initgame_v3
        or _fix_initgame_v4
        or _fix_initgame_bind
        or _fix_initgame_itemcase
        or _fix_initgame_contract
        or _fix_initgame_tail_stub
        or _drop_s2c_ids
        or _s2c_throttle_ms
        or _log_s2c_forward
        or _log_newnpc
        or _log_newzone
        or _defer_mileage_until_zone
        or _defer_assetconfig_until_zone
        or _drop_newpc_after_anima_mode_request
        or _drop_newnpc_models
        or _newnpc_model_map
        or (_newnpc_force_model is not None)
    ) and direction == "S->C"
    print(f"[game-proxy] {direction} pipe started")
    logger.log_note(f"{direction} pipe started")

    keepalive_interval_s = (_c2s_keepalive_ms / 1000.0) if (direction == "C->S" and _c2s_keepalive_ms > 0) else 0.0
    c2s_sent_any = False
    last_c2s_activity = time.monotonic()
    last_keepalive_sent = 0.0
    archive_load_sent = False
    archive_load_due_at: float | None = None
    game_ready_sent = False
    game_ready_due_at: float | None = None
    c2s_probe = bytearray()
    c2s_identity_seen = False
    c2s_log_buf = bytearray()
    if keepalive_interval_s or ((_inject_archive_load or _inject_game_ready) and direction == "C->S"):
        # Wake up periodically so we can send keepalive packets when the client is busy loading and stops sending.
        # Also used for timed packet injections.
        try:
            src.settimeout(1.0)
        except OSError:
            pass

    def _log_c2s_forwarded_bytes(pkt_bytes: bytes) -> None:
        """Log forwarded C->S packet IDs based on the bytes actually sent to the server."""
        if direction != "C->S" or not _log_c2s_forward or not pkt_bytes:
            return
        nonlocal c2s_log_buf
        c2s_log_buf.extend(pkt_bytes)
        while len(c2s_log_buf) >= HEADER_SIZE:
            try:
                pid = struct.unpack_from("<H", c2s_log_buf, 0)[0]
                psz = struct.unpack_from("<I", c2s_log_buf, 2)[0]
            except Exception:
                c2s_log_buf.clear()
                break

            if psz > MAX_PAYLOAD_SIZE:
                c2s_log_buf.clear()
                break

            total = HEADER_SIZE + psz
            if len(c2s_log_buf) < total:
                break

            logger.log_note(f"C->S forwarded PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
            print(f"[game-proxy] C->S forwarded PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
            if pid == 0x001B:
                _client_world_input_seen.set()
            del c2s_log_buf[:total]

    def _maybe_inject_archive_load() -> None:
        nonlocal archive_load_sent, archive_load_due_at
        if direction != "C->S" or not _inject_archive_load or archive_load_sent:
            return

        if _inject_archive_load_when == "identity":
            if not c2s_identity_seen:
                return
        elif _inject_archive_load_when == "initgame":
            if signals is None or not signals.saw_initgame.is_set():
                return
        else:  # newzone
            if signals is None or not signals.saw_newzone.is_set():
                return

        now = time.monotonic()
        if archive_load_due_at is None:
            archive_load_due_at = now + (_inject_archive_load_delay_ms / 1000.0)

        if now < archive_load_due_at:
            return

        pkt = struct.pack("<H", PKT_ARCHIVE_LOAD_ID) + struct.pack("<I", 0)
        try:
            dst.sendall(pkt)
            logger.log_forwarded_packet("C->S", pkt)
        except OSError as e:
            msg = f"C->S inject failed PacketID={_fmt_packet_id(PKT_ARCHIVE_LOAD_ID)} PayloadSize=0: {e}"
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)
            raise

        archive_load_sent = True
        msg = f"C->S injected PacketID={_fmt_packet_id(PKT_ARCHIVE_LOAD_ID)} PayloadSize=0"
        print(f"[game-proxy] {msg}")
        logger.log_note(msg)

    def _maybe_inject_game_ready() -> None:
        nonlocal game_ready_sent, game_ready_due_at
        global _client_game_ready_seen_at
        if direction != "C->S" or not _inject_game_ready or game_ready_sent:
            return

        if _inject_game_ready_when == "identity":
            if not c2s_identity_seen:
                return
        elif _inject_game_ready_when == "initgame":
            if signals is None or not signals.saw_initgame.is_set():
                return
        else:  # newzone
            # Only inject once the server has sent initial zone state.
            # (Observed: some client+server combos never send PKTGameReady, and the server disconnects after a load timeout.)
            if signals is None or not signals.saw_newzone.is_set():
                return

        now = time.monotonic()
        if game_ready_due_at is None:
            game_ready_due_at = now + (_inject_game_ready_delay_ms / 1000.0)

        if now < game_ready_due_at:
            return

        pkt = struct.pack("<H", PKT_GAME_READY_ID) + struct.pack("<I", 0)
        try:
            dst.sendall(pkt)
            logger.log_forwarded_packet("C->S", pkt)
        except OSError as e:
            msg = f"C->S inject failed PacketID={_fmt_packet_id(PKT_GAME_READY_ID)} PayloadSize=0: {e}"
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)
            raise

        game_ready_sent = True
        _client_game_ready_seen.set()
        _client_game_ready_seen_at = time.monotonic()
        msg = f"C->S injected PacketID={_fmt_packet_id(PKT_GAME_READY_ID)} PayloadSize=0"
        print(f"[game-proxy] {msg}")
        logger.log_note(msg)

    def _probe_c2s_forwarded_bytes(pkt_bytes: bytes) -> None:
        """Track whether identity/archive-load/game-ready have been forwarded (post-transform)."""
        nonlocal archive_load_sent, game_ready_sent, c2s_identity_seen
        global _client_game_ready_seen_at
        if direction != "C->S" or not pkt_bytes:
            return

        c2s_probe.extend(pkt_bytes)
        while len(c2s_probe) >= HEADER_SIZE:
            try:
                pid = struct.unpack_from("<H", c2s_probe, 0)[0]
                psz = struct.unpack_from("<I", c2s_probe, 2)[0]
            except Exception:
                c2s_probe.clear()
                break

            if psz > MAX_PAYLOAD_SIZE:
                c2s_probe.clear()
                break

            total = HEADER_SIZE + psz
            if len(c2s_probe) < total:
                break

            if pid == PKT_IDENTITY_ID:
                c2s_identity_seen = True
            if pid == PKT_GAME_READY_ID:
                _client_game_ready_seen.set()
                _client_game_ready_seen_at = time.monotonic()
            if pid == 0x001B:
                _client_world_input_seen.set()

            if _inject_archive_load and pid == PKT_ARCHIVE_LOAD_ID and not archive_load_sent:
                archive_load_sent = True
                msg = f"C->S observed PacketID={_fmt_packet_id(PKT_ARCHIVE_LOAD_ID)} PayloadSize={psz}"
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)

            if _inject_game_ready and pid == PKT_GAME_READY_ID and not game_ready_sent:
                game_ready_sent = True
                msg = f"C->S observed PacketID={_fmt_packet_id(PKT_GAME_READY_ID)} PayloadSize={psz}"
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)

            del c2s_probe[:total]

    def _send_pkt(pkt_bytes: bytes) -> None:
        if _log_newzone or _log_newnpc:
            try:
                pid = struct.unpack_from("<H", pkt_bytes, 0)[0]
                psz = struct.unpack_from("<I", pkt_bytes, 2)[0]
                if _log_newzone and pid == PKT_NEWZONE_ID and len(pkt_bytes) >= HEADER_SIZE + psz:
                    payload = pkt_bytes[HEADER_SIZE:HEADER_SIZE + psz]
                    summary = _describe_newzone_payload(payload)
                    msg = f"S->C NewZone payload={psz} ({summary})"
                    print(f"[game-proxy] {msg}")
                    logger.log_note(msg)
                if _log_newnpc and pid == PKT_NEWNPC_ID and psz >= 8 and len(pkt_bytes) >= HEADER_SIZE + psz:
                    payload = pkt_bytes[HEADER_SIZE:HEADER_SIZE + psz]
                    obj_id = struct.unpack_from("<I", payload, 0)[0]
                    model_id = struct.unpack_from("<H", payload, 4)[0]
                    level = struct.unpack_from("<H", payload, 6)[0]
                    state_note = ""
                    if len(payload) >= 57:
                        try:
                            trait_count = payload[8]
                            state_off = 34 + 5 * int(trait_count)
                            if 0 <= state_off < len(payload):
                                state_note = f" state={payload[state_off]}"
                        except Exception:
                            pass
                    msg = f"S->C NewNpc obj={obj_id} model={model_id} lvl={level} payload={psz}{state_note}"
                    print(f"[game-proxy] {msg}")
                    logger.log_note(msg)
            except Exception:
                pass

        try:
            dst.sendall(pkt_bytes)
        except OSError as e:
            try:
                pid = struct.unpack_from("<H", pkt_bytes, 0)[0]
                psz = struct.unpack_from("<I", pkt_bytes, 2)[0]
                extra = ""
                if pid == PKT_NEWNPC_ID and psz >= 8 and len(pkt_bytes) >= HEADER_SIZE + psz:
                    payload = pkt_bytes[HEADER_SIZE:HEADER_SIZE + psz]
                    obj_id = struct.unpack_from("<I", payload, 0)[0]
                    model_id = struct.unpack_from("<H", payload, 4)[0]
                    level = struct.unpack_from("<H", payload, 6)[0]
                    extra = f" obj={obj_id} model={model_id} lvl={level}"
                logger.log_note(
                    f"{direction} sendall failed on PacketID={_fmt_packet_id(pid)} PayloadSize={psz}{extra}: {e}"
                )
            except Exception:
                logger.log_note(f"{direction} sendall failed on {len(pkt_bytes)} bytes: {e}")
            raise
        else:
            if direction == "S->C":
                logger.log_forwarded_packet("S->C", pkt_bytes)

        if _log_s2c_forward:
            try:
                pid = struct.unpack_from("<H", pkt_bytes, 0)[0]
                psz = struct.unpack_from("<I", pkt_bytes, 2)[0]
                logger.log_note(f"S->C forwarded PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
                print(f"[game-proxy] S->C forwarded PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
            except Exception:
                logger.log_note(f"S->C forwarded {len(pkt_bytes)} bytes")
                print(f"[game-proxy] S->C forwarded {len(pkt_bytes)} bytes")

        if _s2c_throttle_ms:
            try:
                pid = struct.unpack_from("<H", pkt_bytes, 0)[0]
                psz = struct.unpack_from("<I", pkt_bytes, 2)[0]
                if pid in _s2c_throttle_skip_ids:
                    logger.log_note(
                        f"S->C throttle-skip PacketID={_fmt_packet_id(pid)} PayloadSize={psz}"
                    )
                    print(f"[game-proxy] S->C throttle-skip PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
                else:
                    logger.log_note(
                        f"S->C sleeping {_s2c_throttle_ms}ms after PacketID={_fmt_packet_id(pid)} PayloadSize={psz}"
                    )
                    print(f"[game-proxy] S->C sleeping {_s2c_throttle_ms}ms after PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
                    time.sleep(_s2c_throttle_ms / 1000.0)
            except Exception:
                logger.log_note(f"S->C sleeping {_s2c_throttle_ms}ms after {len(pkt_bytes)} bytes")
                print(f"[game-proxy] S->C sleeping {_s2c_throttle_ms}ms after {len(pkt_bytes)} bytes")
                time.sleep(_s2c_throttle_ms / 1000.0)

    def _should_release_deferred_animaupdate() -> bool:
        if not (defer_animaupdate_until_ready or defer_animaupdate_until_input):
            return True
        if defer_animaupdate_until_input:
            return _client_world_input_seen.is_set()
        return _client_game_ready_seen.is_set()

    try:
        while True:
            try:
                data = src.recv(65535)
            except socket.timeout:
                _maybe_inject_archive_load()
                _maybe_inject_game_ready()
                if keepalive_interval_s and c2s_sent_any:
                    now = time.monotonic()
                    if (now - last_c2s_activity) >= keepalive_interval_s and (now - last_keepalive_sent) >= keepalive_interval_s:
                        pkt = struct.pack("<H", PKT_PING_ID) + struct.pack("<I", 4) + b"\x00" * 4
                        try:
                            dst.sendall(pkt)
                            logger.log_forwarded_packet("C->S", pkt)
                            last_keepalive_sent = now
                            msg = f"C->S keepalive sent PacketID={_fmt_packet_id(PKT_PING_ID)} PayloadSize=4"
                            print(f"[game-proxy] {msg}")
                            logger.log_note(msg)
                        except OSError as e:
                            print(f"[game-proxy] C->S keepalive OSError: {e}")
                            logger.log_note(f"C->S keepalive OSError: {e}")
                            raise
                continue
            if not data:
                print(f"[game-proxy] {direction} connection closed (recv returned empty)")
                logger.log_note(f"{direction} connection closed (recv returned empty)")
                break

            print(f"[game-proxy] {direction} received {len(data)} bytes")
            if direction == "C->S" and keepalive_interval_s:
                last_c2s_activity = time.monotonic()

            # Log data
            buffer = logger.log_chunk(direction, data, buffer, try_parse=try_parse)

            if transform_active:
                transform_buffer.extend(data)
                transformed_data, transform_buffer, saw_identity, transform_log, gave_up = transform_stream_until_identity(
                    transform_buffer,
                    direction=direction,
                )
                if transform_log:
                    logger.log_transform(direction, transform_log[0], transform_log[1])
                if transformed_data:
                    dst.sendall(transformed_data)
                    logger.log_forwarded_packet("C->S", transformed_data)
                    _log_c2s_forwarded_bytes(transformed_data)
                    _probe_c2s_forwarded_bytes(transformed_data)
                    if direction == "C->S":
                        c2s_sent_any = True

                if gave_up:
                    print("[game-proxy] framing looks invalid; disabling CN-inject passthrough mode")
                    transform_active = False
                    if transform_buffer:
                        dst.sendall(bytes(transform_buffer))
                        logger.log_forwarded_packet("C->S", bytes(transform_buffer))
                        _log_c2s_forwarded_bytes(bytes(transform_buffer))
                        _probe_c2s_forwarded_bytes(bytes(transform_buffer))
                        if direction == "C->S":
                            c2s_sent_any = True
                        transform_buffer.clear()

                if saw_identity:
                    print("[game-proxy] PKTIdentity processed; switching to passthrough mode")
                    if transform_log is None:
                        print("[game-proxy] note: no PKTIdentity transform occurred (CN already present or no mapping)")
                    transform_active = False
                    if transform_buffer:
                        dst.sendall(bytes(transform_buffer))
                        logger.log_forwarded_packet("C->S", bytes(transform_buffer))
                        _log_c2s_forwarded_bytes(bytes(transform_buffer))
                        _probe_c2s_forwarded_bytes(bytes(transform_buffer))
                        if direction == "C->S":
                            c2s_sent_any = True
                        transform_buffer.clear()
            elif transform_s2c_active:
                transform_buffer.extend(data)
                packets_out, transform_buffer, logs = transform_stream_s2c_packets(transform_buffer)
                for orig, new in logs:
                    logger.log_transform(direction, orig, new)
                for pkt_bytes in packets_out:
                    try:
                        pid = struct.unpack_from("<H", pkt_bytes, 0)[0]
                    except Exception:
                        pid = None

                    if signals is not None:
                        if pid == PKT_INITGAME_ID:
                            signals.saw_initgame.set()
                        elif pid == PKT_NEWZONE_ID:
                            signals.saw_newzone.set()

                    if pending_animaupdate and _should_release_deferred_animaupdate():
                        for deferred in pending_animaupdate:
                            _send_pkt(deferred)
                        pending_animaupdate.clear()

                    if (
                        pid == PKT_ANIMA_UPDATE_ID
                        and (defer_animaupdate_until_ready or defer_animaupdate_until_input)
                        and not _should_release_deferred_animaupdate()
                    ):
                        pending_animaupdate.append(pkt_bytes)
                        if defer_animaupdate_until_input:
                            msg = (
                                f"S->C deferred PacketID={_fmt_packet_id(PKT_ANIMA_UPDATE_ID)} "
                                "until first world input packet"
                            )
                        else:
                            msg = (
                                f"S->C deferred PacketID={_fmt_packet_id(PKT_ANIMA_UPDATE_ID)} "
                                "until C->S PKTGameReady"
                            )
                        logger.log_note(msg)
                        print(f"[game-proxy] {msg}")
                        continue

                    if defer_assetconfig_until_zone:
                        if pid == PKT_ASSET_CONFIG_ID:
                            pending_assetconfig.append(pkt_bytes)
                            logger.log_note(
                                f"S->C deferred PacketID={_fmt_packet_id(PKT_ASSET_CONFIG_ID)} until first zone/object packet"
                            )
                            print(f"[game-proxy] S->C deferred PacketID={_fmt_packet_id(PKT_ASSET_CONFIG_ID)}")
                            continue

                        if pending_assetconfig and pid in (PKT_NEWZONE_ID, PKT_NEWNPC_ID, PKT_NEWANIMA_ID, PKT_NEWGADGET_ID):
                            _send_pkt(pkt_bytes)
                            for deferred in pending_assetconfig:
                                _send_pkt(deferred)
                            pending_assetconfig.clear()
                            defer_assetconfig_until_zone = False
                            continue

                    if defer_mileage_until_zone:
                        if pid == PKT_MILEAGE_UPDATE_ID:
                            pending_mileage.append(pkt_bytes)
                            logger.log_note(f"S->C deferred PacketID={_fmt_packet_id(PKT_MILEAGE_UPDATE_ID)} until first zone/object packet")
                            print(f"[game-proxy] S->C deferred PacketID={_fmt_packet_id(PKT_MILEAGE_UPDATE_ID)}")
                            continue

                        if pending_mileage:
                            # If we're about to send the first zone packet, send it first, then flush mileage.
                            if pid == PKT_NEWZONE_ID:
                                _send_pkt(pkt_bytes)
                                for deferred in pending_mileage:
                                    _send_pkt(deferred)
                                pending_mileage.clear()
                                defer_mileage_until_zone = False
                                continue

                            # Otherwise flush mileage first, then proceed with current packet.
                            for deferred in pending_mileage:
                                _send_pkt(deferred)
                            pending_mileage.clear()
                            defer_mileage_until_zone = False

                    _send_pkt(pkt_bytes)
            else:
                if direction == "C->S":
                    # Even in passthrough mode, parse/transform packet frames so we can apply
                    # small build-compat rewrites (kept minimal; mainly identity tweaks).
                    transform_buffer.extend(data)
                    transformed_data, transform_buffer = transform_stream(transform_buffer, direction=direction, transform=True)
                    if transformed_data:
                        dst.sendall(transformed_data)
                        logger.log_forwarded_packet("C->S", transformed_data)
                        _log_c2s_forwarded_bytes(transformed_data)
                        _probe_c2s_forwarded_bytes(transformed_data)
                        c2s_sent_any = True
                else:
                    dst.sendall(data)
                    logger.log_forwarded_packet(direction, data)

            _maybe_inject_archive_load()
            _maybe_inject_game_ready()
    except OSError as e:
        print(f"[game-proxy] {direction} OSError: {e}")
        logger.log_note(f"{direction} OSError: {e}")
    except Exception as e:
        print(f"[game-proxy] {direction} Exception: {type(e).__name__}: {e}")
        logger.log_note(f"{direction} Exception: {type(e).__name__}: {e}")
    finally:
        print(f"[game-proxy] {direction} pipe ending")
        logger.log_note(f"{direction} pipe ending")
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def main() -> int:
    global _cn_default
    global _cn_map
    global _sanitize_pclist
    global _rewrite_pclist
    global _rewrite_pclist_full
    global _pclist_drop_equipment
    global _pclist_equip_limit
    global _pclist_tutorial_override
    global _rewrite_ip
    global _drop_s2c_ids
    global _drop_c2s_ids
    global _s2c_throttle_ms
    global _s2c_throttle_skip_ids
    global _log_s2c_forward
    global _log_c2s_forward
    global _c2s_keepalive_ms
    global _fix_popupanswer_size
    global _inject_archive_load
    global _inject_archive_load_delay_ms
    global _inject_archive_load_when
    global _inject_game_ready
    global _inject_game_ready_delay_ms
    global _inject_game_ready_when
    global _rewrite_newnpc
    global _rewrite_newanima
    global _rewrite_newanima_stub
    global _rewrite_newgadget
    global _rewrite_newzone
    global _rewrite_premium_cash
    global _billing_insert
    global _rewrite_animaupdate
    global _rewrite_animaupdate_stub_tail
    global _rewrite_animaupdate_stub_tail_until_ready
    global _rewrite_animaupdate_fix_tail
    global _rewrite_animaupdate_minimal_safe_enabled
    global _rewrite_animaupdate_expand_scalars_enabled
    global _rewrite_animaupdate_skip_skillslot_convert_enabled
    global _rewrite_animaupdate_skillslot_map_mode
    global _rewrite_animaupdate_drop_skills_enabled
    global _rewrite_animaupdate_drop_recipes_enabled
    global _defer_animaupdate_until_ready
    global _defer_animaupdate_until_input
    global _newzone_mode
    global _newzone_flag3
    global _log_newnpc
    global _log_newzone
    global _defer_mileage_until_zone
    global _defer_assetconfig_until_zone
    global _pad_initgame
    global _fix_initgame_itemlists
    global _fix_initgame_strings
    global _fix_initgame_v2
    global _fix_initgame_v3
    global _fix_initgame_v4
    global _fix_initgame_bind
    global _fix_initgame_itemcase
    global _fix_initgame_contract
    global _fix_initgame_tail_stub
    global _fix_initgame_v4_word_mode
    global _initgame_v3_insert_list7
    global _initgame_v3_item_insert_u8
    global _initgame_v3_item_insert_wordstr
    global _initgame_v3_expand_scalars
    global _drop_newnpc_models
    global _newnpc_model_map
    global _newnpc_force_model
    global _drop_newpc_after_anima_mode_request
    global _drop_newpc_after_anima_mode_request_window_s
    global _drop_newpc_after_anima_mode_request_deadline
    global _drop_move_after_popupquestion_window_s
    global _drop_move_after_popupquestion_deadline
    global _drop_move_after_popupquestion_armed
    global _drop_move_after_popupquestion_drop_count
    global _drop_move_after_popupquestion_ctx_mode
    global _drop_move_after_popupquestion_ctx_token
    global _drop_move_after_popupquestion_seen_transit_on
    global _drop_move_after_popupquestion_last_transit_on
    global _transport_link_selector_to_index_map
    global _transport_link_desc_selector_to_index_map
    global _transport_link_destinations_by_id
    global _transport_multiportal_ids
    global _field_multiportal_hints
    global _last_move_pos_xyz
    global _mode0_popup_multiportal_hint_id
    global _mode0_popup_multiportal_hint_deadline
    global _client_game_ready_seen_at
    global _active_shop_model_id
    global _server_shop_commodity_itemtypes_by_model
    global _premium_shop_supported_ids
    global _premium_shop_buy_id_remap
    global _premium_shop_buy_warned_unmapped_ids
    global _premium_shop_item_templates_by_id
    global _premium_shop_template_synced_ids
    global _vehicle_ticket_item_model_map
    global _vehicle_model_base_levels
    global _pending_s2c_injected_packets
    global _pending_legacy_combat_motion_id
    global _pending_legacy_combat_motion_aux
    global _pending_legacy_combat_motion_until
    global _last_injected_vehicle_model
    global _last_injected_vehicle_until
    global _last_server_vehicle_model
    global _last_server_vehicle_until
    global _vehicle_post_summon_drop_until
    global _vehicle_summon_state_drop_until
    global _vehicle_summon_drop_delobj_until
    global _vehicle_summon_drop_delobj_obj_id
    global _vehicle_update_unknown_delete_guard_until
    global _vehicle_update_unknown_delete_guard_remaining
    global _client_known_object_ids

    parser = argparse.ArgumentParser(description="TCP proxy for Prius GameServer traffic capture.")
    parser.add_argument("--listen", type=_parse_hostport, default="127.0.0.1:6013",
                        help="Address to listen on (client connects here)")
    parser.add_argument("--target", type=_parse_hostport, default="192.168.111.128:6013",
                        help="Address of real game server")
    parser.add_argument("--out", type=Path, default=Path("proxy_dump_game"))
    parser.add_argument("--parse", action="store_true", help="Try to parse packet framing.")
    parser.add_argument("--connect-wait-s", type=float, default=30.0,
                        help="Max seconds to wait for target connect (default: 30). Use 0 to wait forever.")
    parser.add_argument("--connect-delay-s", type=float, default=0.5,
                        help="Delay between connect retries in seconds (default: 0.5).")
    parser.add_argument("--rewrite-ip", type=_parse_hostport, default=None,
                        help="Rewrite IP:Port inside 0x000D packets (e.g. 127.0.0.1:60180).")
    parser.add_argument(
        "--premium-cash-override",
        type=str,
        nargs="?",
        const="",
        default=None,
        help=(
            "Deprecated and ignored. Premium cash must be server-authoritative "
            "(kept for backward CLI compatibility only)."
        ),
    )
    parser.add_argument(
        "--rewrite-premium-cash",
        action="store_true",
        help=(
            "Convert JP PKTPremiumServiceUpdate (0x0228) to KR PKTPremiumCashUpdate (0x022A). "
            "Extracts cPremiumCashData (cash+coupon) from the JP payload and synthesizes "
            "the simpler KR packet. The original 0x0228 is consumed (not forwarded)."
        ),
    )
    parser.add_argument(
        "--billing-insert",
        action="store_true",
        help=(
            "On successful premium shop buy (0x022C result=0), INSERT a BillingItem row "
            "into PRIUS_BILLING via sqlcmd so the item appears in the player's premium "
            "shopping list. Requires sqlcmd on PATH. Account/CN are captured from "
            "PKTIdentity (0x000F) during login."
        ),
    )
    parser.add_argument(
        "--drop-s2c",
        type=str,
        default=None,
        help="Comma-separated packet IDs to drop in S->C direction (e.g. 0x01CF,0x0111).",
    )
    parser.add_argument(
        "--drop-c2s",
        type=str,
        default=None,
        help="Comma-separated packet IDs to drop in C->S direction (e.g. 0x02ED).",
    )
    parser.add_argument(
        "--s2c-throttle-ms",
        type=int,
        default=0,
        help="Sleep N ms after forwarding each complete S->C packet (helps isolate which packet triggers disconnect).",
    )
    parser.add_argument(
        "--s2c-throttle-skip",
        type=str,
        default=None,
        help="Comma-separated S->C packet IDs to skip throttle sleep for (default: none). Use 'none' to force no skips.",
    )
    parser.add_argument(
        "--c2s-keepalive-ms",
        type=int,
        default=0,
        help=(
            "Send PKTPing (0x0069) every N ms when the client is idle. "
            "Useful during long loading screens where the client stops sending and the server disconnects. "
            "0 disables keepalive."
        ),
    )
    parser.add_argument(
        "--fix-popupanswer-size",
        action="store_true",
        help=(
            "Trim C->S PKTPopupAnswer (0x00E3) payload from 3->2 bytes when trailing NUL is present. "
            "Use for JP server compatibility when warning shows 'too large packet size'."
        ),
    )
    parser.add_argument(
        "--drop-move-after-popupquestion-window-s",
        type=float,
        nargs="?",
        const=8.0,
        default=0.0,
        help=(
            "After S->C PKTPopupQuestion transport prompt "
            "(payload mode/token observed: 2/2 and 0x0C/0x0000000C), "
            "drop C->S PKTMove (0x001B) for N seconds or until C->S PKTPopupAnswer. "
            "0 disables this guard."
        ),
    )
    parser.add_argument(
        "--drop-newpc-after-anima-mode-request",
        action="store_true",
        help=(
            "Drop one S->C PKTNewPC (0x0012) that arrives right after "
            "C->S PKTAnimaModeRequest (0x00DB/F11), to avoid known client crashes."
        ),
    )
    parser.add_argument(
        "--drop-newpc-after-anima-mode-request-window-s",
        type=float,
        nargs="?",
        const=1.5,
        default=1.5,
        help=(
            "Guard window length in seconds for --drop-newpc-after-anima-mode-request "
            "(default: 1.5)."
        ),
    )
    parser.add_argument(
        "--log-s2c-forward",
        action="store_true",
        help="Log each forwarded S->C packet ID + size (forces per-packet forwarding).",
    )
    parser.add_argument(
        "--log-c2s-forward",
        action="store_true",
        help="Log each forwarded C->S packet ID + size (lightweight; helps debug missing client acks).",
    )
    parser.add_argument(
        "--inject-archive-load",
        action="store_true",
        help="Inject PKTArchiveLoad (0x0010, empty payload) to the server after identity/init packets are seen.",
    )
    parser.add_argument(
        "--inject-archive-load-when",
        type=str,
        default="identity",
        choices=("identity", "initgame", "newzone"),
        help=(
            "When to inject PKTArchiveLoad: "
            "identity (after C->S PKTIdentity), initgame (after first S->C PKTInitGame), newzone (after first S->C PKTNewZone)."
        ),
    )
    parser.add_argument(
        "--inject-archive-load-delay-ms",
        type=int,
        nargs="?",
        const=0,
        default=0,
        help="Delay before injecting PKTArchiveLoad after identity/init packets are seen (default: 0).",
    )
    parser.add_argument(
        "--inject-game-ready",
        action="store_true",
        help="Inject PKTGameReady (0x00B3, empty payload) to the server after the first zone/init packets are seen.",
    )
    parser.add_argument(
        "--inject-game-ready-when",
        type=str,
        default="newzone",
        choices=("identity", "initgame", "newzone"),
        help=(
            "When to inject PKTGameReady: "
            "identity (after C->S PKTIdentity), initgame (after first S->C PKTInitGame), newzone (after first S->C PKTNewZone)."
        ),
    )
    parser.add_argument(
        "--inject-game-ready-delay-ms",
        type=int,
        nargs="?",
        const=0,
        default=0,
        help="Delay before injecting PKTGameReady after zone/init packets are seen (default: 0).",
    )
    parser.add_argument("--cn-map", type=Path, default=None,
                        help="Optional CSV mapping file (account,cn) to inject CN into PKTIdentity when empty.")
    parser.add_argument("--cn-default", type=str, default=None,
                        help="Optional fallback CN to inject when account isn't in --cn-map.")
    parser.add_argument("--sanitize-pclist", action="store_true",
                        help="Sanitize non-ASCII word-strings in PKTPCList (helps KR client with JP server).")
    parser.add_argument("--rewrite-pclist", action="store_true",
                        help="Rewrite JP PKTPCList into a minimal KR-compatible structure (preserves slot/name/id/exterior/level; zeros tail fields).")
    parser.add_argument(
        "--rewrite-pclist-full",
        action="store_true",
        help="Enable experimental full PKTPCList parse/rebuild (tries to preserve equipment/anima preview).",
    )
    parser.add_argument(
        "--pclist-drop-equipment",
        action="store_true",
        help="With --rewrite-pclist-full, drop equipment/anima equipment for stability (avoids some client crashes).",
    )
    parser.add_argument(
        "--pclist-equip-limit",
        type=int,
        default=None,
        help="Limit number of PC equipment items sent (for bisecting which items cause crashes). 0=unlimited, 1=first only, etc.",
    )
    parser.add_argument(
        "--pclist-tutorial",
        type=_parse_u8,
        default=None,
        help="Override tutorial/prologue status byte in rewritten PKTPCList (0..255). Useful to suppress the prologue prompt.",
    )
    parser.add_argument(
        "--rewrite-newnpc",
        action="store_true",
        help="Rewrite JP PKTNewNpc (0x0014) into a minimal KR-compatible payload (prevents disconnect after zone load).",
    )
    parser.add_argument(
        "--rewrite-newanima",
        action="store_true",
        help="Rewrite JP PKTNewAnima (0x0015) into a minimal KR-compatible payload.",
    )
    parser.add_argument(
        "--rewrite-newanima-stub",
        action="store_true",
        help="With --rewrite-newanima, also zero the exterior + field_84 to avoid KR client crashes on incompatible values.",
    )
    parser.add_argument(
        "--rewrite-newgadget",
        action="store_true",
        help="Rewrite JP PKTNewGadget (0x0018) field order (JP: obj+pos+model, KR: obj+model+pos).",
    )
    parser.add_argument(
        "--rewrite-animaupdate",
        action="store_true",
        help="Fix JP PKTAnimaUpdate (0x0059) word-string framing (strip stray NUL terminators).",
    )
    parser.add_argument(
        "--rewrite-animaupdate-stub-tail",
        action="store_true",
        help="With 0x0059 rewrite, zero all bytes after owner_name while preserving packet size (stability mode).",
    )
    parser.add_argument(
        "--rewrite-animaupdate-stub-tail-until-ready",
        action="store_true",
        help="Like --rewrite-animaupdate-stub-tail, but only until first C->S PKTGameReady (0x00B3).",
    )
    parser.add_argument(
        "--rewrite-animaupdate-fix-tail",
        action="store_true",
        help=(
            "Normalize 0x0059 fixed tail control bytes to KR defaults "
            "(field_238=3, field_241=8) while preserving list/scalar payload."
        ),
    )
    parser.add_argument(
        "--rewrite-animaupdate-minimal-safe",
        action="store_true",
        help=(
            "Rebuild 0x0059 nested cAnimaData blocks to conservative KR-safe defaults "
            "(keeps object/type/owner + fixed pre-list scalar block)."
        ),
    )
    parser.add_argument(
        "--rewrite-animaupdate-expand-scalars",
        action="store_true",
        help=(
            "Expand JP 0x0059 pre-list scalar block to KR width, convert first item-list count "
            "u8->u16, convert JP 22-byte skill-slot records to KR 11-byte records, "
            "and map the JP HP/MP/state tail block into KR trait/state framing "
            "(using level/HP seeds captured from PKTNewAnima)."
        ),
    )
    parser.add_argument(
        "--rewrite-animaupdate-skip-skillslot-convert",
        action="store_true",
        help=(
            "With --rewrite-animaupdate-expand-scalars, keep the raw JP skill-slot region "
            "(skip 22->11 conversion) for compatibility/bisect testing."
        ),
    )
    parser.add_argument(
        "--rewrite-animaupdate-skillslot-map-mode",
        choices=["current", "packed", "align4", "zero"],
        default="current",
        help=(
            "With 0x0059 skill-slot 22->11 conversion enabled, choose JP field extraction mode "
            "(current|packed|align4|zero)."
        ),
    )
    parser.add_argument(
        "--rewrite-animaupdate-drop-skills",
        action="store_true",
        help=(
            "After 0x0059 rewrite, clear cSkillSlotDataList entries "
            "(keeps the rest of cAnimaData blocks intact)."
        ),
    )
    parser.add_argument(
        "--rewrite-animaupdate-drop-recipes",
        action="store_true",
        help=(
            "After 0x0059 rewrite, clear cRecipeIdList entries before the fixed tail "
            "(keeps state/gigas/tail framing)."
        ),
    )
    parser.add_argument(
        "--defer-animaupdate-until-ready",
        action="store_true",
        help="Queue S->C PKTAnimaUpdate (0x0059) packets until first C->S PKTGameReady (0x00B3).",
    )
    parser.add_argument(
        "--defer-animaupdate-until-input",
        action="store_true",
        help="Queue S->C PKTAnimaUpdate (0x0059) packets until first C->S world input packet (0x001B).",
    )
    parser.add_argument(
        "--rewrite-newzone",
        action="store_true",
        help="Rewrite JP PKTNewZone (0x0051) into a KR-compatible payload.",
    )
    parser.add_argument(
        "--pad-initgame",
        action="store_true",
        help="Pad JP PKTInitGame (0x000C) with trailing bool+u32 (KR client expects +5 bytes).",
    )
    parser.add_argument(
        "--fix-initgame-itemlists",
        action="store_true",
        help="Insert missing cPCData list block into JP PKTInitGame (KR client compatibility).",
    )
    parser.add_argument(
        "--fix-initgame-strings",
        action="store_true",
        help="Fix missing/shifted word-strings inside JP PKTInitGame cPCData (KR client compatibility).",
    )
    parser.add_argument(
        "--fix-initgame-v2",
        action="store_true",
        help="V2 PKTInitGame fix using RE-discovered offsets (6 ItemDataLists with u8 counts).",
    )
    parser.add_argument(
        "--fix-initgame-v3",
        action="store_true",
        help="V3 PKTInitGame fix: convert u8 ItemDataList counts to u16 (server=u8, client=u16).",
    )
    parser.add_argument(
        "--fix-initgame-v4",
        action="store_true",
        help="V4 PKTInitGame fix: convert u8 counts in cNamedItemDataListMap to u16.",
    )
    parser.add_argument(
        "--initgame-v4-word-mode",
        type=str,
        choices=("strip", "preserve"),
        default="strip",
        help=(
            "When V4 sees legacy word-keyed cNamedItemDataListMap: "
            "'strip' forces empty map (most stable), 'preserve' converts counts and keeps entries."
        ),
    )
    parser.add_argument(
        "--fix-initgame-tail-stub",
        action="store_true",
        help="Last-resort: rewrite the post-ws2 cPCData tail in PKTInitGame to empty/default values and force an empty map+tail (KR client compatibility).",
    )
    parser.add_argument(
        "--initgame-v3-no-list7",
        action="store_true",
        help="V3 tuning: do not insert a 7th empty cItemDataList (u16=0).",
    )
    parser.add_argument(
        "--initgame-v3-no-item-u8",
        action="store_true",
        help="V3 tuning: do not insert the extra per-item u8 before the option list.",
    )
    parser.add_argument(
        "--initgame-v3-no-item-wordstr",
        action="store_true",
        help="V3 tuning: do not append the per-item trailing empty word-string (u16=0).",
    )
    parser.add_argument(
        "--initgame-v3-expand-scalars",
        action="store_true",
        help="V3 tuning: expand JP 23-byte scalar block to KR 54-byte scalar block before ItemDataLists (experimental).",
    )
    parser.add_argument(
        "--fix-initgame-bind",
        action="store_true",
        help="Experimental: fix bind-list mismatch inside PKTInitGame cPCData (JP->KR compatibility).",
    )
    parser.add_argument(
        "--fix-initgame-itemcase",
        action="store_true",
        help="Experimental: fix cItemCaseDataListMap count-width mismatch inside PKTInitGame cPCData (JP->KR compatibility).",
    )
    parser.add_argument(
        "--fix-initgame-contract",
        action="store_true",
        help="Experimental: fix cContractData layout mismatch inside PKTInitGame cPCData (JP->KR compatibility).",
    )
    parser.add_argument(
        "--newzone-mode",
        type=str,
        default="append",
        help="When rewriting 0x0051, choose mapping mode: append, flag1, flag2, flag3, ch1.",
    )
    parser.add_argument(
        "--newzone-flag3",
        type=_parse_u8,
        default=None,
        help="When rewriting 0x0051 and the server payload is missing the final flag3 byte, append this value (default: 0).",
    )
    parser.add_argument(
        "--log-newnpc",
        action="store_true",
        help="Log basic NewNpc fields (obj/model/level) for each forwarded 0x0014 packet.",
    )
    parser.add_argument(
        "--log-newzone",
        action="store_true",
        help="Log basic NewZone fields (zone/flags/pos) for each forwarded 0x0051 packet.",
    )
    parser.add_argument(
        "--defer-mileage-until-zone",
        action="store_true",
        help="Defer PKTMileageUpdate (0x01C0) until after the first zone/object packet (helps if client resets right after 0x01C0).",
    )
    parser.add_argument(
        "--defer-assetconfig-until-zone",
        action="store_true",
        help="Defer PKTAssetConfig (0x01D4) until after the first zone/object packet (avoids early AREA_SET_ID handler crashes).",
    )
    parser.add_argument(
        "--drop-newnpc-models",
        type=str,
        default=None,
        help="Comma-separated NewNpc model IDs (u16) to drop (debug crashy/missing resources), e.g. 12108 or 0x2F4C.",
    )
    parser.add_argument(
        "--newnpc-model-map",
        type=Path,
        default=None,
        help="CSV map file (from_model,to_model) to rewrite NewNpc model IDs (u16).",
    )
    parser.add_argument(
        "--newnpc-force-model",
        type=_parse_u16,
        default=None,
        help="Force all NewNpc model IDs to this value (u16).",
    )
    args = parser.parse_args()

    listen_host, listen_port = args.listen
    target_host, target_port = args.target
    _client_game_ready_seen.clear()
    _client_game_ready_seen_at = 0.0
    _client_world_input_seen.clear()
    _anima_seed_by_obj.clear()
    with _drop_newpc_after_anima_mode_request_lock:
        _drop_newpc_after_anima_mode_request_deadline = 0.0
    with _drop_animaupdate_after_anima_mode_request_lock:
        _drop_animaupdate_after_anima_mode_request_deadline = 0.0
    with _drop_move_after_popupquestion_lock:
        _drop_move_after_popupquestion_deadline = 0.0
        _drop_move_after_popupquestion_armed = False
        _drop_move_after_popupquestion_drop_count = 0
        _drop_move_after_popupquestion_ctx_mode = -1
        _drop_move_after_popupquestion_ctx_token = -1
        _drop_move_after_popupquestion_seen_transit_on = False
        _drop_move_after_popupquestion_last_transit_on = -1
    with _drop_animaupdate_after_transport_lock:
        _drop_animaupdate_after_transport_deadline = 0.0
        _drop_animaupdate_after_transport_remaining = 0
    with _transport_context_lock:
        _last_move_pos_xyz = None
        _mode0_popup_multiportal_hint_id = None
        _mode0_popup_multiportal_hint_deadline = 0.0
    with _shop_context_lock:
        _active_shop_model_id = None
    _server_shop_commodity_itemtypes_by_model = {}
    _premium_shop_supported_ids = set()
    _premium_shop_buy_id_remap = {}
    _premium_shop_buy_warned_unmapped_ids = set()
    _premium_shop_item_templates_by_id = {}
    _premium_shop_template_synced_ids = set()
    _vehicle_ticket_item_model_map = {}
    _vehicle_model_base_levels = {}
    _pending_s2c_injected_packets = []
    _pending_legacy_combat_motion_id = None
    _pending_legacy_combat_motion_aux = None
    _pending_legacy_combat_motion_until = 0.0
    _last_injected_vehicle_model = None
    _last_injected_vehicle_until = 0.0
    _last_server_vehicle_model = None
    _last_server_vehicle_until = 0.0
    _vehicle_post_summon_drop_until = 0.0
    _vehicle_summon_state_drop_until = 0.0
    _vehicle_summon_drop_delobj_until = 0.0
    _vehicle_summon_drop_delobj_obj_id = None
    _vehicle_update_unknown_delete_guard_until = 0.0
    _vehicle_update_unknown_delete_guard_remaining = 0
    _client_known_object_ids = set()
    _transport_link_destinations_by_id = {}
    _transport_multiportal_ids = set()

    out_dir = args.out
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()

    logger = _Logger(out_dir)
    global _transform_logger
    _transform_logger = logger
    print(f"[game-proxy] out={out_dir}")
    print(f"[game-proxy] listen={listen_host}:{listen_port} -> target={target_host}:{target_port}")
    try:
        logger.log_note(f"argv: {' '.join(sys.argv)}")
        logger.log_note(f"out={out_dir}")
        logger.log_note(f"listen={listen_host}:{listen_port} -> target={target_host}:{target_port}")
    except Exception:
        pass
    _initialize_skill_id_remap()
    _initialize_effect_id_remap()

    server_item_action_path = Path(r"C:\PriusServer\Server_Bin\data\ItemActionInfo.yaml")
    if server_item_action_path.exists():
        try:
            _vehicle_ticket_item_model_map = _load_vehicle_ticket_item_model_map(server_item_action_path)
            if _vehicle_ticket_item_model_map:
                msg = (
                    "VEHICLE ticket map loaded "
                    f"(entries={len(_vehicle_ticket_item_model_map)}, source={server_item_action_path})"
                )
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)
        except Exception as exc:
            msg = (
                "WARN failed to load vehicle ticket map "
                f"({server_item_action_path}): {type(exc).__name__}: {exc}"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)

    server_vehicle_info_path = Path(r"C:\PriusServer\Server_Bin\data\VehicleInfo.csv")
    if server_vehicle_info_path.exists():
        try:
            _vehicle_model_base_levels = _load_vehicle_model_base_levels(server_vehicle_info_path)
            if _vehicle_model_base_levels:
                msg = (
                    "VEHICLE model base levels loaded "
                    f"(models={len(_vehicle_model_base_levels)}, source={server_vehicle_info_path})"
                )
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)
        except Exception as exc:
            msg = (
                "WARN failed to load vehicle model base levels "
                f"({server_vehicle_info_path}): {type(exc).__name__}: {exc}"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)

    server_shopinfo_path = Path(r"C:\PriusServer\Server_Bin\data\ShopInfo.csv")
    _server_shop_commodity_itemtypes_by_model = {}
    if server_shopinfo_path.exists():
        try:
            _server_shop_commodity_itemtypes_by_model = _load_server_shop_commodity_itemtypes(
                server_shopinfo_path
            )
            if _server_shop_commodity_itemtypes_by_model:
                msg = (
                    "SHOP commodity map loaded "
                    f"(models={len(_server_shop_commodity_itemtypes_by_model)}, "
                    f"server_file={server_shopinfo_path})"
                )
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)
        except Exception as exc:
            msg = (
                f"WARN failed to load server shop commodity map ({server_shopinfo_path}): "
                f"{type(exc).__name__}: {exc}"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)

    client_premiumshop_path = Path("script/db/PremiumShopInfo.csv")
    server_premiumshop_path = Path(r"C:\PriusServer\Server_Bin\data\PremiumShopInfo.csv")
    if client_premiumshop_path.exists() and server_premiumshop_path.exists():
        try:
            _premium_shop_item_templates_by_id, skipped_item_rows = _load_premiumshop_item_templates(
                client_premiumshop_path
            )
            if _premium_shop_item_templates_by_id:
                total_item_rows = sum(len(v) for v in _premium_shop_item_templates_by_id.values())
                msg = (
                    "PREMIUM shop item templates loaded "
                    f"(shop_ids={len(_premium_shop_item_templates_by_id)}, "
                    f"item_rows={total_item_rows}, skipped={skipped_item_rows}, "
                    f"source={client_premiumshop_path})"
                )
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)

            (
                _premium_shop_supported_ids,
                _premium_shop_buy_id_remap,
                remap_stats,
            ) = _build_premium_shop_buy_remap(
                client_csv=client_premiumshop_path,
                server_csv=server_premiumshop_path,
            )
            msg = (
                "PREMIUM shop buy remap loaded "
                f"({remap_stats}, client_file={client_premiumshop_path}, "
                f"server_file={server_premiumshop_path})"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)
        except Exception as exc:
            msg = (
                "WARN failed to build premium shop buy remap "
                f"({type(exc).__name__}: {exc})"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)

    # Client popup selector ids come from script/db/multiportalinfo.yml Site/Link definitions,
    # while GameServer resolves by destination index from Server_Bin data tables.
    # Prefer a server-aware mapping when both files are available.
    transport_link_map_path = Path("script/db/multiportalinfo.yml")
    server_transport_map_path = Path(r"C:\PriusServer\Server_Bin\data\MultiPortalInfo.yaml")
    _transport_link_selector_to_index_map = {}
    _transport_link_desc_selector_to_index_map = {}
    _transport_link_destinations_by_id = {}
    _transport_multiportal_ids = set()
    if transport_link_map_path.exists():
        try:
            used_server_aware = False
            if server_transport_map_path.exists():
                (
                    _transport_link_selector_to_index_map,
                    _transport_link_desc_selector_to_index_map,
                    _transport_link_destinations_by_id,
                    server_matched,
                    server_unmatched,
                ) = _build_transport_link_selector_maps_from_client_server(
                    client_path=transport_link_map_path,
                    server_path=server_transport_map_path,
                )
                used_server_aware = bool(
                    _transport_link_selector_to_index_map
                    or _transport_link_desc_selector_to_index_map
                    or _transport_link_destinations_by_id
                )
                if used_server_aware:
                    msg = (
                        "TRANSPORT-LINK selector map loaded (server-aware) "
                        f"(site_entries={len(_transport_link_selector_to_index_map)}, "
                        f"desc_entries={len(_transport_link_desc_selector_to_index_map)}, "
                        f"link_entries={len(_transport_link_destinations_by_id)}, "
                        f"matched={server_matched}, unmatched={server_unmatched}, "
                        f"client_file={transport_link_map_path}, server_file={server_transport_map_path})"
                    )
                    print(f"[game-proxy] {msg}")
                    logger.log_note(msg)

            if not used_server_aware:
                _transport_link_selector_to_index_map = _load_transport_link_selector_to_index_map(
                    transport_link_map_path
                )
                _transport_link_desc_selector_to_index_map = _load_transport_link_desc_selector_to_index_map(
                    transport_link_map_path
                )
                _transport_link_destinations_by_id = _load_transport_link_destinations_by_id(
                    transport_link_map_path
                )
                msg = (
                    "TRANSPORT-LINK selector map loaded "
                    f"(site_entries={len(_transport_link_selector_to_index_map)}, "
                    f"desc_entries={len(_transport_link_desc_selector_to_index_map)}, "
                    f"link_entries={len(_transport_link_destinations_by_id)}, "
                    f"client_file={transport_link_map_path})"
                )
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)

            for mid, _ in _transport_link_selector_to_index_map.keys():
                _transport_multiportal_ids.add(int(mid) & 0xFF)
            for mid, _ in _transport_link_desc_selector_to_index_map.keys():
                _transport_multiportal_ids.add(int(mid) & 0xFF)
            for mid in _transport_link_destinations_by_id.keys():
                _transport_multiportal_ids.add(int(mid) & 0xFF)
        except Exception as exc:
            msg = (
                "WARN failed to load transport link selector map "
                f"(client={transport_link_map_path}, server={server_transport_map_path}): "
                f"{type(exc).__name__}: {exc}"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)

    # Mode-0 popup questions (payload 00 00 00 00 00) do not carry MultiPortalId.
    # Resolve portal context from latest move position against Field_Field portal positions.
    field_portal_path = Path(r"C:\PriusServer\Server_Bin\data\zone\Field_Field\Portal.yaml")
    _field_multiportal_hints = []
    if field_portal_path.exists():
        try:
            _field_multiportal_hints = _load_field_multiportal_hints(field_portal_path)
            if _field_multiportal_hints:
                msg = (
                    "MODE0 popup portal hints loaded "
                    f"(entries={len(_field_multiportal_hints)}, file={field_portal_path})"
                )
                print(f"[game-proxy] {msg}")
                logger.log_note(msg)
        except Exception as exc:
            msg = (
                f"WARN failed to load mode0 popup portal hints ({field_portal_path}): "
                f"{type(exc).__name__}: {exc}"
            )
            print(f"[game-proxy] {msg}")
            logger.log_note(msg)

    if args.cn_map:
        _cn_map = _load_cn_map(args.cn_map)
    if args.cn_default:
        _cn_default = args.cn_default
    if args.cn_map or args.cn_default:
        source = []
        if args.cn_map:
            source.append(f"map={args.cn_map}")
        if args.cn_default:
            source.append("default")
        print(f"[game-proxy] CN-INJECT enabled ({', '.join(source)})")

    if args.sanitize_pclist:
        _sanitize_pclist = True
        print("[game-proxy] SANITIZE-PCLIST enabled")
    if args.rewrite_pclist:
        _rewrite_pclist = True
        print("[game-proxy] REWRITE-PCLIST enabled (emits parsed characters only)")
    if args.rewrite_pclist_full:
        _rewrite_pclist_full = True
        print("[game-proxy] REWRITE-PCLIST-FULL enabled (experimental)")
    if args.pclist_drop_equipment:
        _pclist_drop_equipment = True
        print("[game-proxy] PCLIST-DROP-EQUIPMENT enabled (drops equipment/anima equipment)")
    if args.pclist_equip_limit is not None:
        _pclist_equip_limit = args.pclist_equip_limit
        print(f"[entry-proxy] PCLIST-EQUIP-LIMIT={_pclist_equip_limit}")
    if args.pclist_tutorial is not None:
        _pclist_tutorial_override = args.pclist_tutorial
        print(f"[game-proxy] PCLIST-TUTORIAL override={_pclist_tutorial_override}")
    if args.rewrite_newnpc:
        _rewrite_newnpc = True
        print("[game-proxy] REWRITE-NEWNPC enabled (0x0014)")
    if args.rewrite_newanima:
        _rewrite_newanima = True
        print("[game-proxy] REWRITE-NEWANIMA enabled (0x0015)")
        if args.rewrite_newanima_stub:
            _rewrite_newanima_stub = True
            print("[game-proxy] REWRITE-NEWANIMA-STUB enabled (sanitizes exterior + field_84)")
    if args.rewrite_newgadget:
        _rewrite_newgadget = True
        print("[game-proxy] REWRITE-NEWGADGET enabled (0x0018)")
    if (
        args.rewrite_animaupdate
        or args.rewrite_animaupdate_stub_tail
        or args.rewrite_animaupdate_stub_tail_until_ready
        or args.rewrite_animaupdate_fix_tail
        or args.rewrite_animaupdate_minimal_safe
        or args.rewrite_animaupdate_expand_scalars
        or args.rewrite_animaupdate_skip_skillslot_convert
        or args.rewrite_animaupdate_skillslot_map_mode != "current"
        or args.rewrite_animaupdate_drop_skills
        or args.rewrite_animaupdate_drop_recipes
    ):
        _rewrite_animaupdate = True
        if args.rewrite_animaupdate:
            print("[game-proxy] REWRITE-ANIMAUPDATE enabled (0x0059)")
        else:
            print("[game-proxy] REWRITE-ANIMAUPDATE auto-enabled (required by selected 0x0059 helper mode)")
    if args.rewrite_animaupdate_stub_tail:
        _rewrite_animaupdate_stub_tail = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-STUB-TAIL enabled (0x0059)")
    if args.rewrite_animaupdate_stub_tail_until_ready:
        _rewrite_animaupdate_stub_tail_until_ready = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-STUB-TAIL-UNTIL-READY enabled (0x0059)")
    if args.rewrite_animaupdate_fix_tail:
        _rewrite_animaupdate_fix_tail = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-FIX-TAIL enabled (0x0059)")
    if args.rewrite_animaupdate_minimal_safe:
        _rewrite_animaupdate_minimal_safe_enabled = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-MINIMAL-SAFE enabled (0x0059)")
    if args.rewrite_animaupdate_expand_scalars:
        _rewrite_animaupdate_expand_scalars_enabled = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-EXPAND-SCALARS enabled (0x0059)")
    if args.rewrite_animaupdate_skip_skillslot_convert:
        _rewrite_animaupdate_skip_skillslot_convert_enabled = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-SKIP-SKILLSLOT-CONVERT enabled (0x0059)")
    _rewrite_animaupdate_skillslot_map_mode = (args.rewrite_animaupdate_skillslot_map_mode or "current").strip().lower()
    if _rewrite_animaupdate_skillslot_map_mode not in {"current", "packed", "align4", "zero"}:
        _rewrite_animaupdate_skillslot_map_mode = "current"
    if _rewrite_animaupdate_skillslot_map_mode != "current":
        print(
            "[game-proxy] REWRITE-ANIMAUPDATE-SKILLSLOT-MAP-MODE "
            f"enabled (mode={_rewrite_animaupdate_skillslot_map_mode})"
        )
    if args.rewrite_animaupdate_drop_skills:
        _rewrite_animaupdate_drop_skills_enabled = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-DROP-SKILLS enabled (0x0059)")
    if args.rewrite_animaupdate_drop_recipes:
        _rewrite_animaupdate_drop_recipes_enabled = True
        print("[game-proxy] REWRITE-ANIMAUPDATE-DROP-RECIPES enabled (0x0059)")
    if args.defer_animaupdate_until_ready:
        _defer_animaupdate_until_ready = True
        print("[game-proxy] DEFER-ANIMAUPDATE-UNTIL-READY enabled (0x0059)")
    if args.defer_animaupdate_until_input:
        _defer_animaupdate_until_input = True
        print("[game-proxy] DEFER-ANIMAUPDATE-UNTIL-INPUT enabled (0x0059)")
    if args.rewrite_newzone:
        _rewrite_newzone = True
        _newzone_mode = (args.newzone_mode or "append").strip().lower()
        _newzone_flag3 = int(args.newzone_flag3) if args.newzone_flag3 is not None else 0
        print(f"[game-proxy] REWRITE-NEWZONE enabled (0x0051, mode={_newzone_mode}, missing_flag3={_newzone_flag3})")
    if args.pad_initgame:
        _pad_initgame = True
        print("[game-proxy] PAD-INITGAME enabled (0x000C, +1 bool +4 u32)")
    if args.fix_initgame_itemlists:
        _fix_initgame_itemlists = True
        print("[game-proxy] FIX-INITGAME-ITEMLISTS enabled (0x000C, insert missing cPCData list block)")
    if args.fix_initgame_strings:
        _fix_initgame_strings = True
        print("[game-proxy] FIX-INITGAME-STRINGS enabled (0x000C, insert missing word-strings)")
    if args.fix_initgame_v2:
        _fix_initgame_v2 = True
        print("[game-proxy] FIX-INITGAME-V2 enabled (0x000C, RE-based transform)")
    if args.fix_initgame_v3:
        _fix_initgame_v3 = True
        print("[game-proxy] FIX-INITGAME-V3 enabled (0x000C, u8->u16 ItemDataList counts)")
        # V3 requires the strings fix (ws insertion) because the KR client expects an extra
        # empty word-string in the cPCData tail on some builds.
        if not args.fix_initgame_strings:
            _fix_initgame_strings = True
            print("[game-proxy] FIX-INITGAME-STRINGS auto-enabled (required by V3)")
    if args.fix_initgame_v4:
        _fix_initgame_v4 = True
        _fix_initgame_v4_word_mode = args.initgame_v4_word_mode
        print("[game-proxy] FIX-INITGAME-V4 enabled (0x000C, u8->u16 cNamedItemDataListMap counts)")
        print(f"[game-proxy] FIX-INITGAME-V4-WORD-MODE={_fix_initgame_v4_word_mode}")
    if args.fix_initgame_tail_stub:
        _fix_initgame_tail_stub = True
        print("[game-proxy] FIX-INITGAME-TAIL-STUB enabled (0x000C, last-resort cPCData tail rewrite)")
    if args.fix_initgame_bind:
        _fix_initgame_bind = True
        print("[game-proxy] FIX-INITGAME-BIND enabled (0x000C, experimental)")
    if args.fix_initgame_itemcase:
        _fix_initgame_itemcase = True
        print("[game-proxy] FIX-INITGAME-ITEMCASE enabled (0x000C, experimental)")
    if args.fix_initgame_contract:
        _fix_initgame_contract = True
        print("[game-proxy] FIX-INITGAME-CONTRACT enabled (0x000C, experimental)")

    _initgame_v3_insert_list7 = not args.initgame_v3_no_list7
    _initgame_v3_item_insert_u8 = not args.initgame_v3_no_item_u8
    _initgame_v3_item_insert_wordstr = not args.initgame_v3_no_item_wordstr
    _initgame_v3_expand_scalars = bool(args.initgame_v3_expand_scalars)
    if _initgame_v3_expand_scalars:
        print("[game-proxy] INITGAME-V3-EXPAND-SCALARS enabled (experimental, JP 23-byte scalars -> KR 54-byte scalars)")
    if args.log_newnpc:
        _log_newnpc = True
        print("[game-proxy] LOG-NEWNPC enabled (0x0014)")
    if args.log_newzone:
        _log_newzone = True
        print("[game-proxy] LOG-NEWZONE enabled (0x0051)")
    if args.defer_mileage_until_zone:
        _defer_mileage_until_zone = True
        print("[game-proxy] DEFER-MILEAGE-UNTIL-ZONE enabled (0x01C0)")
    if args.defer_assetconfig_until_zone:
        _defer_assetconfig_until_zone = True
        print("[game-proxy] DEFER-ASSETCONFIG-UNTIL-ZONE enabled (0x01D4)")
    if args.drop_newnpc_models:
        _drop_newnpc_models = _parse_u16_list(args.drop_newnpc_models)
        if _drop_newnpc_models:
            pretty = ",".join(str(m) for m in sorted(_drop_newnpc_models))
            print(f"[game-proxy] DROP-NEWNPC-MODELS enabled ({pretty})")
    if args.newnpc_model_map:
        _newnpc_model_map = _load_u16_map(args.newnpc_model_map)
        if _newnpc_model_map:
            print(f"[game-proxy] NEWNPC-MODEL-MAP enabled ({args.newnpc_model_map})")
    if args.newnpc_force_model is not None:
        _newnpc_force_model = args.newnpc_force_model
        print(f"[game-proxy] NEWNPC-FORCE-MODEL enabled ({_newnpc_force_model})")
    if args.rewrite_ip:
        _rewrite_ip = args.rewrite_ip
        print(f"[game-proxy] REWRITE-IP enabled ({_rewrite_ip[0]}:{_rewrite_ip[1]})")
    if args.rewrite_premium_cash:
        _rewrite_premium_cash = True
        print("[game-proxy] REWRITE-PREMIUM-CASH enabled (0x0228??x022A)")
    if args.billing_insert:
        _billing_insert = True
        print("[game-proxy] BILLING-INSERT enabled (insert BillingItem on successful buy)")
    if args.premium_cash_override is not None:
        print(
            "[game-proxy] WARNING: --premium-cash-override is deprecated and ignored; "
            "premium cash remains server-authoritative."
        )
    if args.drop_s2c:
        _drop_s2c_ids = _parse_packet_id_list(args.drop_s2c)
        if _drop_s2c_ids:
            pretty = ",".join(f"0x{pid:04X}" for pid in sorted(_drop_s2c_ids))
            print(f"[game-proxy] DROP-S2C enabled ({pretty})")
    if args.drop_c2s:
        _drop_c2s_ids = _parse_packet_id_list(args.drop_c2s)
        if _drop_c2s_ids:
            pretty = ",".join(f"0x{pid:04X}" for pid in sorted(_drop_c2s_ids))
            print(f"[game-proxy] DROP-C2S enabled ({pretty})")
            if PKT_OBJECT_DESELECT_ID in _drop_c2s_ids:
                print(
                    "[game-proxy] NOTE: standard C->S 0x02ED (PKTObjectDeselect) is "
                    "rewritten to legacy 0x00D7 target=1000 before configured drop-c2s rules."
                )

    if args.s2c_throttle_ms:
        if args.s2c_throttle_ms < 0:
            raise SystemExit("--s2c-throttle-ms must be >= 0")
        _s2c_throttle_ms = args.s2c_throttle_ms
        # Always clear any prior skip state; only explicit CLI values should enable skip IDs.
        _s2c_throttle_skip_ids = set()
        print(f"[game-proxy] S2C-THROTTLE enabled ({_s2c_throttle_ms}ms)")
        if args.s2c_throttle_skip is not None:
            skip_raw = args.s2c_throttle_skip.strip().lower()
            if skip_raw == "none":
                _s2c_throttle_skip_ids = set()
            elif skip_raw:
                _s2c_throttle_skip_ids = _parse_packet_id_list(args.s2c_throttle_skip)
        if _s2c_throttle_skip_ids:
            pretty = ",".join(f"0x{pid:04X}" for pid in sorted(_s2c_throttle_skip_ids))
            print(f"[game-proxy] S2C-THROTTLE skip IDs ({pretty})")

    if args.c2s_keepalive_ms:
        if args.c2s_keepalive_ms < 0:
            raise SystemExit("--c2s-keepalive-ms must be >= 0")
        _c2s_keepalive_ms = args.c2s_keepalive_ms
        print(f"[game-proxy] C2S-KEEPALIVE enabled ({_c2s_keepalive_ms}ms)")

    if args.fix_popupanswer_size:
        _fix_popupanswer_size = True
        print("[game-proxy] FIX-POPUPANSWER-SIZE enabled (C->S 0x00E3 trim 3->2)")
        print(
            "[game-proxy] NOTE: Prius.exe sends 3-byte PKTPopupAnswer; "
            "trim behavior is server-path dependent (required on some JP transport flows)."
        )
    if args.drop_move_after_popupquestion_window_s < 0:
        raise SystemExit("--drop-move-after-popupquestion-window-s must be >= 0")
    _drop_move_after_popupquestion_window_s = float(args.drop_move_after_popupquestion_window_s)
    if _drop_move_after_popupquestion_window_s > 0:
        print(
            "[game-proxy] DROP-MOVE-AFTER-POPUPQUESTION enabled "
            f"(window={_drop_move_after_popupquestion_window_s:.3f}s)"
        )
    if args.drop_newpc_after_anima_mode_request_window_s < 0:
        raise SystemExit("--drop-newpc-after-anima-mode-request-window-s must be >= 0")
    _drop_newpc_after_anima_mode_request_window_s = float(args.drop_newpc_after_anima_mode_request_window_s)
    if args.drop_newpc_after_anima_mode_request:
        _drop_newpc_after_anima_mode_request = True
        print(
            "[game-proxy] DROP-NEWPC-AFTER-ANIMA-MODE-REQUEST enabled "
            f"(window={_drop_newpc_after_anima_mode_request_window_s:.3f}s)"
        )

    if args.log_s2c_forward:
        _log_s2c_forward = True
        print("[game-proxy] LOG-S2C-FORWARD enabled")

    if args.log_c2s_forward:
        _log_c2s_forward = True
        print("[game-proxy] LOG-C2S-FORWARD enabled")

    if args.inject_archive_load:
        if args.inject_archive_load_delay_ms < 0:
            raise SystemExit("--inject-archive-load-delay-ms must be >= 0")
        _inject_archive_load = True
        _inject_archive_load_delay_ms = args.inject_archive_load_delay_ms
        _inject_archive_load_when = args.inject_archive_load_when
        extras_al: list[str] = [f"when={_inject_archive_load_when}"]
        if _inject_archive_load_delay_ms:
            extras_al.append(f"delay={_inject_archive_load_delay_ms}ms")
        extra_al = f" ({', '.join(extras_al)})" if extras_al else ""
        print(f"[game-proxy] INJECT-ARCHIVELOAD enabled ({_fmt_packet_id(PKT_ARCHIVE_LOAD_ID)}){extra_al}")

    if args.inject_game_ready:
        if args.inject_game_ready_delay_ms < 0:
            raise SystemExit("--inject-game-ready-delay-ms must be >= 0")
        _inject_game_ready = True
        _inject_game_ready_delay_ms = args.inject_game_ready_delay_ms
        _inject_game_ready_when = args.inject_game_ready_when
        extras: list[str] = [f"when={_inject_game_ready_when}"]
        if _inject_game_ready_delay_ms:
            extras.append(f"delay={_inject_game_ready_delay_ms}ms")
        extra = f" ({', '.join(extras)})" if extras else ""
        print(f"[game-proxy] INJECT-GAMEREADY enabled ({_fmt_packet_id(PKT_GAME_READY_ID)}){extra}")

    try:
        features: list[str] = []
        if args.parse:
            features.append("parse")
        if args.rewrite_ip:
            features.append(f"rewrite-ip={args.rewrite_ip[0]}:{args.rewrite_ip[1]}")
        if args.cn_map:
            features.append(f"cn-map={args.cn_map}")
        if args.cn_default:
            features.append("cn-default")
        if args.sanitize_pclist:
            features.append("sanitize-pclist")
        if args.rewrite_pclist:
            features.append("rewrite-pclist")
        if args.rewrite_pclist_full:
            features.append("rewrite-pclist-full")
        if args.pclist_drop_equipment:
            features.append("pclist-drop-equipment")
        if args.pclist_equip_limit is not None:
            features.append(f"pclist-equip-limit={args.pclist_equip_limit}")
        if args.rewrite_newnpc:
            features.append("rewrite-newnpc")
        if args.rewrite_newanima:
            features.append("rewrite-newanima")
        if args.rewrite_newanima_stub:
            features.append("rewrite-newanima-stub")
        if args.rewrite_newgadget:
            features.append("rewrite-newgadget")
        if args.rewrite_animaupdate:
            features.append("rewrite-animaupdate")
        if args.rewrite_animaupdate_stub_tail:
            features.append("rewrite-animaupdate-stub-tail")
        if args.rewrite_animaupdate_stub_tail_until_ready:
            features.append("rewrite-animaupdate-stub-tail-until-ready")
        if args.rewrite_animaupdate_fix_tail:
            features.append("rewrite-animaupdate-fix-tail")
        if args.rewrite_animaupdate_minimal_safe:
            features.append("rewrite-animaupdate-minimal-safe")
        if args.rewrite_animaupdate_expand_scalars:
            features.append("rewrite-animaupdate-expand-scalars")
        if args.rewrite_animaupdate_skip_skillslot_convert:
            features.append("rewrite-animaupdate-skip-skillslot-convert")
        if args.rewrite_animaupdate_skillslot_map_mode != "current":
            features.append(
                f"rewrite-animaupdate-skillslot-map-mode={args.rewrite_animaupdate_skillslot_map_mode}"
            )
        if args.rewrite_animaupdate_drop_skills:
            features.append("rewrite-animaupdate-drop-skills")
        if args.rewrite_animaupdate_drop_recipes:
            features.append("rewrite-animaupdate-drop-recipes")
        if args.defer_animaupdate_until_ready:
            features.append("defer-animaupdate-until-ready")
        if args.defer_animaupdate_until_input:
            features.append("defer-animaupdate-until-input")
        if args.rewrite_newzone:
            if args.newzone_flag3 is not None:
                features.append(f"rewrite-newzone(mode={args.newzone_mode},flag3={args.newzone_flag3})")
            else:
                features.append(f"rewrite-newzone(mode={args.newzone_mode})")
        if args.pad_initgame:
            features.append("pad-initgame")
        if args.fix_initgame_itemlists:
            features.append("fix-initgame-itemlists")
        if args.fix_initgame_strings:
            features.append("fix-initgame-strings")
        if args.fix_initgame_v2:
            features.append("fix-initgame-v2")
        if args.fix_initgame_v3:
            features.append("fix-initgame-v3")
            if args.initgame_v3_expand_scalars:
                features.append("initgame-v3-expand-scalars")
        if args.fix_initgame_v4:
            features.append("fix-initgame-v4")
            features.append(f"initgame-v4-word-mode={args.initgame_v4_word_mode}")
        if args.fix_initgame_tail_stub:
            features.append("fix-initgame-tail-stub")
        if args.defer_mileage_until_zone:
            features.append("defer-mileage-until-zone")
        if args.defer_assetconfig_until_zone:
            features.append("defer-assetconfig-until-zone")
        if args.rewrite_premium_cash:
            features.append("rewrite-premium-cash")
        if args.billing_insert:
            features.append("billing-insert")
        if args.drop_s2c:
            features.append(f"drop-s2c={args.drop_s2c}")
        if args.drop_c2s:
            features.append(f"drop-c2s={args.drop_c2s}")
        if args.s2c_throttle_ms:
            features.append(f"s2c-throttle-ms={args.s2c_throttle_ms}")
            if _s2c_throttle_skip_ids:
                pretty = ",".join(f"0x{pid:04X}" for pid in sorted(_s2c_throttle_skip_ids))
                features.append(f"s2c-throttle-skip={pretty}")
        if args.c2s_keepalive_ms:
            features.append(f"c2s-keepalive-ms={args.c2s_keepalive_ms}")
        if args.fix_popupanswer_size:
            features.append("fix-popupanswer-size")
        if args.drop_move_after_popupquestion_window_s and args.drop_move_after_popupquestion_window_s > 0:
            features.append(
                "drop-move-after-popupquestion"
                f"(window-s={args.drop_move_after_popupquestion_window_s})"
            )
        if args.drop_newpc_after_anima_mode_request:
            features.append(
                "drop-newpc-after-anima-mode-request"
                f"(window-s={args.drop_newpc_after_anima_mode_request_window_s})"
            )
        if args.log_s2c_forward:
            features.append("log-s2c-forward")
        if args.log_c2s_forward:
            features.append("log-c2s-forward")
        if args.inject_archive_load:
            features.append(
                f"inject-archive-load(when={args.inject_archive_load_when},delay-ms={args.inject_archive_load_delay_ms})"
            )
        if args.inject_game_ready:
            features.append(
                f"inject-game-ready(when={args.inject_game_ready_when},delay-ms={args.inject_game_ready_delay_ms})"
            )
        if args.log_newnpc:
            features.append("log-newnpc")
        if args.log_newzone:
            features.append("log-newzone")
        if args.drop_newnpc_models:
            features.append(f"drop-newnpc-models={args.drop_newnpc_models}")
        if args.newnpc_model_map:
            features.append(f"newnpc-model-map={args.newnpc_model_map}")
        if args.newnpc_force_model is not None:
            features.append(f"newnpc-force-model={args.newnpc_force_model}")
        if _server_shop_commodity_itemtypes_by_model:
            features.append(
                "shopbuy-remap-server-shopinfo"
                f"(models={len(_server_shop_commodity_itemtypes_by_model)})"
            )

        logger.log_note("features: " + (", ".join(features) if features else "(none)"))
    except Exception:
        pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((listen_host, listen_port))
        server.listen(1)
        print(f"[game-proxy] waiting for client connection...")
        client, client_addr = server.accept()
        print(f"[game-proxy] client={client_addr[0]}:{client_addr[1]}")

        with client:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
                print(f"[game-proxy] connecting to target {target_host}:{target_port} ...")
                _connect_with_retry(upstream, target_host, target_port, max_wait_s=args.connect_wait_s, delay_s=args.connect_delay_s)
                print("[game-proxy] connected to target")

                signals = _SessionSignals.create()
                t1 = threading.Thread(
                    target=_pipe,
                    args=(client, upstream),
                    kwargs={"logger": logger, "direction": "C->S", "try_parse": args.parse, "signals": signals},
                )
                t2 = threading.Thread(
                    target=_pipe,
                    args=(upstream, client),
                    kwargs={"logger": logger, "direction": "S->C", "try_parse": args.parse, "signals": signals},
                )
                t1.start()
                t2.start()
                t1.join()
                t2.join()

    logger.close()
    print("[game-proxy] done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
