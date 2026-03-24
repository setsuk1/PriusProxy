import argparse
import csv
import socket
import struct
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


# Prius packet header format (confirmed from RE):
# [PacketID: 2 bytes LE][PayloadSize: 4 bytes LE][Payload...]
HEADER_SIZE = 6

# Known GameServer packet IDs (to be discovered)
# Add packet IDs here as we discover them from captures
PKT_IDENTITY_ID = 0x000F
PKT_PCLIST_ID = 0x0006
PKT_RECONNECT_ID = 0x000D
PKT_NEWNPC_ID = 0x0014
PKT_NEWANIMA_ID = 0x0015
PKT_NEWZONE_ID = 0x0051
PKT_INITGAME_ID = 0x000C
PKT_MILEAGE_UPDATE_ID = 0x01C0

# Safety: if framing reads an absurd payload size, disable transforms and passthrough.
MAX_PAYLOAD_SIZE = 1024 * 1024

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
    0x0014: "PKTNewNpc",
    0x0015: "PKTNewAnima",
    0x0018: "PKTNewGadget",
    0x0051: "PKTNewZone",
    0x0059: "PKTAnimaUpdate",
    0x0081: "PKTAtriumUpdate",
    0x00A6: "PKTTraitChangeByEffect",
    0x0136: "PKTStorageSizeChange",
    0x01C0: "PKTMileageUpdate",
    0x01D4: "PKTAssetConfig",
    0x0226: "PKTGuildWarPhaseChange",
    0x0228: "PKTPremiumServiceUpdate",
}


def _fmt_packet_id(packet_id: int) -> str:
    name = _KNOWN_PACKET_NAMES.get(packet_id)
    if name:
        return f"0x{packet_id:04X} ({name})"
    return f"0x{packet_id:04X}"

# Optional Account->CN mapping injection (set via command line)
_cn_map: dict[str, str] = {}
_cn_default: str | None = None
_sanitize_pclist: bool = False
_rewrite_pclist: bool = False
_rewrite_pclist_full: bool = False
_pclist_tutorial_override: int | None = None
_rewrite_ip: tuple[str, int] | None = None
_drop_s2c_ids: set[int] = set()
_s2c_throttle_ms: int = 0
_log_s2c_forward: bool = False
_rewrite_newnpc: bool = False
_rewrite_newanima: bool = False
_rewrite_newzone: bool = False
_newzone_mode: str = "append"
_newzone_flag3: int = 0
_log_newnpc: bool = False
_log_newzone: bool = False
_defer_mileage_until_zone: bool = False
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
_pclist_drop_equipment: bool = False  # Drop equipment/anima equipment in PKTPCList full rewrite (avoid client crashes)
_pclist_equip_limit: int | None = None  # Limit number of PC equipment items sent (for bisecting crashes)

# Fine-grained InitGame V3 controls (for bisecting protocol mismatches)
_initgame_v3_insert_list7: bool = True
_initgame_v3_item_insert_u8: bool = True
_initgame_v3_item_insert_wordstr: bool = True
_drop_newnpc_models: set[int] = set()
_transform_logger = None  # Global logger for transform functions
_newnpc_model_map: dict[int, int] = {}
_newnpc_force_model: int | None = None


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
    This rewrite keeps the first u32/u16/u16 and lifts the 4 floats from the JP payload when present.
    """
    # Guard: KR client expects cSimpleNpcData + cEffectDataList + bool.
    # The JP server payload we captured is fixed 51 bytes; only rewrite that variant.
    if len(payload) != 51:
        return payload
    if len(payload) < 8:
        return payload

    npc_u32 = struct.unpack_from("<I", payload, 0)[0]
    npc_u16_1 = struct.unpack_from("<H", payload, 4)[0]
    npc_u16_2 = struct.unpack_from("<H", payload, 6)[0]

    # Observed JP layout has 4 floats starting at offset 24.
    if len(payload) >= 24 + 16:
        x, y, z, w = struct.unpack_from("<ffff", payload, 24)
    else:
        x = y = z = w = 0.0

    # JP payload observed in logs:
    #   u8 at +40, u32 at +41, u32 at +45, u8 at +49, u8 at +50  (total 51)
    # KR cSimpleNpcData ends with: u32 hp, u8 flag.
    hp_u32 = 1000
    if len(payload) >= 49:
        hp_u32 = struct.unpack_from("<I", payload, 45)[0] or 1000
    elif len(payload) >= 47:
        # Fallback for other layouts we might encounter in captures.
        hp_u16 = struct.unpack_from("<H", payload, 45)[0]
        if hp_u16:
            hp_u32 = int(hp_u16)

    tail_flag_u8 = payload[40] if len(payload) >= 41 else 0
    if tail_flag_u8 not in (0, 1, 2, 3):
        tail_flag_u8 = 0
    trailing_bool_u8 = payload[50] if len(payload) >= 51 else 0

    out = bytearray()

    # cSimpleNpcData
    out += struct.pack("<I", npc_u32)
    out += struct.pack("<H", npc_u16_1)
    out += struct.pack("<H", npc_u16_2)

    # cTraitData: empty
    out += struct.pack("<B", 0)

    # cPoint4
    out += struct.pack("<ffff", float(x), float(y), float(z), float(w))

    # cLootOwnerData: none
    out += struct.pack("<B", 0)
    out += struct.pack("<I", 0)

    # u32 + u8 tail of cSimpleNpcData
    out += struct.pack("<I", hp_u32)
    out += struct.pack("<B", tail_flag_u8)

    # cEffectDataList: empty
    out += struct.pack("<B", 0)

    # trailing bool
    out += struct.pack("<B", trailing_bool_u8 & 0xFF)

    return bytes(out)


def rewrite_pkt_newanima_jp_to_kr(payload: bytes) -> bytes:
    """Best-effort rewrite of JP GameServer PKTNewAnima (0x0015) to KR client format.

    KR Prius.exe parses PKTNewAnima as:
      - cSimpleAnimaData
      - cEffectDataList

    JP server payload we observed begins with two u32 values before the first word-string, so the KR client
    mis-parses the second u32 as the word-string length and disconnects.
    """
    if len(payload) < 8:
        return payload

    # If this already looks like KR format (u32 + word-string length within bounds), do not rewrite.
    # KR layout begins: u32 + u16(name_len) + name_bytes + ...
    maybe_len = struct.unpack_from("<H", payload, 4)[0]
    if maybe_len <= 0x80 and (6 + maybe_len) <= len(payload):
        return payload

    anima_obj_id = struct.unpack_from("<I", payload, 0)[0]
    master_obj_id = struct.unpack_from("<I", payload, 4)[0]

    # If the JP payload contains an immediate word-string after the two u32s, reuse it as the type string.
    anima_type = b"ANIMA"
    parsed = _parse_word_string(payload, 8)
    if parsed is not None:
        anima_type, _ = parsed

    out = bytearray()

    # cSimpleAnimaData (minimal)
    out += struct.pack("<I", anima_obj_id)
    out += _build_word_string(anima_type)
    out += struct.pack("<I", master_obj_id)
    out += _build_word_string(b"")
    out += struct.pack("<I", 0)               # dword at 0x44
    out += struct.pack("<B", 0)               # u8 at 0x48
    out += struct.pack("<H", 0)               # u16 at 0x4A
    out += struct.pack("<B", 0)               # cTraitData count=0
    out += struct.pack("<B", 0)               # u8 at 0x58
    out += struct.pack("<B", 0)               # u8 at 0x59
    out += struct.pack("<BHBH", 0, 0, 0, 0)   # cAnimaExterior (u8,u16,u8,u16)
    out += struct.pack("<ffff", 0.0, 0.0, 0.0, 0.0)  # cPoint4
    out += struct.pack("<B", 0)               # u8 at 0x80
    out += struct.pack("<B", 0)               # bool at 0x81
    out += struct.pack("<I", 0)               # dword at 0x84
    out += struct.pack("<B", 0)               # cSimpleItemDataMap count=0

    # cEffectDataList: empty
    out += struct.pack("<B", 0)

    return bytes(out)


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
    try:
        if len(payload) >= 4:
            channel_count = payload[3]
            expected_len = 2 + 1 + 1 + channel_count * 9 + 1 + 16 + 1
            if len(payload) == expected_len - 1:
                return payload + bytes([missing_flag3])
    except Exception:
        pass

    return payload


def rewrite_pkt_pclist_minimal(payload: bytes) -> bytes:
    """Rewrite JP server PKTPCList into a KR-client-compatible structure.

    Rationale: KR client disconnects when parsing JP PKTPCList due to structure incompatibility.
    We preserve the *prefix* of each character entry that matches the KR layout (slot/name/id/exterior/early scalars),
    then emit safe defaults for the diverging tail so the client can still reach the character UI.
    """

    # Full rewrite mode: parse EntryServerRelease.exe wire format (JP) and rebuild a KR-friendly layout
    # while preserving equipment/anima data for character preview.
    #
    # Server-side reference (EntryServerRelease.exe):
    #   cPCSummaryData::Marshall @ 0x20067250
    #     slot(u8), name(word), serial(u64), exterior(7), job(u8), level(u16),
    #     equip_map(u8 count + entries), zone_id(u16), pos(cPoint2), gold(u32),
    #     arena_faction(u8), guild_name(word), flag(u32), tutorial_status(u8),
    #     anima_summary, deletion_pending_expire(u32)
    try:
        if not _rewrite_pclist_full:
            raise RuntimeError("full rewrite disabled")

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
                # KR cPCSummaryData::Read expects an extra trailing u16 per equipment entry
                # in PKTPCList (older runs with valid character preview show this field).
                out += struct.pack("<H", 0)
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
            # q50: KR client reads a u64 here; likely the displayed money field.
            # q50: KR client reads a u64 here; likely the displayed money field.
            out += struct.pack("<Q", int(pc.gold) & 0xFFFFFFFF)  # q50 = gold as u64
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
        if _rewrite_pclist_full:
            print(f"[entry-proxy] rewrite-pclist(full): {exc}; falling back to legacy minimal")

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


def transform_packet_c2s(packet_data: bytes) -> bytes:
    if len(packet_data) < HEADER_SIZE:
        return packet_data

    packet_id = struct.unpack_from("<H", packet_data, 0)[0]
    payload_size = struct.unpack_from("<I", packet_data, 2)[0]
    total_size = HEADER_SIZE + payload_size

    if len(packet_data) < total_size:
        return packet_data

    payload = packet_data[HEADER_SIZE:total_size]

    if packet_id == PKT_IDENTITY_ID:
        new_payload = transform_pkt_identity(payload)
        if new_payload != payload:
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload

    return packet_data


def transform_packet_s2c(packet_data: bytes) -> bytes:
    if len(packet_data) < HEADER_SIZE:
        return packet_data

    packet_id = struct.unpack_from("<H", packet_data, 0)[0]
    payload_size = struct.unpack_from("<I", packet_data, 2)[0]
    total_size = HEADER_SIZE + payload_size

    if len(packet_data) < total_size:
        return packet_data

    if packet_id in _drop_s2c_ids:
        print(f"[game-proxy] DROP S->C PacketID={_fmt_packet_id(packet_id)} PayloadSize={payload_size}")
        return b""

    payload = packet_data[HEADER_SIZE:total_size]
    newnpc_model_changed = False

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

        if _fix_initgame_itemlists:
            # KR Prius.exe cPCData::Read expects a block of per-character lists/data after the fixed preamble:
            #   - 7x cItemDataList (u16 count + items…)
            #   - cSkillSlotDataList (u8 count + slots…)
            #   - cQuestDataList (u8 count + quests…)
            #   - cQuestIdList (u16 count + u32 ids…)
            #   - cCompletedQuestDataList (u16 count + entries…)
            #   - cQuickSlotDataList (u8 count + entries…)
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
                # KR client cPCData::Read expects a larger scalar block (55 bytes) before ItemDataLists.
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

                server_itemlists_pos = scalars_pos + 23

                _log_v3(f"objectId=0x{obj_id:08X}, name_len={name_len}, trait_count={trait_count}")
                _log_v3(
                    "server scalars: "
                    f"remain_exp={remain_exp} u32_a={u32_a} gold_u32={gold_u32} "
                    f"inv={inv_size} stash={stash_size} event={event_count} grade={grade}"
                )
                _log_v3(f"JP ItemDataLists start at payload +0x{server_itemlists_pos:X} ({server_itemlists_pos} bytes)")
                _log_v3(f"first bytes at +0x{server_itemlists_pos:X}: {new_payload[server_itemlists_pos:server_itemlists_pos+20].hex(' ')}")

                # Emit KR scalar block (55 bytes) to realign the stream for KR client parsing.
                # We map what we can and fill missing fields with 0.
                #
                # Layout (KR) after traits (55 bytes):
                #   u64 remain_exp
                #   u32 u32_a
                #   u32 0
                #   u32 0
                #   u64 gold_u32
                #   u64 0
                #   u32 0
                #   u32 0
                #   u16 inv_size
                #   u16 stash_size
                #   u16 event_count
                #   u16 0
                #   u16 0
                #   u8  grade
                kr_scalars = bytearray()
                kr_scalars += struct.pack("<Q", remain_exp)
                kr_scalars += struct.pack("<I", u32_a)
                kr_scalars += struct.pack("<I", 0)
                kr_scalars += struct.pack("<I", 0)
                kr_scalars += struct.pack("<Q", int(gold_u32) & 0xFFFFFFFF)
                kr_scalars += struct.pack("<Q", 0)
                kr_scalars += struct.pack("<I", 0)
                kr_scalars += struct.pack("<I", 0)
                kr_scalars += struct.pack("<H", int(inv_size) & 0xFFFF)
                kr_scalars += struct.pack("<H", int(stash_size) & 0xFFFF)
                kr_scalars += struct.pack("<H", int(event_count) & 0xFFFF)
                kr_scalars += struct.pack("<H", 0)
                kr_scalars += struct.pack("<H", 0)
                kr_scalars += struct.pack("<B", int(grade) & 0xFF)
                if len(kr_scalars) != 55:
                    raise ValueError(f"BUG: expected kr_scalars=55, got {len(kr_scalars)}")

                # Convert 6 ItemDataList u8 counts to u16, starting right after the expanded KR scalars.
                out = bytearray(new_payload[:scalars_pos])
                out += kr_scalars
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
                SKILL_SLOT_ENTRY_SIZE = 11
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

                def parse_skillslots(buf: bytes, pos: int) -> int:
                    cnt, pos = read_u8(buf, pos)
                    return skip(buf, pos, cnt * SKILL_SLOT_ENTRY_SIZE)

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
                # - KR client uses a 55-byte scalar block.
                pos = 0
                _, pos = read_u32(payload_in, pos)  # objectId
                name_len, pos = read_u16(payload_in, pos)
                pos = skip(payload_in, pos, name_len)
                pos = skip(payload_in, pos, 7)  # cPCExterior on-wire
                pos = skip(payload_in, pos, 1)  # job
                trait_count, pos = read_u8(payload_in, pos)
                pos = skip(payload_in, pos, trait_count * 5)
                after_traits_pos = pos

                # Try KR-style (u16 counts, 7 lists) first; fallback to JP-style (u8 counts, 6 lists).
                for counts_are_u16 in (True, False):
                    try:
                        pos = after_traits_pos
                        pos = skip(payload_in, pos, 55 if counts_are_u16 else 23)
                        pos = parse_itemlists(payload_in, pos, counts_are_u16=counts_are_u16)
                        pos = parse_skillslots(payload_in, pos)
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
                            out = payload_in[:pos] + b"\x00\x00" + payload_in[pos:]
                            return out, True
                        pos = skip(payload_in, pos + 2, ws1_len)

                        # word-string #2
                        ws2_pos = pos
                        ws2_len, _ = read_u16(payload_in, ws2_pos)
                        remaining_after_ws2_len = len(payload_in) - (ws2_pos + 2)
                        if ws2_len > remaining_after_ws2_len:
                            out = payload_in[:ws2_pos] + b"\x00\x00" + payload_in[ws2_pos:]
                            return out, True
                        return payload_in, False
                    except (ValueError, struct.error):
                        continue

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
                # Reuse the ws2 locator from the tail-fix parser by re-parsing the same cPCData prefix.
                # This logic mirrors the known KR cPCData::Read layout up through (ws1, ws2).
                SKILL_SLOT_ENTRY_SIZE = 11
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

                def _parse_skills(buf: bytes, pos: int) -> int:
                    cnt, pos = _read_u8(buf, pos)
                    return _skip(buf, pos, cnt * SKILL_SLOT_ENTRY_SIZE)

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
                    pos = 0
                    _, pos = _read_u32(buf, pos)  # objectId
                    name_len, pos = _read_u16(buf, pos)
                    pos = _skip(buf, pos, name_len)
                    pos = _skip(buf, pos, 7)  # cPCExterior
                    pos = _skip(buf, pos, 1)  # job
                    trait_count, pos = _read_u8(buf, pos)
                    pos = _skip(buf, pos, trait_count * 5)
                    after_traits_pos = pos

                    for counts_are_u16 in (True, False):
                        try:
                            pos = after_traits_pos
                            pos = _skip(buf, pos, 55 if counts_are_u16 else 23)
                            pos = _parse_itemlists(buf, pos, counts_are_u16=counts_are_u16)
                            pos = _parse_skills(buf, pos)
                            pos = _parse_questdata(buf, pos)
                            pos = _parse_questids(buf, pos)
                            pos = _parse_completed(buf, pos)
                            pos = _parse_quickslots(buf, pos)
                            pos = _skip(buf, pos, TRIGGER_DATA_SIZE)
                            pos = _skip(buf, pos, 4)  # u32/f32

                            inserted_any = False
                            buf2, pos, inserted = _skip_word_or_insert(buf, pos)
                            if inserted:
                                return buf2, pos, True
                            buf2, pos, inserted = _skip_word_or_insert(buf2, pos)
                            if inserted:
                                return buf2, pos, True
                            return buf2, pos, inserted_any
                        except ValueError:
                            continue

                    raise ValueError("failed to locate ws2")

                fixed_payload, after_ws2_pos, inserted = _locate_after_ws2(new_payload)
                if inserted:
                    _log_stub(f"inserted missing word-string(s); {len(new_payload)} -> {len(fixed_payload)} bytes")
                    new_payload = fixed_payload

                tail_u32 = 0
                if after_ws2_pos + 4 <= len(new_payload):
                    tail_u32 = struct.unpack_from("<I", new_payload, after_ws2_pos)[0]

                def _build_tail_stub(u32_value: int) -> bytes:
                    out = bytearray()
                    out += struct.pack("<I", int(u32_value) & 0xFFFFFFFF)  # u32 @ +0x224
                    out += struct.pack("<B", 0)  # cBuddyDataList count (u8)
                    out += b"\x00" * 0x20  # cTransitHistoryData
                    out += struct.pack("<B", 0) + struct.pack("<6I", 0, 0, 0, 0, 0, 0)  # cArenaPointData
                    out += struct.pack("<H", 0)  # u16 @ +0x284
                    out += struct.pack("<B", 0)  # cVehicleDataList count (u8)
                    out += struct.pack("<H", 0)  # cZoneHistoryDataList count (u16)
                    out += struct.pack("<B", 0)  # cBindListDataList count (u8)
                    out += struct.pack("<H", 0)  # cGameHistoryDataList count (u16)

                    # cFellowshipData: u64 + word + u8 + u16 + bool(u8) + cTimeStamp(2*u32)
                    out += struct.pack("<Q", 0)
                    out += b"\x00\x00"
                    out += struct.pack("<B", 0)
                    out += struct.pack("<H", 0)
                    out += struct.pack("<B", 0)
                    out += struct.pack("<II", 0, 0)

                    out += struct.pack("<B", 0)  # cFellowshipDataList count (u8)
                    out += struct.pack("<B", 0)  # cServiceGaugeDataList count (u8)
                    out += struct.pack("<H", 0)  # u16 @ +0x358
                    out += struct.pack("<B", 0)  # cItemCaseDataListMap count (u8)
                    out += struct.pack("<III", 0, 0, 0)  # cKarmaData (3*dword)
                    out += struct.pack("<B", 0)  # cContractDataList count (u8)
                    out += struct.pack("<H", 0)  # u16 @ +0x394
                    return bytes(out)

                before = len(new_payload)
                prefix = new_payload[:after_ws2_pos]
                tail_stub = _build_tail_stub(tail_u32)

                # After cPCData, KR cPKTInitGame::Read expects: cNamedItemDataListMap + bool + u32.
                new_payload = prefix + tail_stub + b"\x00" + b"\x00" + struct.pack("<I", 0)
                initgame_tail_present = True
                initgame_stubbed = True
                _log_stub(f"rewrote post-ws2 cPCData tail + map; {before} -> {len(new_payload)} bytes")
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
                SKILL_SLOT_ENTRY_SIZE = 11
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

                def parse_skillslots(pos: int) -> int:
                    cnt, pos = _read_u8(buf, pos)
                    return _skip(buf, pos, cnt * SKILL_SLOT_ENTRY_SIZE)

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
                # - KR client uses a 55-byte scalar block.
                pos = 0
                _, pos = _read_u32(buf, pos)  # objectId
                name_len, pos = _read_u16(buf, pos)
                pos = _skip(buf, pos, name_len)
                pos = _skip(buf, pos, 7)  # cPCExterior on-wire
                pos = _skip(buf, pos, 1)  # job
                trait_count, pos = _read_u8(buf, pos)
                pos = _skip(buf, pos, trait_count * 5)
                after_traits_pos = pos

                # Try KR-style (u16 counts, 7 lists) first; fallback to JP-style (u8 counts, 6 lists).
                for counts_are_u16 in (True, False):
                    try:
                        pos = after_traits_pos
                        pos = _skip(buf, pos, 55 if counts_are_u16 else 23)
                        pos = parse_itemlists(pos, counts_are_u16=counts_are_u16)
                        pos = parse_skillslots(pos)
                        pos = parse_questdatalist(pos)
                        pos = parse_questidlist(pos)
                        pos = parse_completedquestlist(pos)
                        pos = parse_quickslotlist(pos)
                        pos = _skip(buf, pos, TRIGGER_DATA_SIZE)
                        _, pos = _read_u32(buf, pos)  # u32/f32
                        pos = _skip_word_string(buf, pos)  # ws1
                        pos = _skip_word_string(buf, pos)  # ws2
                        return pos
                    except ValueError:
                        continue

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
                        # This blob does not match the KR client's u64-keyed cNamedItemDataListMap.
                        # Best-effort: strip entries and force map_count=0 so the client skips it.
                        before = len(new_payload)
                        removed = map_end - (map_start + 1)
                        # Preserve trailing bytes (which include the next bool+u32 and potentially extra JP fields),
                        # but force the bool+u32 to zeros for stability.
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
                    elif mode in {"client"}:
                        _log_v4("map appears already in KR layout; no changes applied")
                    else:
                        def _item_server_blob_to_client(item_blob: bytes) -> bytes:
                            # Fixed-size 5-byte records: no per-item rewrite needed.
                            return item_blob

                        out = bytearray()
                        out.extend(new_payload[:map_start])
                        out.append(map_count)
                        total_items = 0

                        for idx, entry in enumerate(info["entries"]):
                            if mode == "word_server_u8":
                                out.extend(entry["key_ws"])
                                out.append(int(entry["unk0"]) & 0xFF)
                                out.extend(struct.pack("<H", int(entry["count"]) & 0xFF))
                                for blob in entry["blobs"]:
                                    out.extend(blob)
                                total_items += int(entry["count"])
                                _log_v4(f"entry[{idx}] count={int(entry['count'])}")
                                continue

                            # Copy key + inner u64 + wordstr + u16
                            out.extend(struct.pack("<Q", entry["key"]))
                            out.extend(struct.pack("<Q", entry["inner"]))
                            out.extend(entry["ws"])
                            out.extend(struct.pack("<H", entry["u16"]))

                            # Convert embedded cItemDataList -> KR layout (u16 count + KR items)
                            count_u8 = entry["count"]
                            total_items += count_u8
                            out.extend(struct.pack("<H", count_u8))
                            for item_blob in entry["items"]:
                                out.extend(_item_server_blob_to_client(item_blob))

                            _log_v4(f"entry[{idx}] items={count_u8}")

                        # Copy tail if it existed
                        if tail_len:
                            out.extend(new_payload[map_end:map_end + tail_len])
                        else:
                            out.extend(new_payload[map_end:])

                        before = len(new_payload)
                        new_payload = bytes(out)
                        _log_v4(f"V4 result: rewrote {map_count} map entries, items={total_items}, {before}->{len(new_payload)}")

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
        new_payload = rewrite_pkt_newanima_jp_to_kr(payload)
        if new_payload != payload:
            print(f"[game-proxy] REWRITE 0x0015: {len(payload)} -> {len(new_payload)} bytes")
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

        transformed = transform_packet_s2c(packet_data)
        if transformed != packet_data:
            logs.append((packet_data, transformed))
        if transformed:
            packets_out.append(transformed)
            output.extend(transformed)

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

    def close(self) -> None:
        with self._lock:
            self._text.close()
            self._c2s.close()
            self._s2c.close()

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


def _pipe(src: socket.socket, dst: socket.socket, *, logger: _Logger, direction: str, try_parse: bool) -> None:
    buffer = bytearray()
    transform_buffer = bytearray()
    pending_mileage: list[bytes] = []
    defer_mileage_until_zone = _defer_mileage_until_zone and direction == "S->C"
    transform_active = bool(_cn_map or _cn_default) and direction == "C->S"
    transform_s2c_active = (
        _sanitize_pclist
        or _rewrite_pclist
        or _rewrite_ip
        or _rewrite_newnpc
        or _rewrite_newanima
        or _rewrite_newzone
        or _pad_initgame
        or _fix_initgame_itemlists
        or _fix_initgame_strings
        or _fix_initgame_v2
        or _drop_s2c_ids
        or _s2c_throttle_ms
        or _log_s2c_forward
        or _log_newnpc
        or _defer_mileage_until_zone
        or _drop_newnpc_models
        or _newnpc_model_map
        or (_newnpc_force_model is not None)
    ) and direction == "S->C"
    print(f"[game-proxy] {direction} pipe started")
    logger.log_note(f"{direction} pipe started")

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
                    msg = f"S->C NewNpc obj={obj_id} model={model_id} lvl={level} payload={psz}"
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
                logger.log_note(f"{direction} sendall failed on PacketID={_fmt_packet_id(pid)} PayloadSize={psz}: {e}")
            except Exception:
                logger.log_note(f"{direction} sendall failed on {len(pkt_bytes)} bytes: {e}")
            raise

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
                logger.log_note(f"S->C sleeping {_s2c_throttle_ms}ms after PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
                print(f"[game-proxy] S->C sleeping {_s2c_throttle_ms}ms after PacketID={_fmt_packet_id(pid)} PayloadSize={psz}")
            except Exception:
                logger.log_note(f"S->C sleeping {_s2c_throttle_ms}ms after {len(pkt_bytes)} bytes")
                print(f"[game-proxy] S->C sleeping {_s2c_throttle_ms}ms after {len(pkt_bytes)} bytes")
            time.sleep(_s2c_throttle_ms / 1000.0)

    try:
        while True:
            data = src.recv(65535)
            if not data:
                print(f"[game-proxy] {direction} connection closed (recv returned empty)")
                logger.log_note(f"{direction} connection closed (recv returned empty)")
                break

            print(f"[game-proxy] {direction} received {len(data)} bytes")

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

                if gave_up:
                    print("[game-proxy] framing looks invalid; disabling CN-inject passthrough mode")
                    transform_active = False
                    if transform_buffer:
                        dst.sendall(bytes(transform_buffer))
                        transform_buffer.clear()

                if saw_identity:
                    print("[game-proxy] PKTIdentity processed; switching to passthrough mode")
                    if transform_log is None:
                        print("[game-proxy] note: no PKTIdentity transform occurred (CN already present or no mapping)")
                    transform_active = False
                    if transform_buffer:
                        dst.sendall(bytes(transform_buffer))
                        transform_buffer.clear()
            elif transform_s2c_active:
                transform_buffer.extend(data)
                packets_out, transform_buffer, logs = transform_stream_s2c_packets(transform_buffer)
                for orig, new in logs:
                    logger.log_transform(direction, orig, new)
                for pkt_bytes in packets_out:
                    if defer_mileage_until_zone:
                        try:
                            pid = struct.unpack_from("<H", pkt_bytes, 0)[0]
                        except Exception:
                            pid = None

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
                dst.sendall(data)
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
    global _s2c_throttle_ms
    global _log_s2c_forward
    global _rewrite_newnpc
    global _rewrite_newanima
    global _rewrite_newzone
    global _newzone_mode
    global _newzone_flag3
    global _log_newnpc
    global _log_newzone
    global _defer_mileage_until_zone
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
    global _initgame_v3_insert_list7
    global _initgame_v3_item_insert_u8
    global _initgame_v3_item_insert_wordstr
    global _drop_newnpc_models
    global _newnpc_model_map
    global _newnpc_force_model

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
        "--drop-s2c",
        type=str,
        default=None,
        help="Comma-separated packet IDs to drop in S->C direction (e.g. 0x01CF,0x0111).",
    )
    parser.add_argument(
        "--s2c-throttle-ms",
        type=int,
        default=0,
        help="Sleep N ms after forwarding each complete S->C packet (helps isolate which packet triggers disconnect).",
    )
    parser.add_argument(
        "--log-s2c-forward",
        action="store_true",
        help="Log each forwarded S->C packet ID + size (forces per-packet forwarding).",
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
    if args.fix_initgame_v4:
        _fix_initgame_v4 = True
        print("[game-proxy] FIX-INITGAME-V4 enabled (0x000C, u8->u16 cNamedItemDataListMap counts)")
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
    if args.log_newnpc:
        _log_newnpc = True
        print("[game-proxy] LOG-NEWNPC enabled (0x0014)")
    if args.log_newzone:
        _log_newzone = True
        print("[game-proxy] LOG-NEWZONE enabled (0x0051)")
    if args.defer_mileage_until_zone:
        _defer_mileage_until_zone = True
        print("[game-proxy] DEFER-MILEAGE-UNTIL-ZONE enabled (0x01C0)")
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
    if args.drop_s2c:
        _drop_s2c_ids = _parse_packet_id_list(args.drop_s2c)
        if _drop_s2c_ids:
            pretty = ",".join(f"0x{pid:04X}" for pid in sorted(_drop_s2c_ids))
            print(f"[game-proxy] DROP-S2C enabled ({pretty})")

    if args.s2c_throttle_ms:
        if args.s2c_throttle_ms < 0:
            raise SystemExit("--s2c-throttle-ms must be >= 0")
        _s2c_throttle_ms = args.s2c_throttle_ms
        print(f"[game-proxy] S2C-THROTTLE enabled ({_s2c_throttle_ms}ms)")

    if args.log_s2c_forward:
        _log_s2c_forward = True
        print("[game-proxy] LOG-S2C-FORWARD enabled")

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
        if args.fix_initgame_v4:
            features.append("fix-initgame-v4")
        if args.fix_initgame_tail_stub:
            features.append("fix-initgame-tail-stub")
        if args.defer_mileage_until_zone:
            features.append("defer-mileage-until-zone")
        if args.drop_s2c:
            features.append(f"drop-s2c={args.drop_s2c}")
        if args.s2c_throttle_ms:
            features.append(f"s2c-throttle-ms={args.s2c_throttle_ms}")
        if args.log_s2c_forward:
            features.append("log-s2c-forward")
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

                t1 = threading.Thread(
                    target=_pipe, args=(client, upstream), kwargs={"logger": logger, "direction": "C->S", "try_parse": args.parse}
                )
                t2 = threading.Thread(
                    target=_pipe, args=(upstream, client), kwargs={"logger": logger, "direction": "S->C", "try_parse": args.parse}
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
