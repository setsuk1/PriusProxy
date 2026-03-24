import argparse
import socket
import struct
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

# Known packet IDs (from RE and capture)
PKT_LOGIN_ID = 0x0002
PKT_SELECT_WORLD_RESULT = 0x000D  # Server sends GameServer IP:Port

# Client sends 2 extra null bytes at end of PKTLogin that server doesn't expect
PKT_LOGIN_EXTRA_BYTES = 2

# Global rewrite IP setting (set via command line)
_rewrite_ip: tuple[str, int] | None = None


def transform_pkt_login(payload: bytes) -> bytes:
    """Transform PKTLogin payload by stripping extra trailing bytes.

    Client sends: m_LoginType(1) + m_ClientVersion(4) + m_Account(2+N) + 2 extra nulls
    Server expects: m_LoginType(1) + m_ClientVersion(4) + m_Account(2+N)
    """
    if len(payload) < 7:  # Minimum: 1 + 4 + 2 (empty account)
        return payload

    login_type = payload[0]

    if login_type == 0:  # Normal/Developer login
        # Calculate expected size: 1 (type) + 4 (version) + 2 (len) + account_len
        if len(payload) >= 7:
            account_len = struct.unpack_from("<H", payload, 5)[0]
            expected_size = 1 + 4 + 2 + account_len

            if len(payload) < expected_size:
                return payload

            # If payload has extra bytes, strip them
            if len(payload) > expected_size:
                return payload[:expected_size]

    return payload


def transform_pkt_select_world_result(payload: bytes, new_ip: str, new_port: int) -> bytes:
    """Rewrite GameServer IP:Port in PKTSelectWorldResult (0x000D).

    Payload format:
    - result_code: 1 byte
    - ip: 4 bytes (big-endian IP)
    - port: 2 bytes LE
    - session: 4 bytes
    """
    if len(payload) < 7:  # Minimum: 1 + 4 + 2
        return payload

    result_code = payload[0]
    # Skip if result is not success
    if result_code != 0:
        return payload

    # Parse original IP:Port for logging
    orig_ip_bytes = payload[1:5]
    orig_ip = ".".join(str(b) for b in orig_ip_bytes)
    orig_port = struct.unpack_from("<H", payload, 5)[0]

    # Convert new IP to bytes
    new_ip_bytes = bytes(int(x) for x in new_ip.split("."))
    new_port_bytes = struct.pack("<H", new_port)

    # Rebuild payload with new IP:Port
    new_payload = bytes([result_code]) + new_ip_bytes + new_port_bytes + payload[7:]

    print(f"[proxy] REWRITE GameServer: {orig_ip}:{orig_port} -> {new_ip}:{new_port}")

    return new_payload


def transform_packet_c2s(data: bytes) -> bytes:
    """Transform a complete C->S packet if needed. Returns transformed packet."""
    if len(data) < HEADER_SIZE:
        return data

    packet_id = struct.unpack_from("<H", data, 0)[0]
    payload_size = struct.unpack_from("<I", data, 2)[0]

    if len(data) < HEADER_SIZE + payload_size:
        return data  # Incomplete packet

    payload = data[HEADER_SIZE:HEADER_SIZE + payload_size]

    # Transform PKTLogin packets
    if packet_id == PKT_LOGIN_ID:
        new_payload = transform_pkt_login(payload)
        if len(new_payload) != len(payload):
            # Rebuild packet with new payload size
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload + data[HEADER_SIZE + payload_size:]

    return data


def transform_packet_s2c(data: bytes) -> bytes:
    """Transform a complete S->C packet if needed. Returns transformed packet."""
    global _rewrite_ip

    if len(data) < HEADER_SIZE:
        return data

    packet_id = struct.unpack_from("<H", data, 0)[0]
    payload_size = struct.unpack_from("<I", data, 2)[0]

    if len(data) < HEADER_SIZE + payload_size:
        return data  # Incomplete packet

    payload = data[HEADER_SIZE:HEADER_SIZE + payload_size]

    # Rewrite GameServer IP in PKTSelectWorldResult
    if packet_id == PKT_SELECT_WORLD_RESULT and _rewrite_ip:
        new_payload = transform_pkt_select_world_result(payload, _rewrite_ip[0], _rewrite_ip[1])
        if new_payload != payload:
            new_header = struct.pack("<H", packet_id) + struct.pack("<I", len(new_payload))
            return new_header + new_payload + data[HEADER_SIZE + payload_size:]

    return data


def transform_packet(data: bytes) -> bytes:
    """Transform a complete packet if needed. Returns transformed packet."""
    return transform_packet_c2s(data)


def transform_stream(buffer: bytearray, direction: str = "C->S") -> tuple[bytes, bytearray]:
    """Parse and transform complete packets from buffer.

    Returns (transformed_data_to_send, remaining_buffer).
    """
    output = bytearray()

    while len(buffer) >= HEADER_SIZE:
        packet_id = struct.unpack_from("<H", buffer, 0)[0]
        payload_size = struct.unpack_from("<I", buffer, 2)[0]
        total_size = HEADER_SIZE + payload_size

        if len(buffer) < total_size:
            break  # Incomplete packet, wait for more data

        # Extract complete packet
        packet_data = bytes(buffer[:total_size])
        del buffer[:total_size]

        # Transform based on direction
        if direction == "C->S":
            transformed = transform_packet_c2s(packet_data)
        else:
            transformed = transform_packet_s2c(packet_data)
        output.extend(transformed)

    return bytes(output), buffer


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


def parse_pkt_login(payload: bytes) -> dict:
    """Parse PKTLogin payload structure.

    Server expects (from RE):
    - m_LoginType: 1 byte (0=Normal, 1=GameOn, 2=GameOn reconnect)
    - m_ClientVersion: 4 bytes LE
    - For type 0: m_Account (2-byte length + string)
    - For type 1/2: m_GameOnParameter + m_GameOnStatIndex (both word-strings)
    """
    result = {}
    if len(payload) < 5:
        return result

    offset = 0

    # m_LoginType
    result['login_type'] = payload[offset]
    offset += 1

    # m_ClientVersion
    result['client_version'] = struct.unpack_from("<I", payload, offset)[0]
    offset += 4

    login_type = result['login_type']

    if login_type == 0:  # Normal/Developer login
        if len(payload) > offset + 2:
            account_len = struct.unpack_from("<H", payload, offset)[0]
            offset += 2
            if len(payload) >= offset + account_len:
                result['account'] = payload[offset:offset+account_len].decode('utf-8', errors='replace')

    elif login_type in [1, 2]:  # GameOn/Netmarble login
        # m_GameOnParameter
        if len(payload) > offset + 2:
            param_len = struct.unpack_from("<H", payload, offset)[0]
            offset += 2
            if len(payload) >= offset + param_len:
                result['gameon_param'] = payload[offset:offset+param_len].decode('utf-8', errors='replace')
                offset += param_len

        # m_GameOnStatIndex
        if len(payload) > offset + 2:
            stat_len = struct.unpack_from("<H", payload, offset)[0]
            offset += 2
            if len(payload) >= offset + stat_len:
                result['gameon_stat'] = payload[offset:offset+stat_len].decode('utf-8', errors='replace')

    return result


def format_packet_info(pkt: PacketInfo, direction: str) -> str:
    """Format packet information for logging."""
    lines = [f"[{direction}] PacketID=0x{pkt.packet_id:04X} PayloadSize={pkt.payload_size}"]

    # Try to identify and parse known packets
    # PKTLogin is typically one of the first packets sent by client
    if direction == "C->S" and pkt.payload_size >= 5:
        login_type = pkt.payload[0] if pkt.payload else 0xFF
        if login_type in [0, 1, 2, 3]:  # Possible login packet
            parsed = parse_pkt_login(pkt.payload)
            if parsed:
                lines.append(f"  [Possible PKTLogin]")
                for k, v in parsed.items():
                    lines.append(f"    {k}: {v}")

    return "\n".join(lines)


class _Logger:
    def __init__(self, out_dir: Path) -> None:
        self._lock = threading.Lock()
        out_dir.mkdir(parents=True, exist_ok=True)
        self._text = (out_dir / "proxy.log").open("w", encoding="utf-8", newline="\n")
        self._c2s = (out_dir / "c2s.bin").open("wb")
        self._s2c = (out_dir / "s2c.bin").open("wb")

    def close(self) -> None:
        with self._lock:
            self._text.close()
            self._c2s.close()
            self._s2c.close()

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


def _pipe(src: socket.socket, dst: socket.socket, *, logger: _Logger, direction: str, try_parse: bool, transform: bool, transform_s2c: bool = False) -> None:
    buffer = bytearray()
    transform_buffer = bytearray()
    try:
        while True:
            data = src.recv(65535)
            if not data:
                break

            # Log original data
            buffer = logger.log_chunk(direction, data, buffer, try_parse=try_parse)

            # Transform C->S packets if enabled
            if transform and direction == "C->S":
                transform_buffer.extend(data)
                transformed_data, transform_buffer = transform_stream(transform_buffer, "C->S")
                if transformed_data:
                    logger.log_transform(direction, data, transformed_data)
                    dst.sendall(transformed_data)
                # If no complete packet yet, don't send anything
            # Transform S->C packets if enabled (for IP rewriting)
            elif transform_s2c and direction == "S->C":
                transform_buffer.extend(data)
                transformed_data, transform_buffer = transform_stream(transform_buffer, "S->C")
                if transformed_data:
                    logger.log_transform(direction, data, transformed_data)
                    dst.sendall(transformed_data)
            else:
                dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def main() -> int:
    global _rewrite_ip

    parser = argparse.ArgumentParser(description="TCP proxy with hexdump logging (for Prius login debugging).")
    parser.add_argument("--listen", type=_parse_hostport, default="127.0.0.1:6005",
                        help="Address to listen on (client connects here)")
    parser.add_argument("--target", type=_parse_hostport, default="127.0.0.1:6010",
                        help="Address of real login server")
    parser.add_argument("--out", type=Path, default=Path("proxy_dump"))
    parser.add_argument("--parse", action="store_true", help="Try to guess packet framing on each chunk.")
    parser.add_argument("--transform", action="store_true", help="Transform C->S packets to fix protocol issues (strips PKTLogin padding).")
    parser.add_argument("--rewrite-ip", type=_parse_hostport, default=None,
                        help="Rewrite GameServer IP:Port in 0x000D response (e.g. 127.0.0.1:6013)")
    parser.add_argument("--connect-wait-s", type=float, default=30.0,
                        help="Max seconds to wait for target connect (default: 30). Use 0 to wait forever.")
    parser.add_argument("--connect-delay-s", type=float, default=0.5,
                        help="Delay between connect retries in seconds (default: 0.5).")
    args = parser.parse_args()

    listen_host, listen_port = args.listen
    target_host, target_port = args.target

    # Set global rewrite IP
    if args.rewrite_ip:
        _rewrite_ip = args.rewrite_ip

    out_dir = args.out
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()

    logger = _Logger(out_dir)
    print(f"[proxy] out={out_dir}")
    print(f"[proxy] listen={listen_host}:{listen_port} -> target={target_host}:{target_port}")
    if args.transform:
        print("[proxy] TRANSFORM mode enabled - will fix PKTLogin padding")
    if args.rewrite_ip:
        print(f"[proxy] REWRITE-IP mode enabled - GameServer redirect will point to {args.rewrite_ip[0]}:{args.rewrite_ip[1]}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((listen_host, listen_port))
        server.listen(1)
        client, client_addr = server.accept()
        print(f"[proxy] client={client_addr[0]}:{client_addr[1]}")

        with client:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
                print(f"[proxy] connecting to target {target_host}:{target_port} ...")
                _connect_with_retry(upstream, target_host, target_port, max_wait_s=args.connect_wait_s, delay_s=args.connect_delay_s)
                print("[proxy] connected to target")

                t1 = threading.Thread(
                    target=_pipe, args=(client, upstream), kwargs={"logger": logger, "direction": "C->S", "try_parse": args.parse, "transform": args.transform}
                )
                t2 = threading.Thread(
                    target=_pipe, args=(upstream, client), kwargs={"logger": logger, "direction": "S->C", "try_parse": args.parse, "transform": False, "transform_s2c": args.rewrite_ip is not None}
                )
                t1.start()
                t2.start()
                t1.join()
                t2.join()

    logger.close()
    print("[proxy] done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
