#!/usr/bin/env python3
"""Lightweight per-UID D-Bus session bus filter proxy for Direct vpnd units.

Forwards normal D-Bus traffic (including portals, notifications, and SCM_RIGHTS
file descriptors) unchanged while denying org.freedesktop.systemd1 calls that
create user scopes or migrate processes out of @direct_cgroups.
"""

import argparse
import array
import errno
import os
import selectors
import signal
import socket
import struct
import sys
from collections import deque
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple


BLOCKED_DEST = "org.freedesktop.systemd1"
BLOCKED_IFACES = frozenset({
    "org.freedesktop.systemd1.Manager",
    "org.freedesktop.systemd1.Scope",
    "org.freedesktop.systemd1.Unit",
    "org.freedesktop.systemd1.Service",
})
BLOCKED_MEMBERS = frozenset({
    "StartTransientUnit",
    "StartUnit",
    "StartUnitReplace",
    "AttachProcessesToUnit",
    "AttachProcesses",
    "RestartUnit",
    "ReloadOrRestartUnit",
    "EnqueueUnitJob",
})

MAX_DBUS_MESSAGE_BYTES = 128 * 1024 * 1024
MAX_CMSG_FDS = 64
RECV_CHUNK_BYTES = 65536


def resolve_unix_bus_path(addr: Optional[str], uid: Optional[int] = None) -> Optional[str]:
    """Extract unix:path=... from a DBUS_SESSION_BUS_ADDRESS string."""
    if addr:
        for entry in addr.split(";"):
            entry = entry.strip()
            if not entry.startswith("unix:"):
                continue
            params = entry[5:]
            for kv in params.split(","):
                if kv.startswith("path="):
                    val = kv[5:].strip()
                    # Unescape D-Bus address %xx sequences if any
                    if "%" in val:
                        out = bytearray()
                        i = 0
                        raw = val.encode("utf-8")
                        while i < len(raw):
                            if raw[i : i + 1] == b"%" and i + 2 < len(raw):
                                try:
                                    out.append(int(raw[i + 1 : i + 3], 16))
                                    i += 3
                                    continue
                                except ValueError:
                                    pass
                            out.append(raw[i])
                            i += 1
                        val = out.decode("utf-8", "replace")
                    if val:
                        return val
    if uid is not None:
        candidate = f"/run/user/{uid}/bus"
        if os.path.exists(candidate):
            return candidate
    return None


def _align(pos: int, boundary: int) -> int:
    return (pos + boundary - 1) & ~(boundary - 1)


def parse_dbus_message(buf: bytearray) -> Optional[Tuple[int, Dict[str, object]]]:
    """Parse one complete D-Bus message frame if enough bytes are buffered.

    Returns `(total_len, meta)` or `None` if more bytes are needed.
    Raises `ValueError` on malformed frame headers.
    """
    if len(buf) < 16:
        return None
    endian_byte = buf[0]
    if endian_byte == 0x6C:  # 'l'
        fmt = "<"
    elif endian_byte == 0x42:  # 'B'
        fmt = ">"
    else:
        raise ValueError(f"Invalid D-Bus endian byte: 0x{endian_byte:02x}")

    _endian, msg_type, flags, version, body_len, serial, fields_len = struct.unpack_from(
        fmt + "BBBBIII", buf, 0
    )
    if version != 1:
        raise ValueError(f"Unsupported D-Bus protocol version: {version}")

    hdr_end = 16 + fields_len
    body_start = _align(hdr_end, 8)
    total_len = body_start + body_len
    if total_len > MAX_DBUS_MESSAGE_BYTES or body_start < 16:
        raise ValueError(f"Invalid D-Bus message length: {total_len}")
    if len(buf) < total_len:
        return None

    headers: Dict[int, object] = {}
    pos = 16
    while pos < hdr_end:
        pos = _align(pos, 8)
        if pos >= hdr_end:
            break
        if pos + 3 > hdr_end:
            break
        code = buf[pos]
        sig_len = buf[pos + 1]
        pos += 2
        if pos + sig_len + 1 > hdr_end:
            break
        sig = bytes(buf[pos : pos + sig_len])
        pos += sig_len + 1

        if sig in (b"s", b"o"):
            pos = _align(pos, 4)
            if pos + 4 > hdr_end:
                break
            slen = struct.unpack_from(fmt + "I", buf, pos)[0]
            pos += 4
            if pos + slen + 1 > hdr_end:
                break
            headers[code] = bytes(buf[pos : pos + slen]).decode("utf-8", "replace")
            pos += slen + 1
        elif sig in (b"u", b"i", b"b"):
            pos = _align(pos, 4)
            if pos + 4 > hdr_end:
                break
            tchar = "i" if sig == b"i" else "I"
            headers[code] = struct.unpack_from(fmt + tchar, buf, pos)[0]
            pos += 4
        elif sig == b"g":
            if pos + 1 > hdr_end:
                break
            glen = buf[pos]
            pos += 1
            if pos + glen + 1 > hdr_end:
                break
            headers[code] = bytes(buf[pos : pos + glen]).decode("ascii", "replace")
            pos += glen + 1
        elif sig == b"y":
            if pos + 1 > hdr_end:
                break
            headers[code] = buf[pos]
            pos += 1
        elif sig in (b"n", b"q"):
            pos = _align(pos, 2)
            if pos + 2 > hdr_end:
                break
            pos += 2
        elif sig in (b"x", b"t", b"d"):
            pos = _align(pos, 8)
            if pos + 8 > hdr_end:
                break
            pos += 8
        else:
            break

    return total_len, {
        "endian": endian_byte,
        "fmt": fmt,
        "msg_type": msg_type,
        "flags": flags,
        "serial": serial,
        "path": headers.get(1, ""),
        "interface": headers.get(2, ""),
        "member": headers.get(3, ""),
        "destination": headers.get(6, ""),
        "unix_fds": int(headers.get(9, 0) or 0),
    }


def is_blocked_systemd_call(meta: Dict[str, object]) -> bool:
    """Return True if parsed D-Bus frame attempts systemd unit/scope escape."""
    if meta.get("msg_type") != 1:  # METHOD_CALL
        return False
    member = str(meta.get("member") or "")
    if member not in BLOCKED_MEMBERS:
        return False
    dest = str(meta.get("destination") or "")
    iface = str(meta.get("interface") or "")
    return dest == BLOCKED_DEST or iface in BLOCKED_IFACES


def build_dbus_error_reply(
    endian_byte: int,
    reply_serial: int,
    own_serial: int,
    error_name: str = "org.freedesktop.DBus.Error.AccessDenied",
    message: str = "Direct vpnd units cannot migrate processes into user systemd scopes",
    sender: str = "org.freedesktop.DBus",
) -> bytes:
    """Construct a wire-valid D-Bus ERROR message matching the caller's endianness."""
    fmt = "<" if endian_byte == 0x6C else ">"
    fields = bytearray()

    def _add_field(code: int, sig: bytes, writer) -> None:
        while len(fields) % 8 != 0:
            fields.append(0)
        fields.append(code)
        fields.append(len(sig))
        fields.extend(sig)
        fields.append(0)
        writer()

    def _write_str(target: bytearray, val: str) -> None:
        raw = val.encode("utf-8")
        while len(target) % 4 != 0:
            target.append(0)
        target.extend(struct.pack(fmt + "I", len(raw)))
        target.extend(raw)
        target.append(0)

    def _write_u32(target: bytearray, val: int) -> None:
        while len(target) % 4 != 0:
            target.append(0)
        target.extend(struct.pack(fmt + "I", val))

    def _write_sig(target: bytearray, val: bytes) -> None:
        target.append(len(val))
        target.extend(val)
        target.append(0)

    _add_field(4, b"s", lambda: _write_str(fields, error_name))
    _add_field(5, b"u", lambda: _write_u32(fields, reply_serial))
    _add_field(7, b"s", lambda: _write_str(fields, sender))
    _add_field(8, b"g", lambda: _write_sig(fields, b"s"))

    body = bytearray()
    _write_str(body, message)

    header = bytearray(
        struct.pack(
            fmt + "BBBBIII",
            endian_byte,
            3,  # ERROR
            0x01,  # NO_REPLY_EXPECTED
            1,  # protocol v1
            len(body),
            own_serial,
            len(fields),
        )
    )
    header.extend(fields)
    while len(header) % 8 != 0:
        header.append(0)
    header.extend(body)
    return bytes(header)


class _OutQueue:
    """Queued byte chunks + attached SCM_RIGHTS FDs for one outgoing socket."""

    def __init__(self) -> None:
        self.items: Deque[Tuple[memoryview, List[int]]] = deque()

    def append(self, data: bytes, fds: Optional[List[int]] = None) -> None:
        if not data and not fds:
            return
        self.items.append((memoryview(data), list(fds or [])))

    def has_pending(self) -> bool:
        return bool(self.items)

    def flush(self, sock: socket.socket) -> bool:
        """Flush buffered frames to `sock`. Returns False if socket closed/broken."""
        while self.items:
            view, fds = self.items[0]
            ancdata = []
            if fds:
                ancdata = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]
            try:
                sent = sock.sendmsg([view], ancdata)
            except BlockingIOError:
                return True
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return True
                return False
            if sent == 0:
                return False
            # Kernel accepted the cmsg FDs atomically with the first sendmsg > 0
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            fds.clear()
            if sent >= len(view):
                self.items.popleft()
            else:
                self.items[0] = (view[sent:], fds)
                return True
        return True

    def close_fds(self) -> None:
        for _, fds in self.items:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            fds.clear()
        self.items.clear()


class ProxySession:
    """Bidirectional D-Bus connection bridging one client socket and upstream."""

    def __init__(self, client_sock: socket.socket, upstream_sock: socket.socket) -> None:
        self.client_sock = client_sock
        self.upstream_sock = upstream_sock
        self.client_sock.setblocking(False)
        self.upstream_sock.setblocking(False)

        self.c2u_buf = bytearray()
        self.u2c_buf = bytearray()
        self.c2u_fds: Deque[int] = deque()
        self.u2c_fds: Deque[int] = deque()

        self.c2u_in_sasl = True
        self.c2u_seen_nul = False
        self.u2c_in_sasl = True
        self.next_reply_serial = 0x70000001
        self.closed = False

        self.to_upstream = _OutQueue()
        self.to_client = _OutQueue()

    def _close_deque_fds(self, q: Deque[int]) -> None:
        while q:
            fd = q.popleft()
            try:
                os.close(fd)
            except OSError:
                pass

    def close(self, sel: selectors.BaseSelector) -> None:
        if self.closed:
            return
        self.closed = True
        for sock in (self.client_sock, self.upstream_sock):
            try:
                sel.unregister(sock)
            except Exception:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._close_deque_fds(self.c2u_fds)
        self._close_deque_fds(self.u2c_fds)
        self.to_upstream.close_fds()
        self.to_client.close_fds()

    def _recv_into(self, sock: socket.socket, buf: bytearray, fds_q: Deque[int]) -> bool:
        cmsg_space = socket.CMSG_SPACE(MAX_CMSG_FDS * array.array("i").itemsize)
        while True:
            try:
                data, ancdata, flags, _ = sock.recvmsg(RECV_CHUNK_BYTES, cmsg_space)
            except BlockingIOError:
                return True
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return True
                return False
            if not data:
                return False
            buf.extend(data)
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    arr = array.array("i")
                    usable = len(cmsg_data) - (len(cmsg_data) % arr.itemsize)
                    arr.frombytes(cmsg_data[:usable])
                    fds_q.extend(arr)
            if flags & getattr(socket, "MSG_CTRUNC", 0):
                return False
            if len(data) < RECV_CHUNK_BYTES:
                return True

    def _process_c2u(self) -> bool:
        while self.c2u_in_sasl and self.c2u_buf:
            if not self.c2u_seen_nul:
                if self.c2u_buf[0] != 0:
                    return False
                del self.c2u_buf[0]
                self.c2u_seen_nul = True
                self.to_upstream.append(b"\x00")
                continue
            nl = self.c2u_buf.find(b"\r\n")
            if nl < 0:
                break
            line = bytes(self.c2u_buf[:nl])
            raw_line = bytes(self.c2u_buf[: nl + 2])
            del self.c2u_buf[: nl + 2]
            self.to_upstream.append(raw_line)
            if line == b"BEGIN":
                self.c2u_in_sasl = False
                break

        if self.c2u_in_sasl:
            return True

        while self.c2u_buf:
            try:
                parsed = parse_dbus_message(self.c2u_buf)
            except ValueError:
                return False
            if parsed is None:
                break
            total_len, meta = parsed
            fd_count = int(meta["unix_fds"])
            if len(self.c2u_fds) < fd_count:
                # FDs should already be delivered with the header, wait briefly if split
                break
            msg_fds = [self.c2u_fds.popleft() for _ in range(fd_count)]
            raw_msg = bytes(self.c2u_buf[:total_len])
            del self.c2u_buf[:total_len]

            if is_blocked_systemd_call(meta):
                for fd in msg_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if (int(meta["flags"]) & 0x01) == 0:
                    err_frame = build_dbus_error_reply(
                        endian_byte=int(meta["endian"]),
                        reply_serial=int(meta["serial"]),
                        own_serial=self.next_reply_serial,
                    )
                    self.next_reply_serial = (self.next_reply_serial + 1) & 0x7FFFFFFF
                    if self.next_reply_serial < 0x70000001:
                        self.next_reply_serial = 0x70000001
                    self.to_client.append(err_frame)
            else:
                self.to_upstream.append(raw_msg, msg_fds)
        return True

    def _process_u2c(self) -> bool:
        while self.u2c_in_sasl and self.u2c_buf:
            if not self.c2u_in_sasl and self.u2c_buf[0] in (0x6C, 0x42):
                if len(self.u2c_buf) < 2:
                    break
                if self.u2c_buf[1] in (1, 2, 3, 4):
                    self.u2c_in_sasl = False
                    break
            nl = self.u2c_buf.find(b"\r\n")
            if nl < 0:
                break
            raw_line = bytes(self.u2c_buf[: nl + 2])
            del self.u2c_buf[: nl + 2]
            self.to_client.append(raw_line)

        if self.u2c_in_sasl:
            return True

        while self.u2c_buf:
            try:
                parsed = parse_dbus_message(self.u2c_buf)
            except ValueError:
                return False
            if parsed is None:
                break
            total_len, meta = parsed
            fd_count = int(meta["unix_fds"])
            if len(self.u2c_fds) < fd_count:
                break
            msg_fds = [self.u2c_fds.popleft() for _ in range(fd_count)]
            raw_msg = bytes(self.u2c_buf[:total_len])
            del self.u2c_buf[:total_len]
            self.to_client.append(raw_msg, msg_fds)
        return True

    def update_selector(self, sel: selectors.BaseSelector) -> None:
        if self.closed:
            return
        c_events = selectors.EVENT_READ | (selectors.EVENT_WRITE if self.to_client.has_pending() else 0)
        u_events = selectors.EVENT_READ | (selectors.EVENT_WRITE if self.to_upstream.has_pending() else 0)
        sel.modify(self.client_sock, c_events, ("c", self))
        sel.modify(self.upstream_sock, u_events, ("u", self))

    def handle_event(self, role: str, mask: int, sel: selectors.BaseSelector) -> None:
        if self.closed:
            return
        if role == "c":
            if mask & selectors.EVENT_READ:
                if not self._recv_into(self.client_sock, self.c2u_buf, self.c2u_fds):
                    self.close(sel)
                    return
                if not self._process_c2u():
                    self.close(sel)
                    return
            if mask & selectors.EVENT_WRITE:
                if not self.to_client.flush(self.client_sock):
                    self.close(sel)
                    return
        else:
            if mask & selectors.EVENT_READ:
                if not self._recv_into(self.upstream_sock, self.u2c_buf, self.u2c_fds):
                    self.close(sel)
                    return
                if not self._process_u2c():
                    self.close(sel)
                    return
            if mask & selectors.EVENT_WRITE:
                if not self.to_upstream.flush(self.upstream_sock):
                    self.close(sel)
                    return

        # Opportunistic immediate write flush after processing inbound frames
        if self.to_upstream.has_pending() and not self.to_upstream.flush(self.upstream_sock):
            self.close(sel)
            return
        if self.to_client.has_pending() and not self.to_client.flush(self.client_sock):
            self.close(sel)
            return

        self.update_selector(sel)


class DBusFilterServer:
    """Accept loop serving filtered D-Bus session sockets."""

    def __init__(self, listen_path: str, upstream_path: str) -> None:
        self.listen_path = listen_path
        self.upstream_path = upstream_path
        self.sel = selectors.DefaultSelector()
        self.sessions: List[ProxySession] = []
        self.running = True

        lp = Path(self.listen_path)
        lp.parent.mkdir(parents=True, exist_ok=True)
        if lp.exists() or lp.is_symlink():
            lp.unlink()

        self.server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server_sock.setblocking(False)
        self.server_sock.bind(self.listen_path)
        os.chmod(self.listen_path, 0o600)
        self.server_sock.listen(64)
        self.sel.register(self.server_sock, selectors.EVENT_READ, ("accept", self))

    def step(self, timeout: float = 0.5) -> None:
        for key, mask in self.sel.select(timeout=timeout):
            role, obj = key.data
            if role == "accept":
                self._accept_all()
            else:
                sess: ProxySession = obj
                sess.handle_event(role, mask, self.sel)
        if self.sessions:
            self.sessions = [s for s in self.sessions if not s.closed]

    def _accept_all(self) -> None:
        while True:
            try:
                client_sock, _ = self.server_sock.accept()
            except BlockingIOError:
                break
            except OSError:
                break

            try:
                upstream_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                upstream_sock.connect(self.upstream_path)
            except OSError:
                try:
                    client_sock.close()
                except OSError:
                    pass
                continue

            sess = ProxySession(client_sock, upstream_sock)
            self.sel.register(sess.client_sock, selectors.EVENT_READ, ("c", sess))
            self.sel.register(sess.upstream_sock, selectors.EVENT_READ, ("u", sess))
            self.sessions.append(sess)

    def serve_forever(self) -> None:
        while self.running:
            self.step(timeout=0.5)

    def close(self) -> None:
        self.running = False
        for s in list(self.sessions):
            s.close(self.sel)
        self.sessions.clear()
        try:
            self.sel.unregister(self.server_sock)
        except Exception:
            pass
        try:
            self.server_sock.close()
        except OSError:
            pass
        self.sel.close()
        try:
            if os.path.exists(self.listen_path):
                os.unlink(self.listen_path)
        except OSError:
            pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="vpnd Direct D-Bus scope-migration filter proxy")
    parser.add_argument("--listen", required=True, help="Unix socket path to listen on")
    parser.add_argument("--upstream", required=True, help="Upstream user D-Bus Unix socket path")
    args = parser.parse_args(argv)

    server = DBusFilterServer(args.listen, args.upstream)

    def _stop(_sig, _frame) -> None:
        server.running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever()
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
