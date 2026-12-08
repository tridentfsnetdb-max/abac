"""Dynamic, rootless ABAC network proxy and namespace bridge.

The bridge is intended to run inside a Bubblewrap ``--unshare-net``
namespace.  It has loopback access only and forwards HTTP CONNECT/SOCKS5
requests over a Unix socket to :class:`ABACNetworkProxy`, which owns the
external sockets and asks Cedar before opening each connection.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import subprocess
import sys
import threading
from urllib.parse import urlsplit
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional
from .manager import ABACManager
from .context import caller_context
from .identity import IdentityError

logger = logging.getLogger("abac_network")

MAX_FRAME = 64 * 1024
MAX_HEADER = 64 * 1024
MAX_HOST = 253
MAX_PORT = 65535
DEFAULT_CONNECT_TIMEOUT = 10.0


class NetworkProxyError(RuntimeError):
    """Raised when the network proxy cannot safely process a request."""


@dataclass(frozen=True)
class NetworkRequest:
    domain: Optional[str]
    ip: Optional[str]
    port: int
    protocol: str = "tcp"

    def context(self) -> dict[str, Any]:
        context: dict[str, Any] = {
            "destination_port": self.port,
            "protocol": self.protocol,
            "direction": "egress",
        }
        if self.domain:
            context["domain"] = normalize_domain(self.domain)
        if self.ip:
            context["destination_ip"] = {
                "__extn": {"fn": "ip", "arg": normalize_ip(self.ip)}
            }
        return context


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise NetworkProxyError("destination domain must be a string")
    value = value.strip().rstrip(".").lower()
    if not value or len(value) > MAX_HOST or "\x00" in value:
        raise NetworkProxyError("invalid destination domain")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise NetworkProxyError("invalid destination domain") from exc
    labels = value.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           or not re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
        raise NetworkProxyError("invalid destination domain")
    return value


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise NetworkProxyError("invalid destination IP") from exc


def normalize_port(value: Any) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise NetworkProxyError("invalid destination port") from exc
    if not 1 <= port <= MAX_PORT:
        raise NetworkProxyError("destination port must be between 1 and 65535")
    return port


def parse_destination(host: str, port: Any) -> tuple[Optional[str], Optional[str], int]:
    port = normalize_port(port)
    try:
        return None, normalize_ip(host), port
    except NetworkProxyError:
        return normalize_domain(host), None, port


def cedar_result_allowed(result: Any) -> bool:
    return getattr(result, "decision", "Deny") == "Allow" and not getattr(result, "errors", ())


class ABACNetworkProxy:
    """External egress proxy.  It is deliberately separate from Cedar Agent."""

    def __init__(
        self,
        abac_engine: ABACManager,
        agent_id: str,
        context_attrs: Optional[Mapping[str, Any]] = None,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        identity_controller=None,
    ):
        self.abac_engine = abac_engine
        self.agent_id = agent_id
        self.context_attrs = caller_context(context_attrs)
        self.connect_timeout = connect_timeout
        self.identity_controller = identity_controller
        self._client_tasks: set[asyncio.Task[Any]] = set()
        self._client_writers: set[asyncio.StreamWriter] = set()

    async def serve(self, socket_path: str) -> None:
        path = Path(socket_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if path.exists():
                if not path.is_socket():
                    raise NetworkProxyError(f"proxy path is not a socket: {path}")
                path.unlink()
            server = await asyncio.start_unix_server(self._tracked_handle_client, path=str(path))
            os.chmod(path, 0o600)
        except OSError as exc:
            raise NetworkProxyError(f"unable to bind network proxy socket: {exc}") from exc
        try:
            await server.serve_forever()
        finally:
            server.close()
            await server.wait_closed()
            tasks = tuple(self._client_tasks)
            for writer in tuple(self._client_writers):
                writer.close()
            for task in tasks:
                task.cancel()

    async def _tracked_handle_client(self, reader: asyncio.StreamReader,
                                     writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        self._client_writers.add(writer)
        try:
            if self.identity_controller is None:
                await self._handle_client(reader, writer)
            else:
                try:
                    with self.identity_controller.operation():
                        await self._handle_client(reader, writer)
                except IdentityError as exc:
                    # Consume the request before closing, otherwise unread socket data
                    # can turn the framed denial into a connection reset.
                    try:
                        await asyncio.wait_for(read_frame(reader), 2)
                        await write_frame(writer, {"allow": False, "error": str(exc)})
                    except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                            NetworkProxyError):
                        pass
        finally:
            writer.close()
            if task is not None:
                self._client_tasks.discard(task)
            self._client_writers.discard(writer)

    async def _handle_client(self, reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter) -> None:
        try:
            request = await read_frame(reader)
            if request.get("protocol") != "tcp":
                raise NetworkProxyError("only TCP proxy connections are supported")
            domain = request.get("domain")
            ip = request.get("ip")
            if domain:
                domain = normalize_domain(domain)
            if ip:
                ip = normalize_ip(ip)
            if not domain and not ip:
                raise NetworkProxyError("proxy request needs a domain or IP")
            network_request = NetworkRequest(domain, ip, normalize_port(request.get("port")))
            destination = await self._authorize_and_connect(network_request)
            await write_frame(writer, {"allow": True})
            await relay(reader, writer, destination)
        except Exception as exc:
            logger.info("network proxy denied request: %s", exc)
            try:
                await write_frame(writer, {"allow": False, "error": str(exc)[:512]})
            except (ConnectionError, OSError):
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _authorize_and_connect(self, request: NetworkRequest):
        snapshot = self.identity_controller.operation_snapshot if self.identity_controller else None
        if self.identity_controller and snapshot is None:
            raise NetworkProxyError("no active scoped network operation")
        agent_id = snapshot.agent_id if snapshot else self.agent_id
        domain = request.domain
        addresses: list[str]
        if domain:
            # Network actions have their own Cedar context schema.  Do not
            # leak unrelated agent attributes (for example ``time``/``ip``)
            # into it. The manager adds host-generated environment facts.
            resolve_context = {"domain": domain, "direction": "egress"}
            resolve = await asyncio.to_thread(
                self.abac_engine.authorize,
                agent_id,
                "network-egress",
                "resolve",
                resolve_context,
            )
            if not cedar_result_allowed(resolve):
                raise NetworkProxyError("Cedar denied domain resolution")
            infos = await asyncio.get_running_loop().run_in_executor(
                None, lambda: socket.getaddrinfo(
                    domain, request.port, type=socket.SOCK_STREAM,
                    proto=socket.IPPROTO_TCP,
                )
            )
            addresses = list(dict.fromkeys(info[4][0] for info in infos))
        else:
            addresses = [request.ip]  # type: ignore[list-item]

        last_error: Optional[Exception] = None
        for ip in addresses:
            connect_request = NetworkRequest(domain, ip, request.port, request.protocol)
            context = connect_request.context()
            result = await asyncio.to_thread(
                self.abac_engine.authorize,
                agent_id,
                "network-egress",
                "connect",
                context,
            )
            if not cedar_result_allowed(result):
                last_error = NetworkProxyError("Cedar denied destination")
                continue
            try:
                connection = await asyncio.wait_for(
                    asyncio.open_connection(ip, request.port), self.connect_timeout
                )
                if snapshot and self.identity_controller.snapshot is not snapshot:
                    connection[1].close()
                    await connection[1].wait_closed()
                    raise NetworkProxyError("identity changed while establishing connection")
                return connection
            except (OSError, asyncio.TimeoutError) as exc:
                last_error = exc
        if isinstance(last_error, NetworkProxyError):
            raise last_error
        if last_error is not None:
            raise NetworkProxyError(f"destination connection failed: {last_error}") from last_error
        raise NetworkProxyError("no destination address found")

    async def close_connections(self):
        tasks = tuple(self._client_tasks)
        for writer in tuple(self._client_writers):
            writer.close()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


class ScopedProxyServer:
    """Host-side proxy loop sharing the identity controller, outside the sandbox."""

    def __init__(self, engine, controller, socket_path):
        self.controller = controller
        self.socket_path = socket_path
        self.proxy = ABACNetworkProxy(engine, "inactive", identity_controller=controller)
        self.loop = None
        self.error = None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        async def serve():
            self.loop = asyncio.get_running_loop()
            self.ready.set()
            self.task = asyncio.create_task(self.proxy.serve(self.socket_path))
            try:
                await self.task
            except asyncio.CancelledError:
                pass
        try:
            asyncio.run(serve())
        except Exception as exc:
            self.error = exc
            self.controller.block(f"scoped proxy failed: {exc}")

    def start(self):
        self.thread.start()
        if not self.ready.wait(5):
            raise NetworkProxyError("scoped proxy loop did not start")
        self.controller.add_close_hook(self.close_connections)

    def close_connections(self):
        if self.loop is None or self.loop.is_closed():
            raise NetworkProxyError("scoped proxy loop unavailable")
        future = asyncio.run_coroutine_threadsafe(self.proxy.close_connections(), self.loop)
        future.result(timeout=self.controller.transition_timeout)

    def close(self):
        if self.loop and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self.task.cancel)
        self.thread.join(timeout=2)


async def relay(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream: tuple[asyncio.StreamReader, asyncio.StreamWriter],
) -> None:
    upstream_reader, upstream_writer = upstream

    async def copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(64 * 1024)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            try:
                writer.write_eof()
            except (AttributeError, OSError, RuntimeError):
                pass

    tasks = {
        asyncio.create_task(copy(client_reader, upstream_writer)),
        asyncio.create_task(copy(upstream_reader, client_writer)),
    }
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        upstream_writer.close()
        try:
            await upstream_writer.wait_closed()
        except (ConnectionError, OSError):
            pass


async def read_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    header = await reader.readexactly(4)
    length = struct.unpack("!I", header)[0]
    if not 0 < length <= MAX_FRAME:
        raise NetworkProxyError("invalid proxy request frame")
    try:
        value = json.loads((await reader.readexactly(length)).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkProxyError("invalid proxy request JSON") from exc
    if not isinstance(value, dict):
        raise NetworkProxyError("proxy request must be an object")
    return value


async def write_frame(writer: asyncio.StreamWriter, value: Mapping[str, Any]) -> None:
    body = json.dumps(dict(value), separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME:
        raise NetworkProxyError("proxy response is too large")
    writer.write(struct.pack("!I", len(body)) + body)
    await writer.drain()


class ProxyBridge:
    """Loopback proxy inside the isolated namespace."""

    def __init__(self, upstream_socket: str):
        self.upstream_socket = upstream_socket
        self._client_tasks: set[asyncio.Task[Any]] = set()
        self._client_writers: set[asyncio.StreamWriter] = set()

    async def serve(self, host: str, port: int, announce: bool = False) -> None:
        server = await asyncio.start_server(self._tracked_handle_client, host, port)
        sockets = server.sockets or []
        actual = sockets[0].getsockname()[1] if sockets else port
        if announce:
            print(actual, flush=True)
        try:
            await server.serve_forever()
        finally:
            server.close()
            await server.wait_closed()
            tasks = tuple(self._client_tasks)
            for writer in tuple(self._client_writers):
                writer.close()
            for task in tasks:
                task.cancel()

    async def _tracked_handle_client(self, reader: asyncio.StreamReader,
                                     writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        self._client_writers.add(writer)
        try:
            await self._handle_client(reader, writer)
        finally:
            if task is not None:
                self._client_tasks.discard(task)
            self._client_writers.discard(writer)

    async def _handle_client(self, reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter) -> None:
        is_socks = False
        established = False

        def set_established():
            nonlocal established
            established = True

        try:
            first = await reader.readexactly(1)
            if first[0] == 5:
                is_socks = True
                await self._socks5(first, reader, writer, set_established)
            else:
                await self._http(first, reader, writer, set_established)
        except Exception as exc:
            logger.warning("network bridge rejected request: %s", exc)
            try:
                if not established and not is_socks:
                    status = 403 if "denied" in str(exc).lower() else 502
                    reason = "Forbidden" if status == 403 else "Bad Gateway"
                    body = f"{status} {reason}: {exc}\r\n".encode("utf-8")
                    writer.write(
                        f"HTTP/1.1 {status} {reason}\r\n"
                        f"Content-Type: text/plain; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n".encode("latin-1")
                        + body
                    )
                    await writer.drain()
                elif not established and is_socks:
                    rep = (
                        b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"
                        if "denied" in str(exc).lower()
                        else b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"
                    )
                    writer.write(rep)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass

    async def _socks5(self, first: bytes, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter,
                      on_established: Optional[Callable[[], None]] = None) -> None:
        version = first[0]
        if version != 5:
            raise NetworkProxyError("unsupported SOCKS version")
        methods = await reader.readexactly((await reader.readexactly(1))[0])
        if 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            raise NetworkProxyError("SOCKS authentication is not supported")
        writer.write(b"\x05\x00")
        await writer.drain()
        header = await reader.readexactly(4)
        if header[1] != 1:
            raise NetworkProxyError("only SOCKS CONNECT is supported")
        atyp = header[3]
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        elif atyp == 3:
            length = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(length)).decode("idna")
        else:
            raise NetworkProxyError("unsupported SOCKS address type")
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        domain, ip, port = parse_destination(host, port)
        upstream = await self._connect_outer(domain, ip, port)
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        if on_established is not None:
            on_established()
        await relay(reader, writer, upstream)

    async def _http(self, first: bytes, reader: asyncio.StreamReader,
                    writer: asyncio.StreamWriter,
                    on_established: Optional[Callable[[], None]] = None) -> None:
        raw = first + await reader.readuntil(b"\r\n\r\n")
        if len(raw) > MAX_HEADER:
            raise NetworkProxyError("proxy headers are too large")
        lines = raw.decode("latin-1").split("\r\n")
        if not lines or not lines[0]:
            raise NetworkProxyError("invalid HTTP proxy request")
        parts = lines[0].split(" ", 2)
        if len(parts) != 3:
            raise NetworkProxyError("invalid HTTP proxy request line")

        if parts[0] == "CONNECT":
            target = parts[1]
            if ":" not in target:
                raise NetworkProxyError("CONNECT target must include a port")
            host, port = target.rsplit(":", 1)
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            domain, ip, port = parse_destination(host, port)
            upstream = await self._connect_outer(domain, ip, port)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            if on_established is not None:
                on_established()
            await relay(reader, writer, upstream)
            return

        method, target, version = parts
        parsed = urlsplit(target)
        if parsed.scheme != "http" or not parsed.hostname:
            raise NetworkProxyError("HTTP proxy requests need an absolute http URL")
        host = parsed.hostname
        port = parsed.port or 80
        domain, ip, port = parse_destination(host, port)
        upstream = await self._connect_outer(domain, ip, port)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        forwarded = [f"{method} {path} {version}"]
        for line in lines[1:]:
            if line and not line.lower().startswith("proxy-"):
                forwarded.append(line)
        writer_upstream = upstream[1]
        writer_upstream.write(("\r\n".join(forwarded) + "\r\n\r\n").encode("latin-1"))
        await writer_upstream.drain()
        await writer.drain()
        if on_established is not None:
            on_established()
        await relay(reader, writer, upstream)

    async def _connect_outer(self, domain: Optional[str], ip: Optional[str], port: int):
        reader, writer = await asyncio.open_unix_connection(self.upstream_socket)
        await write_frame(writer, {
            "protocol": "tcp", "domain": domain, "ip": ip, "port": port,
        })
        response = await read_frame(reader)
        if response.get("allow") is not True:
            writer.close()
            await writer.wait_closed()
            raise NetworkProxyError(response.get("error", "network access denied"))
        return reader, writer


def _engine_from_environment() -> ABACManager:
    return ABACManager()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="abac-network", description="Rootless ABAC network proxy")
    subparsers = parser.add_subparsers(dest="mode", required=True)
    proxy = subparsers.add_parser("proxy")
    proxy.add_argument("--socket", required=True)
    proxy.add_argument("--agent-id", required=True)
    proxy.add_argument("--context", default="{}")
    bridge = subparsers.add_parser("bridge")
    bridge.add_argument("--socket", required=True)
    bridge.add_argument("--host", default="127.0.0.1")
    bridge.add_argument("--port", type=int, default=0)
    run = subparsers.add_parser("run")
    run.add_argument("--socket", required=True)
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=0)
    run.add_argument("command", nargs=argparse.REMAINDER)
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in ("abac.network", "abac-network"):
        argv = argv[1:]
    args = parser.parse_args(argv)

    if args.mode == "proxy":
        try:
            context = json.loads(args.context)
        except json.JSONDecodeError as exc:
            parser.error(f"invalid --context JSON: {exc}")
        asyncio.run(ABACNetworkProxy(_engine_from_environment(), args.agent_id, context).serve(args.socket))
        return 0
    if args.mode == "run":
        if not args.command or args.command[0] != "--":
            parser.error("run requires -- followed by the child command")
        command = args.command[1:]
        bridge = subprocess.Popen([
                sys.executable, "-m", "abac.network", "bridge",
                "--socket", args.socket, "--host", args.host,
                "--port", str(args.port),
        ], stdout=subprocess.PIPE, stderr=None, text=True, cwd="/app" if os.path.isdir("/app") else None)
        try:
            if bridge.stdout is None:
                raise NetworkProxyError("network bridge did not expose a port")
            line = bridge.stdout.readline().strip()
            if not line.isdigit():
                raise NetworkProxyError("network bridge failed to start")
            proxy_url = f"http://{args.host}:{line}"
            child_env = os.environ.copy()
            child_env.update({
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "ALL_PROXY": proxy_url,
                "http_proxy": proxy_url,
                "https_proxy": proxy_url,
                "all_proxy": proxy_url,
                # Even loopback destinations must use the bridge: the child
                # namespace cannot reach host services directly.
                "NO_PROXY": "",
                "no_proxy": "",
            })
            return subprocess.run(command, env=child_env).returncode
        finally:
            bridge.terminate()
            try:
                bridge.wait(timeout=2)
            except subprocess.TimeoutExpired:
                bridge.kill()
                bridge.wait()
    asyncio.run(ProxyBridge(args.socket).serve(args.host, args.port, announce=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
