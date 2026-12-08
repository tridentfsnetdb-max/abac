"""Host-owned identity snapshots and a private, session-bound control channel."""

from __future__ import annotations

import contextvars
import hmac
import json
import logging
import os
import secrets
import socket
import struct
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from .context import caller_context

logger = logging.getLogger("abac_audit")
_operation = contextvars.ContextVar("abac_identity_operation", default=None)
_MAX_FRAME = 64 * 1024


class IdentityError(RuntimeError):
    """The runtime cannot safely activate or retain an identity."""

    # Report identity activation, control channel, or lifecycle failures.

@dataclass(frozen=True)
class IdentitySnapshot:
    # Keep agent identity, context, invocation, and generation together as frozen data.
    agent_id: str       # Agent whose permissions apply to this snapshot.
    context_json: str   # JSON-encoded attributes used during policy evaluation.
    invocation_id: str  # Identifier of the agent invocation owning this identity.
    generation: int     # Counter advanced on each identity transition to separate cache entries.

    @property
    def context(self):
        # Decode a fresh context dictionary from the stored JSON.
        return json.loads(self.context_json)


def _receive(sock):
    # Read one length-prefixed JSON object within the frame size limit.
    def exact(size):
        # Collect the requested byte count even when socket reads are partial.
        data = bytearray()
        while len(data) < size:
            part = sock.recv(size - len(data))
            if not part:
                raise EOFError("identity control session closed")
            data.extend(part)
        return data

    size = struct.unpack("!I", exact(4))[0]
    if not 0 < size <= _MAX_FRAME:
        raise IdentityError("invalid identity control frame")
    value = json.loads(exact(size))
    if not isinstance(value, dict):
        raise IdentityError("identity control request must be an object")
    return value


def _send(sock, value):
    # Send a JSON message preceded by its four-byte length.
    data = json.dumps(value, allow_nan=False).encode()
    if len(data) > _MAX_FRAME:
        raise IdentityError("identity control frame too large")
    sock.sendall(struct.pack("!I", len(data)) + data, getattr(socket, "MSG_NOSIGNAL", 0))


class IdentityController:
    """Lives outside the sandbox; transition acknowledgements fence actual I/O."""

    # Own the active identity and coordinate changes with filesystem and network I/O.
    def __init__(self, *, transition_timeout=10.0, audit_logs=True):
        # Initialize control credentials, identity state, and synchronization primitives.
        self.token = secrets.token_hex(32)              # Secret required to authenticate control-socket clients.
        self.transition_timeout = transition_timeout    # Maximum wait for in-flight operations during a handoff.
        self.audit_logs = audit_logs                    # Whether to emit identity lifecycle events.
        self._condition = threading.Condition()         # Protects identity state and tracks active operations.
        self._transition = threading.Lock()             # Serializes identity handoffs.
        self._snapshot = None                           # Currently active agent identity, or None while inactive.
        self._generation = 0                            # Increases on each handoff to distinguish identity periods.
        self._operations = 0                            # Number of protected operations currently in flight.
        self._blocked = None                            # Failure reason that permanently denies new operations.
        self._close_hooks = []                          # Callbacks that close identity-bound connections on handoff.
        self._server = None                             # Listening Unix control socket.
        self._session = None                            # Authenticated client socket for the current control session.
        self._stopping = threading.Event()              # Signals the control server to shut down.
        self._reader_server = None
        self._reader_path = None

    @classmethod
    def fixed(cls, agent_id, context=None, *, audit_logs=True):
        """Supply a permanently active identity to a fixed-agent enforcer."""
        controller = cls(audit_logs=False)
        # Create a controller with one active identity for a fixed-agent runtime.
        controller.transition(agent_id, context, secrets.token_hex(16))
        controller.audit_logs = audit_logs
        return controller

    def audit(self, event, snapshot=None, **details):
        # Log identity lifecycle events when auditing is enabled.
        if self.audit_logs:
            logger.info("ABAC_LIFECYCLE %s", json.dumps({
                "event": event, "agent_id": getattr(snapshot, "agent_id", None),
                "invocation_id": getattr(snapshot, "invocation_id", None),
                "generation": getattr(snapshot, "generation", self._generation),
                **details,
            }))

    @property
    def snapshot(self):
        # Read the currently active identity under the state lock.
        with self._condition:
            return self._snapshot

    @property
    def operation_snapshot(self):
        # Return the identity pinned to this execution context for this controller.
        owner, snapshot = _operation.get() or (None, None)
        return snapshot if owner is self else None

    @contextmanager
    def operation(self):
        # Pin the active agent identity until this I/O operation finishes.
        with self._condition:
            if self._snapshot is None or self._blocked:
                raise IdentityError("no active scoped identity")
            snapshot = self._snapshot
            self._operations += 1
        token = _operation.set((self, snapshot))
        try:
            yield snapshot
        finally:
            _operation.reset(token)
            with self._condition:
                self._operations -= 1
                self._condition.notify_all()

    def add_close_hook(self, hook):
        # Register connection cleanup to run when identities change or access is blocked.
        self._close_hooks.append(hook)

    def transition(self, agent_id=None, context=None, invocation_id=None):
        # Stop new I/O, close connections, drain operations, then activate or clear identity.
        if context is not None and not isinstance(context, dict):
            raise IdentityError("identity context must be an object")
        try:
            context_json = json.dumps(caller_context(context), sort_keys=True, allow_nan=False)
        except ValueError as exc:
            raise IdentityError(str(exc)) from exc
        if agent_id is not None and (not isinstance(agent_id, str) or not agent_id.strip()
                                     or not isinstance(invocation_id, str) or not invocation_id):
            raise IdentityError("invalid scoped identity")
        with self._transition:
            with self._condition:
                if self._blocked:
                    raise IdentityError(self._blocked)
                outgoing = self._snapshot
                self._snapshot = None  # Stop admission before closing and draining.
            try:
                for hook in self._close_hooks:
                    hook()
                deadline = time.monotonic() + self.transition_timeout
                with self._condition:
                    while self._operations:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise IdentityError("in-flight enforcement operations did not finish")
                        self._condition.wait(remaining)
                    self._generation += 1
                    if agent_id is not None:
                        self._snapshot = IdentitySnapshot(
                            agent_id, context_json, invocation_id, self._generation)
            except BaseException as exc:
                self.block(str(exc))
                raise
            self.audit("deactivate", outgoing)
            self.audit("activate" if agent_id else "inactive", self.snapshot)
            return self._generation

    def block(self, reason):
        # Revoke identity and close connections, preventing further protected I/O.
        with self._condition:
            self._blocked = str(reason)
            self._snapshot = None
            self._condition.notify_all()
        self.audit("blocked", reason=str(reason))
        # Close sockets even when work cannot be drained. New I/O is already denied.
        for hook in self._close_hooks:
            try:
                hook()
            except Exception:
                logger.exception("Unable to close scoped connections")

    def start(self, path):
        # Start the Unix control socket listener in a background thread.
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(path)
        os.chmod(path, 0o600)
        self._server.listen(4)
        self._server.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        # Authenticate each control session and handle its identity requests.
        while not self._stopping.is_set():
            try:
                conn, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            authenticated = False
            try:
                conn.settimeout(2)
                hello = _receive(conn)
                supplied = hello.get("token")
                if (hello.get("op") != "hello" or not isinstance(supplied, str)
                        or not hmac.compare_digest(supplied, self.token)):
                    raise IdentityError("invalid control credentials")
                authenticated = True
                self._session = conn
                # Keep the authenticated session, but refuse all new connections.
                self._server.close()
                conn.settimeout(None)
                _send(conn, {"ok": True})
                while not self._stopping.is_set():
                    request = _receive(conn)
                    op = request.get("op")
                    if op == "activate":
                        generation = self.transition(request["agent_id"], request["context"],
                                                     request["invocation_id"])
                        _send(conn, {"ok": True, "generation": generation})
                    elif op == "deactivate":
                        generation = self.transition()
                        _send(conn, {"ok": True, "generation": generation})
                    elif op == "block":
                        self.block(request.get("reason", "client cleanup failed"))
                        _send(conn, {"ok": True})
                    elif op == "check":
                        snapshot = self.snapshot
                        valid = snapshot is not None and snapshot.invocation_id == request.get("invocation_id")
                        _send(conn, {"ok": valid, "error": "inactive or blocked invocation"})
                    elif op == "audit":
                        self.audit(request.get("event", "client"), self.snapshot,
                                   details=request.get("details"))
                        _send(conn, {"ok": True})
                    else:
                        raise IdentityError("unknown identity control operation")
            except (Exception, EOFError) as exc:
                if authenticated and not self._stopping.is_set():
                    self.block(f"identity control session lost: {exc}")
                try:
                    _send(conn, {"ok": False, "error": str(exc)})
                except Exception:
                    pass
            finally:
                conn.close()
                self._session = None
            if authenticated:
                return

    def start_reader(self, path, postgres_uid):
        """Expose snapshots to the PostgreSQL OS user, never control authority.

        A separate listener remains available during the persistent control
        session. The provisioned parent group controls access (socket mode 0660).
        Existing paths are never unlinked at startup.
        """
        if self._reader_server is not None:
            raise IdentityError("identity reader already started")
        if type(postgres_uid) is not int or postgres_uid < 0:
            raise ValueError("postgres_uid must be a non-negative integer")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(path)
            self._reader_path = path
            self._reader_inode = os.lstat(path).st_ino
            os.chmod(path, 0o660)
            server.listen(16)
            server.settimeout(0.1)
        except BaseException:
            server.close()
            self._unlink_reader()
            raise
        self._reader_server = server
        self._reader_thread = threading.Thread(
            target=self._serve_reader, args=(postgres_uid,), daemon=True)
        self._reader_thread.start()

    def _serve_reader(self, postgres_uid):
        while not self._stopping.is_set():
            try:
                conn, _ = self._reader_server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(1)
                    credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    _, uid, _ = struct.unpack("3i", credentials)
                    if uid != postgres_uid:
                        _send(conn, {"ok": False, "error": "unauthorized identity reader"})
                        continue
                    if _receive(conn) != {"op": "snapshot"}:
                        _send(conn, {"ok": False, "error": "read-only identity endpoint"})
                        continue
                    snapshot = self.snapshot
                    if snapshot is None:
                        _send(conn, {"ok": False, "error": "no active identity"})
                    else:
                        _send(conn, {"ok": True, "agent_id": snapshot.agent_id,
                                     "invocation_id": snapshot.invocation_id,
                                     "generation": snapshot.generation})
                except (OSError, EOFError, ValueError, IdentityError):
                    # Reader failures must not revoke the application control session.
                    continue

    def _unlink_reader(self):
        if self._reader_path:
            try:
                if os.lstat(self._reader_path).st_ino == self._reader_inode:
                    os.unlink(self._reader_path)
            except FileNotFoundError:
                pass
            self._reader_path = None

    def close(self):
        # Block access, close control sockets, and wait briefly for the server to stop.
        if self._stopping.is_set():
            return
        self._stopping.set()
        self.block("managed runtime stopped")
        for sock in (self._session, self._server, self._reader_server):
            if sock:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()
        if hasattr(self, "_thread"):
            self._thread.join(timeout=2)
        if hasattr(self, "_reader_thread"):
            self._reader_thread.join(timeout=2)
        self._unlink_reader()


class IdentityClient:
    # Send identity control requests over an authenticated Unix socket session.
    def __init__(self, path, token):
        # Connect to the controller and authenticate with the supplied token.
        self._lock = threading.Lock()
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.settimeout(15)
        try:
            self._socket.connect(path)
            self.request("hello", token=token)
        except BaseException:
            self._socket.close()
            raise

    def request(self, op, **fields):
        # Serialize each request and response exchange, raising on failure.
        with self._lock:
            try:
                _send(self._socket, {"op": op, **fields})
                response = _receive(self._socket)
                if response.get("ok") is not True:
                    raise IdentityError(response.get("error", "identity control rejected operation"))
                return response
            except (OSError, EOFError, ValueError) as exc:
                self._socket.close()
                raise IdentityError(f"identity control unavailable: {exc}") from exc

    def close(self):
        # Close the client control connection.
        self._socket.close()
