"""Cedar Agent PDP client used by the ABAC enforcement points."""

from __future__ import annotations

import json
import os
import socket
import struct
from dataclasses import dataclass, replace
from typing import Any, Dict, Mapping, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .cache import DecisionCache
from .context import caller_context, environment_context
from .identity import IdentitySnapshot
from .filesystem import WorkspacePathEnforcer, ResolvedPath, _PathAuthorization


class CedarAgentError(RuntimeError):
    """Raised when Cedar Agent cannot safely answer an authorization query."""


@dataclass(frozen=True)
class CedarAgentConfig:
    """Immutable process-wide connection and authorization settings."""

    url: str = "http://localhost:8180/v1"
    transport: str = "http"
    socket_path: Optional[str] = None
    token: Optional[str] = None
    timeout: float = 2.0
    require_authentication: bool = False
    cache_ttl: float = 2.0
    cache_max_size: int = 4096
    environment_time: bool = True

    @classmethod
    def from_env(cls) -> "CedarAgentConfig":
        url = os.environ.get("CEDAR_AGENT_URL", cls.url)
        transport = os.environ.get("CEDAR_AGENT_TRANSPORT", cls.transport).lower()
        socket_path = os.environ.get("CEDAR_AGENT_SOCKET")
        token = os.environ.get("CEDAR_AGENT_AUTHENTICATION")
        timeout_raw = os.environ.get("CEDAR_AGENT_TIMEOUT", str(cls.timeout))
        try:
            timeout = float(timeout_raw)
        except ValueError as exc:
            raise ValueError("CEDAR_AGENT_TIMEOUT must be a number") from exc
        require_auth = os.environ.get("CEDAR_AGENT_REQUIRE_AUTH", "0").lower() in {
            "1", "true", "yes", "on"
        }
        cache_ttl_raw = os.environ.get("ABAC_CACHE_TTL") or os.environ.get(
            "CEDAR_AGENT_CACHE_TTL", str(cls.cache_ttl)
        )
        try:
            cache_ttl = float(cache_ttl_raw)
            cache_max_size = int(os.environ.get("ABAC_CACHE_MAX_SIZE", cls.cache_max_size))
        except ValueError as exc:
            raise ValueError("ABAC_CACHE_TTL must be a number and ABAC_CACHE_MAX_SIZE an integer") from exc
        environment_time_raw = os.environ.get("ABAC_ENVIRONMENT_TIME", "true").strip().lower()
        if environment_time_raw not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
            raise ValueError("ABAC_ENVIRONMENT_TIME must be a boolean")
        environment_time = environment_time_raw in {"1", "true", "yes", "on"}
        return cls(url=url, transport=transport, socket_path=socket_path, token=token, timeout=timeout,
                   require_authentication=require_auth, cache_ttl=cache_ttl, cache_max_size=cache_max_size,
                   environment_time=environment_time)

    def normalized_url(self) -> str:
        return self.url.rstrip("/")


@dataclass(frozen=True)
class AuthorizationResult:
    decision: str
    reasons: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


class ABACManager:
    """Synchronous client for Cedar Agent's authorization endpoint."""

    def __init__(self, *, cedar_agent_url: Optional[str] = None,
                 cedar_agent_transport: Optional[str] = None,
                 cedar_agent_socket: Optional[str] = None,
                 cedar_agent_token: Optional[str] = None,
                 cedar_agent_timeout: Optional[float] = None,
                 require_authentication: Optional[bool] = None,
                 cache_ttl: Optional[float] = None,
                 cache_max_size: Optional[int] = None,
                 environment_time: Optional[bool] = None,
                 config: Optional[CedarAgentConfig] = None):
        if config is None:
            env_config = CedarAgentConfig.from_env()
            config = CedarAgentConfig(
                url=cedar_agent_url or env_config.url,
                transport=cedar_agent_transport or env_config.transport,
                socket_path=(cedar_agent_socket if cedar_agent_socket is not None
                             else env_config.socket_path),
                token=cedar_agent_token if cedar_agent_token is not None else env_config.token,
                timeout=cedar_agent_timeout if cedar_agent_timeout is not None else env_config.timeout,
                require_authentication=(
                    require_authentication if require_authentication is not None
                    else env_config.require_authentication
                ),
                cache_ttl=cache_ttl if cache_ttl is not None else env_config.cache_ttl,
                cache_max_size=cache_max_size if cache_max_size is not None else env_config.cache_max_size,
                environment_time=(environment_time if environment_time is not None
                                  else env_config.environment_time),
            )
        elif environment_time is not None:
            config = replace(config, environment_time=environment_time)
        if not isinstance(config.environment_time, bool):
            raise ValueError("environment_time must be a boolean")
        if config.timeout <= 0:
            raise ValueError("Cedar Agent timeout must be greater than zero")
        if config.transport not in {"http", "unix"}:
            raise ValueError("Cedar Agent transport must be 'http' or 'unix'")
        if config.transport == "unix" and not config.socket_path:
            raise ValueError("Cedar Agent Unix transport requires a socket path")
        if config.transport == "unix" and not config.token:
            raise ValueError("Cedar Agent Unix transport requires authentication")
        if config.require_authentication and not config.token:
            raise ValueError("Cedar Agent authentication is required but no token was configured")
        self.config = config
        self.configure_cache(cache_ttl=cache_ttl, cache_max_size=cache_max_size)

    def configure_cache(self, *, cache_ttl=None, cache_max_size=None) -> None:
        """Configure the shared filesystem cache; replacing it drops old decisions."""
        self.cache_ttl = float(cache_ttl if cache_ttl is not None else self.config.cache_ttl)
        self.cache_max_size = int(cache_max_size if cache_max_size is not None else self.config.cache_max_size)
        self.cache = (DecisionCache(self.cache_ttl, self.cache_max_size)
                      if self.cache_ttl > 0 else None)

    def invalidate_cache(self) -> None:
        if self.cache is not None:
            self.cache.invalidate()

    def authorize_path(self, paths: WorkspacePathEnforcer, snapshot: IdentitySnapshot,
                       action: str, resolved: ResolvedPath
                       ) -> tuple[_PathAuthorization, bool]:
        """Cache complete path checks using one pinned identity for evaluation and reuse."""
        try:
            agent_id = snapshot.agent_id
            context = caller_context(snapshot.context)
            scope = json.dumps([context, paths.root,
                                [(mount.source, mount.target) for mount in paths.mounts],
                                resolved.real,
                                [snapshot.invocation_id, snapshot.generation]], sort_keys=True, allow_nan=False)
        except Exception:
            return _PathAuthorization("invalid authorization context", cacheable=False), False
        cache = self.cache
        if cache is not None:
            cached = cache.get(agent_id, action, resolved.logical, scope)
            if cached is not None:
                return cached, True
        outcome = paths._authorize_resolved(self, agent_id, action, resolved, context)
        if cache is not None and outcome.cacheable:
            cache.put(agent_id, action, resolved.logical, outcome, scope)
        return outcome, False

    @property
    def cedar_agent_url(self) -> str:
        return self.config.normalized_url()

    def _request(self, path: str, payload: Optional[Mapping[str, Any]] = None) -> Any:
        if self.config.require_authentication and not self.config.token:
            raise CedarAgentError("Cedar Agent authentication is not configured")
        if self.config.transport == "unix":
            return self._unix_request(path, payload)
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.config.token:
            headers["Authorization"] = self.config.token
        request = Request(self.cedar_agent_url + path, data=body, headers=headers,
                          method="POST" if body is not None else "GET")
        try:
            with urlopen(request, timeout=self.config.timeout) as response:
                raw = response.read()
        except HTTPError as exc:
            raise CedarAgentError(f"Cedar Agent returned HTTP {exc.code}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise CedarAgentError("Cedar Agent is unavailable") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CedarAgentError("Cedar Agent returned malformed JSON") from exc

    def _unix_request(self, path: str, payload: Optional[Mapping[str, Any]]) -> Any:
        """Request the authorization-only Unix socket protocol.

        The token is part of the framed request and is validated by Cedar
        Agent exactly as it is for HTTP.  A bounded frame prevents a local
        peer from forcing unbounded allocation in this policy enforcement
        point.
        """
        if path not in {"/", "/is_authorized"}:
            raise CedarAgentError("Cedar Agent Unix transport does not support this endpoint")
        request = {"path": path, "authorization": self.config.token, "payload": payload}
        encoded = json.dumps(request, separators=(",", ":")).encode("utf-8")
        max_frame = 1024 * 1024
        if len(encoded) > max_frame:
            raise CedarAgentError("Cedar Agent request is too large")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.config.timeout)
                sock.connect(self.config.socket_path)
                sock.sendall(struct.pack("!I", len(encoded)) + encoded)
                header = self._recv_exact(sock, 4)
                length = struct.unpack("!I", header)[0]
                if length > max_frame:
                    raise CedarAgentError("Cedar Agent response is too large")
                raw = self._recv_exact(sock, length)
        except CedarAgentError:
            raise
        except (OSError, TimeoutError) as exc:
            raise CedarAgentError("Cedar Agent Unix socket is unavailable") from exc
        try:
            return json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CedarAgentError("Cedar Agent returned malformed JSON") from exc

    @staticmethod
    def _recv_exact(sock: socket.socket, size: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < size:
            chunk = sock.recv(size - len(chunks))
            if not chunk:
                raise CedarAgentError("Cedar Agent closed the Unix socket unexpectedly")
            chunks.extend(chunk)
        return bytes(chunks)

    def health_check(self) -> bool:
        try:
            self._request("/")
            return True
        except CedarAgentError:
            return False

    def authorize(self, subject_id: str, resource_id: str, action: str,
                  context_attrs: Optional[Mapping[str, Any]] = None) -> AuthorizationResult:
        try:
            context = self._prepare_context(context_attrs)
        except ValueError as exc:
            return AuthorizationResult("Deny", errors=(str(exc),))
        return self._authorize_prepared(subject_id, resource_id, action, context)

    def _prepare_context(self, context_attrs=None) -> Dict[str, Any]:
        context = caller_context(context_attrs)
        if self.config.environment_time:
            try:
                context.update(environment_context())
            except Exception as exc:
                raise ValueError("environment context collection failed") from exc
        return context

    def _authorize_prepared(self, subject_id: str, resource_id: str, action: str,
                            context: Mapping[str, Any]) -> AuthorizationResult:
        """Send one decision using the context captured for the whole operation."""
        if not all(isinstance(value, str) and value for value in
                   (subject_id, resource_id, action)):
            return AuthorizationResult("Deny", errors=("invalid authorization input",))
        payload: Dict[str, Any] = {
            "principal": f'Agent::"{subject_id}"',
            "action": f'Action::"{action}"',
            "resource": f'Resource::"{resource_id}"',
            "context": dict(context),
        }
        try:
            response = self._request("/is_authorized", payload)
        except CedarAgentError as exc:
            return AuthorizationResult("Deny", errors=(str(exc),))
        except (TypeError, ValueError, OverflowError):
            return AuthorizationResult("Deny", errors=("invalid authorization context",))
        if not isinstance(response, dict):
            return AuthorizationResult("Deny", errors=("invalid Cedar Agent response",))
        decision = response.get("decision")
        diagnostics = response.get("diagnostics") or {}
        reasons = diagnostics.get("reason", []) if isinstance(diagnostics, dict) else []
        errors = diagnostics.get("errors", []) if isinstance(diagnostics, dict) else []
        if not isinstance(reasons, list):
            reasons = []
        if not isinstance(errors, list):
            errors = []
        if decision not in {"Allow", "Deny"}:
            return AuthorizationResult("Deny", errors=("invalid Cedar Agent decision",))
        return AuthorizationResult(decision, tuple(map(str, reasons)), tuple(map(str, errors)))

    def evaluate(self, subject_id: str, resource_id: str, action: str,
                 context_attrs: Optional[Mapping[str, Any]] = None) -> bool:
        return self.authorize(subject_id, resource_id, action, context_attrs).decision == "Allow"

    def get_explicit_decision(self, subject_attrs: Dict[str, Any],
                              resource_attrs: Dict[str, Any], action: str,
                              context_attrs: Optional[Dict[str, Any]] = None) -> str:
        """Compatibility adapter for callers that previously passed attributes."""
        result = self.authorize(str(subject_attrs.get("id", "")),
                                str(resource_attrs.get("id", "")), action,
                                context_attrs)
        if result.decision == "Allow":
            return "allow"
        if result.errors:
            return "error"
        return "deny" if result.reasons else "no_match"
