import json
import os
import sys
import shutil
import logging
import tempfile
import threading
import time
import subprocess
import argparse
import signal
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Dict, Any, Optional, List, Union, Iterable, Mapping
from langchain_core.tools import ToolException
from .manager import ABACManager
from .context import caller_context
from .filesystem import WorkspacePathEnforcer
from .fuse import CedarFUSEPEP, CedarFUSE, FUSE_AVAILABLE, unmount_fuse
from .identity import IdentityController
from .postgres import PostgresConfig
from .scoped import (ScopedAgent, positive_timeout, current_invocation,
                     tool_scope, atool_scope, spawn, run_in_thread, run_process, managed_tool)

# Set up logging for audit (V9)
logger = logging.getLogger("abac_audit")
logger.setLevel(logging.INFO)
if not logger.handlers:
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    logger.addHandler(ch)

class ABACAccessDeniedError(ToolException):
    pass


class ABACConfigurationError(RuntimeError):
    """Raised when a protected execution environment is not available."""


def _restore_sigpipe(handler):
    """libfuse removes its SIGPIPE handler on exit; preserve the Python host's handler."""
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGPIPE, handler)
    elif handler in (signal.SIG_IGN, signal.SIG_DFL):
        # Python's signal() is main-thread-only; these dispositions have no callback.
        libc_signal = ctypes.CDLL(None).signal
        libc_signal.argtypes = (ctypes.c_int, ctypes.c_void_p)
        libc_signal.restype = ctypes.c_void_p
        libc_signal(signal.SIGPIPE, ctypes.c_void_p(int(handler)))


def _runtime_venv(app_root: str) -> Optional[str]:
    """Return the first project-local virtual environment, if present."""
    for name in (".venv", "venv"):
        candidate = os.path.join(app_root, name)
        if os.path.isdir(candidate):
            return candidate
    return None


@dataclass(frozen=True)
class AuditEvent:
    """A decision record emitted by an agent security context."""

    run_id: str
    agent_id: str
    tool_name: str
    action: str
    resource: str
    decision: str
    timestamp: str


class _AuditSink:
    def __init__(self):
        self.events: List[AuditEvent] = []
        self._lock = threading.Lock()

    def add(self, event: AuditEvent) -> None:
        with self._lock:
            self.events.append(event)


class ABAC:
    """Shared policy state used to create independent agent contexts.

    ``ABAC`` is deliberately separate from LangChain agents.  A context is
    attached to an ordinary ``create_agent`` call with ``middleware`` and
    protected tools, so supervisors and subagents remain normal LangGraph
    applications.
    """

    def __init__(self, *, cedar_agent_url: Optional[str] = None,
                 cedar_agent_transport: Optional[str] = None,
                 cedar_agent_socket: Optional[str] = None,
                 cedar_agent_token: Optional[str] = None,
                 cedar_agent_timeout: Optional[float] = None,
                 require_authentication: Optional[bool] = None,
                 cache_ttl: Optional[float] = None,
                 cache_max_size: Optional[int] = None,
                 environment_time: Optional[bool] = None,
                 registry_path: Optional[str] = None,
                 mounts_path: Optional[str] = None, workspace_root: Optional[str] = None,
                 audit_logs: bool = True,
                 network_proxy: Optional[bool] = None,
                 cleanup_timeout: float = 30.0,
                 cancellation_timeout: float = 5.0,
                 identity_mode: str = "fixed",
                 postgres: Optional[PostgresConfig] = None):
        self.cleanup_timeout = positive_timeout(cleanup_timeout, "cleanup_timeout")
        self.cancellation_timeout = positive_timeout(cancellation_timeout, "cancellation_timeout")
        if identity_mode not in {"fixed", "scoped"}:
            raise ValueError("identity_mode must be fixed or scoped")
        self.identity_mode = identity_mode
        if postgres is not None and not isinstance(postgres, PostgresConfig):
            raise TypeError("postgres must be PostgresConfig or None")
        self.postgres = postgres
        self.engine = ABACManager(
            cedar_agent_url=cedar_agent_url,
            cedar_agent_transport=cedar_agent_transport,
            cedar_agent_socket=cedar_agent_socket,
            cedar_agent_token=cedar_agent_token,
            cedar_agent_timeout=cedar_agent_timeout,
            require_authentication=require_authentication,
            cache_ttl=cache_ttl,
            cache_max_size=cache_max_size,
            environment_time=environment_time,
        )
        self.cache_ttl = cache_ttl
        self.cache_max_size = cache_max_size
        self.registry_path = os.path.abspath(registry_path or os.path.join(
            os.getcwd(), "config", "tool_registry.json"))
        self.mounts_path = os.path.abspath(mounts_path or os.path.join(
            os.getcwd(), "config", "mounts.json"))
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())
        self.audit_logs = audit_logs
        self.network_proxy = network_proxy
        self._audit = _AuditSink()

    @classmethod
    def from_policy_dir(cls, policy_dir: str, **kwargs: Any) -> "ABAC":
        """Compatibility constructor; policy_dir is no longer consumed."""
        return cls(**kwargs)

    @property
    def audit_events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._audit.events)

    def for_agent(self, agent_id: str, context_attrs: Optional[Mapping[str, Any]] = None
                  ) -> "AgentSecurityContext":
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty application-controlled string")
        return AgentSecurityContext(self, agent_id, context_attrs)

    def run(self, target: str, *args: str, **kwargs: Any) -> int:
        """Run an application through the managed workspace launcher."""
        return ManagedPipelineRunner(self).run(target, *args, **kwargs)

def load_tool_registry(registry_path: str) -> Dict[str, Dict[str, Any]]:
    try:
        with open(registry_path, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse {registry_path}: {e}")
        raise


def load_mounts_config(mounts_path: str) -> List[Dict[str, str]]:
    """Load virtual workspace mounts from a standalone JSON array.

    Relative mount sources are anchored to the directory containing the
    configuration file.  This keeps exported projects portable instead of
    interpreting paths relative to whichever directory happens to be the
    process working directory.
    """
    try:
        with open(mounts_path, 'r') as f:
            mounts = json.load(f)
    except FileNotFoundError:
        return []
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse {mounts_path}: {e}")
        raise
    if not isinstance(mounts, list):
        raise ValueError(f"Mounts configuration must be a JSON array: {mounts_path}")
    config_dir = os.path.dirname(os.path.realpath(mounts_path))
    normalized: List[Dict[str, str]] = []
    for mount in mounts:
        if not isinstance(mount, dict):
            raise ValueError(f"each workspace mount must be an object: {mounts_path}")
        copy = dict(mount)
        source = copy.get("source")
        if isinstance(source, str) and source and not os.path.isabs(source):
            copy["source"] = os.path.abspath(os.path.join(config_dir, source))
        normalized.append(copy)
    return normalized

def enforce_abac(
    action_name: str, 
    resource_id: str, 
    abac_engine: ABACManager, 
    agent_id: str,
    context_attrs: Dict[str, Any] = None,
    workspace_root: Optional[str] = None,
    mounts: Optional[List[Dict[str, str]]] = None,
    audit_logs: bool = True,
) -> Optional[str]:
    """
    Evaluates ABAC policy for the given agent, action, and resource using
    Cedar's native hierarchical path authorization and policy evaluation.

    Returns an error message string if denied, or None if permitted.
    """
    paths = WorkspacePathEnforcer(workspace_root, mounts)
    try:
        host_path = paths.resolve(resource_id).real
    except (ValueError, OSError):
        host_path = None
    result = paths.authorize(
        abac_engine, agent_id, action_name, resource_id, context_attrs)
    if result and audit_logs:
        logger.warning(
            "ABAC Deny: virtual_path=%s host_path=%s detail=%s",
            resource_id, host_path, result,
        )
    elif not result and audit_logs:
        logger.info(
            "ABAC Allow: agent=%s action=%s virtual_path=%s host_path=%s",
            agent_id, action_name, resource_id, host_path,
        )
    return result


# ============================================================================
# Sandbox Execution Manager (Bubblewrap + FUSE Lifecycle)
# ============================================================================

class SandboxExecutor:
    """
    Manages isolated execution of shell/python commands inside a Bubblewrap
    sandbox backed by a JIT ABAC Cedar FUSE Policy Enforcement Point.
    """

    def __init__(
        self,
        abac_engine: ABACManager,
        agent_id: str,
        workspace_root: Optional[str] = None,
        context_attrs: Optional[Dict[str, Any]] = None,
        mounts: Optional[List[Dict[str, str]]] = None,
        audit_logs: bool = True,
        cache_ttl: Optional[float] = None,
        cache_max_size: Optional[int] = None,
    ):
        self.context_attrs = caller_context(context_attrs)
        self.abac_engine = abac_engine
        if cache_ttl is not None or cache_max_size is not None:
            abac_engine.configure_cache(cache_ttl=cache_ttl, cache_max_size=cache_max_size)
        self.agent_id = agent_id
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())
        normalized_mounts = WorkspacePathEnforcer(self.workspace_root, mounts or []).mounts
        self.mounts = tuple(
            {"source": mount.source, "target": mount.target}
            for mount in normalized_mounts
        )
        self.audit_logs = audit_logs
        self.cache_ttl = cache_ttl
        self.cache_max_size = cache_max_size

    def execute(
        self,
        command_list: List[str],
        unshare_net: bool = True,
        timeout: int = 30
    ) -> Dict[str, Any]:
        """
        Executes a command list inside the Bubblewrap sandbox.
        """
        if not shutil.which("bwrap"):
            return {
                "stdout": "",
                "stderr": "Error: bubblewrap ('bwrap') binary not found in PATH. Sandbox execution requires bubblewrap.",
                "returncode": 1,
                "error": "missing_bwrap"
            }

        if not FUSE_AVAILABLE:
            return {
                "stdout": "",
                "stderr": "Error: 'fusepy' (FUSE) module not available. Install with 'pip install fusepy'.",
                "returncode": 1,
                "error": "missing_fusepy"
            }

        fuse_mount_dir = tempfile.mkdtemp(prefix="abac_fuse_")
        pep = CedarFUSEPEP(
            root=self.workspace_root,
            abac_engine=self.abac_engine,
            identity_controller=IdentityController.fixed(
                self.agent_id, self.context_attrs, audit_logs=self.audit_logs),
            mounts=self.mounts,
            audit_logs=self.audit_logs,
        )

        fuse_thread = None
        sigpipe_handler = signal.getsignal(signal.SIGPIPE)

        def start_fuse_daemon():
            try:
                CedarFUSE(pep, fuse_mount_dir, foreground=True, nothreads=True)
            except Exception as e:
                logger.debug(f"FUSE daemon exited: {e}")

        try:
            fuse_thread = threading.Thread(target=start_fuse_daemon, daemon=True)
            fuse_thread.start()

            mount_ready = False
            start_time = time.time()
            while time.time() - start_time < 5.0:
                if os.path.ismount(fuse_mount_dir):
                    mount_ready = True
                    break
                time.sleep(0.05)

            if not mount_ready:
                return {
                    "stdout": "",
                    "stderr": f"Error: FUSE filesystem failed to mount at {fuse_mount_dir} within timeout.",
                    "returncode": 1,
                    "error": "fuse_mount_timeout"
                }

            bwrap_cmd = [
                "bwrap",
                "--ro-bind", "/usr", "/usr",
            ]

            for sys_path in ["/bin", "/lib", "/lib64", "/sbin"]:
                if os.path.islink(sys_path):
                    target = os.readlink(sys_path)
                    bwrap_cmd.extend(["--symlink", target, sys_path])
                elif os.path.isdir(sys_path):
                    bwrap_cmd.extend(["--ro-bind", sys_path, sys_path])

            # /etc/resolv.conf commonly points at systemd-resolved's local
            # stub (127.0.0.53). That stub is not reachable from the wrapped
            # process, so expose the host's direct upstream resolver file.
            direct_resolver = "/run/systemd/resolve/resolv.conf"
            if os.path.isdir("/etc") and os.path.isfile(direct_resolver):
                # Use a private /etc so the host's dangling/stub symlink is
                # replaced by a regular file. Keep the files needed by DNS,
                # TLS, user lookup, and local-time handling.
                bwrap_cmd.extend([
                    "--tmpfs", "/etc",
                    "--ro-bind", "/etc/ssl", "/etc/ssl",
                    "--ro-bind", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
                    "--ro-bind", "/etc/hosts", "/etc/hosts",
                    "--ro-bind", "/etc/passwd", "/etc/passwd",
                    "--ro-bind", "/etc/group", "/etc/group",
                    "--ro-bind", "/etc/localtime", "/etc/localtime",
                    "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
                    "--ro-bind", "/etc/ld.so.conf", "/etc/ld.so.conf",
                    "--ro-bind", "/etc/ld.so.conf.d", "/etc/ld.so.conf.d",
                    "--ro-bind", direct_resolver, "/etc/resolv.conf",
                ])
            elif os.path.isdir("/etc"):
                bwrap_cmd.extend(["--ro-bind", "/etc", "/etc"])

            bwrap_cmd.extend([
                "--proc", "/proc",
                "--dev", "/dev",
                "--tmpfs", "/tmp",
            ])

            if unshare_net:
                bwrap_cmd.append("--unshare-net")

            bwrap_cmd.extend([
                "--dir", "/workspace",
                "--bind", fuse_mount_dir, "/workspace",
                "--chdir", "/workspace",
            ])

            bwrap_cmd.extend(command_list)

            res = subprocess.run(
                bwrap_cmd,
                env={**os.environ, "ABAC_ENVIRONMENT_TIME": str(self.abac_engine.config.environment_time).lower()},
                capture_output=True,
                text=True,
                timeout=timeout
            )
            denied_paths = sorted(set(pep.denied_paths))
            return {
                "stdout": res.stdout,
                "stderr": res.stderr,
                "returncode": res.returncode,
                "denied_paths": denied_paths,
            }
        except subprocess.TimeoutExpired:
            return {
                "stdout": "",
                "stderr": f"Error: Sandboxed command timed out after {timeout} seconds.",
                "returncode": 124,
                "error": "timeout"
            }
        except Exception as e:
            return {
                "stdout": "",
                "stderr": f"Sandbox Execution Error: {str(e)}",
                "returncode": 1,
                "error": str(e)
            }
        finally:
            unmount_fuse(fuse_mount_dir)
            if fuse_thread is not None:
                fuse_thread.join(timeout=2.0)
                _restore_sigpipe(sigpipe_handler)
            if os.path.exists(fuse_mount_dir):
                try:
                    os.rmdir(fuse_mount_dir)
                except OSError:
                    shutil.rmtree(fuse_mount_dir, ignore_errors=True)


class WorkspaceRuntime:
    """Run a local agent process inside one persistent ABAC workspace view."""

    def __init__(
        self,
        abac_engine: ABACManager,
        agent_id: str,
        workspace_root: Optional[str] = None,
        context_attrs: Optional[Dict[str, Any]] = None,
        mounts: Optional[List[Dict[str, str]]] = None,
        audit_logs: bool = True,
        network_proxy: Optional[bool] = None,
        cache_ttl: Optional[float] = None,
        cache_max_size: Optional[int] = None,
        identity_mode: str = "fixed",
        postgres: Optional[PostgresConfig] = None,
    ):
        self.context_attrs = caller_context(context_attrs)
        self.abac_engine = abac_engine
        if cache_ttl is not None or cache_max_size is not None:
            abac_engine.configure_cache(cache_ttl=cache_ttl, cache_max_size=cache_max_size)
        self.agent_id = agent_id
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())
        self.mounts = mounts or []
        self.audit_logs = audit_logs
        if identity_mode not in {"fixed", "scoped"}:
            raise ValueError("identity_mode must be fixed or scoped")
        if identity_mode == "scoped" and network_proxy is False:
            raise ValueError("scoped identities require proxy networking")
        self.identity_mode = identity_mode
        if postgres is not None and not isinstance(postgres, PostgresConfig):
            raise TypeError("postgres must be PostgresConfig or None")
        self.postgres = postgres
        self.network_proxy = (
            True if identity_mode == "scoped" else network_proxy if network_proxy is not None
            else os.environ.get("ABAC_NETWORK_MODE", "shared").lower() == "proxy"
        )
        self.cache_ttl = cache_ttl
        self.cache_max_size = cache_max_size
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    @staticmethod
    def _check_network_namespace() -> None:
        """Verify that this host can create the namespace proxy mode needs."""
        command = ["bwrap", "--unshare-net", "--ro-bind", "/usr", "/usr"]
        for sys_path in ("/bin", "/lib", "/lib64", "/sbin"):
            if os.path.islink(sys_path):
                command.extend(["--symlink", os.readlink(sys_path), sys_path])
            elif os.path.isdir(sys_path):
                command.extend(["--ro-bind", sys_path, sys_path])
        probe = subprocess.run(
            command + ["--proc", "/proc", "--dev", "/dev", "/usr/bin/true"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if probe.returncode:
            detail = (probe.stderr or probe.stdout or "unknown Bubblewrap error").strip()
            raise RuntimeError(
                "Rootless ABAC network mode is unavailable: Bubblewrap could not "
                f"create an isolated network namespace ({detail}). Enable user/network "
                "namespaces for this host; shared networking is not a secure fallback."
            )

    def run(self, command_list: List[str], application_root: Optional[str] = None) -> int:
        """Run an agent command with /workspace backed by CedarFUSEPEP."""
        if not shutil.which("bwrap"):
            raise RuntimeError("Sandbox execution requires bubblewrap ('bwrap').")
        if not FUSE_AVAILABLE:
            raise RuntimeError("Sandbox execution requires the 'fusepy' module.")

        if self.network_proxy and (
                self.abac_engine.config.transport != "unix"
                or not self.abac_engine.config.socket_path):
            raise RuntimeError(
                "Rootless ABAC network mode requires Cedar Agent Unix transport "
                "so the isolated agent can reach the PDP without external networking."
            )
        if self.network_proxy:
            self._check_network_namespace()
        # Validate mount sources before starting FUSE.  Otherwise a stale
        # exported path only appears as an opaque mount timeout in the FUSE
        # worker thread.
        WorkspacePathEnforcer(self.workspace_root, self.mounts)
        if self.postgres:
            self.postgres.validate_runtime()
        app_root = os.path.realpath(application_root or os.path.dirname(__file__))
        if not os.path.isdir(app_root):
            raise RuntimeError(f"Application root does not exist: {app_root}")
        mount_dir = tempfile.mkdtemp(prefix="abac_runtime_")
        proxy_dir = tempfile.mkdtemp(prefix="abac_network_") if self.network_proxy else None
        proxy_socket = os.path.join(proxy_dir, "proxy.sock") if proxy_dir else None
        proxy_process = None
        scoped_proxy = None
        identity = IdentityController(audit_logs=self.audit_logs) if self.identity_mode == "scoped" else None
        identity_socket = os.path.join(proxy_dir, "identity.sock") if identity else None
        controller = identity or IdentityController.fixed(
            self.agent_id, self.context_attrs, audit_logs=self.audit_logs)
        pep = CedarFUSEPEP(
            root=self.workspace_root,
            abac_engine=self.abac_engine,
            mounts=self.mounts,
            audit_logs=self.audit_logs,
            identity_controller=controller,
        )
        fuse_thread = None
        sigpipe_handler = signal.getsignal(signal.SIGPIPE)

        def start_fuse():
            try:
                options = ({"direct_io": True, "attr_timeout": 0, "entry_timeout": 0,
                            "negative_timeout": 0} if identity else {})
                CedarFUSE(pep, mount_dir, foreground=True, nothreads=True, **options)
            except Exception as exc:
                logger.debug("FUSE daemon exited: %s", exc)

        try:
            if self.postgres:
                controller.start_reader(self.postgres.identity_socket_path,
                                        self.postgres.postgres_uid)
            if identity:
                identity.start(identity_socket)
            if proxy_socket is not None:
                proxy_env = os.environ.copy()
                for key in (
                    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                    "http_proxy", "https_proxy", "all_proxy",
                ):
                    proxy_env.pop(key, None)
                proxy_env["NO_PROXY"] = "*"
                proxy_env["no_proxy"] = "*"
                proxy_env.update({
                    "ABAC_ENVIRONMENT_TIME": str(self.abac_engine.config.environment_time).lower(),
                    "CEDAR_AGENT_URL": self.abac_engine.cedar_agent_url,
                    "CEDAR_AGENT_TRANSPORT": self.abac_engine.config.transport,
                    "CEDAR_AGENT_SOCKET": self.abac_engine.config.socket_path or "",
                    "CEDAR_AGENT_AUTHENTICATION": self.abac_engine.config.token or "",
                    "CEDAR_AGENT_TIMEOUT": str(self.abac_engine.config.timeout),
                    "CEDAR_AGENT_REQUIRE_AUTH": str(self.abac_engine.config.require_authentication).lower(),
                })
                if identity:
                    from .network import ScopedProxyServer
                    scoped_proxy = ScopedProxyServer(self.abac_engine, identity, proxy_socket)
                    scoped_proxy.start()
                else:
                    proxy_process = subprocess.Popen([
                        sys.executable, "-m", "abac.network", "proxy",
                        "--socket", proxy_socket,
                        "--agent-id", self.agent_id,
                        "--context", json.dumps(self.context_attrs or {}, separators=(",", ":")),
                    ], env=proxy_env, cwd=app_root)
                started = time.time()
                while time.time() - started < 5.0 and not os.path.exists(proxy_socket):
                    if proxy_process is not None and proxy_process.poll() is not None:
                        raise RuntimeError("ABAC network proxy exited during startup")
                    time.sleep(0.05)
                if not os.path.exists(proxy_socket):
                    raise RuntimeError("ABAC network proxy failed to start")

            fuse_thread = threading.Thread(target=start_fuse, daemon=True)
            fuse_thread.start()
            start = time.time()
            while time.time() - start < 5.0 and not os.path.ismount(mount_dir):
                time.sleep(0.05)
            if not os.path.ismount(mount_dir):
                raise RuntimeError(f"FUSE filesystem failed to mount at {mount_dir}.")

            bwrap_cmd = ["bwrap", "--unshare-pid", "--ro-bind", "/usr", "/usr"]
            for sys_path in ["/bin", "/lib", "/lib64", "/sbin"]:
                if os.path.islink(sys_path):
                    bwrap_cmd.extend(["--symlink", os.readlink(sys_path), sys_path])
                elif os.path.isdir(sys_path):
                    bwrap_cmd.extend(["--ro-bind", sys_path, sys_path])
            direct_resolver = "/run/systemd/resolve/resolv.conf"
            if os.path.isdir("/etc") and os.path.isfile(direct_resolver):
                # Do not inherit a systemd-resolved 127.0.0.53 stub without
                # its host socket. Use a private /etc with a real resolver.
                bwrap_cmd.extend([
                    "--tmpfs", "/etc",
                    "--ro-bind", "/etc/ssl", "/etc/ssl",
                    "--ro-bind", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
                    "--ro-bind", "/etc/hosts", "/etc/hosts",
                    "--ro-bind", "/etc/passwd", "/etc/passwd",
                    "--ro-bind", "/etc/group", "/etc/group",
                    "--ro-bind", "/etc/localtime", "/etc/localtime",
                    "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache",
                    "--ro-bind", "/etc/ld.so.conf", "/etc/ld.so.conf",
                    "--ro-bind", "/etc/ld.so.conf.d", "/etc/ld.so.conf.d",
                    "--ro-bind", direct_resolver, "/etc/resolv.conf",
                ])
            elif os.path.isdir("/etc"):
                bwrap_cmd.extend(["--ro-bind", "/etc", "/etc"])

            # Expose application code/configuration explicitly.  The host
            # workspace itself is never bind-mounted into the child.
            bwrap_cmd.extend(["--dir", "/app"])
            for relative in [
                "main.py", "tools.py", "mcp_client.py", "abac", "config",
            ]:
                source = os.path.join(app_root, relative)
                target = os.path.join("/app", relative)
                if os.path.isdir(source):
                    bwrap_cmd.extend(["--ro-bind", source, target])
                elif os.path.isfile(source):
                    parent = os.path.dirname(target)
                    if parent != "/app":
                        bwrap_cmd.extend(["--dir", parent])
                    bwrap_cmd.extend(["--ro-bind", source, target])

            # The local virtual environment may contain the LangChain
            # dependencies and is safe to expose read-only as runtime code.
            venv = _runtime_venv(app_root)
            if venv is not None:
                bwrap_cmd.extend(["--dir", "/opt"])
                bwrap_cmd.extend(["--ro-bind", venv, "/opt/venv"])

            bwrap_cmd.extend([
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--dir", "/workspace",
                "--bind", mount_dir, "/workspace", "--chdir", "/workspace",
            ])
            # In proxy mode the child has loopback only and all external
            # connections must traverse the in-namespace bridge.  Shared
            # networking remains the backwards-compatible default.
            bwrap_cmd.append("--unshare-net" if proxy_socket is not None else "--share-net")
            if self.postgres:
                bwrap_cmd.extend([
                    "--dir", "/run", "--dir", "/run/abac", "--dir", "/run/abac/postgres",
                    "--ro-bind", self.postgres.database_socket,
                    f"/run/abac/postgres/.s.PGSQL.{self.postgres.port}",
                ])

            # A Unix-socket Cedar Agent remains available inside the managed
            # namespace without exposing the host workspace. This must happen
            # after the private /tmp is mounted, otherwise the tmpfs would
            # hide the socket bind and the child would fail closed.
            socket_path = self.abac_engine.config.socket_path
            if (self.abac_engine.config.transport == "unix" and socket_path
                    and os.path.exists(socket_path)):
                socket_parent = os.path.dirname(socket_path)
                target = "/"
                for component in socket_parent.strip("/").split("/"):
                    if component:
                        target = os.path.join(target, component)
                        # /tmp was already created by the private tmpfs above.
                        if target != "/tmp":
                            bwrap_cmd.extend(["--dir", target])
                bwrap_cmd.extend(["--ro-bind", socket_path, socket_path])
            if proxy_socket is not None:
                bwrap_cmd.extend([
                    "--dir", "/run", "--dir", "/run/abac",
                    "--ro-bind", proxy_socket, "/run/abac/proxy.sock",
                ])
                if identity:
                    bwrap_cmd.extend(["--ro-bind", identity_socket, "/run/abac/identity.sock"])

            child_command = command_list
            if proxy_socket is not None:
                child_python = "/opt/venv/bin/python" if venv is not None else "/usr/bin/python3"
                child_command = [
                    child_python, "-c",
                    "import sys; sys.path.insert(0, '/app'); "
                    "from abac.network import main; "
                    "raise SystemExit(main())",
                    "run",
                    "--socket", "/run/abac/proxy.sock", "--", *command_list,
                ]
            bwrap_cmd.extend(child_command)

            child_env = os.environ.copy()
            child_env.update({
                "ABAC_WORKSPACE_RUNTIME": "1",
                "ABAC_VIRTUAL_WORKSPACE": "/workspace",
                "ABAC_NETWORK_MODE": "proxy" if proxy_socket is not None else "shared",
                "ABAC_IDENTITY_MODE": self.identity_mode,
                "ABAC_ENVIRONMENT_TIME": str(self.abac_engine.config.environment_time).lower(),
                "CEDAR_AGENT_URL": self.abac_engine.cedar_agent_url,
                "CEDAR_AGENT_TRANSPORT": self.abac_engine.config.transport,
                "CEDAR_AGENT_TIMEOUT": str(self.abac_engine.config.timeout),
                "CEDAR_AGENT_REQUIRE_AUTH": (
                    "true" if self.abac_engine.config.require_authentication else "false"
                ),
                "PYTHONPATH": "/app",
                "VIRTUAL_ENV": "/opt/venv",
                "PATH": "/opt:/opt/venv/bin:" + child_env.get("PATH", ""),
            })
            # Never inherit an unrelated runtime's control authority.
            child_env.pop("ABAC_IDENTITY_SOCKET", None)
            child_env.pop("ABAC_IDENTITY_TOKEN", None)
            child_env.pop("CEDAR_AGENT_EVALUATION_AUTHENTICATION", None)
            if self.postgres:
                child_env.pop("PGSERVICE", None)
                child_env.pop("PGSERVICEFILE", None)
                child_env.update(self.postgres.connection_environment())
            if identity:
                child_env["ABAC_IDENTITY_SOCKET"] = "/run/abac/identity.sock"
                child_env["ABAC_IDENTITY_TOKEN"] = identity.token
            if self.abac_engine.config.socket_path is not None:
                child_env["CEDAR_AGENT_SOCKET"] = self.abac_engine.config.socket_path
            if self.abac_engine.config.token is not None:
                child_env["CEDAR_AGENT_AUTHENTICATION"] = self.abac_engine.config.token
            self._active = True
            result = subprocess.run(bwrap_cmd, env=child_env)
            return result.returncode
        finally:
            self._active = False
            controller.close()
            if scoped_proxy:
                scoped_proxy.close()
            if proxy_process is not None:
                proxy_process.terminate()
                try:
                    proxy_process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proxy_process.kill()
                    proxy_process.wait()
            unmount_fuse(mount_dir)
            if fuse_thread is not None:
                fuse_thread.join(timeout=2.0)
                _restore_sigpipe(sigpipe_handler)
            if os.path.exists(mount_dir):
                try:
                    os.rmdir(mount_dir)
                except OSError:
                    shutil.rmtree(mount_dir, ignore_errors=True)
            if proxy_dir is not None and os.path.exists(proxy_dir):
                shutil.rmtree(proxy_dir, ignore_errors=True)


# ============================================================================
# LangChain ABAC Middleware
# ============================================================================

from langchain.agents.middleware.types import AgentMiddleware, ToolCallRequest
from langchain_core.messages import ToolMessage

class ABACMiddleware(AgentMiddleware):
    """LangChain AgentMiddleware that enforces ABAC policies before tool execution."""

    def __init__(
        self,
        abac_engine: ABACManager,
        agent_id: str,
        registry_path: str,
        context_attrs: Dict[str, Any] = None,
        workspace_root: Optional[str] = None,
        mounts: Optional[List[Dict[str, str]]] = None,
        mounts_path: Optional[str] = None,
        audit_logs: bool = True,
        require_workspace_runtime: bool = False,
    ):
        self.context_attrs = caller_context(context_attrs)
        self.abac_engine = abac_engine
        self.agent_id = agent_id
        self.audit_logs = audit_logs
        self.require_workspace_runtime = require_workspace_runtime
        self.registry = load_tool_registry(registry_path)
        self.workspace_root = workspace_root
        if mounts is not None:
            configured_mounts = mounts
        else:
            configured_mounts = load_mounts_config(
                mounts_path or os.path.join(os.path.dirname(registry_path), "mounts.json")
            )
        self.mounts = tuple(configured_mounts)
        self._sandbox_executor: Optional[SandboxExecutor] = None
        self._workspace_runtime = (
            os.environ.get("ABAC_WORKSPACE_RUNTIME") == "1"
            and os.path.ismount(os.environ.get("ABAC_VIRTUAL_WORKSPACE", "/workspace"))
        )

    def _record(self, tool_name: str, action: str, resource: str, decision: str) -> None:
        if not self.audit_logs:
            return
        sink = getattr(self, "_audit_sink", None)
        if sink is not None:
            sink.add(AuditEvent(
                run_id=getattr(self, "_run_id", "local"), agent_id=self.agent_id,
                tool_name=tool_name, action=action, resource=str(resource),
                decision=decision, timestamp=datetime.now(timezone.utc).isoformat(),
            ))

    def _get_sandbox_executor(
        self,
        tool_workspace_root: Optional[str] = None,
        tool_mounts: Optional[List[Dict[str, str]]] = None,
    ) -> SandboxExecutor:
        root = tool_workspace_root or self.workspace_root
        effective_root = os.path.abspath(root or os.getcwd())
        mounts = self.mounts if tool_mounts is None else tuple(tool_mounts)
        if (self._sandbox_executor is None or
                self._sandbox_executor.workspace_root != effective_root or
                self._sandbox_executor.mounts != mounts):
            self._sandbox_executor = SandboxExecutor(
                abac_engine=self.abac_engine,
                agent_id=self.agent_id,
                workspace_root=effective_root,
                context_attrs=self.context_attrs,
                mounts=mounts,
                audit_logs=self.audit_logs,
                cache_ttl=getattr(getattr(self, "abac", None), "cache_ttl", None),
                cache_max_size=getattr(getattr(self, "abac", None), "cache_max_size", None),
            )
        return self._sandbox_executor

    def _is_sandboxed_tool(self, tool_name: str) -> bool:
        # When the agent itself is inside WorkspaceRuntime, every local tool
        # already shares the persistent /workspace FUSE view.  Never launch a
        # second, tool-specific sandbox in that mode.
        if self._workspace_runtime:
            return False
        config = self.registry.get(tool_name, {})
        sandbox_config = config.get("sandbox", {})
        if isinstance(sandbox_config, bool):
            return sandbox_config
        # Sandbox enforcement is a security property, not an ordinary tool
        # option.  Developers may tune its parameters, but cannot turn off
        # the FUSE-backed filesystem boundary through the registry.
        return bool(sandbox_config) or tool_name in {
            "bash", "terminal", "shell", "sh", "zsh", "python_repl", "python_ast_repl"
        }

    def _get_sandbox_config(self, tool_name: str) -> dict:
        config = self.registry.get(tool_name, {})
        sandbox_raw = config.get("sandbox", {})
        default_shell = (
            "python3"
            if tool_name in {"python_repl", "python_ast_repl"}
            else "bash"
        )
        if isinstance(sandbox_raw, bool):
            return {
                "enabled": sandbox_raw,
                "shell": default_shell,
                "command_arg": "command",
                "unshare_net": True,
                "timeout": 30,
                "workspace_root": self.workspace_root,
                "mounts": self.mounts,
            }
        defaults = {
            "enabled": False,
            "shell": default_shell,
            "command_arg": "command",
            "unshare_net": True,
            "timeout": 30,
            "workspace_root": self.workspace_root,
            "mounts": self.mounts,
        }
        defaults.update(sandbox_raw)
        return defaults

    def _build_sandbox_command(self, sandbox_config: dict, kwargs: dict) -> List[str]:
        shell = str(sandbox_config.get("shell", "bash")).lower()
        command_arg = sandbox_config.get("command_arg", "command")

        raw_cmd = kwargs.get(command_arg)
        if raw_cmd is None:
            for alt_arg in ["command", "commands", "query", "cmd", "code"]:
                if alt_arg in kwargs:
                    raw_cmd = kwargs[alt_arg]
                    break

        if isinstance(raw_cmd, list):
            command_str = " && ".join(str(c) for c in raw_cmd)
        elif raw_cmd is not None:
            command_str = str(raw_cmd)
        else:
            command_str = ""

        if shell in ("bash", "sh", "zsh"):
            return [shell, "-c", command_str]
        elif shell in ("python", "python3", "python_repl", "python_ast"):
            return ["python3", "-c", command_str]
        else:
            return [shell, "-c", command_str]

    def _execute_sandboxed(self, tool_name: str, kwargs: dict, tool_call_id: str) -> ToolMessage:
        if not FUSE_AVAILABLE:
            msg = "Error: Sandbox execution requires 'fusepy' (FUSE). Please install with 'pip install fusepy'."
            logger.error(msg)
            return ToolMessage(
                content=msg,
                tool_call_id=tool_call_id,
                status="error"
            )

        sandbox_config = self._get_sandbox_config(tool_name)
        command_list = self._build_sandbox_command(sandbox_config, kwargs)
        unshare_net = sandbox_config.get("unshare_net", True)
        timeout = sandbox_config.get("timeout", 30)
        tool_ws = sandbox_config.get("workspace_root", self.workspace_root)
        tool_mounts = sandbox_config.get("mounts", self.mounts)

        executor = self._get_sandbox_executor(tool_ws, tool_mounts)
        result = executor.execute(command_list, unshare_net=unshare_net, timeout=timeout)
        self._record(tool_name, "execute", kwargs.get(
            sandbox_config.get("command_arg", "command"), ""),
            "allow" if result.get("returncode") == 0 else "deny")

        if result.get("error") in ("missing_bwrap", "missing_fusepy", "fuse_mount_timeout"):
            return ToolMessage(
                content=result["stderr"],
                tool_call_id=tool_call_id,
                status="error"
            )

        output_parts = []
        if result["stdout"]:
            output_parts.append(result["stdout"])
        if result["stderr"]:
            output_parts.append(result["stderr"])
        if result["returncode"] != 0 and not result["stdout"] and not result["stderr"]:
            output_parts.append(f"Process exited with code {result['returncode']}")
        for denied_path in result.get("denied_paths", []):
            output_parts.append(f"Access denied: {denied_path}")

        content = "\n".join(output_parts) if output_parts else "(no output)"

        return ToolMessage(
            content=content,
            tool_call_id=tool_call_id,
            status="success" if result["returncode"] == 0 else "error"
        )

    def _extract_resource(self, res_arg: str, kwargs: dict) -> Any:
        value = kwargs.get(res_arg)
        if value is not None:
            return value
        aliases = {
            "file_path": ["filepath"], "filepath": ["file_path"],
            "dir_path": ["directory", "path"], "path": ["dir_path"],
            "source_path": ["source"], "destination_path": ["destination"],
        }
        for alias in aliases.get(res_arg, []):
            if alias in kwargs:
                return kwargs[alias]
        return None

    def _enforce(self, tool_name: str, kwargs: dict) -> Optional[str]:
        attrs = self.context_attrs
        if os.environ.get("ABAC_IDENTITY_MODE") == "scoped":
            attrs = current_invocation(self.agent_id).context
        # Standard filesystem checks cannot be removed by omitting or weakening
        # a registry entry. Custom tools can add checks through the registry.
        required = {
            "read_file": [("read", "file_path")],
            "write_file": [("write", "file_path")],
            "list_directory": [("read", "dir_path")],
            "file_search": [("read", "dir_path")],
            "copy_file": [("read", "source_path"), ("write", "destination_path")],
            "move_file": [("read", "source_path"), ("write", "source_path"),
                          ("write", "destination_path")],
            "file_delete": [("write", "file_path")],
        }
        checks = [{"action": action, "resource_arg": argument}
                  for action, argument in required.get(tool_name, [])]
        config = self.registry.get(tool_name, {})
        if not isinstance(config, dict):
            return "Error: Access Denied. Invalid tool authorization configuration."
        if "checks" in config:
            configured_checks = config["checks"]
        elif "resource_arg" in config or "action" in config:
            configured_checks = [{"action": config.get("action"),
                                  "resource_arg": config.get("resource_arg")}]
        else:
            configured_checks = []
        if not isinstance(configured_checks, list):
            return "Error: Access Denied. Invalid tool authorization checks."
        for check in configured_checks:
            if not isinstance(check, dict) or not all(
                isinstance(check.get(key), str) and check[key]
                for key in ("action", "resource_arg")
            ):
                return "Error: Access Denied. Invalid tool authorization check."
            if check not in checks:
                checks.append(check)
        if not checks and not self._workspace_runtime:
            return "Error: Access Denied. Unchecked tools require an active ABAC workspace runtime."

        for check in checks:
            argument = check["resource_arg"]
            resource_id = self._extract_resource(argument, kwargs)
            # Match the standard directory tools' default without treating an
            # explicit null/empty path as an omitted argument.
            if (tool_name in {"list_directory", "file_search"}
                    and argument == "dir_path"
                    and not any(key in kwargs for key in ("dir_path", "directory", "path"))):
                resource_id = "."
            if not isinstance(resource_id, str) or not resource_id or "\x00" in resource_id:
                return f"Error: Access Denied. Missing or invalid resource argument '{argument}'."
            error = enforce_abac(
                check["action"], resource_id, self.abac_engine, self.agent_id,
                attrs, workspace_root=self.workspace_root,
                # FUSE materializes mounts at virtual paths inside the runtime.
                mounts=[] if self._workspace_runtime else self.mounts,
                audit_logs=self.audit_logs,
            )
            self._record(tool_name, check["action"], resource_id,
                         "deny" if error else "allow")
            if error:
                return error
        return None

    def wrap_tool_call(self, request: ToolCallRequest, handler: Any) -> Any:
        if os.environ.get("ABAC_IDENTITY_MODE") == "scoped":
            with tool_scope(self.agent_id):
                return self._wrap_tool_call(request, handler)
        return self._wrap_tool_call(request, handler)

    def _wrap_tool_call(self, request: ToolCallRequest, handler: Any) -> Any:
        tool_name = request.tool_call["name"]
        kwargs = request.tool_call["args"]

        # An opaque local tool may perform host I/O without exposing paths in
        # its schema. Middleware cannot inspect or secure that operation. It
        # is therefore fail-closed unless the whole application was launched
        # in the managed process namespace.
        tool = request.tool
        if getattr(tool, "abac_opaque_host_io", False) and not self._workspace_runtime:
            return ToolMessage(content="Error: opaque host filesystem tools require abac-run.",
                               tool_call_id=request.tool_call["id"], status="error")

        if self.require_workspace_runtime and not self._workspace_runtime:
            return ToolMessage(
                content="Error: local tool execution requires an active ABAC workspace runtime.",
                tool_call_id=request.tool_call["id"],
                status="error",
            )

        # Path 1: Sandboxed tools (bash, shell, python_repl, etc.) execute inside isolated FUSE sandbox
        if self._is_sandboxed_tool(tool_name):
            return self._execute_sandboxed(tool_name, kwargs, request.tool_call["id"])

        # Path 2: Argument-level checked tools
        error = self._enforce(tool_name, kwargs)
        if error:
            return ToolMessage(
                content=error,
                tool_call_id=request.tool_call["id"],
                status="error"
            )
            
        return handler(request)

    async def awrap_tool_call(self, request: ToolCallRequest, handler: Any) -> Any:
        if os.environ.get("ABAC_IDENTITY_MODE") == "scoped":
            async with atool_scope(self.agent_id):
                return await self._awrap_tool_call(request, handler)
        return await self._awrap_tool_call(request, handler)

    async def _awrap_tool_call(self, request: ToolCallRequest, handler: Any) -> Any:
        tool_name = request.tool_call["name"]
        kwargs = request.tool_call["args"]

        tool = request.tool
        if getattr(tool, "abac_opaque_host_io", False) and not self._workspace_runtime:
            return ToolMessage(content="Error: opaque host filesystem tools require abac-run.",
                               tool_call_id=request.tool_call["id"], status="error")

        if self.require_workspace_runtime and not self._workspace_runtime:
            return ToolMessage(
                content="Error: local tool execution requires an active ABAC workspace runtime.",
                tool_call_id=request.tool_call["id"],
                status="error",
            )

        if self._is_sandboxed_tool(tool_name):
            return self._execute_sandboxed(tool_name, kwargs, request.tool_call["id"])

        error = self._enforce(tool_name, kwargs)
        if error:
            return ToolMessage(
                content=error,
                tool_call_id=request.tool_call["id"],
                status="error"
            )
            
        return await handler(request)


class AgentSecurityContext:
    """Immutable, agent-specific ABAC attachment for ordinary LangChain agents."""

    def __init__(self, owner: ABAC, agent_id: str, context_attrs: Mapping[str, Any]):
        self.abac = owner
        self.agent_id = agent_id
        self.context_attrs = MappingProxyType(caller_context(context_attrs))

    def middleware(self, *, run_id: Optional[str] = None) -> ABACMiddleware:
        middleware = ABACMiddleware(
            abac_engine=self.abac.engine,
            agent_id=self.agent_id,
            registry_path=self.abac.registry_path,
            context_attrs=dict(self.context_attrs),
            workspace_root=self.abac.workspace_root,
            mounts_path=self.abac.mounts_path,
            audit_logs=self.abac.audit_logs,
        )
        middleware._audit_sink = self.abac._audit
        middleware._run_id = run_id or "local"
        middleware.abac = self.abac
        return middleware

    def wrap_agent(self, runnable):
        """Own an agent's identity through execution, streaming and cleanup."""
        return ScopedAgent(self, runnable)

    def spawn(self, coroutine):
        """Create an owned asyncio task; handoff waits for it and its managed children."""
        return spawn(self, coroutine)

    async def run_in_thread(self, callable_, *args, **kwargs):
        return await run_in_thread(self, callable_, *args, **kwargs)

    async def run_process(self, argv, **kwargs):
        return await run_process(self, argv, **kwargs)

    @property
    def cancellation_event(self):
        """Managed thread functions can poll this event for cooperative cancellation."""
        return current_invocation(self.agent_id).cancel_event

    def protect_tools(self, tools: Iterable[Any]) -> List[Any]:
        """Bind standard LangChain filesystem tools to the virtual workspace.

        Tool schemas and return values are preserved. A tool explicitly marked
        ``abac_opaque_host_io`` remains unchanged and is rejected by the
        middleware unless the enclosing application uses ``abac-run``.
        """
        protected = []
        root = "/workspace" if os.environ.get("ABAC_WORKSPACE_RUNTIME") == "1" else self.abac.workspace_root
        for tool in tools:
            name = getattr(tool, "name", "")
            # LangChain community file tools are Pydantic models with a
            # root_dir field. model_copy keeps their schema and callbacks.
            if name in {"read_file", "write_file", "list_directory", "copy_file",
                        "move_file", "file_search"} and hasattr(tool, "model_copy"):
                try:
                    tool = tool.model_copy(update={"root_dir": root})
                except (TypeError, ValueError):
                    pass
            if os.environ.get("ABAC_IDENTITY_MODE") == "scoped" or self.abac.identity_mode == "scoped":
                tool = managed_tool(self, tool)
            protected.append(tool)
        return protected

    def authorize(self, action: str, resource: str, *, tool_name: str = "application",
                  run_id: str = "local") -> Optional[str]:
        attrs = dict(self.context_attrs)
        if os.environ.get("ABAC_IDENTITY_MODE") == "scoped":
            attrs = current_invocation(self.agent_id).context
        error = enforce_abac(action, resource, self.abac.engine, self.agent_id,
                             attrs, workspace_root=self.abac.workspace_root,
                             mounts=load_mounts_config(self.abac.mounts_path))
        if self.abac.audit_logs:
            self.abac._audit.add(AuditEvent(
                run_id, self.agent_id, tool_name, action, resource,
                "deny" if error else "allow", datetime.now(timezone.utc).isoformat()))
        return error


class ManagedPipelineRunner:
    """Application-level launcher for opaque tools and complete pipelines."""

    def __init__(self, abac: ABAC):
        self.abac = abac

    def run(self, target: str, *args: str, **kwargs: Any) -> int:
        if ":" not in target:
            raise ValueError("target must be in the form module:callable")
        module_name, callable_name = target.split(":", 1)
        app_root = kwargs.pop("application_root", os.getcwd())
        agent_id = kwargs.pop("agent_id", "pipeline")
        context_attrs = kwargs.pop("context_attrs", None)
        identity_mode = kwargs.pop("identity_mode", self.abac.identity_mode)
        if kwargs:
            raise TypeError(f"unknown managed runtime options: {', '.join(kwargs)}")
        runtime = WorkspaceRuntime(self.abac.engine, agent_id,
                                   workspace_root=self.abac.workspace_root,
                                   context_attrs=context_attrs,
                                   mounts=load_mounts_config(self.abac.mounts_path),
                                   audit_logs=self.abac.audit_logs,
                                   network_proxy=self.abac.network_proxy,
                                   cache_ttl=self.abac.cache_ttl,
                                   cache_max_size=self.abac.cache_max_size,
                                   identity_mode=identity_mode,
                                   postgres=self.abac.postgres)
        # The child imports and invokes the application normally. This keeps
        # third-party tools unaware of ABAC while the entire process sees the
        # FUSE workspace and Bubblewrap namespace.
        python_cmd = "/opt/venv/bin/python" if _runtime_venv(app_root) else "/usr/bin/python3"
        command = [python_cmd, "-c", (
            "import importlib,sys; "
            f"m=importlib.import_module({module_name!r}); "
            f"f=getattr(m,{callable_name!r}); "
            "r=f(*sys.argv[1:]); "
            "import inspect,asyncio; "
            "r=asyncio.run(r) if inspect.isawaitable(r) else r; "
            "sys.exit(r if isinstance(r,int) else 0)"
        ), *args]
        return runtime.run(command, application_root=app_root)


def main() -> int:
    """Console entry point for ``abac-run module:callable [args...]``."""
    parser = argparse.ArgumentParser(prog="abac-run")
    parser.add_argument("--identity-mode", choices=("fixed", "scoped"), default="fixed")
    parser.add_argument("target", help="module:callable")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    return ABAC(identity_mode=options.identity_mode).run(options.target, *options.args)
