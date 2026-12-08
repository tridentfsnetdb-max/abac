"""Cedar ABAC enforcement and native LangChain integration.

The package is the canonical import location. The top-level modules remain
compatibility shims for applications written against the original prototype.
"""

from .manager import ABACManager, AuthorizationResult, CedarAgentConfig, CedarAgentError
from .filesystem import ResolvedPath, WorkspaceMount, WorkspacePathEnforcer
from .fuse import CedarFUSEPEP
from .cache import DecisionCache
from .identity import IdentityError
from .postgres import PostgresConfig
from .scoped import CleanupError, ScopedAgent
from .integration import (
    ABAC,
    ABACAccessDeniedError,
    ABACConfigurationError,
    ABACMiddleware,
    AgentSecurityContext,
    AuditEvent,
    ManagedPipelineRunner,
    SandboxExecutor,
    WorkspaceRuntime,
    enforce_abac,
    load_mounts_config,
    load_tool_registry,
    main,
)

__all__ = [
    "ABAC", "ABACAccessDeniedError", "ABACConfigurationError",
    "ABACManager", "ABACMiddleware", "AgentSecurityContext", "AuditEvent",
    "AuthorizationResult", "CedarAgentConfig", "CedarAgentError", "CedarFUSEPEP",
    "DecisionCache",
    "IdentityError", "CleanupError", "ScopedAgent",
    "PostgresConfig",
    "ManagedPipelineRunner", "ResolvedPath", "SandboxExecutor",
    "ABACNetworkProxy", "NetworkRequest", "NetworkProxyError", "ProxyBridge",
    "WorkspaceMount", "WorkspacePathEnforcer", "WorkspaceRuntime",
    "enforce_abac", "load_mounts_config", "load_tool_registry", "main",
]


def __getattr__(name):
    if name in {"ABACNetworkProxy", "NetworkRequest", "NetworkProxyError", "ProxyBridge"}:
        from .network import ABACNetworkProxy, NetworkRequest, NetworkProxyError, ProxyBridge
        return {
            "ABACNetworkProxy": ABACNetworkProxy,
            "NetworkRequest": NetworkRequest,
            "NetworkProxyError": NetworkProxyError,
            "ProxyBridge": ProxyBridge,
        }[name]
    raise AttributeError(name)
