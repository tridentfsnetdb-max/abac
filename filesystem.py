"""Common workspace path resolution and ABAC enforcement for filesystem I/O."""

from __future__ import annotations

import errno
import os
import stat
from collections import deque
from dataclasses import dataclass
from typing import Any, Dict, Optional, Iterable


@dataclass(frozen=True)
class ResolvedPath:
    logical: str
    physical: str
    real: str


@dataclass(frozen=True)
class _PathAuthorization:
    error: Optional[str] = None
    cacheable: bool = True


@dataclass(frozen=True)
class WorkspaceMount:
    """A host path exposed at a relative path in the virtual workspace."""

    source: str
    target: str


class WorkspacePathEnforcer:
    """Resolve workspace-relative paths and apply the same policy everywhere."""

    def __init__(self, workspace_root: Optional[str] = None,
                 mounts: Optional[Iterable[Dict[str, str]]] = None):
        self.root = os.path.realpath(os.path.abspath(workspace_root or os.getcwd()))
        self.mounts = self._normalize_mounts(mounts or [])

    def _normalize_mounts(self, mounts: Iterable[Dict[str, str]]) -> tuple[WorkspaceMount, ...]:
        normalized = []
        for mount in mounts:
            if not isinstance(mount, dict) or not mount.get("source") or not mount.get("target"):
                raise ValueError("each workspace mount requires a source and target")
            source = os.path.realpath(os.path.abspath(str(mount["source"])))
            raw_target = str(mount["target"])
            if os.path.isabs(raw_target):
                raise ValueError("mount target must be relative to the workspace")
            target = os.path.normpath(raw_target)
            if target in ("", ".", os.pardir) or target.startswith(os.pardir + os.sep):
                raise ValueError("mount target must be a non-root relative workspace path")
            if not os.path.lexists(source):
                raise FileNotFoundError(source)
            workspace_target = os.path.join(self.root, target)
            if os.path.lexists(workspace_target):
                raise ValueError(f"mount target already exists in the workspace: {target}")
            parent = os.path.dirname(workspace_target)
            if not os.path.isdir(parent):
                raise ValueError(f"mount target parent does not exist: {os.path.dirname(target) or '.'}")
            normalized.append(WorkspaceMount(source=source, target=target))

        normalized.sort(key=lambda item: len(item.target), reverse=True)
        targets = [item.target for item in normalized]
        for index, target in enumerate(targets):
            for other in targets[index + 1:]:
                if target == other or target.startswith(other + os.sep) or other.startswith(target + os.sep):
                    raise ValueError("workspace mount targets may not overlap")
        return tuple(normalized)

    def mount_children(self, logical: str) -> set[str]:
        """Return mount-point names directly below a virtual directory."""
        logical = os.path.normpath(logical)
        return {
            os.path.basename(mount.target)
            for mount in self.mounts
            if (os.path.dirname(mount.target) or ".") == logical
        }

    def _mount_for(self, logical: str) -> Optional[WorkspaceMount]:
        for mount in self.mounts:
            if logical == mount.target or logical.startswith(mount.target + os.sep):
                return mount
        return None

    def resolve(self, path: str, *, allow_missing: bool = True) -> ResolvedPath:
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("invalid filesystem path")
        # FUSE paths are virtual absolute paths; direct tools must use logical
        # workspace paths.  Host absolute paths are never accepted.
        if os.path.isabs(path):
            raise ValueError("absolute host paths are not permitted")
        logical = os.path.normpath(path)
        if logical in ("", os.curdir):
            logical = "."
        if logical == os.pardir or logical.startswith(os.pardir + os.sep):
            raise ValueError("path escapes the workspace")
        mount = self._mount_for(logical)
        if mount:
            relative = os.path.relpath(logical, mount.target)
            physical = os.path.abspath(os.path.join(mount.source, relative))
            physical_root = mount.source
        else:
            physical = os.path.abspath(os.path.join(self.root, logical))
            physical_root = self.root
        if physical != physical_root and not physical.startswith(physical_root + os.sep):
            raise ValueError("path escapes the workspace")
        real = os.path.realpath(physical)
        if real != physical_root and not real.startswith(physical_root + os.sep):
            raise ValueError("path resolves outside the workspace or its mount via a symbolic link")
        if not allow_missing and not os.path.lexists(physical):
            raise FileNotFoundError(physical)
        return ResolvedPath(logical, physical, real)

    def logical_from_fuse(self, path: str) -> str:
        if not isinstance(path, str) or "\x00" in path:
            raise ValueError("invalid filesystem path")
        # A FUSE path is absolute only in the mounted namespace, not a host
        # path.  Strip exactly that namespace prefix before common resolution.
        return path.lstrip("/") or "."

    def resolve_fuse(self, path: str, *, follow_final: bool = True) -> ResolvedPath:
        """Resolve virtual symlink targets within one workspace backing source.

        Unlike direct-tool resolution, /workspace targets name the sandbox.
        Entry operations leave the final link untouched. Backing I/O still has
        the documented race with concurrent host-side path replacement.
        """
        if not isinstance(path, str) or not path or "\x00" in path or os.path.isabs(path):
            raise ValueError("invalid virtual filesystem path")
        logical = os.path.normpath(path)
        if logical == ".." or logical.startswith("../"):
            raise ValueError("path escapes the workspace")
        mount = self._mount_for(logical)
        source = mount.source if mount else self.root
        base = mount.target.split(os.sep) if mount else []
        current = list(base)
        pending = deque(os.path.relpath(logical, mount.target).split(os.sep)
                        if mount else path.split(os.sep))
        links = 0
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if len(current) == len(base):
                    raise ValueError("symlink escapes its backing source")
                current.pop()
                continue
            current.append(part)
            if self._mount_for(os.path.join(*current)) != mount:
                raise ValueError("symlink crosses a workspace mount boundary")
            physical = os.path.join(source, *current[len(base):])
            try:
                is_link = stat.S_ISLNK(os.lstat(physical).st_mode)
            except FileNotFoundError:
                is_link = False
            if not is_link or (not follow_final and not pending):
                continue
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, "too many symbolic links")
            target = os.readlink(physical)
            current.pop()
            if os.path.isabs(target):
                if target != "/workspace" and not target.startswith("/workspace/"):
                    raise ValueError("absolute host symlink targets are not permitted")
                parts = target[len("/workspace"):].lstrip("/").split(os.sep)
                if mount:
                    if parts[:len(base)] != base:
                        raise ValueError("symlink crosses a workspace mount boundary")
                    parts = parts[len(base):]
                current = list(base)
            else:
                parts = target.split(os.sep)
            pending.extendleft(reversed(parts))
        physical = os.path.join(source, *current[len(base):])
        return ResolvedPath(logical, physical, physical)

    def authorize(self, engine: Any, agent_id: str, action: str, path: str,
                  context_attrs: Optional[Dict[str, Any]] = None) -> Optional[str]:
        try:
            resolved = self.resolve(path)
        except (ValueError, OSError) as exc:
            return f"Error: Access Denied. {exc}."
        return self._authorize_resolved(engine, agent_id, action, resolved, context_attrs).error

    def _authorize_resolved(self, engine: Any, agent_id: str, action: str,
                            resolved: ResolvedPath,
                            context_attrs: Optional[Dict[str, Any]] = None) -> _PathAuthorization:
        """Evaluate the path snapshot used by the caller's cache key.

        This binds the decision to a resolved name, not the object used by
        subsequent filesystem I/O. PDP failures must not become cached denies.
        """
        try:
            context = engine._prepare_context(context_attrs)
        except ValueError as exc:
            return _PathAuthorization(f"Error: Access Denied. {exc}.", cacheable=False)

        def check(logical: str) -> tuple[bool, str, bool]:
            allowed = False
            current = logical
            while True:
                if not agent_id:
                    return False, "has no agent identity", False
                result = engine._authorize_prepared(agent_id, current, action, context)
                if result.errors:
                    return False, f"policy evaluation failed on '{current}'", False
                if result.decision == "Deny" and result.reasons:
                    return False, f"explicitly denied on '{current}'", True
                allowed |= result.decision == "Allow"
                if current == ".":
                    break
                current = os.path.dirname(current) or "."
            return allowed, "has no explicit permission", True

        allowed, detail, cacheable = check(resolved.logical)
        if not allowed:
            return _PathAuthorization(
                f"Error: Access Denied by ABAC Policy. Agent '{agent_id}' is not authorized "
                f"to perform '{action}' on '{resolved.logical}' ({detail}).", cacheable)
        # A symlink is authorized as both the logical entry and its real target.
        mount = self._mount_for(resolved.logical)
        logical_root = mount.target if mount else "."
        physical_root = mount.source if mount else self.root
        real_logical = os.path.normpath(os.path.join(
            logical_root, os.path.relpath(resolved.real, physical_root)))
        if real_logical != resolved.logical:
            target_allowed, target_detail, cacheable = check(real_logical)
            if not target_allowed:
                return _PathAuthorization(
                    f"Error: Access Denied by ABAC Policy. Symlink target "
                    f"'{real_logical}' is not authorized ({target_detail}).", cacheable)
        return _PathAuthorization()

    def authorize_or_raise(self, engine: Any, agent_id: str, action: str, path: str,
                           context_attrs: Optional[Dict[str, Any]] = None) -> ResolvedPath:
        error = self.authorize(engine, agent_id, action, path, context_attrs)
        if error:
            raise PermissionError(error)
        return self.resolve(path)
