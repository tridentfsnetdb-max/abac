"""FUSE-backed filesystem policy enforcement for ABAC workspaces."""

from __future__ import annotations

import errno
import logging
import os
import shutil
import subprocess
from functools import wraps
from typing import Dict, List, Optional

from .filesystem import WorkspacePathEnforcer
from .manager import ABACManager
from .identity import IdentityController, IdentityError

logger = logging.getLogger("abac_audit")

# Check for the optional fusepy dependency, which is required for FUSE support.
try:
    from fuse import FuseOSError, Operations, FUSE
    FUSE_AVAILABLE = True
except ImportError:
    FUSE = None
    FUSE_AVAILABLE = False
    logger.warning(
        "FUSE (fusepy) is not available. Sandboxed tool execution will be disabled until installed."
    )


if FUSE_AVAILABLE:
    class CedarFUSE(FUSE):
        """Preserve create flags without changing the other numeric-handle callbacks."""

        def create(self, path, mode, fip):
            fi = fip.contents
            fi.fh = self.operations('create', path.decode(self.encoding), mode, fi.flags)
            return 0

    class CedarFUSEPEP(Operations):
        """FUSE policy enforcement point using Cedar ABAC."""

        use_ns = True

        def __init__(
            self,
            root: str,
            abac_engine: ABACManager,
            identity_controller: IdentityController,
            mounts: Optional[List[Dict[str, str]]] = None,
            audit_logs: bool = True,
        ):
            # Set up workspace paths, authorization, and the identity controller.
            self.root = os.path.realpath(os.path.abspath(root))
            self.paths = WorkspacePathEnforcer(self.root, mounts)
            self.abac_engine = abac_engine
            self.audit_logs = audit_logs
            self.identity_controller = identity_controller
            self.denied_paths: List[str] = []

        def _virtual_path(self, partial: str) -> str:
            # Convert a FUSE path into a workspace-relative policy path.
            try:
                return self.paths.logical_from_fuse(partial)
            except ValueError:
                raise FuseOSError(errno.EACCES)

        def _full_path(self, partial: str, *, follow_final: bool = True) -> str:
            # Resolve the backing host path, enforcing workspace and mount boundaries.
            try:
                return self.paths.resolve_fuse(
                    self._virtual_path(partial), follow_final=follow_final).physical
            except ValueError:
                raise FuseOSError(errno.EACCES)

        def _check_access(self, virtual_path: str, action: str, *, follow_final: bool = True) -> bool:
            # Authorize the resolved path using the pinned identity and manager cache.
            controller = self.identity_controller
            if controller.operation_snapshot is None:
                try:
                    with controller.operation():
                        return self._check_access(virtual_path, action, follow_final=follow_final)
                except IdentityError:
                    return False
            try:
                snapshot = controller.operation_snapshot
                resolved = self.paths.resolve_fuse(virtual_path, follow_final=follow_final)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise FuseOSError(errno.ELOOP)
                return False
            except Exception:
                # Invalid filesystem paths fail closed.
                return False
            outcome, cached = self.abac_engine.authorize_path(
                self.paths, snapshot, action, resolved,
            )
            allowed = outcome.error is None
            if self.audit_logs:
                logger.log(
                    logging.INFO if allowed else logging.WARNING,
                    "ABAC %s: agent=%s action=%s virtual_path=%s host_path=%s cached=%s detail=%s",
                    "Allow" if allowed else "Deny", snapshot.agent_id, action,
                    resolved.logical, resolved.real, str(cached).lower(), outcome.error,
                )
            return allowed

        def _deny(self, path: str, action: str, *, follow_final: bool = True):
            # Record a denied path and return a permission error to FUSE.
            try:
                virtual_path = self._virtual_path(path)
                if not self._check_access(virtual_path, action, follow_final=follow_final):
                    self.denied_paths.append(virtual_path)
                    raise FuseOSError(errno.EACCES)
            except (ValueError, PermissionError):
                raise FuseOSError(errno.EACCES)

        def open(self, path: str, flags: int) -> int:
            # Require both permissions for read/write opens before touching the file.
            phys_path = self._full_path(path)
            acc_mode = flags & os.O_ACCMODE
            action = (
                "write"
                if acc_mode in (os.O_WRONLY, os.O_RDWR)
                or flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND)
                else "read"
            )
            if acc_mode == os.O_RDWR:
                self._deny(path, "read")
            self._deny(path, action)
            return os.open(phys_path, flags)

        def create(self, path: str, mode: int, flags: Optional[int] = None) -> int:
            # fusepy must supply flags; guessing can grant a different descriptor mode.
            if flags is None or flags & os.O_ACCMODE not in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR):
                raise FuseOSError(errno.EACCES)
            self._deny(path, "write")
            if flags & os.O_ACCMODE != os.O_WRONLY:
                self._deny(path, "read")
            return os.open(self._full_path(path), flags | os.O_CREAT, mode)

        def readlink(self, path: str) -> str:
            # Authorize both the logical entry and the fully resolved virtual target.
            self._deny(path, "read")
            return os.readlink(self._full_path(path, follow_final=False))

        def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
            # Recheck read permission before reading from the descriptor at the offset.
            self._deny(path, "read")
            os.lseek(fh, offset, os.SEEK_SET)
            return os.read(fh, size)

        def write(self, path: str, data: bytes, offset: int, fh: int) -> int:
            # Recheck write permission before writing to the descriptor at the offset.
            self._deny(path, "write")
            os.lseek(fh, offset, os.SEEK_SET)
            return os.write(fh, data)

        def release(self, path: str, fh: int) -> int:
            # Close the descriptor even if its identity is no longer active.
            os.close(fh)
            return 0

        def getattr(self, path: str, fh=None) -> dict:
            # Return backing entry metadata without a Cedar policy check.
            try:
                st = os.lstat(self._full_path(path, follow_final=False))
            except FileNotFoundError:
                raise FuseOSError(errno.ENOENT)
            except PermissionError:
                raise FuseOSError(errno.EACCES)
            return {
                key: getattr(st, key)
                for key in (
                    "st_atime", "st_ctime", "st_gid", "st_mode",
                    "st_mtime", "st_nlink", "st_size", "st_uid",
                )
            }

        def readdir(self, path: str, fh=None):
            # Require read permission and list backing entries plus virtual mounts.
            self._deny(path, "read")
            phys_path = self._full_path(path)
            virtual_path = self._virtual_path(path)
            dirents = [".", ".."]
            if os.path.isdir(phys_path):
                try:
                    dirents.extend(os.listdir(phys_path))
                except OSError:
                    pass
            dirents.extend(self.paths.mount_children(virtual_path))
            return sorted(set(dirents))

        def truncate(self, path: str, length: int, fh=None) -> int:
            # Require write permission before resizing the file.
            self._deny(path, "write")
            phys_path = self._full_path(path)
            if fh is not None:
                os.ftruncate(fh, length)
            else:
                with open(phys_path, "r+") as file:
                    file.truncate(length)
            return 0

        def chmod(self, path: str, mode: int) -> int:
            # Require write permission before changing permission bits.
            self._deny(path, "write")
            return os.chmod(self._full_path(path), mode)

        def chown(self, path: str, uid: int, gid: int) -> int:
            # Require write permission before changing the owner and group.
            self._deny(path, "write")
            return os.chown(self._full_path(path), uid, gid)

        def unlink(self, path: str) -> int:
            # Require write permission before deleting a file entry.
            self._deny(path, "write", follow_final=False)
            return os.unlink(self._full_path(path, follow_final=False))

        def mkdir(self, path: str, mode: int) -> int:
            # Require write permission before creating a directory.
            self._deny(path, "write")
            return os.mkdir(self._full_path(path), mode)

        def rmdir(self, path: str) -> int:
            # Require write permission before removing an empty directory.
            self._deny(path, "write")
            return os.rmdir(self._full_path(path))

        def rename(self, old: str, new: str) -> int:
            # Require write permission on both paths before moving the entry.
            self._deny(old, "write", follow_final=False)
            self._deny(new, "write", follow_final=False)
            return os.rename(self._full_path(old, follow_final=False),
                             self._full_path(new, follow_final=False))

        def utimens(self, path: str, times=None) -> int:
            # Require write permission before updating access and modification times.
            self._deny(path, "write")
            return os.utime(self._full_path(path), times)

    def _scoped_io(method):
        @wraps(method)
        # Keep one identity snapshot active throughout each filesystem operation.
        def guarded(self, *args, **kwargs):
            # Reject inactive identities and hold the identity fence until I/O finishes.
            controller = self.identity_controller
            # Root metadata is necessary for mount readiness and cwd discovery.
            # Descriptor release must work after revocation; it grants no new access.
            if method.__name__ == "release" or (method.__name__ == "getattr" and args[0] == "/"):
                return method(self, *args, **kwargs)
            try:
                with controller.operation():
                    return method(self, *args, **kwargs)
            except IdentityError:
                raise FuseOSError(errno.EACCES)
        return guarded

    for _name in ("open", "create", "readlink", "read", "write", "release", "getattr", "readdir",
                  "truncate", "chmod", "chown", "unlink", "mkdir", "rmdir", "rename", "utimens"):
        setattr(CedarFUSEPEP, _name, _scoped_io(getattr(CedarFUSEPEP, _name)))
else:
    CedarFUSE = None

    class CedarFUSEPEP:
        """Placeholder available when the optional fusepy dependency is absent."""

        pass


def unmount_fuse(mount_dir: str) -> None:
    """Safely unmount a FUSE mountpoint using an available system helper."""
    for binary in ("fusermount3", "fusermount", "umount"):
        if shutil.which(binary):
            command = (
                [binary, "-u", "-z", mount_dir]
                if "fusermount" in binary
                else [binary, "-l", mount_dir]
            )
            result = subprocess.run(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                break
