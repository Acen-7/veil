"""Veil V2 local standard-API gateway."""

from .audit import AuditLog
from .config import GatewayConfig
from .vault import EncryptedVault, VaultIntegrityError
from .workers import WorkerAdapter, WorkerSecurityError, WorkerVerificationError
from .adapters import AdapterSession, AdapterSpec, adapter_status, scan_local
from .adapter_server import AdapterServer
from .workspace import Mirror, ProtectedWorkspace, Task, WorkspaceBlocked, WorkspaceError

__all__ = [
    "AuditLog", "EncryptedVault", "GatewayConfig", "VaultIntegrityError",
    "WorkerAdapter", "WorkerSecurityError", "WorkerVerificationError",
    "AdapterSession", "AdapterSpec", "adapter_status", "scan_local",
    "AdapterServer",
    "Mirror", "ProtectedWorkspace", "Task", "WorkspaceBlocked", "WorkspaceError",
]
