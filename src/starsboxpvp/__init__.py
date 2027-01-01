"""StarsBoxPvp autonomous management engine.

This package contains local, testable components for connectivity
monitoring, log diagnostics, SFTP/RCON safety layers, backups, plugin
inventory, and configuration planning.

Safety invariant: importing this package never connects to a server,
never reads credentials, and never enables APPLY operations.
"""

__all__ = ["__version__"]
__version__ = "0.2.0"
