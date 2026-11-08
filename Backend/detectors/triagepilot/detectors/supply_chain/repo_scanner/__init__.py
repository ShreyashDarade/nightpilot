"""Static repository scanner (supply-chain detectors). Reads a checkout or an archive, never executes or extracts anything, returns findings per file.

    from triagepilot.detectors.supply_chain.repo_scanner import scan_directory, scan_archive, ScanReport, Limits, load_malicious_index
"""

from .findings import CATEGORIES, SEVERITIES, Dependency, ScanFinding
from .malicious_packages import MaliciousIndex, load_malicious_index
from .repository import Limits, Repository, RepositoryError, open_bytes, open_repository
from .scanner import SCANNER_VERSION, ScanReport, scan_archive, scan_directory

__all__ = ["CATEGORIES", "SCANNER_VERSION", "SEVERITIES", "Dependency", "Limits", "MaliciousIndex", "Repository", "RepositoryError", "ScanFinding", "ScanReport", "load_malicious_index",
           "open_bytes", "open_repository", "scan_archive", "scan_directory"]
