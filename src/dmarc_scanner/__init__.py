"""Email authentication scanner for SPF, DKIM, and DMARC."""

from .scanner import scan_domain

__all__ = ["scan_domain"]
__version__ = "0.1.0"