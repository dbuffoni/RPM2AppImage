"""Exception hierarchy. Every security failure is a TrustError and must abort the build."""


class RPM2AppImageError(Exception):
    """Base class for all builder errors."""


class ConfigError(RPM2AppImageError):
    """Invalid or unsafe application configuration."""


class SourceError(RPM2AppImageError):
    """Repository metadata or download problem."""


class TrustError(RPM2AppImageError):
    """Signature, fingerprint or integrity failure. Never caught to continue a build."""


class ExtractionError(RPM2AppImageError):
    """RPM payload extraction failure."""


class DependencyError(RPM2AppImageError):
    """Unresolved or policy-violating dependency."""


class PackagingError(RPM2AppImageError):
    """AppDir or AppImage construction failure."""
