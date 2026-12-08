"""SNI-based TLS router package (stdlib + PyYAML for configuration)."""

from .config import RouterConfig  # noqa: F401  (re-exported)
from .router import SNIRouter  # noqa: F401  (re-exported)

__all__ = ["RouterConfig", "SNIRouter"]
