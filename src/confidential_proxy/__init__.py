"""confidential-proxy: pseudonymizing reverse proxy for the Anthropic Messages API."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("confidential-proxy")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

__all__ = ["__version__"]
