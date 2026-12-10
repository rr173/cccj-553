"""Compatibility alias for :mod:`mcap.seal`.

The sealed-archive feature is also reachable under the ``mcap.sealing`` module name,
which reads naturally for the act of sealing a recording.
"""

from .seal import *  # noqa: F401,F403
from .seal import __all__ as _ALL

__all__: list[str] = [
    name for name in _ALL
]  # pyright: ignore[reportUnsupportedDunderAll]
