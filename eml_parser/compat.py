"""Names of the stdlib which the oldest supported Python version does not have."""

import sys

if sys.version_info >= (3, 12):
    from typing import override
else:
    from typing_extensions import override

__all__ = ['override']
