"""pyforensics: shared core for the linux.python.* Volatility 3 plugins.

Everything in this package is independent of Volatility except
``memory.VolLayerReader``, so the parsing logic can be unit-tested against
synthetic memory images (see ``tests/``).

Inside Volatility this package is importable as ``volatility3.plugins.pyforensics``
(it lives in the ``-p plugins`` directory); in tests it is importable as
``pyforensics`` (``tests/conftest.py`` puts ``plugins/`` on ``sys.path``).
"""

__all__ = ["memory", "version", "debug_offsets", "runtime"]
