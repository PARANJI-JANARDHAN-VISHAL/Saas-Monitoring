"""Release temporary native allocations on small Linux hosting instances."""

import ctypes
import gc
import sys


def release_temporary_memory() -> None:
    """Best-effort cleanup after document processing, with no platform requirement."""
    mupdf = sys.modules.get("pymupdf")
    if mupdf is not None:
        try:
            mupdf.TOOLS.store_shrink(100)
        except Exception:
            pass
    gc.collect()
    if sys.platform.startswith("linux"):
        try:
            trim = ctypes.CDLL(None).malloc_trim
            trim.argtypes = [ctypes.c_size_t]
            trim.restype = ctypes.c_int
            trim(0)
        except (AttributeError, OSError):
            pass
