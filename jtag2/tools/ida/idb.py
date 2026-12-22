"""Open a scratch copy of a 17559 IDB with idalib; never the original.

Use from a check script:

    import idb
    with idb.session(out_path) as out:            # HV + kernel
        out.write(...)
    with idb.session(out_path, idb.XAM) as out:   # xam.xex

Run with `python script.py <out.txt>` (not `python -I`: the idapro wheel is in
user site-packages). idalib swallows stdout, so results go to the out file.
Set JTAG2_IDA_WORK to choose the scratch directory.
"""

import contextlib
import os
import shutil
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SRC = os.path.join(ROOT, "ida17559", "ce_17559.bin.i64")
XAM = os.path.join(ROOT, "ida17559", "17559_xam.xex.i64")


def scratch_copy(src=SRC):
    work = os.environ.get("JTAG2_IDA_WORK") or os.path.join(tempfile.gettempdir(), "jtag2-ida")
    os.makedirs(work, exist_ok=True)
    dst = os.path.join(work, os.path.basename(src))
    if not os.path.exists(dst):
        shutil.copyfile(src, dst)
    assert os.path.abspath(dst) != os.path.abspath(src)
    return dst


@contextlib.contextmanager
def session(out_path, src=SRC):
    import idapro

    if idapro.open_database(scratch_copy(src), False):
        raise RuntimeError("idalib could not open the IDB copy")
    try:
        with open(out_path, "w", newline="\n") as out:
            yield out
    finally:
        idapro.close_database(False)
