#!/usr/bin/env python3
"""Load the packaged C SDK as an external client, without the build tree."""

import argparse
import ctypes
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def check_linux_client(bundle: Path) -> None:
    library = bundle / "lib" / "libgeo.so"
    soname = subprocess.check_output(["patchelf", "--print-soname", library], text=True).strip()
    if not re.fullmatch(r"libgeo\.so\.[0-9]+", soname):
        raise RuntimeError(f"Invalid libgeo SONAME: {soname}")
    runtime = library.parent / soname
    if not runtime.is_file() or runtime.read_bytes() != library.read_bytes():
        raise RuntimeError(f"Missing or mismatched SDK runtime library: {soname}")
    with tempfile.TemporaryDirectory(prefix="geocoin-sdk-client-") as tmp:
        source = Path(tmp) / "usage.c"
        source.write_text('#include <libgeo/libgeo.h>\n'
                          'int main(void) { return geo_api_version() != LIBGEO_API_VERSION; }\n',
                          encoding="ascii")
        client = Path(tmp) / "usage"
        subprocess.run(["cc", source, "-I", bundle / "include", "-L", library.parent,
                        "-lgeo", "-o", client], check=True, cwd=tmp)
        subprocess.run([client], cwd=tmp, env={"LD_LIBRARY_PATH": str(library.parent)}, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    bundle = args.bundle.resolve()
    if sys.platform.startswith("linux"):
        check_linux_client(bundle)
    directory = bundle / ("bin" if os.name == "nt" else "lib")
    dll_directory = os.add_dll_directory(str(directory)) if os.name == "nt" else None
    try:
        if sys.platform == "darwin":
            sdk = ctypes.CDLL(str(directory / "libgeo.dylib"))
        else:
            sdk = ctypes.CDLL(str(directory / ("geo.dll" if os.name == "nt" else "libgeo.so")))
        sdk.geo_api_version.restype = ctypes.c_uint32
        if sdk.geo_api_version() != 1:
            raise RuntimeError("Unexpected C SDK API version")
        sdk.geo_tx_new.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        sdk.geo_tx_new.restype = ctypes.c_int
        sdk.geo_tx_free.argtypes = [ctypes.c_void_p]
        sdk.geo_tx_free.restype = None
        transaction = ctypes.c_void_p()
        if sdk.geo_tx_new(ctypes.byref(transaction)) != 0 or not transaction.value:
            raise RuntimeError("Packaged C SDK cannot create a transaction")
        sdk.geo_tx_free(transaction)
        print("Packaged C SDK: API v1 and transaction allocation passed")
    finally:
        if dll_directory is not None:
            dll_directory.close()


if __name__ == "__main__":
    main()
