"""The published source of an npm package: downloaded and read, never installed or run."""

import io
import json
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

ADDRESS = "https://registry.npmjs.org"
TIME_LIMIT_SECONDS = 60
MOST_PACKED_BYTES = 20_000_000
MOST_UNPACKED_BYTES = 60_000_000
MOST_BYTES_PER_FILE = 200_000
CODE_ENDINGS = (".js", ".cjs", ".mjs")


def _packed(name, version):
    quoted = urllib.parse.quote(name, safe="@/")
    file_name = urllib.parse.quote(f"{name.split('/')[-1]}-{version}.tgz")
    with urllib.request.urlopen(f"{ADDRESS}/{quoted}/-/{file_name}", timeout=TIME_LIMIT_SECONDS) as response:
        packed, ends_at = bytearray(), time.monotonic() + TIME_LIMIT_SECONDS
        while chunk := response.read1(1 << 20):
            packed += chunk
            if len(packed) > MOST_PACKED_BYTES or time.monotonic() > ends_at:
                raise ValueError("the package is too large or too slow")
    return bytes(packed)


def _unpacked(packed):
    """Unpacked under a limit before tarfile sees it: tarfile reads headers of any size."""
    decompressor = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
    content = decompressor.decompress(packed, MOST_UNPACKED_BYTES)
    if not decompressor.eof:
        raise ValueError("the package is too large or incomplete")
    return io.BytesIO(content)


def use_of(name, version, needed):
    """(the versions of `needed` the package asks for, {path: code that names it}), or None
    when the registry did not give a package that can be read."""
    asked_for, code = "", {}
    try:
        with tarfile.open(fileobj=_unpacked(_packed(name, version)), mode="r:") as archive:
            for member in archive:
                path = member.name.partition("/")[2]
                if not member.isfile() or member.size > MOST_BYTES_PER_FILE:
                    continue
                if path == "package.json":
                    manifest = json.loads(archive.extractfile(member).read())
                    asked_for = str((manifest.get("dependencies") or {}).get(needed, ""))
                elif path.endswith(CODE_ENDINGS):
                    text = archive.extractfile(member).read().decode("utf-8", "replace")
                    if f"'{needed}" in text or f'"{needed}' in text:
                        code[path] = text
    except (urllib.error.URLError, OSError, ValueError, AttributeError, RecursionError, zlib.error, tarfile.TarError):
        return None
    return asked_for, code
