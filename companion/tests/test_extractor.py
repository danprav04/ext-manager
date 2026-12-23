"""Unit tests for safe zip and tar.gz extraction guards."""

from __future__ import annotations

import io
import os
import stat
import tarfile
import tempfile
import unittest
import zipfile

from extmanager.extractor import ArchiveUnsafeError, extract_archive


class TestExtractor(unittest.TestCase):
    """Tests for zip-slip, symlink, hardlink, device, setuid, member cap, and zip-bomb guards."""

    def test_valid_zip_and_tar_gz(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, "ok.zip")
            with zipfile.ZipFile(zpath, "w") as zf:
                info = zipfile.ZipInfo("bin/tool")
                info.external_attr = (stat.S_IFREG | 0o755) << 16
                zf.writestr(info, b"#!/bin/sh\necho hi\n")
                zf.writestr("README.txt", b"hello")
            zout = os.path.join(tmp, "zout")
            written = extract_archive(zpath, zout, "zip")
            self.assertGreater(written, 0)
            self.assertTrue(os.path.isfile(os.path.join(zout, "bin", "tool")))
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(zout, "bin", "tool")).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(zout, "README.txt")).st_mode), 0o644)

            tpath = os.path.join(tmp, "ok.tar.gz")
            with tarfile.open(tpath, "w:gz") as tf:
                data = b"hello tar"
                ti = tarfile.TarInfo("sub/file.txt")
                ti.size = len(data)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
            tout = os.path.join(tmp, "tout")
            self.assertEqual(extract_archive(tpath, tout, "tar.gz"), len(data))
            with open(os.path.join(tout, "sub", "file.txt"), "rb") as fh:
                self.assertEqual(fh.read(), data)

    def test_zip_rejects_traversal_abs_drive_symlink_setuid_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for bad_name in ("../evil", "a/../../evil", "/etc/passwd", "C:/evil.exe", "C:evil.exe"):
                zpath = os.path.join(tmp, "bad.zip")
                with zipfile.ZipFile(zpath, "w") as zf:
                    zf.writestr(bad_name, b"boom")
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ArchiveUnsafeError):
                        extract_archive(zpath, os.path.join(tmp, "out"), "zip")

            # Zip symlink
            sym_zip = os.path.join(tmp, "sym.zip")
            with zipfile.ZipFile(sym_zip, "w") as zf:
                info = zipfile.ZipInfo("link")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, b"/etc/passwd")
            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(sym_zip, os.path.join(tmp, "out_sym"), "zip")

            # Zip setuid
            suid_zip = os.path.join(tmp, "suid.zip")
            with zipfile.ZipFile(suid_zip, "w") as zf:
                info = zipfile.ZipInfo("bin")
                info.external_attr = (stat.S_IFREG | 0o4755) << 16
                zf.writestr(info, b"x")
            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(suid_zip, os.path.join(tmp, "out_suid"), "zip")

            # Member count cap
            many_zip = os.path.join(tmp, "many.zip")
            with zipfile.ZipFile(many_zip, "w") as zf:
                for i in range(6):
                    zf.writestr(f"f{i}.txt", b"x")
            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(many_zip, os.path.join(tmp, "out_many"), "zip", max_members=5)

            # Uncompressed byte cap (zip-bomb guard)
            bomb_zip = os.path.join(tmp, "bomb.zip")
            with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.bin", b"A" * 50_000)
            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(bomb_zip, os.path.join(tmp, "out_bomb"), "zip", max_uncompressed_bytes=1024)

    def test_tar_rejects_backslash_symlink_hardlink_setuid_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def _make_tar(name: str, setup_fn) -> str:
                p = os.path.join(tmp, name)
                with tarfile.open(p, "w:gz") as tf:
                    setup_fn(tf)
                return p

            def _add_file(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
                ti = tarfile.TarInfo(arcname)
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(data))

            # Traversal & backslash & absolute
            for bad_name in ("../evil", "/abs/evil", "sub\\evil"):
                tpath = _make_tar("bad.tar.gz", lambda tf, n=bad_name: _add_file(tf, n, b"x"))
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ArchiveUnsafeError):
                        extract_archive(tpath, os.path.join(tmp, "t_out"), "tar.gz")

            # Symlink
            def _sym(tf: tarfile.TarFile) -> None:
                ti = tarfile.TarInfo("escape")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)

            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(_make_tar("sym.tar.gz", _sym), os.path.join(tmp, "t_sym"), "tar.gz")

            # Hardlink
            def _hlink(tf: tarfile.TarFile) -> None:
                ti = tarfile.TarInfo("hard")
                ti.type = tarfile.LNKTYPE
                ti.linkname = "other"
                tf.addfile(ti)

            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(_make_tar("hlink.tar.gz", _hlink), os.path.join(tmp, "t_hlink"), "tar.gz")

            # Setuid
            t_suid = _make_tar("suid.tar.gz", lambda tf: _add_file(tf, "suidbin", b"x", mode=0o4755))
            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(t_suid, os.path.join(tmp, "t_suid"), "tar.gz")

            # Uncompressed byte cap
            t_bomb = _make_tar("bomb.tar.gz", lambda tf: _add_file(tf, "big", b"Z" * 10_000))
            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(t_bomb, os.path.join(tmp, "t_bomb"), "tar.gz", max_uncompressed_bytes=1000)

            # Member count cap
            def _many(tf: tarfile.TarFile) -> None:
                for i in range(6):
                    _add_file(tf, f"m{i}", b"1")

            with self.assertRaises(ArchiveUnsafeError):
                extract_archive(_make_tar("many.tar.gz", _many), os.path.join(tmp, "t_many"), "tar.gz", max_members=5)


if __name__ == "__main__":
    unittest.main()
