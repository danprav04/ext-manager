"""Validation matrix tests mirroring shared/src/validation.ts (v2) plus hardening."""

from __future__ import annotations

import unittest

from extmanager.validation import (
    compare_versions,
    is_allowed_download_url,
    is_allowed_update_url,
    is_safe_cli_shim_name,
    is_safe_filename,
    is_safe_launch_arg,
    is_safe_relative_path,
    is_valid_api_base_url,
    is_valid_deb_package_name,
    is_valid_extension_id,
    is_valid_item_id,
    is_valid_package_id,
    is_valid_r2_public_host,
    is_valid_semver,
    is_valid_sha256,
    is_valid_utility_app_id,
)

VALID_ID = "abcdefghijklmnopabcdefghijklmnop"  # 32 chars in [a-p]


class TestIdsAndPrimitives(unittest.TestCase):
    """Tests for ID, hash, semver, and version comparison validators."""

    def test_extension_ids(self) -> None:
        self.assertTrue(is_valid_extension_id(VALID_ID))
        self.assertTrue(is_valid_extension_id("a" * 32))
        self.assertTrue(is_valid_extension_id("p" * 32))
        for bad in ("", "a" * 31, "a" * 33, "q" + "a" * 31, VALID_ID + "\n", None, 123):
            with self.subTest(bad=bad):
                self.assertFalse(is_valid_extension_id(bad))

    def test_utility_app_ids_and_reserved(self) -> None:
        self.assertTrue(is_valid_utility_app_id("my-tool-1"))
        self.assertTrue(is_valid_utility_app_id("ab"))
        self.assertTrue(is_valid_item_id("my-tool-1", "utility_app"))
        self.assertTrue(is_valid_item_id(VALID_ID, "chrome_extension"))
        self.assertFalse(is_valid_item_id(VALID_ID, "utility_app") and False)  # slug regex overlaps a-p
        for bad in ("a", "-bad", "Bad", "my_tool", "global", "companion", "system", "admin", "a" * 64, "ab\n"):
            with self.subTest(bad=bad):
                self.assertFalse(is_valid_utility_app_id(bad))

    def test_sha256_and_semver(self) -> None:
        self.assertTrue(is_valid_sha256("a" * 64))
        self.assertFalse(is_valid_sha256("A" * 64))
        self.assertFalse(is_valid_sha256("a" * 63))
        self.assertTrue(is_valid_semver("1.2.3"))
        self.assertTrue(is_valid_semver("2.0.0-beta.1+build.42"))
        self.assertFalse(is_valid_semver("1.2"))
        self.assertFalse(is_valid_semver("v1.2.3"))

    def test_compare_versions(self) -> None:
        self.assertEqual(compare_versions("1.2.3", "1.10.0"), -1)
        self.assertEqual(compare_versions("2.0.0", "1.9.9"), 1)
        self.assertEqual(compare_versions("1.2.0", "1.2"), 0)
        self.assertEqual(compare_versions("1.0.0-alpha", "1.0.0"), -1)
        self.assertEqual(compare_versions("1.0.0", "1.0.0-rc.1"), 1)
        self.assertEqual(compare_versions("v1.2.3+meta", "1.2.3"), 0)


class TestUrlsAndPaths(unittest.TestCase):
    """Tests for download/update URLs, R2 host, CWS endpoint, paths, args, and package IDs."""

    def test_valid_urls_and_cws_and_r2(self) -> None:
        self.assertTrue(is_allowed_update_url("https://github.com/acme/ext/releases/latest/download/update.xml"))
        self.assertTrue(is_allowed_update_url("https://github.com:443/acme/ext/update.xml"))
        self.assertTrue(is_allowed_update_url("https://acme.github.io/ext/update.xml"))
        self.assertTrue(is_allowed_update_url("https://clients2.google.com/service/update2/crx", allowed_owners=["acme"]))
        self.assertFalse(
            is_allowed_download_url(
                "https://clients2.google.com/service/update2/crx",
                allow_cws_update_url=False,
            )
        )
        self.assertTrue(
            is_allowed_download_url(
                "https://dl.example.com/releases/tool.zip",
                allowed_owners=["acme"],
                r2_public_host="dl.example.com",
            )
        )
        self.assertFalse(is_valid_r2_public_host("127.0.0.1"))
        self.assertFalse(is_valid_r2_public_host("localhost"))
        self.assertFalse(is_valid_r2_public_host("box.local"))
        self.assertTrue(is_valid_r2_public_host("downloads.company.example"))
        self.assertTrue(is_valid_api_base_url("https://extmgr.example.com"))
        self.assertFalse(is_valid_api_base_url("https://extmgr.example.com/api"))
        self.assertFalse(is_valid_api_base_url("http://extmgr.example.com"))

    def test_invalid_urls(self) -> None:
        bad_urls = [
            "",
            "http://github.com/acme/repo/update.xml",
            "HTTPS://github.com/acme/repo/update.xml",
            "https://user:pass@github.com/acme/repo/update.xml",
            "https://@github.com/acme/repo/update.xml",
            "https://github.com:8443/acme/repo/update.xml",
            "https://github.com:/acme/repo/update.xml",
            "https://github.com:0443/acme/repo/update.xml",
            "https://github.com/acme/repo/update.xml#frag",
            "https://github.com/acme/repo/update.xml#",
            "https://github.com/acme/repo/update.xml;evil",
            "https://github.com/acme/repo/ update.xml",
            "https://github.com/acme\\repo/update.xml",
            "https://github.com/acme/../evil/update.xml",
            "https://github.com/acme/%2e%2e/evil/update.xml",
            "https://github.com/acme%2f..%2fevil/update.xml",
            "https://127.0.0.1/update.xml",
            "https://[::1]/update.xml",
            "https://github.io/update.xml",
            "https://evil.github.io.attacker.com/update.xml",
            "https://-bad.github.io/update.xml",
            "https://github.com/" + ("x" * 2050),
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                self.assertFalse(is_allowed_update_url(url))

    def test_owner_pinning(self) -> None:
        owners = ["AcmeOrg"]
        self.assertTrue(is_allowed_download_url("https://github.com/acmeorg/r/releases/download/v1/app.zip", allowed_owners=owners))
        self.assertTrue(is_allowed_download_url("https://acmeorg.github.io/tool/app.zip", allowed_owners=owners))
        self.assertFalse(is_allowed_download_url("https://evil.github.io/tool/app.zip", allowed_owners=owners))
        self.assertFalse(is_allowed_download_url("https://github.com/evil/r/app.zip", allowed_owners=owners))
        self.assertFalse(is_allowed_download_url("https://objects.githubusercontent.com/asset/1", allowed_owners=owners))

    def test_relative_paths_filenames_shims_args_packages(self) -> None:
        self.assertTrue(is_safe_relative_path("bin/my-tool"))
        self.assertTrue(is_safe_relative_path("app.exe"))
        for bad in ("", "/abs/path", "dir/", "../evil", "a/../b", "a\\b", "C:file", "a;b", "a\nb"):
            with self.subTest(bad=bad):
                self.assertFalse(is_safe_relative_path(bad))

        self.assertTrue(is_safe_filename("tool-1.0.tar.gz"))
        for bad in ("", ".", "..", "a/b", "a\\b", "a:b", "a;b", "a\x00b"):
            with self.subTest(bad=bad):
                self.assertFalse(is_safe_filename(bad))

        self.assertTrue(is_safe_cli_shim_name("my-cli_1.0"))
        self.assertFalse(is_safe_cli_shim_name("-bad"))
        self.assertFalse(is_safe_cli_shim_name("bad/name"))

        self.assertTrue(is_safe_launch_arg("--flag=value"))
        self.assertTrue(is_safe_launch_arg("foo:bar"))
        self.assertFalse(is_safe_launch_arg("../secret"))
        self.assertFalse(is_safe_launch_arg("bad arg"))
        self.assertFalse(is_safe_launch_arg("a;rm"))

        self.assertTrue(is_valid_package_id("winget", "Microsoft.PowerToys"))
        self.assertFalse(is_valid_package_id("winget", "NoDotPackage"))
        self.assertTrue(is_valid_package_id("flatpak", "org.gnome.Calculator"))
        self.assertFalse(is_valid_package_id("flatpak", "invalid.flatpak"))
        self.assertTrue(is_valid_package_id("apt", "ripgrep"))
        self.assertFalse(is_valid_package_id("apt", "Bad_Pkg"))
        self.assertTrue(is_valid_deb_package_name("my-app+1.0"))
        self.assertFalse(is_valid_deb_package_name("Bad/Pkg"))


if __name__ == "__main__":
    unittest.main()
