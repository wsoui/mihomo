"""Standard-library tests; fake static artifacts are never executed or provenance."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("bundle", Path(__file__).with_name("build_release_bundle.py"))
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


def elf(arch):
    raw = bytearray(120)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", raw, 16, 2, b.MACHINES[arch])
    struct.pack_into("<Q", raw, 32, 64)
    struct.pack_into("<HH", raw, 54, 56, 1)
    struct.pack_into("<I", raw, 64, 1)
    return bytes(raw)


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.assets = self.root / "input"
        self.assets.mkdir()
        self.catalog = {"Version": "5gpn-pinned-assets-v1", "Dialect": "synthetic-test", "Generation": "synthetic-g1", "Entries": []}
        self.write_catalog()
        self.output = self.root / "fresh-bundle"
        self.calls = []

    def tearDown(self):
        # Worker image assets intentionally are read-only artifact directories.
        b.clean_scratch(self.root)
        self.temp.cleanup()

    def write_catalog(self):
        raw = json.dumps(self.catalog).encode()
        (self.assets / "manifest.json").write_bytes(raw)
        self.pins = b.release_pins("synthetic-test", "1" * 64, hashlib.sha256(raw).hexdigest(), "synthetic-g1")

    def fake_run(self, argv, env=None, pass_fds=()):
        self.calls.append(argv)
        if argv == ["existing-tool", "env", "GOROOT"]:
            self.assertEqual(env["GOTOOLCHAIN"], "local")
            return "/usr\n"
        if argv == ["/usr/bin/go", "version"]:
            self.assertEqual(env["GOTOOLCHAIN"], "local")
            return "go version go1.25.0 linux/amd64\n"
        if argv[0] == "/usr/bin/go" and argv[1:3] == ["version", "-m"]:
            path = Path(argv[3])
            arch = "arm64" if "linux-arm64" in str(path) else "amd64"
            package = path.name
            settings = {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "-trimpath": "true", "-buildmode": "exe"}
            if package != "5gpn-config-check":
                flags = f"-s -w -X main.dialect={self.pins['dialect']} -X main.assetCatalogDigest={self.pins['asset_catalog_sha256']} -X main.assetGeneration={self.pins['asset_generation']}"
                if package == "5gpn-config-writer": flags += f" -X main.coreSHA256={self.pins['core_sha256']}"
                settings["-ldflags"] = json.dumps(flags)
            return "fake: go-test-only\n\tpath\tgithub.com/metacubex/mihomo/cmd/" + package + "\n" + "".join(f"\tbuild\t{k}={v}\n" for k, v in settings.items())
        if argv[:3] == ["go", "version", "-m"]:
            path = Path(argv[3])
            arch = "arm64" if "linux-arm64" in str(path) else "amd64"
            package = path.name
            settings = {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "-trimpath": "true", "-buildmode": "exe"}
            if package != "5gpn-config-check":
                flags = f"-s -w -X main.dialect={self.pins['dialect']} -X main.assetCatalogDigest={self.pins['asset_catalog_sha256']} -X main.assetGeneration={self.pins['asset_generation']}"
                if package == "5gpn-config-writer":
                    flags += f" -X main.coreSHA256={self.pins['core_sha256']}"
                settings["-ldflags"] = json.dumps(flags)
            return "fake: go-test-only\n\tpath\tgithub.com/metacubex/mihomo/cmd/" + package + "\n" + "".join(f"\tbuild\t{k}={v}\n" for k, v in settings.items())
        if argv[0] == "sh" and Path(argv[1]).name == "build-broker.sh":
            for arch, path in zip(b.ARCHES, argv[-2:]):
                b.emit(Path(path), elf(arch), 0o555)
        elif argv[0] == "sh" and Path(argv[1]).name == "build-validator-image.sh":
            output = Path(argv[3])
            output.mkdir()
            for directory in ("bin", "assets", "run/5gpn-config-validator", "proc", "dev", "tmp"):
                (output / directory).mkdir(parents=True, exist_ok=True)
            for name, raw in b.load_assets(Path(argv[-1]), self.pins).items():
                b.emit(output / "assets" / name, raw)
            os.chmod(output / "assets", 0o555)
            b.emit(output / "5gpn-validator-image-v1", b"5gpn-validator-minimal-v1\n")
            b.emit(output / "bin/5gpn-config-validator", elf(env["GOARCH"]), 0o555)
        elif argv[:2] == ["go", "build"]:
            b.emit(Path(argv[argv.index("-o") + 1]), elf(env["GOARCH"]), 0o555)
        else:
            self.fail(f"unexpected subprocess {argv}")
        self.assertTrue(env is None or env["GOPROXY"] == "off")
        return ""

    def build(self, arches=None):
        with patch.object(b, "run", side_effect=self.fake_run), patch.object(b.shutil, "which", return_value="existing-tool"):
            return b.build(self.output, self.assets, self.pins, arches or ["amd64"])

    def verify(self, arches=None):
        with patch.object(b, "run", side_effect=self.fake_run):
            return b.verify(self.output, self.pins, arches or ["amd64"])

    def test_complete_both_architecture_layout_inventory_and_pins(self):
        m = self.build(list(b.ARCHES))
        self.assertEqual(m, self.verify(list(b.ARCHES)))
        self.assertEqual(len(m["files"]), 22)
        self.assertEqual(m["inventory_excludes"], ["manifest.json"])
        for arch, paths in m["layout"].items():
            self.assertTrue(paths["broker"].endswith("/usr/libexec/5gpn-config-writer"))
            self.assertTrue(paths["checker"].endswith("/opt/5gpn/bin/5gpn-config-check"))
            self.assertTrue(paths["worker_root"].endswith("/usr/lib/5gpn-validator/root"))
            self.assertTrue((self.output / paths["worker_root"] / "run/5gpn-config-validator").is_dir())
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["fresh-bundle", "input"])
        self.assertFalse(any("install" == word or "systemctl" == word for call in self.calls for word in call))

    def test_selected_architecture_only(self):
        m = self.build(["arm64"])
        self.assertEqual(m["architectures"], ["arm64"])
        self.assertFalse((self.output / "linux-amd64").exists())
        self.verify(["arm64"])

    def test_refuse_existing_and_dangling_symlink_output(self):
        for kind in ("file", "directory", "symlink"):
            with self.subTest(kind=kind):
                if kind == "file":
                    self.output.write_text("preserve")
                elif kind == "directory":
                    self.output.mkdir()
                else:
                    self.output.symlink_to(self.root / "absent")
                with self.assertRaises(b.BundleError):
                    self.build()
                self.assertTrue(self.output.exists() or self.output.is_symlink())
                if kind == "directory":
                    self.output.rmdir()
                else:
                    self.output.unlink()
        self.assertFalse(self.calls)

    def test_invalid_pin_dialect_generation_architecture(self):
        for args in (("bad/name", "1" * 64, "2" * 64, "g"), ("ok", "A" * 64, "2" * 64, "g"), ("ok", "1" * 63, "2" * 64, "g"), ("ok", "1" * 64, "2" * 64, "..")):
            with self.assertRaises(b.BundleError):
                b.release_pins(*args)
        for arches in ([], ["amd64", "amd64"], ["386"]):
            with self.assertRaises(b.BundleError):
                b.architectures(arches)

    def test_mismatched_catalog_digest_dialect_generation(self):
        for key, value in (("asset_catalog_sha256", "f" * 64), ("dialect", "different"), ("asset_generation", "different")):
            original = self.pins
            self.pins = dict(original, **{key: value})
            with self.assertRaises(b.BundleError):
                self.build()
            self.pins = original
        self.assertFalse(self.output.exists())
        self.assertFalse(self.calls)

    def test_traversal_symlink_and_hardlink_asset_refusal(self):
        for name in ("../outside", "/absolute", "a/b", "..", "manifest.json"):
            self.catalog["Entries"] = [{"ID": name, "Kind": "geoip-dat", "SHA256": "2" * 64}]
            self.write_catalog()
            with self.assertRaises(b.BundleError):
                self.build()
        self.catalog["Entries"] = [{"ID": "geo", "Kind": "geoip-dat", "SHA256": b.sha(b"data")}]
        self.write_catalog()
        outside = self.root / "outside"
        outside.write_bytes(b"data")
        (self.assets / "geo").symlink_to(outside)
        with self.assertRaises(OSError):
            self.build()
        (self.assets / "geo").unlink()
        os.link(outside, self.assets / "geo")
        with self.assertRaises(b.BundleError):
            self.build()
        self.assertEqual(outside.read_bytes(), b"data")
        self.assertFalse(self.calls)

    def test_catalog_symlink_and_source_ancestor_symlink_refusal(self):
        link = self.root / "link"
        link.symlink_to(self.assets, target_is_directory=True)
        with self.assertRaises(OSError):
            b.load_assets(link, self.pins)
        nested = self.assets / "nested"
        nested.mkdir()
        with self.assertRaises(OSError):
            b.load_assets(link / "nested", self.pins)
        original = self.assets / "original"
        (self.assets / "manifest.json").rename(original)
        (self.assets / "manifest.json").symlink_to(original)
        with self.assertRaises(OSError):
            self.build()

    def test_invalid_json_closed_schema_and_blob_digest(self):
        for raw in (b'{"Version":1,"Version":2}', b'{}', b'{"Entries":NaN}'):
            (self.assets / "manifest.json").write_bytes(raw)
            self.pins["asset_catalog_sha256"] = b.sha(raw)
            with self.assertRaises(b.BundleError):
                self.build()
        self.catalog["Entries"] = [{"ID": "geo", "Kind": "geoip-dat", "SHA256": "0" * 64}]
        self.write_catalog()
        (self.assets / "geo").write_bytes(b"not-the-pinned-bytes")
        with self.assertRaises(b.BundleError):
            self.build()
        self.assertFalse(self.calls)

    def test_builder_failure_removes_only_own_scratch(self):
        sentinel = self.root / "keep"
        sentinel.write_text("untouched")
        def fail(argv, *args, **kwargs):
            raise subprocess.CalledProcessError(1, argv, stderr="synthetic build failure")
        with patch.object(b, "run", side_effect=fail), patch.object(b.shutil, "which", return_value="go"):
            with self.assertRaises(subprocess.CalledProcessError):
                b.build(self.output, self.assets, self.pins, ["amd64"])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["input", "keep"])
        self.assertEqual(sentinel.read_text(), "untouched")

    def test_atomic_no_replace_on_raced_output(self):
        original = b.rename_fresh
        def race(fd, source, destination):
            self.output.write_text("raced-do-not-touch")
            original(fd, source, destination)
        with patch.object(b, "rename_fresh", side_effect=race):
            with self.assertRaises(FileExistsError):
                self.build()
        self.assertEqual(self.output.read_text(), "raced-do-not-touch")
        self.assertFalse(list(self.root.glob(".5gpn-release-*")))

    def test_tampering_extra_missing_symlink_and_manifest_repin(self):
        self.build()
        extra = self.output / "extra"
        extra.write_text("unexpected")
        with self.assertRaises(b.BundleError):
            self.verify()
        extra.unlink()
        broker = self.output / b.layout(["amd64"])["amd64"]["broker"]
        saved = broker.read_bytes()
        os.chmod(broker, 0o755)
        broker.write_bytes(b"changed")
        os.chmod(broker, 0o555)
        with self.assertRaises(b.BundleError):
            self.verify()
        broker.unlink()
        broker.symlink_to(self.root / "outside")
        with self.assertRaises(b.BundleError):
            self.verify()
        broker.unlink()
        with self.assertRaises(b.BundleError):
            self.verify()
        b.emit(broker, saved, 0o555)
        manifest = self.output / "manifest.json"
        data = json.loads(manifest.read_text())
        data["release"]["core_sha256"] = "f" * 64
        os.chmod(manifest, 0o644)
        manifest.write_text(json.dumps(data))
        os.chmod(manifest, 0o444)
        with self.assertRaises(b.BundleError):
            self.verify()

    def test_elf_wrong_arch_dynamic_and_truncated(self):
        p = self.root / "elf"
        p.write_bytes(elf("arm64"))
        with self.assertRaises(b.BundleError):
            b.static_elf(p, "amd64")
        raw = bytearray(elf("amd64"))
        struct.pack_into("<I", raw, 64, 3)
        p.write_bytes(raw)
        with self.assertRaises(b.BundleError):
            b.static_elf(p, "amd64")
        p.write_bytes(b"\x7fELF")
        with self.assertRaises(b.BundleError):
            b.static_elf(p, "amd64")

    def test_compiled_pin_and_go_target_mismatch(self):
        self.build()
        original = self.fake_run
        def wrong_pin(argv, env=None, pass_fds=()):
            return original(argv, env, pass_fds).replace(self.pins["core_sha256"], "e" * 64)
        with patch.object(b, "run", side_effect=wrong_pin):
            with self.assertRaises(b.BundleError):
                b.verify(self.output, self.pins, ["amd64"])
        def wrong_arch(argv, env=None, pass_fds=()):
            return original(argv, env, pass_fds).replace("GOARCH=amd64", "GOARCH=arm64")
        with patch.object(b, "run", side_effect=wrong_arch):
            with self.assertRaises(b.BundleError):
                b.verify(self.output, self.pins, ["amd64"])

    def test_actual_subprocess_is_argv_readonly_metadata_not_shell(self):
        class FakeProcess:
            pid = 1
            returncode = 0
            def __init__(self, argv, **kwargs):
                self.argv, self.kwargs = argv, kwargs
            def communicate(self, timeout=None):
                return "metadata", ""
        with patch.object(b.subprocess, "Popen", side_effect=FakeProcess) as call:
            self.assertEqual(b.run(["go", "version", "-m", "/inert/artifact"], {"GOTOOLCHAIN": "local"}), "metadata")
        argv, kwargs = call.call_args
        self.assertEqual(argv[0], ["go", "version", "-m", "/inert/artifact"])
        self.assertNotIn("shell", kwargs)
        self.assertNotIn("timeout", kwargs)
        self.assertEqual(call.call_args.kwargs["text"], True)
        self.assertEqual(kwargs["env"]["GOTOOLCHAIN"], "local")
        self.assertTrue(kwargs["start_new_session"])

    def test_subprocess_timeout_terminates_whole_process_group_before_cleanup(self):
        class FakeProcess:
            pid = 12345
            def __init__(self, argv, **kwargs): self.calls = 0
            def communicate(self, timeout=None):
                self.calls += 1
                if self.calls == 1: raise subprocess.TimeoutExpired("fake", timeout)
                return "", ""
        with patch.object(b.subprocess, "Popen", side_effect=lambda *a, **k: FakeProcess(a, **k)), patch.object(b.os, "killpg") as killpg:
            with self.assertRaises(subprocess.TimeoutExpired):
                b.run(["fake"])
        killpg.assert_called_once_with(12345, 15)

    def test_go_environment_rejects_ambient_download_cache_and_telemetry_routes(self):
        env = b.go_environment("/existing/go", "/private/scratch")
        self.assertEqual(env["GOPROXY"], "off")
        self.assertEqual(env["GONOPROXY"], "none")
        self.assertEqual(env["GOPRIVATE"], "")
        self.assertEqual(env["GOVCS"], "*:off")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["GOENV"], "off")
        self.assertEqual(env["GOCACHEPROG"], "")
        self.assertEqual(env["GOTELEMETRY"], "off")
        self.assertEqual(env["GOCACHE"], "/private/scratch/go-cache")
        self.assertEqual(env["GOTMPDIR"], "/private/scratch/go-tmp")
        self.assertNotIn("GOMODCACHE", env)
        cached = b.go_environment("/root/go/pkg/mod/golang.org/toolchain@go1.25/go")
        self.assertEqual(cached["GOMODCACHE"], "/root/go/pkg/mod")

    def test_assets_named_like_executables_remain_data_files(self):
        for name in ("5gpn-config-writer", "5gpn-config-check"):
            self.assertEqual(b.expected_mode("root/usr/lib/5gpn-validator/root/assets/" + name), 0o444)
        paths = b.layout(["amd64"])["amd64"]
        self.assertEqual(b.expected_mode(paths["broker"]), 0o555)
        self.assertEqual(b.expected_mode(paths["checker"]), 0o555)

    def test_inventory_rejects_unexpected_name_before_opening(self):
        self.build()
        unexpected = self.output / "unexpected-large"
        unexpected.write_bytes(b"x")
        original = b.read_path
        def fail_if_read(path, limit):
            if path == unexpected:
                self.fail("unexpected file content was opened before name rejection")
            return original(path, limit)
        with patch.object(b, "read_path", side_effect=fail_if_read):
            with self.assertRaises(b.BundleError):
                b.verify(self.output, self.pins, ["amd64"])

    def test_asset_snapshot_copies_named_bytes_only(self):
        data = b"synthetic-geodata-bytes-not-interpreted"
        self.catalog["Entries"] = [{"ID": "geo", "Kind": "geoip-dat", "SHA256": b.sha(data)}]
        self.write_catalog()
        (self.assets / "geo").write_bytes(data)
        (self.assets / "ignored-unrelated-file").write_text("do-not-package")
        m = self.build()
        self.verify()
        self.assertEqual(len(m["files"]), 13)
        names = {f["path"] for f in m["files"]}
        self.assertTrue(any(name.endswith("/assets/geo") for name in names))
        self.assertFalse(any("ignored-unrelated-file" in name for name in names))

    def test_mode_and_directory_inventory_enforced(self):
        self.build()
        unexpected = self.output / "unexpected-empty"
        unexpected.mkdir()
        with self.assertRaises(b.BundleError):
            self.verify()
        unexpected.rmdir()
        worker = self.output / b.layout(["amd64"])["amd64"]["worker_root"]
        (worker / "proc").rmdir()
        with self.assertRaises(b.BundleError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
