#!/usr/bin/env python3
"""Build/verify an inert Linux release staging tree. Never install or execute it."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

SCHEMA = "5gpn-inert-release-bundle-v1"
STATUS = "source-only-inert-not-deployment-approved"
ARCHES = ("amd64", "arm64")
MACHINES = {"amd64": 62, "arm64": 183}
IDENTIFIER = re.compile(r"[a-zA-Z0-9._-]{1,128}\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
KINDS = {"proxy-provider-yaml", "rule-provider-text", "rule-provider-yaml", "geosite-dat", "geoip-dat"}
_INTERNAL_PARENT_FDS = set()
SYSTEMD = Path(__file__).resolve().parent.parent / "systemd"
REPO = SYSTEMD.parents[2]
UNIT_NAMES = ("5gpn-config-writer.service", "5gpn-config-writer.socket", "5gpn-config-validator.service")
NOTICE = b"""SOURCE-ONLY INERT STAGING ARTIFACTS; NOT DEPLOYMENT OR SEMANTIC APPROVAL.
No installation, service/account operation, publication or runtime validation was performed.
Manifest hashes and Go build metadata are consistency checks, not authenticated provenance.
The runtime Core binary is NOT included: its independent digest is a declared release pin.
No active.json, publication.lock, migration, publisher or refresh orchestrator is supplied.
See RELEASE-PUBLICATION.md and the source releasebundle/README.md for remaining gates.
"""


class BundleError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise BundleError(message)


def identifier(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None and value not in {".", ".."}


def digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def release_pins(dialect, core, catalog, generation):
    require(identifier(dialect) and identifier(generation), "invalid dialect or generation")
    require(digest(core) and digest(catalog), "invalid independent SHA-256 pin")
    return {"dialect": dialect, "core_sha256": core, "asset_catalog_sha256": catalog, "asset_generation": generation}


def architectures(values):
    require(bool(values) and len(set(values)) == len(values) and all(a in ARCHES for a in values), "invalid or duplicate architecture")
    return [a for a in ARCHES if a in values]


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode(raw):
    def invalid_constant(_):
        raise BundleError("non-JSON numeric constant")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def absolute_lexical(path):
    p = Path(path)
    require(".." not in p.parts, "parent traversal is not supported")
    return p if p.is_absolute() else Path.cwd() / p


def open_directory(path):
    """Walk every source/output ancestor without following symbolic links."""
    path = absolute_lexical(path)
    parts = path.parts[1:]
    if parts[:3] == ("proc", "self", "fd") and len(parts) >= 4 and parts[3].isdigit() and int(parts[3]) in _INTERNAL_PARENT_FDS:
        fd = os.dup(int(parts[3]))
        parts = parts[4:]
    else:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_regular(fd, name, limit):
    require("/" not in name and name not in {"", ".", ".."}, "invalid regular file name")
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        before = os.fstat(f)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit, "invalid file metadata or size")
        with os.fdopen(f, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(f)
        named = os.stat(name, dir_fd=fd, follow_symlinks=False)
        def fingerprint(s):
            return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_nlink
        require(len(raw) == before.st_size and fingerprint(before) == fingerprint(after) == fingerprint(named), "file changed while reading")
        return raw
    finally:
        os.close(f)


def read_path(path, limit):
    fd = open_directory(path.parent)
    try:
        return read_regular(fd, path.name, limit)
    finally:
        os.close(fd)


def validate_catalog(raw, pins):
    require(sha(raw) == pins["asset_catalog_sha256"], "independent asset catalog pin mismatch")
    m = decode(raw)
    require(isinstance(m, dict) and set(m) == {"Version", "Dialect", "Generation", "Entries"}, "invalid closed asset catalog schema")
    require(m["Version"] == "5gpn-pinned-assets-v1" and m["Dialect"] == pins["dialect"] and m["Generation"] == pins["asset_generation"], "asset catalog release mismatch")
    require(isinstance(m["Entries"], list) and len(m["Entries"]) <= 128, "invalid asset entry count")
    seen = set()
    for entry in m["Entries"]:
        require(isinstance(entry, dict) and {"ID", "Kind", "SHA256"} <= set(entry) <= {"ID", "Kind", "Provider", "Declaration", "SHA256"}, "invalid closed asset entry schema")
        name = entry["ID"]
        require(identifier(name) and name != "manifest.json" and name not in seen, "invalid or duplicate asset ID")
        require(isinstance(entry["Kind"], str) and entry["Kind"] in KINDS and digest(entry["SHA256"]), "invalid asset kind or digest")
        require(all(isinstance(entry.get(k, ""), str) for k in ("Provider", "Declaration")), "invalid asset metadata type")
        if entry["Kind"] in {"geosite-dat", "geoip-dat"}:
            require(not entry.get("Provider") and not entry.get("Declaration"), "unexpected geodata provider metadata")
        else:
            require(bool(entry.get("Provider")) and digest(entry.get("Declaration")), "missing provider release declaration")
        seen.add(name)
    return m


def load_assets(source, pins):
    fd = open_directory(source)
    try:
        raw = read_regular(fd, "manifest.json", 1 << 20)
        catalog = validate_catalog(raw, pins)
        files = {"manifest.json": raw}
        total = 0
        for entry in catalog["Entries"]:
            blob = read_regular(fd, entry["ID"], 16 << 20)
            total += len(blob)
            require(total <= 32 << 20 and sha(blob) == entry["SHA256"], "asset size or independent entry digest mismatch")
            files[entry["ID"]] = blob
        return files
    finally:
        os.close(fd)


def emit(path, raw, mode=0o444):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    os.chmod(path, mode)


def layout(arches):
    result = {}
    for arch in arches:
        root = f"linux-{arch}/root"
        result[arch] = {
            "root": root,
            "broker": f"{root}/usr/libexec/5gpn-config-writer",
            "checker": f"{root}/opt/5gpn/bin/5gpn-config-check",
            "worker_root": f"{root}/usr/lib/5gpn-validator/root",
            "units": [f"{root}/usr/lib/systemd/system/{name}" for name in UNIT_NAMES],
            "sysusers": f"{root}/usr/lib/sysusers.d/5gpn-config-writer.conf",
            "tmpfiles": f"{root}/usr/lib/tmpfiles.d/5gpn-config-writer.conf",
        }
    return result


def expected_files(arches, assets):
    files = {"NOTICE.txt", "RELEASE-PUBLICATION.md"}
    for paths in layout(arches).values():
        files.update([paths["broker"], paths["checker"], paths["sysusers"], paths["tmpfiles"], *paths["units"]])
        worker = paths["worker_root"]
        files.update([f"{worker}/bin/5gpn-config-validator", f"{worker}/5gpn-validator-image-v1"])
        files.update(f"{worker}/assets/{name}" for name in assets)
    return files


def expected_directories(arches, files):
    directories = set()
    for name in files:
        directories.update(str(p) for p in PurePosixPath(name).parents if str(p) != ".")
    for paths in layout(arches).values():
        worker = paths["worker_root"]
        directories.update(f"{worker}/{name}" for name in ("run", "run/5gpn-config-validator", "proc", "dev", "tmp"))
    return directories


def expected_mode(name, is_directory=False):
    if is_directory:
        return 0o555 if name.endswith("/usr/lib/5gpn-validator/root/assets") else 0o755
    if name.endswith("/usr/libexec/5gpn-config-writer") or name.endswith("/opt/5gpn/bin/5gpn-config-check") or name.endswith("/usr/lib/5gpn-validator/root/bin/5gpn-config-validator"):
        return 0o555
    return 0o444


def file_limit(name):
    if name == "manifest.json":
        return 4 << 20
    if name.endswith("/usr/libexec/5gpn-config-writer") or name.endswith("/opt/5gpn/bin/5gpn-config-check") or name.endswith("/usr/lib/5gpn-validator/root/bin/5gpn-config-validator"):
        return 128 << 20
    if name.endswith("/usr/lib/5gpn-validator/root/assets/manifest.json"):
        return 1 << 20
    if "/usr/lib/5gpn-validator/root/assets/" in name:
        return 16 << 20
    return 1 << 20


def inventory(root, allowed_files=None):
    files, directories = {}, {}
    total = 0
    for base, dirs, names in os.walk(root, followlinks=False):
        for name in dirs + names:
            path = Path(base) / name
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            mode = stat.S_IMODE(info.st_mode)
            require(not stat.S_ISLNK(info.st_mode), "symlink in staged bundle")
            if stat.S_ISDIR(info.st_mode):
                directories[relative] = {"path": relative, "mode": f"{mode:04o}"}
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "non-regular or hardlinked staged file")
                if relative == "manifest.json":
                    continue
                # Reject unknown names and oversized metadata before opening or
                # allocating their contents. A separate aggregate cap bounds a
                # verified tree even when every individual artifact is allowed.
                require(allowed_files is None or relative in allowed_files, "unexpected staged file")
                limit = file_limit(relative)
                require(0 < info.st_size <= limit, "staged file exceeds role size limit")
                total += info.st_size
                require(total <= 512 << 20, "staged bundle exceeds aggregate byte limit")
                raw = read_path(path, limit)
                files[relative] = {"path": relative, "mode": f"{mode:04o}", "size": len(raw), "sha256": sha(raw)}
    return [files[k] for k in sorted(files)], [directories[k] for k in sorted(directories)]


def static_elf(path, arch):
    """Check Linux-target static 64-bit ELF, never execute produced binaries."""
    raw = read_path(path, 128 << 20)
    require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01" and raw[7] in (0, 3), "not a reviewed 64-bit little-endian ELF")
    kind, machine = struct.unpack_from("<HH", raw, 16)
    require(kind == 2 and machine == MACHINES[arch], "ELF architecture or executable type mismatch")
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", raw, 54)
    require(phsize == 56 and phnum > 0 and phoff >= 64 and phoff + phsize * phnum <= len(raw), "invalid ELF program header table")
    for i in range(phnum):
        require(struct.unpack_from("<I", raw, phoff + i * phsize)[0] not in (2, 3), "dynamic ELF or interpreter is not allowed")


def run(argv, env=None, pass_fds=()):
    timeout = 300
    kwargs = {"cwd": REPO, "env": env, "pass_fds": pass_fds, "text": True,
              "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    kwargs.pop("check", None)
    proc = subprocess.Popen(argv, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(proc.pid, 15)
        else:
            proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                os.killpg(proc.pid, 9)
            else:
                proc.kill()
            proc.communicate()
        raise
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, argv, output=stdout, stderr=stderr)
    return stdout


def go_environment(goroot=None, scratch=None):
    # Do not inherit Go routing, toolchain, workspace, config, cache helper,
    # telemetry, or user GOENV state. Dependencies are existing module-cache
    # inputs only; GOPROXY=off plus GONOPROXY/GOPRIVATE empty prevents direct VCS.
    env = {"PATH": os.pathsep.join(filter(None, [str(Path(goroot) / "bin") if goroot else None, "/usr/bin", "/bin"])),
           "HOME": "/nonexistent", "CGO_ENABLED": "0", "GOOS": "linux", "GOFLAGS": "",
           "GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GONOPROXY": "none",
           "GOPRIVATE": "", "GOSUMDB": "off", "GOVCS": "*:off", "GOENV": "off",
           "GOCACHEPROG": "", "GOTELEMETRY": "off", "GOTELEMETRYDIR": "/dev/null"}
    if goroot:
        env["GOROOT"] = str(goroot)
        cache_roots = [p for p in Path(goroot).parents if p.name == "mod" and p.parent.name == "pkg"]
        if cache_roots:
            env["GOMODCACHE"] = str(cache_roots[0])
    if scratch:
        env["GOCACHE"] = str(Path(scratch) / "go-cache")
        env["GOTMPDIR"] = str(Path(scratch) / "go-tmp")
    return env


def check_build_info(path, arch, package, pins, role, pass_fds=(), env=None, go_binary="go"):
    info = run([go_binary, "version", "-m", str(path)], env, pass_fds)
    fields = {}
    observed_package = None
    for line in info.splitlines()[1:]:
        if line.startswith("\tpath\t"):
            observed_package = line.split("\t", 2)[2]
        if line.startswith("\tbuild\t"):
            key, sep, value = line[len("\tbuild\t"):].partition("=")
            if sep:
                require(key not in fields, "duplicate Go build setting")
                fields[key] = value
    require(observed_package == f"github.com/metacubex/mihomo/cmd/{package}", "unexpected Go command package")
    require(all(fields.get(k) == v for k, v in {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0", "-trimpath": "true", "-buildmode": "exe"}.items()), "Go static target build settings mismatch")
    if role != "checker" and "-ldflags" in fields:
        # Current Go omits ldflags from build metadata when -trimpath is set.
        # Check them when present; the build argv and inert release pin record
        # bind intent, but are not an independent proof of binary constants.
        text = fields["-ldflags"]
        # go version -m prints a quoted Go string for flags containing spaces.
        if text.startswith('"'):
            text = json.loads(text)
        tokens = shlex.split(text)
        injected = {}
        for index, token in enumerate(tokens):
            if token == "-X":
                require(index + 1 < len(tokens), "invalid linker pin metadata")
                key, sep, value = tokens[index + 1].partition("=")
                require(sep and key not in injected, "invalid duplicate linker pin")
                injected[key] = value
        expected = {"main.dialect": pins["dialect"], "main.assetCatalogDigest": pins["asset_catalog_sha256"], "main.assetGeneration": pins["asset_generation"]}
        if role == "broker":
            expected["main.coreSHA256"] = pins["core_sha256"]
        require(injected == expected, f"compiled {role} release pins mismatch (observed keys: {sorted(injected)}; expected keys: {sorted(expected)})")


def verify(root, pins, arches, pass_fds=(), go_binary="go", env=None):
    """Verify closed layout, explicit external pins, full hashes and static targets."""
    fd = open_directory(root)
    try:
        manifest_raw = read_regular(fd, "manifest.json", 4 << 20)
    finally:
        os.close(fd)
    m = decode(manifest_raw)
    require(isinstance(m, dict) and set(m) == {"schema", "status", "release", "architectures", "layout", "inventory_excludes", "files", "directories"}, "invalid closed release manifest")
    require(m["schema"] == SCHEMA and m["status"] == STATUS and m["release"] == pins and m["architectures"] == arches, "release manifest independent pins or architecture mismatch")
    require(m["layout"] == layout(arches) and m["inventory_excludes"] == ["manifest.json"], "release layout mismatch")
    assets = None
    for paths in layout(arches).values():
        loaded = load_assets(root / paths["worker_root"] / "assets", pins)
        require(assets is None or loaded == assets, "architecture asset snapshots differ")
        assets = loaded
        require(read_path(root / paths["worker_root"] / "5gpn-validator-image-v1", 128) == b"5gpn-validator-minimal-v1\n", "worker image marker mismatch")
    allowed_files = expected_files(arches, assets)
    files, dirs = inventory(root, allowed_files)
    require({f["path"] for f in files} == allowed_files and {d["path"] for d in dirs} == expected_directories(arches, allowed_files), "incomplete or unexpected artifact inventory")
    require(m["files"] == files and m["directories"] == dirs, "artifact inventory hashes or metadata mismatch")
    require(all(f["mode"] == f"{expected_mode(f['path']):04o}" for f in files) and all(d["mode"] == f"{expected_mode(d['path'], True):04o}" for d in dirs), "artifact mode mismatch")
    require(stat.S_IMODE(root.stat().st_mode) == 0o755 and stat.S_IMODE((root / "manifest.json").stat().st_mode) == 0o444, "bundle root or manifest mode mismatch")
    require(read_path(root / "NOTICE.txt", 4096) == NOTICE, "inert notice mismatch")
    for arch, paths in layout(arches).items():
        for role, relative, package in (("broker", paths["broker"], "5gpn-config-writer"), ("checker", paths["checker"], "5gpn-config-check"), ("worker", f"{paths['worker_root']}/bin/5gpn-config-validator", "5gpn-config-validator")):
            binary = root / relative
            static_elf(binary, arch)
            check_build_info(binary, arch, package, pins, role, pass_fds, env, go_binary)
    return m


def rename_fresh(parent_fd, source, destination):
    """Linux atomic publication into an absent name; never replace a raced output."""
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    require(renameat2 is not None, "Linux renameat2 is required for no-replace staging")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    if renameat2(parent_fd, os.fsencode(source), parent_fd, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def clean_scratch(path):
    # Existing worker builder deliberately emits a 0555 assets directory. Restore
    # write access ONLY to directories in this invocation's private scratch so an
    # unprivileged builder can remove its own files. Never touch source/output.
    for base, dirs, _ in os.walk(path, followlinks=False):
        for name in dirs:
            child = Path(base) / name
            if not child.is_symlink():
                os.chmod(child, 0o755)
    shutil.rmtree(path)


def build(output, source_assets, pins, arches):
    # Inputs are explicit independent metadata; never derive the trust pin from
    # the supplied catalog. Snapshot only named, regular, bounded verified bytes.
    assets = load_assets(source_assets, pins)
    require(sys.platform.startswith("linux"), "Linux build host required")
    require(all(shutil.which(tool) for tool in ("go", "python3", "sh")), "go, python3 and sh must already be available")
    require(hasattr(ctypes.CDLL(None), "renameat2"), "Linux renameat2 unavailable")
    # Require a sufficient already installed/explicitly selected Go toolchain.
    # Never let the Go launcher download or install a replacement.
    target = absolute_lexical(output)
    require(target.name not in {"", ".", ".."}, "invalid output name")
    parent_fd = open_directory(target.parent)
    _INTERNAL_PARENT_FDS.add(parent_fd)
    scratch = None
    try:
        try:
            os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise BundleError("output path already exists (including symlinks)")
        selected_go = shutil.which("go")
        require(selected_go is not None, "an existing Go toolchain must be selected in PATH")
        probe_env = go_environment()
        probe_env["PATH"] = str(Path(selected_go).parent) + os.pathsep + "/usr/bin:/bin"
        goroot = run([selected_go, "env", "GOROOT"], probe_env).strip()
        go_binary = Path(goroot) / "bin/go"
        require(go_binary.is_file(), "selected Go toolchain must already exist")
        selected_version = run([str(go_binary), "version"], go_environment(goroot)).strip()
        require(re.search(r"\bgo1\.(?:25|2[6-9]|[3-9][0-9])(?:\.|\s|$)", selected_version) is not None, "existing Go 1.25+ toolchain required: " + selected_version)
        # A pinned parent descriptor also protects final no-replace rename from
        # lexical ancestor substitution. Children inherit it only for these paths.
        parent_ref = Path(f"/proc/self/fd/{parent_fd}")
        scratch = Path(tempfile.mkdtemp(prefix=".5gpn-release-", dir=parent_ref))
        stage = scratch / "bundle"
        stage.mkdir(mode=0o755)
        snapshot = scratch / "reviewed-assets"
        snapshot.mkdir(mode=0o755)
        for name, raw in assets.items():
            emit(snapshot / name, raw)
        common = {name: read_path(SYSTEMD / name, 1 << 20) for name in (*UNIT_NAMES, "5gpn-config-writer.sysusers", "5gpn-config-writer.tmpfiles", "RELEASE-PUBLICATION.md")}
        emit(stage / "NOTICE.txt", NOTICE)
        emit(stage / "RELEASE-PUBLICATION.md", common["RELEASE-PUBLICATION.md"])
        broker_outputs = {a: scratch / f"broker-{a}" for a in ARCHES}
        env = go_environment(goroot, scratch)
        # Source-only/offline builds: never download dependencies/toolchains or
        # use ambient Go flags/workspaces/cache helpers that silently alter work.
        # Keep all writable Go cache/temp artifacts inside this private scratch.
        # Existing module cache is read-only input; module downloads are disabled.
        Path(env["GOTMPDIR"]).mkdir()
        run(["sh", str(SYSTEMD / "build-broker.sh"), pins["dialect"], pins["core_sha256"], pins["asset_catalog_sha256"], pins["asset_generation"], str(broker_outputs["amd64"]), str(broker_outputs["arm64"])], env, (parent_fd,))
        for arch, paths in layout(arches).items():
            broker = stage / paths["broker"]
            emit(broker, read_path(broker_outputs[arch], 128 << 20), 0o555)
            checker = stage / paths["checker"]
            checker.parent.mkdir(parents=True, exist_ok=True)
            arch_env = dict(env, GOARCH=arch)
            run(["go", "build", "-trimpath", "-buildvcs=true", "-ldflags", "-s -w", "-o", str(checker), "./cmd/5gpn-config-check"], arch_env, (parent_fd,))
            os.chmod(checker, 0o555)
            worker_root = stage / paths["worker_root"]
            worker_root.parent.mkdir(parents=True, exist_ok=True)
            run(["sh", str(SYSTEMD / "build-validator-image.sh"), pins["dialect"], str(worker_root), pins["asset_catalog_sha256"], pins["asset_generation"], str(snapshot)], arch_env, (parent_fd,))
            for name, destination in zip(UNIT_NAMES, paths["units"]):
                emit(stage / destination, common[name])
            emit(stage / paths["sysusers"], common["5gpn-config-writer.sysusers"])
            emit(stage / paths["tmpfiles"], common["5gpn-config-writer.tmpfiles"])
        # Normalize only newly created artifact directories (not host paths).
        for base, dirs, _ in os.walk(stage):
            for name in dirs:
                path = Path(base) / name
                os.chmod(path, expected_mode(path.relative_to(stage).as_posix(), True))
        os.chmod(stage, 0o755)
        files, dirs = inventory(stage)
        manifest = {"schema": SCHEMA, "status": STATUS, "release": pins, "architectures": arches, "layout": layout(arches), "inventory_excludes": ["manifest.json"], "files": files, "directories": dirs}
        emit(stage / "manifest.json", (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
        verify(stage, pins, arches, (parent_fd,), str(go_binary), env)
        # Refuse parent-path substitutions instead of reporting an unexpected
        # location as the requested output. The descriptor remains authoritative.
        check_fd = open_directory(target.parent)
        try:
            old, new = os.fstat(parent_fd), os.fstat(check_fd)
            require((old.st_dev, old.st_ino) == (new.st_dev, new.st_ino), "output parent changed during build")
        finally:
            os.close(check_fd)
        rename_fresh(parent_fd, f"{scratch.name}/bundle", target.name)
        return manifest
    finally:
        if scratch is not None:
            clean_scratch(scratch)
        _INTERNAL_PARENT_FDS.discard(parent_fd)
        os.close(parent_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("build", "verify"):
        p = sub.add_parser(action)
        p.add_argument("--dialect", required=True)
        p.add_argument("--core-sha256", required=True)
        p.add_argument("--catalog-sha256", required=True)
        p.add_argument("--generation", required=True)
        p.add_argument("--arch", choices=ARCHES, action="append", required=True)
        if action == "build":
            p.add_argument("--assets", required=True, type=Path)
            p.add_argument("--output", required=True, type=Path)
        else:
            p.add_argument("--bundle", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        pins = release_pins(args.dialect, args.core_sha256, args.catalog_sha256, args.generation)
        arches = architectures(args.arch)
        if args.action == "build":
            m = build(args.output, args.assets, pins, arches)
        else:
            m = verify(absolute_lexical(args.bundle), pins, arches)
        print(json.dumps({"status": STATUS, "action": args.action, "architectures": arches, "files_verified": len(m["files"]), "directories_verified": len(m["directories"])}, sort_keys=True))
        return 0
    except (BundleError, OSError, UnicodeError, json.JSONDecodeError, subprocess.SubprocessError) as error:
        print(f"inert bundle {args.action} refused: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print((error.stderr or "")[-8000:], file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
