#!/bin/sh
set -eu
unit_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$unit_dir/../../.." && pwd)
# verify needs the release-installed executable path to exist. Build the real
# command to an isolated temporary path and use a matching transient unit copy.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT HUP INT TERM
CGO_ENABLED=0 go build -o "$tmp/5gpn-config-writer" "$root/cmd/5gpn-config-writer"
sed "s#/usr/libexec/5gpn-config-writer#$tmp/5gpn-config-writer#" "$unit_dir/5gpn-config-writer.service" > "$tmp/5gpn-config-writer.service"
cp "$unit_dir/5gpn-config-writer.socket" "$tmp/5gpn-config-writer.socket"
CGO_ENABLED=0 go build -o "$tmp/5gpn-config-validator" "$root/cmd/5gpn-config-validator"
sed -e 's#^RootDirectory=.*#RootDirectory=/#' -e "s#ExecStart=/bin/5gpn-config-validator#ExecStart=$tmp/5gpn-config-validator#" "$unit_dir/5gpn-config-validator.service" > "$tmp/5gpn-config-validator.service"
systemd-analyze verify "$tmp/5gpn-config-writer.service" "$tmp/5gpn-config-writer.socket" "$tmp/5gpn-config-validator.service"
python3 - "$unit_dir" "$root" <<'PY'
import pathlib,sys
u=pathlib.Path(sys.argv[1]); r=pathlib.Path(sys.argv[2])
s=(u/'5gpn-config-writer.service').read_text(); so=(u/'5gpn-config-writer.socket').read_text(); v=(u/'5gpn-config-validator.service').read_text()
assert 'RestrictAddressFamilies=AF_UNIX AF_NETLINK' in s
assert '/etc/5gpn/writer-release' in s
release=(r/'5gpn/configwriter/release_coordination_linux.go').read_text()
assert 'const ReleaseControlDirectory = "/etc/5gpn/writer-release"' in release
assert 'AcquireReleasePublication' in release and 'unix.LOCK_EX' in release and 'unix.LOCK_SH' in release
assert 'AF_NETLINK' not in v and 'AF_UNIX' in v
assert 'ListenStream=/run/5gpn/config-writer.sock' in so and 'SocketMode=0660' in so and 'DirectoryMode=0750' in so
assert 'Accept=no' in so and 'FileDescriptorName=config-writer' in so
assert 'ExecStart=/usr/libexec/5gpn-config-writer' in s and 'User=root' in s
assert 'Wants=5gpn-config-validator.service' in s
assert 'configvalidator.ServeOne' not in (r/'cmd/5gpn-config-writer/main.go').read_text()
assert 'config.Parse' not in (r/'cmd/5gpn-config-writer/main.go').read_text()
broker=(r/'5gpn/configwriter/broker_linux.go').read_text(); backend=(r/'5gpn/configwriter/transaction_linux.go').read_text()
assert 'func CheckConfigViaBroker' in (r/'5gpn/configwriter/client_linux.go').read_text()
assert 'NewBackendWithRelease' in (r/'cmd/5gpn-config-writer/main.go').read_text()
assert 'core_sha256' in (u/'build-broker.sh').read_text() and 'main.coreSHA256' in (u/'build-broker.sh').read_text()
assert 'config.validate' in broker and 'MaxCheckRequestFrame = 32 << 20' in (r/'5gpn/configwriter/yaml.go').read_text()
assert 'fullConfigCheckValidator' in backend or 'fullConfigCheckValidator' in (r/'5gpn/configwriter/transaction_linux.go').read_text()
print('packaging static assertions passed')
PY
