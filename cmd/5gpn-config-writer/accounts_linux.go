//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type identity struct {
	name     string
	uid, gid uint32
}
type identities struct{ broker, worker identity }
type database struct {
	raw []byte
	st  unix.Stat_t
}

func readDatabaseAt(path string) (database, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return database{}, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Nlink != 1 || st.Size > 1<<20 {
		return database{}, errors.New("unsafe local account database")
	}
	for _, key := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, e := unix.Fgetxattr(fd, key, nil)
		if e != unix.ENODATA && e != unix.ENOTSUP {
			return database{}, errors.New("account ACL rejected")
		}
	}
	raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	var after, at unix.Stat_t
	if e != nil || len(raw) > 1<<20 || unix.Fstat(fd, &after) != nil || unix.Lstat(path, &at) != nil || !sameDatabase(database{raw, st}, database{raw, after}) || !sameDatabase(database{raw, st}, database{raw, at}) {
		return database{}, errors.New("unstable account database")
	}
	return database{raw, st}, nil
}
func parseID(s string) (uint32, error) {
	var n uint64
	if s == "" || len(s) > 10 {
		return 0, errors.New("invalid ID")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid ID")
		}
		n = n*10 + uint64(c-'0')
		if n > 1<<32-1 {
			return 0, errors.New("ID overflow")
		}
	}
	return uint32(n), nil
}
func parseIdentities(passwd, group []byte) (identities, error) {
	users := map[string]identity{}
	uids := map[uint32]string{}
	groups := map[string]uint32{}
	gids := map[uint32]string{}
	for _, line := range strings.Split(string(passwd), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, ":")
		if len(p) != 7 {
			return identities{}, errors.New("malformed local passwd entry")
		}
		uid, e := parseID(p[2])
		if e != nil {
			return identities{}, e
		}
		gid, e := parseID(p[3])
		if e != nil {
			return identities{}, e
		}
		if _, ok := users[p[0]]; ok {
			return identities{}, errors.New("duplicate local account")
		}
		if _, ok := uids[uid]; ok {
			return identities{}, errors.New("shared account UID rejected")
		}
		users[p[0]] = identity{p[0], uid, gid}
		uids[uid] = p[0]
	}
	for _, line := range strings.Split(string(group), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, ":")
		if len(p) != 4 {
			return identities{}, errors.New("malformed local group entry")
		}
		gid, e := parseID(p[2])
		if e != nil {
			return identities{}, e
		}
		if _, ok := groups[p[0]]; ok {
			return identities{}, errors.New("duplicate local group")
		}
		if _, ok := gids[gid]; ok {
			return identities{}, errors.New("shared group GID rejected")
		}
		groups[p[0]] = gid
		gids[gid] = p[0]
		if p[0] == "fivegpn-validator" && p[3] != "" {
			return identities{}, errors.New("validator supplementary members rejected")
		}
	}
	b, bok := users["fivegpn"]
	w, wok := users["fivegpn-validator"]
	bg, gok := groups["fivegpn"]
	wg, wgok := groups["fivegpn-validator"]
	if !bok || !wok || !gok || !wgok || b.uid == 0 || w.uid == 0 || b.gid == 0 || w.gid == 0 || b.uid == w.uid || bg != b.gid || wg != w.gid || bg == wg {
		return identities{}, errors.New("fixed local account reconciliation failed")
	}
	for _, u := range users {
		if u.name != w.name && u.gid == w.gid {
			return identities{}, errors.New("validator group shared by another account")
		}
	}
	return identities{b, w}, nil
}
func loadDatabases() (database, database, error) {
	if e := trustedParent("/etc"); e != nil {
		return database{}, database{}, e
	}
	p, e := readDatabaseAt("/etc/passwd")
	if e != nil {
		return database{}, database{}, e
	}
	g, e := readDatabaseAt("/etc/group")
	return p, g, e
}

type accountGuard struct {
	mu            sync.Mutex
	passwd, group database
	ids           identities
}

func newAccountGuard() (*accountGuard, error) {
	p, g, e := loadDatabases()
	if e != nil {
		return nil, e
	}
	ids, e := parseIdentities(p.raw, g.raw)
	if e != nil {
		return nil, e
	}
	return &accountGuard{passwd: p, group: g, ids: ids}, nil
}
func (g *accountGuard) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, groups, e := loadDatabases()
	if e != nil {
		return e
	}
	if !sameDatabase(p, g.passwd) || !sameDatabase(groups, g.group) {
		return errors.New("local account authority changed; explicit reconciliation and restart required")
	}
	return nil
}
func sameDatabase(a, b database) bool {
	return a.st.Dev == b.st.Dev && a.st.Ino == b.st.Ino && a.st.Ctim == b.st.Ctim && a.st.Mtim == b.st.Mtim && a.st.Mode == b.st.Mode && a.st.Uid == b.st.Uid && a.st.Gid == b.st.Gid && a.st.Nlink == b.st.Nlink && a.st.Size == b.st.Size && bytes.Equal(a.raw, b.raw)
}
func (g *accountGuard) watch(ctx context.Context, cancel context.CancelFunc) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if g.check() != nil {
				cancel()
				return
			}
		}
	}
}
