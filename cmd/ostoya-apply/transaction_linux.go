package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type result struct {
	TX       string `json:"tx"`
	Service  string `json:"service"`
	State    string `json:"state"`
	Deadline string `json:"deadline"`
	Timer    string `json:"timer"`
	Backup   string `json:"backup_sha256"`
	Existed  bool   `json:"existed"`
	Staged   string `json:"staged_sha256"`
	Code     string `json:"code"`
}
type journal struct {
	result
	Mode os.FileMode
	GID  int
}
type helper struct {
	root   string
	now    func() time.Time
	arm    func(context.Context, string, string, time.Time) (string, error)
	action func(context.Context, string, string) error
}
type transaction struct {
	helper
	journal
	spec service
	dir  string
}

var codes = []string{"ok", "error", "usage", "restored", "busy", "mismatch", "expired"}

func (r result) reply(n int) (result, int) {
	r.Code = codes[n]
	return r, n
}

func (h helper) run(ctx context.Context, args []string, input []byte) (result, int) {
	r := result{State: "failed"}
	if len(args) < 3 {
		return r.reply(2)
	}
	verb, name, id := args[0], args[1], args[2]
	spec, ok := services[name]
	if !ok || !idPattern.MatchString(id) {
		return r.reply(2)
	}
	r.Service = name
	r.TX = id
	var arg string
	switch verb {
	case "stage", "arm":
		if len(args) != 4 {
			return r.reply(2)
		}
		arg = args[3]
		if verb == "stage" && !hashPattern.MatchString(arg) {
			return r.reply(2)
		}
		if verb == "arm" {
			v, err := strconv.Atoi(arg)
			if err != nil || strconv.Itoa(v) != arg || v < 10 || v > 3600 {
				return r.reply(2)
			}
		}
	case "backup", "validate", "reload", "confirm", "rollback", "status", "expire":
		if len(args) != 3 {
			return r.reply(2)
		}
	default:
		return r.reply(2)
	}
	dir := filepath.Join(h.root, "var/lib/ostoya/apply", name)
	if err := h.dirs(dir, true); err != nil {
		return r.reply(1)
	}
	lock, err := openFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return r.reply(1)
	}
	defer func() { _ = lock.Close() }()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return r.reply(4)
	}
	current, err := readFile(filepath.Join(dir, "current"))
	if err != nil && !os.IsNotExist(err) {
		return r.reply(1)
	}
	t := transaction{helper: h, journal: journal{result: r}, dir: dir, spec: spec}
	if string(current) != id && verb != "status" {
		if verb != "backup" {
			r.Code = "superseded"
			return r, 4
		}
		if len(current) > 0 {
			if !idPattern.Match(current) {
				return r.reply(1)
			}
			prev, err := readJournal(dir, string(current))
			if err != nil {
				return r.reply(1)
			}
			if prev.State != "confirmed" && prev.State != "rolled-back" {
				return r.reply(4)
			}
		}
		if _, err := os.Stat(t.file(".json")); !os.IsNotExist(err) {
			return r.reply(5)
		}
		n := t.backup()
		return t.reply(n)
	}
	j, err := readJournal(dir, id)
	if err != nil {
		return r.reply(5)
	}
	t.journal = j
	n := t.step(ctx, verb, arg, input)
	return t.reply(n)
}
func readJournal(dir, id string) (j journal, err error) {
	b, err := readFile(filepath.Join(dir, id+".json"))
	if err != nil {
		return j, err
	}
	err = json.Unmarshal(b, &j)
	return j, err
}
func (t *transaction) file(suffix string) string { return filepath.Join(t.dir, t.TX+suffix) }
func (t *transaction) save(state string) int {
	j := t.journal
	j.State = state
	b, err := json.Marshal(j)
	if err != nil || atomicWrite(t.file(".json"), b, 0600, -1) != nil {
		return 1
	}
	t.journal = j
	return 0
}
func (t *transaction) backup() int {
	old, err := t.live(t.spec)
	if err != nil {
		return 1
	}
	t.Existed = old.exists
	if old.exists {
		t.Backup = digest(old.data)
		t.Mode = old.mode
		t.GID = old.gid
		if err := atomicWrite(t.file(".bak"), old.data, 0600, -1); err != nil {
			return 1
		}
	}
	if n := t.save("backed-up"); n != 0 {
		return n
	}
	if err := atomicWrite(filepath.Join(t.dir, "current"), []byte(t.TX), 0600, -1); err != nil {
		return 1
	}
	return 0
}
func (t *transaction) step(ctx context.Context, verb, arg string, input []byte) int {
	deadline, _ := time.Parse(time.RFC3339, t.Deadline)
	expired := !deadline.IsZero() && !t.now().Before(deadline)
	switch verb {
	case "status":
		return 0
	case "rollback":
		return t.restore(ctx)
	case "expire":
		if t.State == "confirmed" || t.State == "rolled-back" || t.State == "backed-up" {
			return 0
		}
		if !expired {
			return 6
		}
		return t.restore(ctx)
	case "confirm":
		if t.State == "confirmed" {
			return 0
		}
	}
	if expired {
		if t.State != "confirmed" && t.State != "rolled-back" {
			if n := t.restore(ctx); n != 0 {
				return n
			}
		}
		return 6
	}
	switch verb {
	case "backup":
		if t.State == "backed-up" {
			return 0
		}
	case "arm":
		if t.State != "backed-up" {
			return 5
		}
		sec, _ := strconv.Atoi(arg)
		end := t.now().UTC().Add(time.Duration(sec) * time.Second)
		timer, err := t.arm(ctx, t.Service, t.TX, end)
		if err != nil {
			return 1
		}
		t.Timer = timer
		t.Deadline = end.Format(time.RFC3339Nano)
		return t.save("armed")
	case "stage":
		if t.State != "armed" || !t.spec.valid(input) || digest(input) != arg {
			return 5
		}
		old, err := t.live(t.spec)
		if err != nil || old.exists != t.Existed || (old.exists && digest(old.data) != t.Backup) {
			return 5
		}
		t.Staged = arg
		// Record intent first so a timer can recover on either side of rename.
		if n := t.save("armed"); n != 0 {
			return n
		}
		if err := atomicWrite(filepath.Join(t.root, t.spec.path), input, 0644, -1); err != nil {
			return 1
		}
		return t.save("staged")
	case "validate", "reload":
		want, next := "staged", "validated"
		if verb == "reload" {
			want, next = "validated", "reloaded"
		}
		if t.State != want {
			return 5
		}
		old, err := t.live(t.spec)
		if err != nil || !old.exists || digest(old.data) != t.Staged {
			return 5
		}
		if err = t.action(ctx, t.Service, verb); err != nil {
			if n := t.restore(ctx); n != 0 {
				return n
			}
			return 3
		}
		return t.save(next)
	case "confirm":
		if t.State == "reloaded" {
			return t.save("confirmed")
		}
	}
	return 5
}
func (t *transaction) restore(ctx context.Context) int {
	if t.State == "rolled-back" {
		return 0
	}
	if t.Staged == "" {
		return t.save("rolled-back")
	}
	old, err := t.live(t.spec)
	if err != nil {
		return 1
	}
	if old.exists && digest(old.data) != t.Staged && digest(old.data) != t.Backup {
		return 5
	}
	path := filepath.Join(t.root, t.spec.path)
	if t.Existed {
		b, err := readFile(t.file(".bak"))
		if err != nil || digest(b) != t.Backup {
			return 1
		}
		if err = atomicWrite(path, b, t.Mode, t.GID); err != nil {
			return 1
		}
	} else {
		if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 1
		}
		if err = syncDir(filepath.Dir(path)); err != nil {
			return 1
		}
	}
	if t.action(ctx, t.Service, "validate") != nil || t.action(ctx, t.Service, "reload") != nil {
		t.save("failed")
		return 1
	}
	return t.save("rolled-back")
}
