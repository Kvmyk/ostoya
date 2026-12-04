// Command ostoya-apply is the fixed, privileged Linux deployment helper.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const executable = "/usr/local/libexec/ostoya-apply"
const caddyfile = "/etc/caddy/Caddyfile"

func main() {
	h := helper{root: "/", now: time.Now, arm: armTimer, action: serviceAction}
	args := os.Args[1:]
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	r, code := result{State: "failed"}.reply(1)
	if os.Geteuid() == 0 {
		if len(args) == 4 && args[0] == "--timer" {
			code = watch(h, args[1:])
			cancel()
			os.Exit(code)
		}
		var data []byte
		var err error
		if len(args) == 4 && args[0] == "stage" {
			data, err = stageInput(ctx)
		}
		if err == nil {
			r, code = h.run(ctx, args, data)
		}
	}
	cancel()
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		os.Exit(1)
	}
	os.Exit(code)
}

// A blocked pipe must not keep a privileged process alive indefinitely.
// On timeout main exits, closing the pipe and its reader goroutine together.
func stageInput(ctx context.Context) ([]byte, error) {
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	type input struct {
		data []byte
		err  error
	}
	done := make(chan input, 1)
	go func() { b, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1)); done <- input{b, err} }()
	select {
	case v := <-done:
		return v.data, v.err
	case <-child.Done():
		return nil, child.Err()
	}
}

func systemd() bool {
	p, err := os.Readlink("/proc/1/exe")
	return err == nil && filepath.Base(p) == "systemd"
}

func command(ctx context.Context, path string, args ...string) error {
	child, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, path, args...) // #nosec G204 G702 -- all executables and argument grammars are fixed by serviceAction and armTimer.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C"}
	if path == "/usr/bin/caddy" {
		if exe, _ := os.Readlink("/proc/1/exe"); exe == path {
			cmd.Env = append(cmd.Env, "XDG_DATA_HOME=/data", "XDG_CONFIG_HOME=/config")
		}
	}
	return cmd.Run()
}

func armTimer(ctx context.Context, name, id string, end time.Time) (string, error) {
	args := []string{"--timer", name, id, strconv.FormatInt(end.UnixNano(), 10)}
	if systemd() {
		sec := int(time.Until(end).Seconds()) + 1
		opts := []string{"--quiet", "--collect", "--unit=ostoya-" + id, "--timer-property=AccuracySec=1s", "--on-active=" + strconv.Itoa(sec) + "s", executable}
		return "systemd", command(ctx, "/usr/bin/systemd-run", append(opts, args...)...)
	}
	// os/exec waits for successful exec. No caller-owned descriptors or SSH
	// pipes survive, and the worker is in a separate session.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), executable, args...) // #nosec G204 G702 -- re-exec the installed helper with a checked service, hex ID and numeric deadline.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = []string{"LANG=C"}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return "detached", cmd.Process.Release()
}

func watch(h helper, args []string) int {
	sec, err := strconv.ParseInt(args[2], 10, 64)
	if _, ok := services[args[0]]; !ok || !idPattern.MatchString(args[1]) || err != nil {
		return 2
	}
	deadline := time.Unix(0, sec)
	if time.Until(deadline) > 3601*time.Second {
		return 2
	}
	time.Sleep(time.Until(deadline))
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		r, n := h.run(ctx, []string{"expire", args[0], args[1]}, nil)
		cancel()
		if n == 0 || n == 4 && r.Code == "superseded" {
			return 0
		}
		time.Sleep(time.Second)
	}
}

func serviceAction(ctx context.Context, service, verb string) error {
	if verb == "validate" {
		switch service {
		case "sshd":
			return command(ctx, "/usr/sbin/sshd", "-t")
		case "nginx":
			return command(ctx, "/usr/sbin/nginx", "-t")
		case "caddy":
			return command(ctx, "/usr/bin/caddy", "validate", "--config", caddyfile)
		}
	}
	if verb != "reload" {
		return errors.New("unknown service operation")
	}
	switch service {
	case "caddy":
		return command(ctx, "/usr/bin/caddy", "reload", "--config", caddyfile)
	case "nginx":
		return command(ctx, "/usr/sbin/nginx", "-s", "reload")
	case "sshd":
		// sshd -D may not publish a pidfile. Signal the master even at PID 1.
		pid := 1
		if exe, _ := os.Readlink("/proc/1/exe"); exe != "/usr/sbin/sshd" {
			b, err := os.ReadFile("/run/sshd.pid")
			if err != nil {
				return err
			}
			pid, err = strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil || pid <= 0 {
				return errors.New("invalid sshd pid")
			}
		}
		p, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		defer func() { _ = p.Release() }()
		exe, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
		if err != nil || exe != "/usr/sbin/sshd" {
			return errors.New("unexpected sshd master")
		}
		return p.Signal(syscall.SIGHUP)
	}
	return errors.New("unknown service")
}
