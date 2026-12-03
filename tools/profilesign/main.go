// Command profilesign creates maintainer signing keys and signs crypto
// profiles into envelopes that ostoya accepts (docs/adr/0007).
//
//	profilesign keygen -out PATH
//	profilesign pubkey -key PATH
//	profilesign sign -key PATH -in PROFILE.json -out ENVELOPE.json [-add]
//
// Private keys must live outside any git work tree: keygen and sign refuse
// key paths inside one, so a key cannot end up in the repository.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

const usage = `usage:
  profilesign keygen -out PATH            create a maintainer key (outside the repository)
  profilesign pubkey -key PATH            print the public key for policies/trust/profile-stable.keys
  profilesign sign -key PATH -in PROFILE.json -out ENVELOPE.json [-add]
                                          sign a profile; -add adds a signature to an existing envelope
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout, stderr)
	case "pubkey":
		err = pubkey(args[1:], stdout, stderr)
	case "sign":
		err = sign(args[1:], stdout, stderr)
	default:
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) || errors.Is(err, errUsage) {
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "profilesign: %v\n", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("usage")

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flags("keygen", stderr)
	out := fs.String("out", "", "path of the new private key file, outside any git work tree")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		fs.Usage()
		return errUsage
	}
	path, err := outsideRepo(*out)
	if err != nil {
		return err
	}
	k, err := signing.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	if err := signing.WriteKeyFile(path, k); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return printPublic(stdout, k.Public())
}

func pubkey(args []string, stdout, stderr io.Writer) error {
	fs := flags("pubkey", stderr)
	keyPath := fs.String("key", "", "private key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || fs.NArg() != 0 {
		fs.Usage()
		return errUsage
	}
	k, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	return printPublic(stdout, k.Public())
}

func printPublic(w io.Writer, pub signing.PublicKey) error {
	text, err := pub.MarshalText()
	if err != nil {
		return fmt.Errorf("encode public key: %w", err)
	}
	_, err = fmt.Fprintf(w, "# key id %s\n%s\n", pub.ID(), text)
	if err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}

func sign(args []string, stdout, stderr io.Writer) error {
	fs := flags("sign", stderr)
	keyPath := fs.String("key", "", "private key file, outside any git work tree")
	in := fs.String("in", "", "profile document (JSON)")
	out := fs.String("out", "", "envelope to create (or to extend with -add)")
	add := fs.Bool("add", false, "add a signature to the existing envelope at -out")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *in == "" || *out == "" || fs.NArg() != 0 {
		fs.Usage()
		return errUsage
	}
	k, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	doc, err := os.ReadFile(filepath.Clean(*in))
	if err != nil {
		return fmt.Errorf("read profile: %w", err)
	}
	var env []byte
	if *add {
		old, err := os.ReadFile(filepath.Clean(*out))
		if err != nil {
			return fmt.Errorf("read envelope: %w", err)
		}
		if env, err = policy.AddSignature(old, doc, k); err != nil {
			return err
		}
		err = replaceFile(*out, env)
		if err != nil {
			return err
		}
	} else {
		if env, err = policy.NewEnvelope(doc, k); err != nil {
			return err
		}
		if err := createFile(*out, env); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(stdout, "signed %s with key %s\n", *out, k.Public().ID())
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func loadKey(path string) (*signing.PrivateKey, error) {
	clean, err := outsideRepo(path)
	if err != nil {
		return nil, err
	}
	k, err := signing.LoadKeyFile(clean)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	return k, nil
}

// outsideRepo returns the absolute path if neither its directory nor any
// parent is a git work tree (has a .git entry), and the path is not inside
// the work tree of the current directory. Symlinks in the directory are
// resolved first. The directory must exist.
func outsideRepo(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", path, err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", fmt.Errorf("key directory: %w", err)
	}
	if root := workTree(dir); root != "" {
		return "", fmt.Errorf("refusing key path %s: it is inside the git work tree %s; keep private keys outside the repository", path, root)
	}
	if cwd, err := os.Getwd(); err == nil {
		if real, err := filepath.EvalSymlinks(cwd); err == nil {
			if root := workTree(real); root != "" && within(dir, root) {
				return "", fmt.Errorf("refusing key path %s: it is inside the repository %s", path, root)
			}
		}
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

// workTree returns the nearest directory at or above dir that has a .git
// entry, or "".
func workTree(dir string) string {
	for d := dir; ; {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		parent := filepath.Dir(d)
		if parent == d {
			return ""
		}
		d = parent
	}
}

func within(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// createFile writes a new file and fails if it exists.
func createFile(path string, data []byte) (err error) {
	clean := filepath.Clean(path)
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create envelope (use -add to extend an existing one): %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close envelope: %w", cerr)
		}
		if err != nil {
			_ = os.Remove(clean)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write envelope: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync envelope: %w", err)
	}
	return nil
}

// replaceFile replaces a file atomically (temporary file and rename).
func replaceFile(path string, data []byte) (err error) {
	clean := filepath.Clean(path)
	tmp, err := os.CreateTemp(filepath.Dir(clean), ".profilesign-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write envelope: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync envelope: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close envelope: %w", err)
	}
	if err := os.Rename(tmp.Name(), clean); err != nil {
		return fmt.Errorf("replace envelope: %w", err)
	}
	return nil
}
