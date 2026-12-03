package transport

import "strings"

// shellQuote quotes one argument for a POSIX shell. SSH carries a single
// command string that the remote login shell parses, so every argument is
// wrapped in single quotes, inside which no character is special. Each
// embedded single quote closes the quoted string, adds an escaped quote and
// reopens it.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// remoteCommandLine builds the SSH exec string for a command. Callers must
// have validated the command with Argv.
func remoteCommandLine(c Command) (string, error) {
	argv, err := c.Argv()
	if err != nil {
		return "", err
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " "), nil
}
