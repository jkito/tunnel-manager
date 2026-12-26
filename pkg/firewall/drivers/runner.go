package drivers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var binarySearchDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/sbin"}

type Command struct {
	Name  string
	Args  []string
	Stdin []byte
}

type Runner interface {
	Run(ctx context.Context, cmd Command) error
	Output(ctx context.Context, cmd Command) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, cmd Command) error {
	c := exec.CommandContext(ctx, resolveBinary(cmd.Name), cmd.Args...)
	if cmd.Stdin != nil {
		c.Stdin = strings.NewReader(string(cmd.Stdin))
	}
	out, err := c.CombinedOutput()
	if err != nil {
		return &ExitError{Code: processExitCode(err), Stderr: strings.TrimSpace(string(out))}
	}
	return nil
}

func (ExecRunner) Output(ctx context.Context, cmd Command) ([]byte, error) {
	c := exec.CommandContext(ctx, resolveBinary(cmd.Name), cmd.Args...)
	if cmd.Stdin != nil {
		c.Stdin = strings.NewReader(string(cmd.Stdin))
	}
	out, err := c.Output()
	if err != nil {
		var exitErr *exec.ExitError
		stderr := ""
		if errors.As(err, &exitErr) {
			stderr = strings.TrimSpace(string(exitErr.Stderr))
		}
		return out, &ExitError{Code: processExitCode(err), Stderr: stderr}
	}
	return out, nil
}

type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	if e.Stderr == "" {
		return fmt.Sprintf("command exited with code %d", e.Code)
	}
	return fmt.Sprintf("command exited with code %d: %s", e.Code, e.Stderr)
}

func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return -1
}

func processExitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

func resolveBinary(name string) string {
	for _, dir := range binarySearchDirs {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path
	}
	return name
}

func hasBinary(name string) bool {
	for _, dir := range binarySearchDirs {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && !info.IsDir() {
			return true
		}
	}
	_, err := exec.LookPath(name)
	return err == nil
}

func CommandPath(name string) string {
	return resolveBinary(name)
}
