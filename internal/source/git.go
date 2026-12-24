package source

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var gitCommitPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

func prepareGit(ctx context.Context, target, ref string, limits Limits) (Prepared, error) {
	resolved, err := ResolveGitCommit(ctx, target, ref)
	if err != nil {
		return Prepared{}, err
	}
	ref = resolved
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	root, err := os.MkdirTemp("", "caphe-git-")
	if err != nil {
		cancel()
		return Prepared{}, err
	}
	cleanup := func() error { cancel(); return os.RemoveAll(root) }
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repository")
	if err := os.MkdirAll(home, 0o700); err != nil {
		_ = cleanup()
		return Prepared{}, err
	}
	if err := os.Mkdir(repo, 0o700); err != nil {
		_ = cleanup()
		return Prepared{}, err
	}
	env := gitEnvironment(home)
	run := func(args ...string) (string, error) {
		command := exec.CommandContext(ctx, "git", args...)
		command.Dir = repo
		command.Env = env
		output, err := command.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("Git acquisition failed: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return strings.TrimSpace(string(output)), nil
	}
	for _, args := range [][]string{{"init", "--quiet"}, {"remote", "add", "origin", target}, {"-c", "protocol.file.allow=never", "fetch", "--quiet", "--depth=1", "--no-tags", "origin", ref}, {"checkout", "--quiet", "--detach", "FETCH_HEAD"}} {
		if _, err := run(args...); err != nil {
			_ = cleanup()
			return Prepared{}, err
		}
	}
	actual, err := run("rev-parse", "HEAD")
	if err != nil || !strings.EqualFold(actual, ref) {
		_ = cleanup()
		return Prepared{}, fmt.Errorf("Git server did not provide the requested immutable commit")
	}
	if err := os.RemoveAll(filepath.Join(repo, ".git")); err != nil {
		_ = cleanup()
		return Prepared{}, err
	}
	if err := validateGitSnapshot(repo, limits); err != nil {
		_ = cleanup()
		return Prepared{}, err
	}
	return Prepared{Path: repo, Display: target + "@" + strings.ToLower(actual), cleanup: cleanup}, nil
}

func ResolveGitCommit(ctx context.Context, target, ref string) (string, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("Git target must be an HTTPS URL without credentials, query, or fragment")
	}
	if ref != "" && !gitCommitPattern.MatchString(ref) {
		return "", fmt.Errorf("--ref must be a full 40- or 64-character Git commit SHA")
	}
	if ref != "" {
		return strings.ToLower(ref), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	root, err := os.MkdirTemp("", "caphe-git-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(root)
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	command := exec.CommandContext(ctx, "git", "ls-remote", target, "HEAD")
	command.Env = gitEnvironment(home)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("Git acquisition failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	fields := strings.Fields(string(output))
	if len(fields) != 2 || fields[1] != "HEAD" || !gitCommitPattern.MatchString(fields[0]) {
		return "", fmt.Errorf("Git target did not resolve to one commit")
	}
	return strings.ToLower(fields[0]), nil
}

func gitEnvironment(home string) []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C"}
}

func validateGitSnapshot(root string, limits Limits) error {
	count := 0
	var size uint64
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == filepath.Join(root, ".git") {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("Git target contains unsupported file %q", path)
		}
		count++
		if count > limits.MaxFiles {
			return fmt.Errorf("Git target contains too many files")
		}
		var ok bool
		size, ok = addArchiveSize(size, uint64(info.Size()), limits.MaxExpandedBytes)
		if !ok {
			return fmt.Errorf("Git target exceeds %d byte limit", limits.MaxExpandedBytes)
		}
		return nil
	})
}
