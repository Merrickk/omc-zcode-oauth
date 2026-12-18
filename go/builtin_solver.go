package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed assets/captcha_solver/*
var builtinSolverFS embed.FS

var solverGit struct {
	sync.Mutex
	dir string
}

type builtinSolverResult struct {
	SceneID            string   `json:"sceneId"`
	Prefix             string   `json:"prefix"`
	Gap                int      `json:"gap"`
	Target             int      `json:"target"`
	Success            bool     `json:"success"`
	VerifyPosts        []string `json:"verifyPosts"`
	Responses          []string `json:"responses"`
	CaptchaVerifyParam string   `json:"captcha_verify_param"`
}

func materializeBuiltinSolverForTest() (string, error) {
	base, err := os.MkdirTemp("", "omc-zcode-solver-test-")
	if err != nil {
		return "", err
	}
	entries, err := builtinSolverFS.ReadDir("assets/captcha_solver")
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		raw, err := builtinSolverFS.ReadFile("assets/captcha_solver/" + entry.Name())
		if err != nil {
			return "", err
		}
		mode := os.FileMode(0644)
		if strings.HasSuffix(entry.Name(), ".js") || strings.HasSuffix(entry.Name(), ".py") {
			mode = 0755
		}
		if err := os.WriteFile(filepath.Join(base, entry.Name()), raw, mode); err != nil {
			return "", err
		}
	}
	return base, nil
}

func materializeBuiltinSolver() (string, error) {
	solverGit.Lock()
	defer solverGit.Unlock()
	if solverGit.dir != "" {
		return solverGit.dir, nil
	}
	base, err := os.MkdirTemp("", "omc-zcode-solver-")
	if err != nil {
		return "", err
	}
	entries, err := builtinSolverFS.ReadDir("assets/captcha_solver")
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		raw, err := builtinSolverFS.ReadFile("assets/captcha_solver/" + entry.Name())
		if err != nil {
			return "", err
		}
		mode := os.FileMode(0644)
		if strings.HasSuffix(entry.Name(), ".js") || strings.HasSuffix(entry.Name(), ".py") {
			mode = 0755
		}
		if err := os.WriteFile(filepath.Join(base, entry.Name()), raw, mode); err != nil {
			return "", err
		}
	}
	solverGit.dir = base
	return base, nil
}

func builtinSolverAvailable() error {
	cfg := getConfig()
	node := strings.TrimSpace(cfg.CaptchaNodePath)
	if node == "" {
		node = "node"
	}
	python := strings.TrimSpace(cfg.CaptchaPythonBin)
	if python == "" {
		python = "python3"
	}
	for _, bin := range []string{node, python, "xvfb-run"} {
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Errorf("built-in solver requires %s on PATH (configure captcha_node_path / captcha_python_bin if custom)", bin)
		}
	}
	chrome := resolveChromeBinary()
	if chrome == "" {
		return errors.New("built-in solver requires a Chromium binary; set captcha_chrome_bin or CHROME_BIN")
	}
	if runtime.GOOS != "linux" {
		return errors.New("built-in captcha solver is currently supported on Linux hosts only")
	}
	return nil
}

func resolveChromeBinary() string {
	cfg := getConfig()
	for _, candidate := range []string{strings.TrimSpace(cfg.CaptchaChromeBin), strings.TrimSpace(os.Getenv("CHROME_BIN"))} {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	// Playwright keeps full Chromium builds under ~/.cache/ms-playwright; the
	// embedded solver needs the full browser, not the headless shell.
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home != "" {
		matches, _ := filepath.Glob(filepath.Join(home, ".cache", "ms-playwright", "chromium-*", "chrome-linux", "chrome"))
		if len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	return ""
}

func runBuiltinCaptchaSolver(sceneID, prefix, region string) (string, error) {
	if err := builtinSolverAvailable(); err != nil {
		return "", err
	}
	dir, err := materializeBuiltinSolver()
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(os.TempDir(), fmt.Sprintf("omc-zcode-solve-%d.json", time.Now().UnixNano()))
	cfg := getConfig()
	chrome := resolveChromeBinary()
	node := strings.TrimSpace(cfg.CaptchaNodePath)
	if node == "" {
		node = "node"
	}
	python := strings.TrimSpace(cfg.CaptchaPythonBin)
	if python == "" {
		python = "python3"
	}
	nodePath := os.Getenv("NODE_PATH")
	if strings.TrimSpace(nodePath) == "" {
		nodePath = discoverNodeModules()
	}
	cmd := exec.Command("xvfb-run", "-a", node, filepath.Join(dir, "solve_captcha_e2e.js"))
	cmd.Env = append(os.Environ(),
		"OUT="+outPath,
		"SCENE_ID="+sceneID,
		"PREFIX="+prefix,
		"NODE_PATH="+nodePath,
		"CHROME_BIN="+chrome,
		"CHROME_NODE="+node,
		"CHROME_PYTHON="+python,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &stderr
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		if err != nil {
			return "", fmt.Errorf("captcha solver failed: %v: %s", err, tail(stderr.String(), 1200))
		}
	case <-time.After(45 * time.Second):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return "", errors.New("captcha solver timed out")
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		return "", fmt.Errorf("captcha solver result missing: %v", err)
	}
	var result builtinSolverResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", errors.New("invalid captcha solver result")
	}
	if !result.Success {
		return "", fmt.Errorf("captcha solver did not pass: %s", tail(stderr.String(), 800))
	}
	if param := strings.TrimSpace(result.CaptchaVerifyParam); param != "" {
		return param, nil
	}
	for _, post := range append(result.VerifyPosts, result.Responses...) {
		values, err := url.ParseQuery(post)
		if err != nil {
			continue
		}
		if param := strings.TrimSpace(values.Get("CaptchaVerifyParam")); param != "" {
			return param, nil
		}
	}
	// Fallback scan from stdout/stderr
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "CAPTCHA_VERIFY_PARAM=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "CAPTCHA_VERIFY_PARAM=")), nil
		}
	}
	return "", errors.New("captcha solver result has no CaptchaVerifyParam")
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// discoverNodeModules looks for an installed playwright-core when NODE_PATH is
// not set, so a host that already has it (or a sibling project's node_modules)
// can run the embedded solver without extra configuration.
func discoverNodeModules() string {
	var candidates []string
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		candidates = append(candidates, filepath.Join(home, "node_modules"))
		if matches, _ := filepath.Glob(filepath.Join(home, ".npm", "_npx", "*", "node_modules")); len(matches) > 0 {
			candidates = append(candidates, matches...)
		}
	}
	for _, dir := range candidates {
		if _, err := os.Stat(filepath.Join(dir, "playwright-core")); err == nil {
			return dir
		}
	}
	return ""
}
