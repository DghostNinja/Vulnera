// Package apprun detects simple Dockerfile web apps and starts them in a
// disposable, resource-limited container so Vulnera can run a live (DAST) scan
// against them without asking the user to build or run anything by hand.
//
// It is fully deterministic: no AI model chooses images, commands, ports or
// targets. It never mounts host folders into the app container, never enables
// privileged mode or host networking, and always cleans up the container and
// built image.
package apprun

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultReadyTimeout = 60 * time.Second
	DefaultBuildTimeout = 5 * time.Minute
	containerMemory     = "512m"
	containerCPUs       = "1"
	containerPIDs       = "256"
)

// Plan describes how a detected web app can be started.
type Plan struct {
	Dockerfile string `json:"dockerfile"`
	Port       int    `json:"port"`
}

// Session is a running app container. Close must be called to remove it.
type Session struct {
	URL       string
	Container string
	Image     string
	Port      int
	once      sync.Once
	cleanup   func()
}

// Close stops and removes the app container and its built image. It is safe
// to call multiple times.
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		if s.cleanup != nil {
			s.cleanup()
		}
	})
}

// ErrNoDockerfile means the project has no top-level Dockerfile.
var ErrNoDockerfile = errors.New("no top-level Dockerfile found in this project")

// ErrNoPort means a Dockerfile exists but does not EXPOSE a TCP port.
var ErrNoPort = errors.New("the Dockerfile does not EXPOSE a TCP port")

// Detect looks for a simple top-level Dockerfile with an EXPOSE port. It does
// not invoke Docker. Docker Compose files are deliberately not used in this
// first version.
func Detect(root string) (*Plan, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, ErrNoDockerfile
	}
	df := ""
	for _, name := range []string{"Dockerfile", "dockerfile"} {
		p := filepath.Join(root, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			df = name
			break
		}
	}
	if df == "" {
		return nil, ErrNoDockerfile
	}
	path := filepath.Join(root, df)
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read Dockerfile: %w", err)
	}
	defer f.Close()
	ports := []int{}
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	exposeRe := regexp.MustCompile(`(?i)^\s*EXPOSE\s+(.+)$`)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		m := exposeRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, field := range strings.Fields(m[1]) {
			field = strings.TrimSpace(field)
			if i := strings.Index(field, "/"); i >= 0 {
				proto := strings.ToLower(field[i+1:])
				field = field[:i]
				if proto != "" && proto != "tcp" {
					continue
				}
			}
			n, err := strconv.Atoi(field)
			if err == nil && n > 0 && n <= 65535 {
				ports = append(ports, n)
			}
		}
	}
	if len(ports) == 0 {
		return nil, ErrNoPort
	}
	port := ports[0]
	// Prefer common HTTP ports when the Dockerfile exposes several.
	preferred := []int{8080, 8000, 3000, 5000, 4000, 8888, 80}
	found := false
	for _, want := range preferred {
		for _, got := range ports {
			if got == want {
				port = want
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	return &Plan{Dockerfile: df, Port: port}, nil
}

// DockerAvailable verifies the Docker CLI and daemon are usable.
func DockerAvailable() error {
	if _, err := exec.LookPath("docker"); err != nil {
		return errors.New("Docker is not installed or not on PATH for Vulnera")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("Docker daemon is not reachable: %s", clip(msg, 200))
	}
	return nil
}

// Start builds the Dockerfile and runs the app in a disposable container with
// strict resource and privilege limits. On any failure it cleans up before
// returning.
func Start(ctx context.Context, root string, plan *Plan) (*Session, error) {
	if plan == nil {
		return nil, ErrNoDockerfile
	}
	if err := DockerAvailable(); err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	image := "vulnera-app:" + id
	container := "vulnera-app-" + id
	sess := &Session{Container: container, Image: image, Port: plan.Port}
	cleanup := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanCtx, "docker", "rm", "-f", container).Run()
		_ = exec.CommandContext(cleanCtx, "docker", "image", "rm", "-f", image).Run()
	}
	sess.cleanup = cleanup
	fail := func(err error) (*Session, error) {
		cleanup()
		return nil, err
	}

	buildCtx, buildCancel := context.WithTimeout(ctx, DefaultBuildTimeout)
	defer buildCancel()
	buildArgs := []string{
		"build", "--file", filepath.Join(root, plan.Dockerfile),
		"--tag", image, "--label", "vulnera.app-run=" + id, root,
	}
	build := exec.CommandContext(buildCtx, "docker", buildArgs...)
	out, err := build.CombinedOutput()
	if err != nil {
		if buildCtx.Err() == context.DeadlineExceeded {
			return fail(fmt.Errorf("building the Docker image timed out after %s", DefaultBuildTimeout))
		}
		return fail(fmt.Errorf("Docker build failed: %s", clipper(strings.TrimSpace(string(out)), err)))
	}

	runCtx, runCancel := context.WithTimeout(ctx, 30*time.Second)
	defer runCancel()
	runArgs := []string{
		"run", "-d",
		"--name", container,
		"--label", "vulnera.app-run=" + id,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", containerPIDs,
		"--memory", containerMemory,
		"--memory-swap", containerMemory,
		"--cpus", containerCPUs,
		"--publish", fmt.Sprintf("127.0.0.1::%d", plan.Port),
		image,
	}
	run := exec.CommandContext(runCtx, "docker", runArgs...)
	if out, err := run.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fail(fmt.Errorf("starting the app container failed: %s", clip(msg, 300)))
	}

	// Resolve the random localhost port Docker assigned.
	portOut, err := exec.CommandContext(ctx, "docker", "port", container, fmt.Sprintf("%d/tcp", plan.Port)).Output()
	if err != nil {
		return fail(fmt.Errorf("could not determine the app container port: %v", err))
	}
	hostPort := 0
	for _, line := range strings.Split(strings.TrimSpace(string(portOut)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.LastIndex(line, ":")
		if idx < 0 {
			continue
		}
		if n, perr := strconv.Atoi(line[idx+1:]); perr == nil && n > 0 {
			hostPort = n
			break
		}
	}
	if hostPort == 0 {
		return fail(errors.New("Docker did not publish a localhost port for the app"))
	}
	sess.URL = fmt.Sprintf("http://127.0.0.1:%d", hostPort)

	if err := waitReady(ctx, sess.URL, container, DefaultReadyTimeout); err != nil {
		return fail(err)
	}
	return sess, nil
}

// waitReady polls the app on localhost until it answers HTTP or the timeout
// expires. It also fails early when the container exits.
func waitReady(ctx context.Context, url, container string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	lastErr := "no response yet"
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/", nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode > 0 {
				return nil
			}
		} else {
			lastErr = err.Error()
		}
		// Fail early if the container has stopped.
		stateCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		state, serr := exec.CommandContext(stateCtx, "docker", "inspect", "--format", "{{.State.Running}}", container).Output()
		cancel()
		if serr == nil && strings.TrimSpace(string(state)) == "false" {
			logCtx, lcancel := context.WithTimeout(context.Background(), 3*time.Second)
			logs, _ := exec.CommandContext(logCtx, "docker", "logs", "--tail", "8", container).CombinedOutput()
			lcancel()
			return fmt.Errorf("the app container exited before it became ready: %s", clip(strings.TrimSpace(string(logs)), 300))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the app did not answer on %s within %s: %s", url, timeout, clip(lastErr, 160))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("app startup cancelled: %w", ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func randomID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}

func clipper(out string, err error) string {
	if out == "" {
		return err.Error()
	}
	// Keep the tail where Docker puts the useful error.
	if len(out) > 400 {
		out = out[len(out)-400:]
	}
	return out
}
