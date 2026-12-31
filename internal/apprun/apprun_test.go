package apprun

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectDockerfilePorts(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "Dockerfile", "FROM alpine\n# EXPOSE 9999\nEXPOSE 3000 8080/tcp 53/udp\n")
	plan, err := Detect(dir)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if plan.Port != 8080 || plan.Dockerfile != "Dockerfile" {
		t.Fatalf("plan = %+v, want port 8080", plan)
	}

	dir2 := t.TempDir()
	writeFile(t, dir2, "dockerfile", "FROM python:3-alpine\nEXPOSE 5000/tcp\n")
	plan, err = Detect(dir2)
	if err != nil || plan.Port != 5000 {
		t.Fatalf("lowercase dockerfile plan=%+v err=%v", plan, err)
	}

	dir3 := t.TempDir()
	writeFile(t, dir3, "Dockerfile", "FROM scratch\nEXPOSE 53/udp\n")
	if _, err := Detect(dir3); err != ErrNoPort {
		t.Fatalf("udp-only err = %v, want ErrNoPort", err)
	}

	dir4 := t.TempDir()
	writeFile(t, dir4, "Dockerfile", "FROM scratch\n")
	if _, err := Detect(dir4); err != ErrNoPort {
		t.Fatalf("no EXPOSE err = %v, want ErrNoPort", err)
	}

	dir5 := t.TempDir()
	writeFile(t, dir5, "docker-compose.yml", "services: {}\n")
	if _, err := Detect(dir5); err != ErrNoDockerfile {
		t.Fatalf("compose-only err = %v, want ErrNoDockerfile", err)
	}
	if _, err := Detect(""); err != ErrNoDockerfile {
		t.Fatalf("empty root err = %v", err)
	}
}

func fakeDocker(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "docker.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_DOCKER_LOG"
case "$1" in
  version) echo "27.0.0" ;;
  build) exit 0 ;;
  run) exit 0 ;;
  port) echo "127.0.0.1:$FAKE_DOCKER_PORT" ;;
  inspect) echo "${FAKE_DOCKER_RUNNING:-true}" ;;
  rm|image) exit 0 ;;
  *) exit 0 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_DOCKER_LOG", log)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func TestStartRunsHardenedContainerAndCleansUp(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer app.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(app.URL, "http://"))
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	t.Setenv("FAKE_DOCKER_PORT", fmt.Sprint(port))
	logPath := fakeDocker(t)

	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM python:3-alpine\nEXPOSE 8080\n")
	plan, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := Start(context.Background(), root, plan)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if sess.URL != fmt.Sprintf("http://127.0.0.1:%d", port) {
		t.Fatalf("session URL = %q", sess.URL)
	}
	if !strings.HasPrefix(sess.Container, "vulnera-app-") || sess.Image == "" {
		t.Fatalf("session names = %+v", sess)
	}
	sess.Close()
	sess.Close() // idempotent

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	for _, want := range []string{
		"version --format {{.Server.Version}}",
		"build --file " + filepath.Join(root, "Dockerfile"),
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--pids-limit 256",
		"--memory 512m",
		"--memory-swap 512m",
		"--cpus 1",
		"--publish 127.0.0.1::8080",
		"port " + sess.Container + " 8080/tcp",
		"rm -f " + sess.Container,
		"image rm -f " + sess.Image,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("docker log missing %q\n%s", want, log)
		}
	}
	if strings.Count(log, "rm -f "+sess.Container) != 1 {
		t.Errorf("container cleanup ran more than once:\n%s", log)
	}
}

func TestWaitReadyDetectsExitedContainer(t *testing.T) {
	fakeDocker(t)
	t.Setenv("FAKE_DOCKER_RUNNING", "false")
	err := waitReady(context.Background(), "http://127.0.0.1:1", "fake-container", 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "exited before it became ready") {
		t.Fatalf("waitReady error = %v, want exited message", err)
	}
}

func TestDockerAvailableFailsWithoutCli(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if err := DockerAvailable(); err == nil {
		t.Fatalf("DockerAvailable succeeded without docker on PATH")
	}
}
