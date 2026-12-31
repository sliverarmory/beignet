package beignet

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestBuildAMD64Bootstrap_StackAlignment(t *testing.T) {
	if runtime.GOOS != "darwin" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("darwin/amd64 or darwin/arm64 host required")
	}
	if runtime.GOARCH == "arm64" {
		if out, err := exec.Command("/usr/bin/arch", "-x86_64", "/usr/bin/true").CombinedOutput(); err != nil {
			t.Skipf("Rosetta 2 is unavailable: %v\n%s", err, out)
		}
	}

	// Probe the actual loader-entry stack rather than relying on dyld to use an
	// alignment-sensitive instruction. The ABI requires RSP % 16 == 8 here.
	probe, err := assembleAMD64(".code64\nmov rax, rsp\nand eax, 15\nxor eax, 8\nret\n")
	if err != nil {
		t.Fatalf("assemble stack alignment probe: %v", err)
	}
	const probeOffset = 0x100
	bootstrap, err := buildAMD64Bootstrap(0, 0, 0, probeOffset, nil, 0, 0)
	if err != nil {
		t.Fatalf("build bootstrap: %v", err)
	}
	if len(bootstrap) > probeOffset {
		t.Fatalf("bootstrap length %d exceeds probe offset %d", len(bootstrap), probeOffset)
	}
	code := make([]byte, probeOffset+len(probe))
	copy(code, bootstrap)
	copy(code[probeOffset:], probe)

	tmp := t.TempDir()
	payloadPath := filepath.Join(tmp, "stack-alignment.bin")
	if err := os.WriteFile(payloadPath, code, 0o600); err != nil {
		t.Fatalf("write stack alignment probe: %v", err)
	}
	runnerPath := filepath.Join(tmp, "runner-amd64")
	zigCache := filepath.Join(tmp, "zig-cache")
	build := exec.Command("zig", "cc", "-target", "x86_64-macos", "-o", runnerPath, "./testdata/runner/runner.c")
	build.Env = append(os.Environ(), "ZIG_GLOBAL_CACHE_DIR="+zigCache, "ZIG_LOCAL_CACHE_DIR="+zigCache)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build amd64 runner: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := exec.CommandContext(ctx, runnerPath, payloadPath)
	if runtime.GOARCH == "arm64" {
		run = exec.CommandContext(ctx, "/usr/bin/arch", "-x86_64", runnerPath, payloadPath)
	}
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("bootstrap must enter loader with RSP %% 16 == 8 and return successfully: %v\n%s", err, out)
	}
}
