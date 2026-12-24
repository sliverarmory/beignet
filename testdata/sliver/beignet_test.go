// This file is copied into the pinned Sliver checkout's test/e2e package.
// It reuses Sliver's isolated daemon, event matching, and process lifecycle helpers.
package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

var (
	beignetCLI         = flag.String("beignet", "", "Beignet CLI built from the checkout under test")
	beignetRunner      = flag.String("beignet-runner", "", "native Beignet shellcode runner")
	beignetCompression = flag.String("beignet-compression", "all", "compression cases: raw, aplib, or all")
)

func TestBeignetMTLSE2E(t *testing.T) {
	if runtime.GOOS != "darwin" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Fatal("Beignet E2E requires a darwin/amd64 or darwin/arm64 test executable")
	}
	cli := beignetExecutable(t, "-beignet", *beignetCLI)
	runner := beignetExecutable(t, "-beignet-runner", *beignetRunner)
	cases := []string{"raw", "aplib"}
	switch *beignetCompression {
	case "all":
	case "raw", "aplib":
		cases = []string{*beignetCompression}
	default:
		t.Fatalf("invalid -beignet-compression %q", *beignetCompression)
	}
	opts := testOptions
	opts.transportCSV = "mtls"
	opts.modeCSV = "session"
	s, err := newSuite(t, opts, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		beignetSaveLog(t, s.serverLog, filepath.Join(s.opts.resultsDir, "server.log"))
		s.close()
	}()
	if err := s.startListeners(); err != nil {
		t.Fatal(err)
	}
	for _, compression := range cases {
		t.Run(compression, func(t *testing.T) {
			s.runBeignetCase(t, cli, runner, compression)
		})
	}
}

// TestBeignetMTLSSkipRegistrationE2E exercises the SkipDyldRegistration
// loading mode: the module is loaded and initialized without being added to
// dyld's registered image list. arm64 only; the amd64 NS* path registers
// its module through the legacy dyld API regardless.
func TestBeignetMTLSSkipRegistrationE2E(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Fatal("Beignet skip-registration E2E requires a darwin/arm64 test executable")
	}
	cli := beignetExecutable(t, "-beignet", *beignetCLI)
	runner := beignetExecutable(t, "-beignet-runner", *beignetRunner)
	cases := []string{"raw", "aplib"}
	switch *beignetCompression {
	case "all":
	case "raw", "aplib":
		cases = []string{*beignetCompression}
	default:
		t.Fatalf("invalid -beignet-compression %q", *beignetCompression)
	}
	opts := testOptions
	opts.transportCSV = "mtls"
	opts.modeCSV = "session"
	s, err := newSuite(t, opts, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		beignetSaveLog(t, s.serverLog, filepath.Join(s.opts.resultsDir, "server.log"))
		s.close()
	}()
	if err := s.startListeners(); err != nil {
		t.Fatal(err)
	}
	for _, compression := range cases {
		t.Run(compression, func(t *testing.T) {
			s.runBeignetCaseOpts(t, cli, runner, compression, true)
		})
	}
}

func (s *suite) runBeignetCase(t *testing.T, cli, runner, compression string) {
	s.runBeignetCaseOpts(t, cli, runner, compression, false)
}

func (s *suite) runBeignetCaseOpts(t *testing.T, cli, runner, compression string, skipDyldRegistration bool) {
	listener := s.listeners["mtls"]
	config, err := s.shellcodeImplantConfig(listener, "session", "none")
	if err != nil {
		t.Fatal(err)
	}
	// Generate the dylib through Sliver, then exercise this checkout's CLI.
	// Sliver's pinned shellcode backend currently only accepts darwin/arm64.
	config.Format = clientpb.OutputFormat_SHARED_LIB
	config.IsSharedLib = true
	config.IsShellcode = false
	name := fmt.Sprintf("beignet-%s-%s-%d", s.opts.targetArch, compression, time.Now().UnixNano())
	generateCtx, generateCancel := context.WithTimeout(s.ctx, 15*time.Minute)
	generated, err := s.rpc.Generate(generateCtx, &clientpb.GenerateReq{Name: name, Config: config})
	generateCancel()
	if err != nil {
		diagnostics := beignetCompilerErrors(s.serverRoot)
		compilerLogName := "compiler-" + compression + ".log"
		if skipDyldRegistration {
			compilerLogName = "compiler-skipreg-" + compression + ".log"
		}
		if writeErr := os.WriteFile(filepath.Join(s.opts.resultsDir, compilerLogName), []byte(diagnostics), 0o600); writeErr != nil {
			t.Errorf("save compiler diagnostics: %v", writeErr)
		}
		t.Fatalf("generate Sliver dylib: %v\n%s", err, diagnostics)
	}
	if generated == nil || generated.File == nil || len(generated.File.Data) == 0 || generated.ImplantName == "" {
		t.Fatal("Generate returned an empty dylib or implant name")
	}
	if !strings.EqualFold(filepath.Ext(generated.File.Name), ".dylib") {
		t.Fatalf("Generate returned %q, want a dylib", generated.File.Name)
	}
	caseDir := filepath.Join(s.workDir, "beignet-"+compression)
	if skipDyldRegistration {
		caseDir = filepath.Join(s.workDir, "beignet-skipreg-"+compression)
	}
	homeDir, tempDir := filepath.Join(caseDir, "home"), filepath.Join(caseDir, "tmp")
	for _, dir := range []string{homeDir, tempDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dylibPath, payloadPath := filepath.Join(caseDir, "implant.dylib"), filepath.Join(caseDir, "payload.bin")
	if err := os.WriteFile(dylibPath, generated.File.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--out", payloadPath, "--entry", "StartW"}
	if compression == "aplib" {
		args = append(args, "--compress")
	}
	if skipDyldRegistration {
		args = append(args, "--skip-dyld-registration")
	}
	args = append(args, dylibPath)
	convertCtx, convertCancel := context.WithTimeout(s.ctx, 5*time.Minute)
	output, err := runCommand(convertCtx, caseDir, os.Environ(), cli, args...)
	convertCancel()
	if err != nil {
		t.Fatalf("Beignet conversion: %v\n%s", err, output)
	}
	if info, err := os.Stat(payloadPath); err != nil || info.Size() == 0 {
		t.Fatalf("Beignet did not write nonempty shellcode: %v", err)
	}
	runnerLog := filepath.Join(caseDir, "runner.log")
	runnerLogName := "runner-" + compression + ".log"
	if skipDyldRegistration {
		runnerLogName = "runner-skipreg-" + compression + ".log"
	}
	defer beignetSaveLog(t, runnerLog, filepath.Join(s.opts.resultsDir, runnerLogName))
	env := sanitizedImplantEnv(os.Environ(), homeDir, tempDir, name)
	cursor := s.hub.cursor()
	process, err := startProcess(runner, []string{payloadPath, "--wait", "--expect-unmapped"}, caseDir, env, runnerLog)
	if err != nil {
		t.Fatalf("start shellcode runner: %v", err)
	}
	defer func() {
		if err := process.stop(); err != nil {
			t.Errorf("stop shellcode runner: %v", err)
		}
	}()
	connectCtx, connectCancel := context.WithTimeout(s.ctx, s.opts.connectTimeout)
	defer connectCancel()
	go func() {
		select {
		case <-process.done:
			connectCancel()
		case <-connectCtx.Done():
		}
	}()
	target, err := s.waitForImplant(connectCtx, cursor, process, listener, generated.ImplantName, "session")
	connectCancel()
	if err != nil {
		t.Fatalf("wait for mTLS session: %v\nrunner:\n%s\nserver:\n%s", err, readLogTail(runnerLog), readLogTail(s.serverLog))
	}
	if target.session == nil || target.session.ID == "" {
		t.Fatal("callback did not identify a session")
	}
	const nonce = int32(0x5a17c0de)
	pingCtx, pingCancel := context.WithTimeout(s.ctx, s.opts.commandTimeout)
	ping, err := s.rpc.Ping(pingCtx, &sliverpb.Ping{Nonce: nonce, Request: target.request(s.opts.commandTimeout)})
	pingCancel()
	if err != nil {
		t.Fatalf("session Ping: %v", err)
	}
	if ping == nil || ping.Nonce != nonce {
		t.Fatalf("Ping nonce mismatch: got %v, want %d", ping, nonce)
	}
	if response := ping.Response; response != nil && (response.Err != "" || response.Async) {
		t.Fatalf("Ping returned an unsuccessful or asynchronous response: %v", response)
	}
	t.Logf("PASS darwin/%s compression=%s skipDyldRegistration=%t: mTLS session %s (PID %d), Ping nonce %d matched", s.opts.targetArch, compression, skipDyldRegistration, target.session.ID, target.session.PID, nonce)
}

// Sliver sends compiler failures to its JSON log, rather than daemon stderr.
// Save only compiler errors: full debug logs also contain environment/config data.
func beignetCompilerErrors(serverRoot string) string {
	file, err := os.Open(filepath.Join(serverRoot, "logs", "sliver.json"))
	if err != nil {
		return fmt.Sprintf("read compiler log: %v", err)
	}
	defer file.Close()
	var output strings.Builder
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for scanner.Scan() {
		var entry struct {
			Package string `json:"pkg"`
			Stream  string `json:"stream"`
			Level   string `json:"level"`
			Message string `json:"msg"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) == nil && entry.Package == "gogo" && entry.Stream == "compiler" &&
			(entry.Level == "error" || strings.HasPrefix(entry.Message, "--- stderr ---")) {
			output.WriteString(entry.Message)
			output.WriteByte('\n')
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(&output, "read compiler diagnostics: %v\n", err)
	}
	return output.String()
}

func beignetExecutable(t *testing.T, flagName, path string) string {
	t.Helper()
	if path == "" {
		t.Fatalf("%s is required", flagName)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		t.Fatalf("%s: %v", flagName, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("%s must name an executable file", flagName)
	}
	return absolute
}

func beignetSaveLog(t *testing.T, source, destination string) {
	t.Helper()
	data, err := os.ReadFile(source)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		err = os.WriteFile(destination, data, 0o600)
	}
	if err != nil {
		t.Errorf("preserve E2E log: %v", err)
	}
}
