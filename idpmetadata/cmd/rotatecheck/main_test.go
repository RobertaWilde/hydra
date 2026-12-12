package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunRotateCheckSmallDrill(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--tenants=1",
		"--rounds=1",
		"--login-workers=2",
		"--refresh-concurrency=2",
		"--inject-failures=false",
		"--refresh-timeout=5s",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "IDP_METADATA_ROTATION_OK") {
		t.Fatalf("stdout missing success marker:\n%s", stdout.String())
	}
}

func TestRunRotateCheckJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--tenants=1",
		"--rounds=1",
		"--login-workers=1",
		"--inject-failures=false",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("json run exit code = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"ok": true`) {
		t.Fatalf("JSON report missing ok=true:\n%s", stdout.String())
	}
	var report map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &report); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout.String())
	}
	if report["ok"] != true {
		t.Fatalf("JSON ok = %v, want true", report["ok"])
	}
}
