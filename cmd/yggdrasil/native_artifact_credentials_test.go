package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNativeArtifactInitializationCommandIsExplicitAndHeldWithoutProtectedInput(t *testing.T) {
	for _, args := range [][]string{{"artifact-credentials", "initialize"}, {"artifact-credentials", "initialize", "--config", "/nonexistent/protected-owner-config"}, {"artifact-credentials", "initialize", "--config", "/nonexistent", "caller-sql"}} {
		command := newNativePlacementCmd()
		var stdout, stderr bytes.Buffer
		command.SetOut(&stdout)
		command.SetErr(&stderr)
		command.SetArgs(args)
		if e := command.Execute(); e == nil || stdout.Len() != 0 {
			t.Fatal("owner initialization accepted missing/free input or emitted a receipt")
		}
		if strings.Contains(stderr.String(), "postgres") || strings.Contains(stderr.String(), "access_key") {
			t.Fatal("private initialization detail escaped")
		}
	}
	command := newNativePlacementCmd()
	var help bytes.Buffer
	command.SetOut(&help)
	command.SetArgs([]string{"artifact-credentials", "initialize", "--help"})
	if command.Execute() != nil || !strings.Contains(help.String(), "--config") || strings.Contains(help.String(), "--sql") || strings.Contains(help.String(), "--token") {
		t.Fatal("owner command does not expose only its protected configuration selector")
	}
}
