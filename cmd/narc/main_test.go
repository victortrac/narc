package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootHelpMentionsVerbosityFlag(t *testing.T) {
	prevOut := rootCmd.OutOrStdout()
	prevErr := rootCmd.ErrOrStderr()
	prevArgs := rootCmd.Flags().Args()
	var output bytes.Buffer
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)
	rootCmd.SetArgs([]string{"help"})
	defer func() {
		rootCmd.SetOut(prevOut)
		rootCmd.SetErr(prevErr)
		rootCmd.SetArgs(prevArgs)
	}()

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("Execute() error: %v", err)
	}

	help := output.String()
	if !strings.Contains(help, "--verbosity") {
		t.Fatalf("expected root help to mention --verbosity, got %q", help)
	}
	if !strings.Contains(help, "narc start --verbosity DEBUG") {
		t.Fatalf("expected root help to include a start verbosity example, got %q", help)
	}
}
