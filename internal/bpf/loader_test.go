//go:build integration

package bpf

import (
	"os"
	"testing"
)

func TestCheckBPFLSM(t *testing.T) {
	err := CheckBPFLSM()
	if err != nil {
		t.Skipf("BPF LSM not available: %v", err)
	}
}

func TestLoadAndAttach(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root or CAP_BPF")
	}
	if err := CheckBPFLSM(); err != nil {
		t.Skipf("BPF LSM not available: %v", err)
	}

	loader, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defer loader.Close()

	err = loader.AddSensitiveInode(1, 12345)
	if err != nil {
		t.Fatal(err)
	}

	err = loader.SetPolicy(1234<<32|5678, 1, 12345, DecisionAllowNoTaint)
	if err != nil {
		t.Fatal(err)
	}

	err = loader.SetEnforcementPaused(true)
	if err != nil {
		t.Fatal(err)
	}
	err = loader.SetEnforcementPaused(false)
	if err != nil {
		t.Fatal(err)
	}

	err = loader.DeletePolicy(1234<<32|5678, 1, 12345)
	if err != nil {
		t.Fatal(err)
	}

	err = loader.DeleteFilePoliciesForTGID(1234)
	if err != nil {
		t.Fatal(err)
	}

	err = loader.DeleteNetworkPoliciesForPID(1234)
	if err != nil {
		t.Fatal(err)
	}
}
