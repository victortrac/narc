package bpf

import (
	"testing"
	"unsafe"
)

func TestAuditKeyLayouts(t *testing.T) {
	var inode auditInodeKey
	if got := unsafe.Sizeof(inode); got != 16 {
		t.Fatalf("sizeof(auditInodeKey) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(inode.Inode); got != 8 {
		t.Fatalf("offsetof(auditInodeKey.Inode) = %d, want 8", got)
	}

	var policy auditPolicyKey
	if got := unsafe.Sizeof(policy); got != 16 {
		t.Fatalf("sizeof(auditPolicyKey) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(policy.Tgid); got != 0 {
		t.Fatalf("offsetof(auditPolicyKey.Tgid) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(policy.Dev); got != 4 {
		t.Fatalf("offsetof(auditPolicyKey.Dev) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(policy.Inode); got != 8 {
		t.Fatalf("offsetof(auditPolicyKey.Inode) = %d, want 8", got)
	}

	var exeFilePolicy auditExecutableFilePolicyKey
	if got := unsafe.Sizeof(exeFilePolicy); got != 24 {
		t.Fatalf("sizeof(auditExecutableFilePolicyKey) = %d, want 24", got)
	}
	if got := unsafe.Offsetof(exeFilePolicy.ExeDev); got != 0 {
		t.Fatalf("offsetof(auditExecutableFilePolicyKey.ExeDev) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(exeFilePolicy.FileDev); got != 4 {
		t.Fatalf("offsetof(auditExecutableFilePolicyKey.FileDev) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(exeFilePolicy.ExeInode); got != 8 {
		t.Fatalf("offsetof(auditExecutableFilePolicyKey.ExeInode) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(exeFilePolicy.FileInode); got != 16 {
		t.Fatalf("offsetof(auditExecutableFilePolicyKey.FileInode) = %d, want 16", got)
	}

	var createIntent auditCreateIntent
	if got := unsafe.Sizeof(createIntent); got != 260 {
		t.Fatalf("sizeof(auditCreateIntent) = %d, want 260", got)
	}
	if got := unsafe.Offsetof(createIntent.Dfd); got != 0 {
		t.Fatalf("offsetof(auditCreateIntent.Dfd) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(createIntent.Path); got != 4 {
		t.Fatalf("offsetof(auditCreateIntent.Path) = %d, want 4", got)
	}

	var network auditNetworkPolicyKey
	if got := unsafe.Sizeof(network); got != 24 {
		t.Fatalf("sizeof(auditNetworkPolicyKey) = %d, want 24", got)
	}
	if got := unsafe.Offsetof(network.Family); got != 4 {
		t.Fatalf("offsetof(auditNetworkPolicyKey.Family) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(network.Port); got != 6 {
		t.Fatalf("offsetof(auditNetworkPolicyKey.Port) = %d, want 6", got)
	}
	if got := unsafe.Offsetof(network.Addr); got != 8 {
		t.Fatalf("offsetof(auditNetworkPolicyKey.Addr) = %d, want 8", got)
	}
}
