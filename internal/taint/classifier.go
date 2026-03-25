package taint

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Classification describes the tags and reason inferred from a watched path.
type Classification struct {
	ProviderTags []string
	Reason       string
}

// DefaultClassifier classifies sensitive paths into provider or secret tags.
type DefaultClassifier struct{}

// Classify returns the inferred classification for path.
func (DefaultClassifier) Classify(path string) (Classification, bool) {
	normalized := strings.ToLower(filepath.Clean(path))

	rules := []struct {
		match func(string) bool
		tags  []string
		label string
	}{
		{
			match: func(p string) bool {
				return strings.Contains(p, "/.aws/credentials") || strings.Contains(p, "/.aws/config")
			},
			tags:  []string{"aws"},
			label: "aws credential file",
		},
		{
			match: func(p string) bool {
				return strings.Contains(p, "application_default_credentials.json") || strings.Contains(p, "service-account")
			},
			tags:  []string{"gcp"},
			label: "gcp credential file",
		},
		{
			match: func(p string) bool {
				return strings.Contains(p, "/.azure/") || strings.Contains(p, "azure")
			},
			tags:  []string{"azure"},
			label: "azure credential file",
		},
		{
			match: func(p string) bool {
				return strings.Contains(p, "/.kube/config") || strings.Contains(p, "/kubernetes.io/serviceaccount/")
			},
			tags:  []string{"k8s"},
			label: "kubernetes credential file",
		},
		{
			match: func(p string) bool {
				return strings.Contains(p, "/.bitcoin/") || strings.Contains(p, "/.ethereum/") ||
					strings.Contains(p, "/.config/solana/") || strings.Contains(p, "/.cardano/") ||
					strings.Contains(p, "/.monero/") || strings.Contains(p, "wallet.dat") ||
					strings.Contains(p, ".seed") || strings.Contains(p, "ledger-live")
			},
			tags:  []string{"crypto"},
			label: "cryptocurrency wallet material",
		},
		{
			match: func(p string) bool {
				return strings.Contains(p, "/.docker/config.json")
			},
			tags:  []string{"secret"},
			label: "docker registry credential file",
		},
		{
			match: func(p string) bool {
				return strings.Contains(p, "/.env") || strings.Contains(p, "/.git-credentials") ||
					strings.Contains(p, "/.netrc") || strings.Contains(p, "/.bash_history") ||
					strings.Contains(p, "/.zsh_history") || strings.Contains(p, "/etc/shadow") ||
					strings.Contains(p, "jenkinsfile") || strings.Contains(p, ".travis.yml") ||
					strings.Contains(p, ".tfvars")
			},
			tags:  []string{"secret"},
			label: "sensitive secret file",
		},
	}

	for _, rule := range rules {
		if !rule.match(normalized) {
			continue
		}
		return Classification{
			ProviderTags: cloneStrings(rule.tags),
			Reason:       fmt.Sprintf("read %s %s", rule.label, path),
		}, true
	}

	return Classification{}, false
}
