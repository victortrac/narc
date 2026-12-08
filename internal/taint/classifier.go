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

type classifierRule struct {
	match func(p, base string, hasSlash bool) bool
	tags  []string
	label string
}

var (
	azureExactBasenames = map[string]struct{}{
		"azureprofile.json":            {},
		"msal_token_cache.json":        {},
		"msal_token_cache.bin":         {},
		"accesstokens.json":            {},
		"azure-credentials.json":       {},
		"azure_credentials.json":       {},
		"azure-service-principal.json": {},
		"azure_service_principal.json": {},
	}
	npmExactSlashBasenames = map[string]struct{}{
		".npmrc":       {},
		".yarnrc":      {},
		".yarnrc.yml":  {},
		".bunfig.toml": {},
	}
	databaseExactSlashBasenames = map[string]struct{}{
		".pgpass":           {},
		".my.cnf":           {},
		".mylogin.cnf":      {},
		".mongorc.js":       {},
		".databrickscfg":    {},
		".psql_history":     {},
		".mysql_history":    {},
		".sqlite_history":   {},
		".rediscli_history": {},
	}
)

var defaultClassifierRules = []classifierRule{
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.ssh/")
		},
		tags:  []string{"ssh"},
		label: "ssh key material",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.gnupg/")
		},
		tags:  []string{"gpg"},
		label: "gpg key material",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			return strings.Contains(p, "/.aws/") || (hasSlash && (base == ".s3cfg" || base == ".boto"))
		},
		tags:  []string{"aws"},
		label: "aws credential file",
	},
	{
		match: func(p, base string, _ bool) bool {
			return strings.Contains(p, "/.config/gcloud/") ||
				base == "application_default_credentials.json" ||
				(strings.HasSuffix(base, ".json") &&
					(strings.HasPrefix(base, "service-account") ||
						strings.HasPrefix(base, "service_account") ||
						strings.HasSuffix(base, "-service-account.json") ||
						strings.HasSuffix(base, "_service_account.json")))
		},
		tags:  []string{"gcp"},
		label: "gcp credential file",
	},
	{
		match: func(p, base string, _ bool) bool {
			if _, ok := azureExactBasenames[base]; ok {
				return true
			}
			return strings.Contains(p, "/.azure/")
		},
		tags:  []string{"azure"},
		label: "azure credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.oci/")
		},
		tags:  []string{"oci"},
		label: "oci credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.wrangler/") || strings.Contains(p, "/.cloudflared/")
		},
		tags:  []string{"cloudflare"},
		label: "cloudflare credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.kube/") ||
				strings.Contains(p, "/.config/k9s/") ||
				strings.Contains(p, "/kubernetes.io/serviceaccount/") ||
				strings.Contains(p, "/etc/kubernetes/") ||
				strings.Contains(p, "/etc/rancher/k3s/")
		},
		tags:  []string{"k8s"},
		label: "kubernetes credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.docker/config.json") ||
				strings.Contains(p, "/.config/containers/auth.json") ||
				strings.Contains(p, "/.config/helm/registry/config.json")
		},
		tags:  []string{"docker", "secret"},
		label: "container registry credential file",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			if hasSlash {
				if _, ok := npmExactSlashBasenames[base]; ok {
					return true
				}
			}
			return strings.Contains(p, "/.config/pnpm/")
		},
		tags:  []string{"npm"},
		label: "npm/js registry credential file",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			return (hasSlash && base == ".pypirc") ||
				strings.Contains(p, "/.config/pip/pip.conf") ||
				strings.Contains(p, "/.config/pypoetry/auth.toml") ||
				strings.Contains(p, "/.config/uv/uv.toml")
		},
		tags:  []string{"pypi"},
		label: "python package credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.cargo/credentials")
		},
		tags:  []string{"cargo"},
		label: "cargo registry credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.config/gh/") || strings.HasSuffix(p, "/.config/hub")
		},
		tags:  []string{"github"},
		label: "github cli credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.config/glab-cli/")
		},
		tags:  []string{"gitlab"},
		label: "gitlab cli credential file",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			return (hasSlash && base == ".vault-token") ||
				strings.Contains(p, "/.password-store/") ||
				strings.Contains(p, "/.config/op/") ||
				strings.Contains(p, "/bitwarden cli/") ||
				strings.Contains(p, "/.doppler/") ||
				strings.Contains(p, "/.infisical/") ||
				strings.Contains(p, "/.local/share/keyrings/") ||
				strings.Contains(p, "/.local/share/kwalletd/")
		},
		tags:  []string{"vault"},
		label: "secrets vault credential file",
	},
	{
		match: func(p, _ string, _ bool) bool {
			return strings.Contains(p, "/.terraform.d/") || strings.Contains(p, ".tfvars")
		},
		tags:  []string{"terraform", "secret"},
		label: "terraform credential or variable file",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			if hasSlash {
				if _, ok := databaseExactSlashBasenames[base]; ok {
					return true
				}
			}
			return strings.Contains(p, "/.mongodb/") || strings.Contains(p, "/.snowflake/")
		},
		tags:  []string{"database"},
		label: "database credential or history file",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			return (hasSlash && base == ".claude.json") ||
				strings.Contains(p, "/huggingface/token") ||
				strings.Contains(p, "/.config/wandb/") ||
				strings.HasSuffix(p, "/.claude/.credentials.json") ||
				strings.Contains(p, "/.codex/auth.json") ||
				strings.Contains(p, "/.gemini/oauth_creds.json")
		},
		tags:  []string{"ai"},
		label: "ai/llm credential file",
	},
	{
		match: func(p, base string, _ bool) bool {
			return base == "wallet.dat" ||
				strings.HasSuffix(base, ".seed") ||
				strings.Contains(p, "/.bitcoin/") || strings.Contains(p, "/.ethereum/") ||
				strings.Contains(p, "/.config/solana/") || strings.Contains(p, "/.cardano/") ||
				strings.Contains(p, "/.monero/") || strings.Contains(p, "ledger-live") ||
				strings.Contains(p, "ledger live") || strings.Contains(p, "/.electrum/") ||
				strings.Contains(p, "/.config/exodus/")
		},
		tags:  []string{"crypto"},
		label: "cryptocurrency wallet material",
	},
	{
		match: func(p, base string, hasSlash bool) bool {
			return (hasSlash && (base == ".python_history" || base == ".node_repl_history")) ||
				strings.Contains(p, "/.env") ||
				strings.Contains(p, "/.git-credentials") ||
				strings.Contains(p, "/.config/git/credentials") ||
				strings.Contains(p, "/.netrc") ||
				strings.Contains(p, "/.bash_history") ||
				strings.Contains(p, "/.zsh_history") ||
				strings.Contains(p, "/fish/fish_history") ||
				strings.Contains(p, "/etc/shadow") ||
				strings.Contains(p, "/etc/gshadow") ||
				strings.Contains(p, "/etc/wireguard/") ||
				strings.Contains(p, "/etc/networkmanager/system-connections/") ||
				strings.Contains(p, "/.openvpn/") ||
				strings.Contains(p, "/.config/sops/") ||
				strings.Contains(p, "/.age/") ||
				strings.Contains(p, "/.pki/nssdb/") ||
				strings.Contains(p, "/etc/ssl/private/") ||
				strings.Contains(p, "/etc/letsencrypt/live/") ||
				strings.Contains(p, "/.config/doctl/") ||
				strings.Contains(p, "/.config/hcloud/") ||
				strings.HasSuffix(p, "/.config/linode-cli") ||
				strings.Contains(p, "/.fly/") ||
				strings.Contains(p, "/.config/vercel/") ||
				strings.Contains(p, "/com.vercel.cli/") ||
				strings.Contains(p, "/.config/netlify/") ||
				strings.Contains(p, "/.railway/") ||
				strings.Contains(p, "/.supabase/") ||
				strings.Contains(p, "/.config/rclone/") ||
				strings.Contains(p, "/.gem/credentials") ||
				strings.HasSuffix(p, "/.bundle/config") ||
				strings.Contains(p, "/.m2/settings") ||
				strings.Contains(p, "/.gradle/gradle.properties") ||
				strings.Contains(p, "/.sbt/.credentials") ||
				strings.Contains(p, "composer/auth.json") ||
				strings.Contains(p, "/.nuget/") ||
				strings.Contains(p, "/.hex/hex.config") ||
				strings.Contains(p, "/.config/dart/pub-credentials.json") ||
				strings.Contains(p, "/.config/tea/") ||
				strings.Contains(p, "/.pulumi/") ||
				strings.Contains(p, "/.config/ngrok/") ||
				strings.Contains(p, "jenkinsfile") ||
				strings.Contains(p, ".travis.yml")
		},
		tags:  []string{"secret"},
		label: "sensitive secret file",
	},
}

// Classify returns the inferred classification for path.
func (DefaultClassifier) Classify(path string) (Classification, bool) {
	normalized := strings.ToLower(filepath.Clean(path))
	base := filepath.Base(normalized)
	hasSlash := strings.ContainsRune(normalized, '/')

	for _, rule := range defaultClassifierRules {
		if !rule.match(normalized, base, hasSlash) {
			continue
		}
		return Classification{
			ProviderTags: cloneStrings(rule.tags),
			Reason:       fmt.Sprintf("read %s %s", rule.label, path),
		}, true
	}

	return Classification{}, false
}
