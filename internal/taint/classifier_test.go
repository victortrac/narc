package taint

import "testing"

func TestDefaultClassifierClassify(t *testing.T) {
	classifier := DefaultClassifier{}

	tests := []struct {
		path    string
		wantTag string
	}{
		{path: "/home/victor/.ssh/id_ed25519", wantTag: "ssh"},
		{path: "/home/victor/.gnupg/private-keys-v1.d/key.key", wantTag: "gpg"},
		{path: "/home/victor/.aws/credentials", wantTag: "aws"},
		{path: "/home/victor/.aws/sso/cache/token.json", wantTag: "aws"},
		{path: "/home/victor/.config/gcloud/application_default_credentials.json", wantTag: "gcp"},
		{path: "/home/victor/.config/gcloud/credentials.db", wantTag: "gcp"},
		{path: "/home/victor/.azure/service-principal.json", wantTag: "azure"},
		{path: "/home/victor/.oci/config", wantTag: "oci"},
		{path: "/home/victor/.wrangler/config/default.toml", wantTag: "cloudflare"},
		{path: "/home/victor/.kube/config", wantTag: "k8s"},
		{path: "/home/victor/.docker/config.json", wantTag: "docker"},
		{path: "/home/victor/.docker/config.json", wantTag: "secret"},
		{path: "/home/victor/.npmrc", wantTag: "npm"},
		{path: "/home/victor/.pypirc", wantTag: "pypi"},
		{path: "/home/victor/.cargo/credentials.toml", wantTag: "cargo"},
		{path: "/home/victor/.config/gh/hosts.yml", wantTag: "github"},
		{path: "/home/victor/.config/glab-cli/config.yml", wantTag: "gitlab"},
		{path: "/home/victor/.vault-token", wantTag: "vault"},
		{path: "/home/victor/.local/share/keyrings/login.keyring", wantTag: "vault"},
		{path: "/home/victor/.terraform.d/credentials.tfrc.json", wantTag: "terraform"},
		{path: "/home/victor/infra/prod.tfvars", wantTag: "terraform"},
		{path: "/home/victor/.pgpass", wantTag: "database"},
		{path: "/home/victor/.cache/huggingface/token", wantTag: "ai"},
		{path: "/home/victor/.claude/.credentials.json", wantTag: "ai"},
		{path: "/home/victor/.bitcoin/wallet.dat", wantTag: "crypto"},
		{path: "/home/victor/project/.env.production", wantTag: "secret"},
		{path: "/home/victor/.local/share/fish/fish_history", wantTag: "secret"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			classification, ok := classifier.Classify(tt.path)
			if !ok {
				t.Fatalf("expected path %q to be classified", tt.path)
			}
			if !contains(classification.ProviderTags, tt.wantTag) {
				t.Fatalf("expected tags %v to contain %q", classification.ProviderTags, tt.wantTag)
			}
			if classification.Reason == "" {
				t.Fatal("expected non-empty classification reason")
			}
		})
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestDefaultClassifierDoesNotOvermatchGCPAzureOrSeed(t *testing.T) {
	classifier := DefaultClassifier{}

	nonMatching := []string{
		"/home/azureuser/notes.txt",
		"/home/azureuser/project/app.go",
		"/home/victor/docs/service-account-guide.md",
		"/home/victor/src/service-account/handler.go",
		"/home/victor/project/db.seed.sql",
		"/home/victor/project/users.seed.ts",
	}
	for _, p := range nonMatching {
		if c, ok := classifier.Classify(p); ok {
			t.Errorf("expected %q NOT to be classified, got %+v", p, c)
		}
	}

	matching := []struct {
		path    string
		wantTag string
	}{
		{"/opt/app/service-account-prod.json", "gcp"},
		{"/opt/app/service_account.json", "gcp"},
		{"/opt/app/prod-service-account.json", "gcp"},
		{"/opt/app/azure-credentials.json", "azure"},
		{"/home/azureuser/.azure/accessTokens.json", "azure"},
		{"/home/victor/wallets/backup.seed", "crypto"},
	}
	for _, tt := range matching {
		c, ok := classifier.Classify(tt.path)
		if !ok || !contains(c.ProviderTags, tt.wantTag) {
			t.Errorf("Classify(%q) = (%+v, %v), want tag %q", tt.path, c, ok, tt.wantTag)
		}
	}
}
