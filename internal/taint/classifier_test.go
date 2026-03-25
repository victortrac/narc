package taint

import "testing"

func TestDefaultClassifierClassify(t *testing.T) {
	classifier := DefaultClassifier{}

	tests := []struct {
		path    string
		wantTag string
	}{
		{path: "/home/victor/.aws/credentials", wantTag: "aws"},
		{path: "/home/victor/.config/gcloud/application_default_credentials.json", wantTag: "gcp"},
		{path: "/home/victor/.azure/service-principal.json", wantTag: "azure"},
		{path: "/home/victor/.kube/config", wantTag: "k8s"},
		{path: "/home/victor/.docker/config.json", wantTag: "secret"},
		{path: "/home/victor/project/.env.production", wantTag: "secret"},
		{path: "/home/victor/.bitcoin/wallet.dat", wantTag: "crypto"},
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
