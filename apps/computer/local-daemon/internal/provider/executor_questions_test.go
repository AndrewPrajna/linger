package provider

import "testing"

// TeamHub's question card speaks Codex's native question format only, so a
// Room question bridge reaches Codex and no other Runtime.
func TestRoomQuestionsGoOnlyToCodex(t *testing.T) {
	for _, test := range []struct {
		provider string
		room     bool
		kind     string
		want     bool
	}{
		{"codex", true, "run.start", true},
		{"codex", false, "run.start", false},
		{"codex", true, operationProviderPrepareKind, false},
		{"zcode", true, "run.start", false},
		{"dsh", true, "run.start", false},
		{"stepcode", true, "run.start", false},
		{"pi", true, "run.start", false},
	} {
		spec := OperationSpec{Provider: test.provider, HumanInteractions: test.room, OperationKind: test.kind}
		if got := spec.PostsRoomQuestions(); got != test.want {
			t.Fatalf("PostsRoomQuestions(provider %q, Room questions %v, %s) = %v, want %v", test.provider, test.room, test.kind, got, test.want)
		}
	}
}
