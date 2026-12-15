package secrets

import (
	"testing"
	"time"
)

func TestDeduplicateGrants_MergesDuplicates(t *testing.T) {
	grants := []AnnotationGrant{
		{Principal: "alice@example.com", Role: "editor"},
		{Principal: "alice@example.com", Role: "viewer"},
	}
	result := DeduplicateGrants(grants)
	if len(result) != 1 {
		t.Fatalf("expected 1 grant, got %d", len(result))
	}
	if result[0].Principal != "alice@example.com" {
		t.Errorf("expected principal alice@example.com, got %s", result[0].Principal)
	}
	if result[0].Role != "editor" {
		t.Errorf("expected role editor, got %s", result[0].Role)
	}
}

func TestDeduplicateGrants_KeepsHighestRole(t *testing.T) {
	grants := []AnnotationGrant{
		{Principal: "alice@example.com", Role: "viewer"},
		{Principal: "alice@example.com", Role: "owner"},
	}
	result := DeduplicateGrants(grants)
	if len(result) != 1 {
		t.Fatalf("expected 1 grant, got %d", len(result))
	}
	if result[0].Role != "owner" {
		t.Errorf("expected role owner, got %s", result[0].Role)
	}
}

func TestDeduplicateGrants_PreservesTimeFields(t *testing.T) {
	nbf := int64(1000)
	exp := int64(2000)
	grants := []AnnotationGrant{
		{Principal: "alice@example.com", Role: "viewer", Nbf: nil, Exp: nil},
		{Principal: "alice@example.com", Role: "owner", Nbf: &nbf, Exp: &exp},
	}
	result := DeduplicateGrants(grants)
	if len(result) != 1 {
		t.Fatalf("expected 1 grant, got %d", len(result))
	}
	if result[0].Role != "owner" {
		t.Errorf("expected role owner, got %s", result[0].Role)
	}
	if result[0].Nbf == nil || *result[0].Nbf != 1000 {
		t.Errorf("expected Nbf 1000, got %v", result[0].Nbf)
	}
	if result[0].Exp == nil || *result[0].Exp != 2000 {
		t.Errorf("expected Exp 2000, got %v", result[0].Exp)
	}
}

func TestDeduplicateGrants_NoDuplicates(t *testing.T) {
	grants := []AnnotationGrant{
		{Principal: "alice@example.com", Role: "editor"},
		{Principal: "bob@example.com", Role: "viewer"},
	}
	result := DeduplicateGrants(grants)
	if len(result) != 2 {
		t.Fatalf("expected 2 grants, got %d", len(result))
	}
	if result[0].Principal != "alice@example.com" || result[0].Role != "editor" {
		t.Errorf("expected alice/editor, got %s/%s", result[0].Principal, result[0].Role)
	}
	if result[1].Principal != "bob@example.com" || result[1].Role != "viewer" {
		t.Errorf("expected bob/viewer, got %s/%s", result[1].Principal, result[1].Role)
	}
}

func TestDeduplicateGrants_EmptyPrincipal(t *testing.T) {
	grants := []AnnotationGrant{
		{Principal: "", Role: "editor"},
		{Principal: "alice@example.com", Role: "viewer"},
		{Principal: "", Role: "owner"},
	}
	result := DeduplicateGrants(grants)
	if len(result) != 1 {
		t.Fatalf("expected 1 grant, got %d", len(result))
	}
	if result[0].Principal != "alice@example.com" {
		t.Errorf("expected principal alice@example.com, got %s", result[0].Principal)
	}
}

// TestGrantsOnlyAnnotationsCarry asserts which grants of a new Secret only
// its share annotations would carry: in the flip window a create with one
// is refused, and every other create goes on.
func TestGrantsOnlyAnnotationsCarry(t *testing.T) {
	const creator = "Alice@Example.com"
	now := time.Unix(1_000_000, 0)
	past, future := now.Add(-time.Hour).Unix(), now.Add(time.Hour).Unix()
	defaults := []AnnotationGrant{{Principal: "team@example.com", Role: "viewer"}}
	defaultRoles := []AnnotationGrant{{Principal: "platform", Role: "editor", Exp: &future}}
	tests := []struct {
		name         string
		users, roles []AnnotationGrant
		want         bool
	}{
		{name: "none"},
		{name: "the creator's own", users: []AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}},
		{name: "a default user grant", users: []AnnotationGrant{{Principal: "TEAM@example.com", Role: "viewer"}}},
		{name: "a default role grant", roles: []AnnotationGrant{{Principal: "platform", Role: "editor", Exp: &future}}},
		{name: "an expired grant", users: []AnnotationGrant{{Principal: "bob@example.com", Role: "viewer", Exp: &past}}},
		{name: "a grant to someone else", users: []AnnotationGrant{{Principal: "bob@example.com", Role: "viewer"}}, want: true},
		{name: "a default raised", users: []AnnotationGrant{{Principal: "team@example.com", Role: "editor"}}, want: true},
		{name: "a default of another end", roles: []AnnotationGrant{{Principal: "platform", Role: "editor"}}, want: true},
		{name: "a role named as the creator", roles: []AnnotationGrant{{Principal: creator, Role: "viewer"}}, want: true},
		{name: "a default user grant as a role", roles: []AnnotationGrant{{Principal: "team@example.com", Role: "viewer"}}, want: true},
		{
			name:  "the creator's own and a later grant",
			users: []AnnotationGrant{{Principal: creator, Role: "owner"}, {Principal: "bob@example.com", Role: "viewer", Nbf: &future}},
			want:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := grantsOnlyAnnotationsCarry(creator, tt.users, tt.roles, defaults, defaultRoles, now); got != tt.want {
				t.Errorf("grantsOnlyAnnotationsCarry() = %v, want %v", got, tt.want)
			}
		})
	}
}
