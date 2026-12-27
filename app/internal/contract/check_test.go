package contract_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/contract"
)

func TestCheck(t *testing.T) {
	const (
		output = "schema_field refusal.schema.json reason_code string "
		input  = "schema_field sockguard.schema.json listen object "
	)
	for _, tc := range []struct {
		name string
		file []string
		got  []string
		want string
	}{
		{"match", []string{"# note", "", "reason_code a", "metric m counter"}, []string{"reason_code a"}, ""},
		{"new fact", []string{"reason_code a"}, []string{"reason_code a", "reason_code b"}, "Add these lines, keeping the file sorted:\nreason_code b\n"},
		{"fact gone", []string{"reason_code a", "reason_code b"}, []string{"reason_code a"}, "Remove these lines:\nreason_code b\n"},
		{"recorded removal", []string{"reason_code a", "removed reason_code b -- leak"}, []string{"reason_code a"}, ""},
		{"removal of a live fact", []string{"reason_code a", "removed reason_code a -- leak"}, []string{"reason_code a"}, "the code still has:\nremoved reason_code a -- leak\n"},
		{"field now required", []string{output + "required", "removed " + output + "optional -- leak"}, []string{output + "required"}, "the code still has"},
		{"config key now required", []string{input + "required", "removed " + input + "optional -- leak"}, []string{input + "required"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, text string) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("go.mod", "module example.com/proxy/v3\n")
			write("app/contract/v3.txt", strings.Join(tc.file, "\n")+"\n")
			err := contract.Check(dir, tc.got, "reason_code", "schema_field")
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Check() = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Check() = %v, want %q", err, tc.want)
			}
		})
	}
}
