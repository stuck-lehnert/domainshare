package directory

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAuthenticateUsesUppercaseADRealm(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "kinit-args")
	t.Setenv("PATH", dir)
	t.Setenv("KINIT_ARGS_FILE", argsPath)
	for name, script := range map[string]string{
		"kinit": `printf '%s\n' "$@" > "$KINIT_ARGS_FILE"
IFS= read -r password && [ "$password" = 'test password' ]
`,
		"klist": `printf '%s\n' 'Default principal: alice@EXAMPLE.TEST'
`,
		"wbinfo": `case "$1" in
    --name-to-sid) [ "$2" = 'EXAMPLE\alice' ] && printf '%s\n' 'S-1-5-21-1-2-3-1100 SID_USER (1)' ;;
    --user-sids) printf '%s\n' 'S-1-5-21-1-2-3-513' ;;
    --sid-to-name) printf '%s\n' 'EXAMPLE\alice 1' ;;
    --sid-to-uid) printf '%s\n' '11100' ;;
    *) exit 1 ;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
	}

	env := map[string]string{"REALM": "example.test", "WORKGROUP": "EXAMPLE", "WEB_AUTH_CACHE_DIR": dir}
	client := Client{Getenv: func(key string) string { return env[key] }}
	for _, test := range []struct {
		username string
		args     []string
	}{
		{"alice", []string{"--", "alice@EXAMPLE.TEST"}},
		{`EXAMPLE\alice`, []string{"--", "alice@EXAMPLE.TEST"}},
		{"alice@example.test", []string{"-C", "-E", "--", "alice@example.test@EXAMPLE.TEST"}},
		{"alias@people.example", []string{"-C", "-E", "--", "alias@people.example@EXAMPLE.TEST"}},
	} {
		t.Run(test.username, func(t *testing.T) {
			identity, err := client.Authenticate(t.Context(), test.username, "test password")
			if err != nil || identity.Username != `EXAMPLE\alice` || identity.Role != "user" {
				t.Fatalf("unexpected identity %+v, %v", identity, err)
			}
			data, err := os.ReadFile(argsPath)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"); !reflect.DeepEqual(got, test.args) {
				t.Fatalf("kinit arguments %q, want %q", got, test.args)
			}
		})
	}
}
