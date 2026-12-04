package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadExample(t *testing.T) {
	c, err := Load("../../examples/netsleuth.json", env(map[string]string{"NETSLEUTH_SNMP_AUTH": "a1", "NETSLEUTH_SNMP_PRIV": "p1"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.IntervalDur.Minutes() != 5 || len(c.Ranges) != 1 || c.Creds[0].AuthPass != "a1" || c.Creds[0].Level() != "authPriv" {
		t.Errorf("%+v", c)
	}
	if c.LabelsByMAC["00:11:22:33:44:55"] != "Living room TV" {
		t.Error("labels")
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		`{"seeds":["192.168.1.1"],"credentials":[{"name":"c","version":"2c","community_env":"X"}]}`:               "X is not set",
		`{"seeds":["sw1"],"credentials":[{"name":"c","version":"2c","community_env":"Y"}]}`:                       "not an IP",
		`{"seeds":["10.0.0.1"],"credentials":[{"name":"c","version":"2c","community":"public"}]}`:                 "unknown field",
		`{"seeds":["10.0.0.1"],"interval":"10s","credentials":[{"name":"c","version":"2c","community_env":"Y"}]}`: "at least 1m",
	}
	for js, want := range cases {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(js), 0o600)
		_, err := Load(p, env(map[string]string{"Y": "y"}))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", js, err, want)
		}
	}
}

func TestParseFromEnvJSON(t *testing.T) {
	c, err := Parse([]byte(`{"seeds":["10.0.0.1"],"credentials":[{"name":"c","version":"2c","community_env":"Y"}]}`), EnvJSON, env(map[string]string{"Y": "y"}))
	if err != nil || c.Creds[0].Community != "y" {
		t.Fatalf("%v %+v", err, c)
	}
	if _, err := Parse([]byte(`{"bogus":1}`), EnvJSON, env(nil)); err == nil || !strings.Contains(err.Error(), EnvJSON) {
		t.Fatalf("error should name the variable: %v", err)
	}
}

func TestOptionalCredential(t *testing.T) {
	js := `{"seeds":["10.0.0.1"],"credentials":[{"name":"a","version":"2c","community_env":"Y"},
		{"name":"fpr","version":"3","user":"u","auth_pass_env":"FA","priv_pass_env":"FP","optional":true}]}`
	c, err := Parse([]byte(js), "t", env(map[string]string{"Y": "y"}))
	if err != nil || len(c.Creds) != 1 || len(c.Skipped) != 1 || !strings.Contains(c.Skipped[0], "FA, FP not set") {
		t.Fatalf("%v %+v", err, c)
	}
	c, err = Parse([]byte(js), "t", env(map[string]string{"Y": "y", "FA": "a", "FP": "p"}))
	if err != nil || len(c.Creds) != 2 {
		t.Fatalf("both set: %v", err)
	}
	if _, err := Parse([]byte(`{"seeds":["10.0.0.1"],"credentials":[{"name":"o","version":"2c","community_env":"Z","optional":true}]}`), "t", env(nil)); err == nil {
		t.Fatal("no usable credential accepted")
	}
}
