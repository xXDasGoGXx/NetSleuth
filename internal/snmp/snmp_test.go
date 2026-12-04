package snmp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `.1.3.6.1.2.1.1.1.0 = Hex-STRING: 43 69 73 63 6F 20 49 4F 53 20 53 6F 66 74 77 61 
72 65 0D 0A 54 65 63 68 
.1.3.6.1.2.1.1.3.0 = Timeticks: 123456
.1.3.6.1.2.1.2.2.1.3.1 = INTEGER: 53
.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 1A 2B 3C 4D 5E 
.1.3.6.1.2.1.2.2.1.6.2 = ""
.1.3.6.1.2.1.4.20.1.1.10.0.0.1 = IpAddress: 10.0.0.1
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.9.1.2066
.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 18446744073709551000
.1.3.6.1.2.1.1.9.0 = No Such Object available on this agent at this OID
.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)
`

func TestParse(t *testing.T) {
	v, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 9 {
		t.Fatalf("got %d values: %+v", len(v), v)
	}
	if got := v[0].String(); got != "Cisco IOS Software Tech" {
		t.Errorf("multi-line hex string: %q", got)
	}
	if v[1].Int() != 123456 || v[2].Int() != 53 {
		t.Errorf("numbers: %v %v (53 must not be read as a hex byte)", v[1], v[2])
	}
	if v[3].MAC() != "00:1a:2b:3c:4d:5e" {
		t.Errorf("mac: %q", v[3].MAC())
	}
	if !v[4].Hex || len(v[4].Raw) != 0 {
		t.Errorf("empty string: %+v", v[4])
	}
	if v[5].Text != "10.0.0.1" || v[6].Text != ".1.3.6.1.4.1.9.1.2066" {
		t.Errorf("ip/oid: %+v %+v", v[5], v[6])
	}
	if v[7].Uint() != 18446744073709551000 {
		t.Errorf("counter64: %v", v[7].Uint())
	}
	if v[8].Int() != 1 {
		t.Errorf("enum fallback: %v", v[8])
	}
}

func TestTableAndIndex(t *testing.T) {
	v, _ := Parse([]byte(".1.3.6.1.2.1.17.4.3.1.2.0.26.43.60.77.94 = INTEGER: 7\n.1.3.6.1.2.1.17.4.3.1.3.0.26.43.60.77.94 = INTEGER: 3\n"))
	tb := Table(v, "1.3.6.1.2.1.17.4.3.1")
	if tb["2"]["0.26.43.60.77.94"].Int() != 7 {
		t.Fatalf("table: %+v", tb)
	}
	if FormatMAC(IndexBytes("0.26.43.60.77.94")) != "00:1a:2b:3c:4d:5e" {
		t.Fatal("index bytes")
	}
	if !OIDLess("1.2.10", "1.10.1") || OIDLess("1.10", "1.9") {
		t.Fatal("oid order")
	}
}

func TestCredentialConfNeverOnCommandLine(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	confCopy := filepath.Join(dir, "conf")
	script := "#!/bin/sh\necho \"$@\" > " + argsFile + "\ncat \"$SNMPCONFPATH/snmp.conf\" > " + confCopy +
		"\nstat -c %a \"$SNMPCONFPATH/snmp.conf\" >> " + confCopy +
		"\necho '.1.3.6.1.2.1.1.5.0 = Hex-STRING: 73 77 31'\n"
	for _, n := range []string{"snmpbulkwalk", "snmpget"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := Runner{Bin: dir}
	cred := Credential{Name: "core", Version: "3", User: "ns", AuthProto: "sha", AuthPass: "authSecret1", PrivProto: "aes", PrivPass: "privSecret1"}
	v, err := r.Walk(context.Background(), "192.0.2.1", cred, "vlan-8", "1.3.6.1.2.1.1.5")
	if err != nil || len(v) != 1 || v[0].String() != "sw1" {
		t.Fatalf("walk: %v %+v", err, v)
	}
	args, _ := os.ReadFile(argsFile)
	if strings.Contains(string(args), "Secret") || strings.Contains(string(args), "ns ") {
		t.Fatalf("secret on the command line: %s", args)
	}
	conf, _ := os.ReadFile(confCopy)
	for _, want := range []string{"defSecurityName ns", "defSecurityLevel authPriv", "defAuthType SHA", "defPrivType AES", "defContext vlan-8", "persistentDir /", "600"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("conf lacks %q:\n%s", want, conf)
		}
	}
	c2 := Credential{Name: "v2", Version: "2c", Community: "pub"}
	if !strings.Contains(c2.conf("8"), "defCommunity pub@8") {
		t.Error("v2c vlan community")
	}
	if (Credential{Name: "x", Version: "3", User: "a\nb"}).Validate() == nil {
		t.Error("line break accepted")
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "snmpget"), []byte("#!/bin/sh\necho 'Timeout: No Response from 192.0.2.1' >&2\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(dir, "snmpbulkwalk"), []byte("#!/bin/sh\necho 'snmpbulkwalk: Created directory: /tmp/x/cert_indexes' >&2\necho 'snmpbulkwalk: Authentication failure (incorrect password, community or key)' >&2\nexit 1\n"), 0o755)
	r := Runner{Bin: dir}
	c := Credential{Name: "c", Version: "2c", Community: "x"}
	if _, err := r.Get(context.Background(), "h", c, "1.3"); err != ErrTimeout {
		t.Errorf("timeout: %v", err)
	}
	if _, err := r.Walk(context.Background(), "h", c, "", "1.3"); !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "incorrect password") {
		t.Errorf("auth: %v", err)
	}
}
