// Package snmp reads SNMP tables with the net-snmp command-line tools that
// every Linux distribution ships (snmpbulkwalk / snmpget). NetSleuth does not
// implement SNMP itself: it runs the standard tools, read-only, and parses
// their numeric output.
//
// Secrets never appear on a command line: each run writes a private
// snmp.conf (mode 0600) into a fresh temporary directory and points
// SNMPCONFPATH at it, so `ps` shows only the host and the OID.
package snmp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Credential is one way to talk to an agent. Version is "2c" or "3".
type Credential struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Community string `json:"-"` // v2c

	User      string `json:"user,omitempty"`       // v3
	AuthProto string `json:"auth_proto,omitempty"` // MD5, SHA, SHA-224, SHA-256, SHA-384, SHA-512
	AuthPass  string `json:"-"`
	PrivProto string `json:"priv_proto,omitempty"` // DES, AES, AES-192, AES-256
	PrivPass  string `json:"-"`
}

// Level is the v3 security level implied by the credential.
func (c Credential) Level() string {
	switch {
	case c.AuthPass == "":
		return "noAuthNoPriv"
	case c.PrivPass == "":
		return "authNoPriv"
	default:
		return "authPriv"
	}
}

func (c Credential) Validate() error {
	switch c.Version {
	case "2c":
		if c.Community == "" {
			return fmt.Errorf("credential %q: v2c needs a community", c.Name)
		}
	case "3":
		if c.User == "" {
			return fmt.Errorf("credential %q: v3 needs a user", c.Name)
		}
		if c.PrivPass != "" && c.AuthPass == "" {
			return fmt.Errorf("credential %q: a privacy password needs an auth password", c.Name)
		}
	default:
		return fmt.Errorf("credential %q: version must be 2c or 3", c.Name)
	}
	for _, s := range []string{c.Community, c.User, c.AuthPass, c.PrivPass, c.AuthProto, c.PrivProto} {
		if strings.ContainsAny(s, "\r\n\"") {
			return fmt.Errorf("credential %q: values may not contain quotes or line breaks", c.Name)
		}
	}
	return nil
}

// conf renders the private snmp.conf for this credential. context is the v3
// context (Cisco: "vlan-<n>" for a VLAN's bridge table) or, for v2c, the
// community suffix ("@<n>").
func (c Credential) conf(context string) string {
	var b strings.Builder
	q := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s %s\n", k, v)
		}
	}
	switch c.Version {
	case "2c":
		q("defVersion", "2c")
		comm := c.Community
		if context != "" {
			comm += "@" + context
		}
		q("defCommunity", comm)
	case "3":
		q("defVersion", "3")
		q("defSecurityName", c.User)
		q("defSecurityLevel", c.Level())
		if c.AuthPass != "" {
			q("defAuthType", strings.ToUpper(firstNonEmpty(c.AuthProto, "SHA")))
			q("defAuthPassphrase", c.AuthPass)
		}
		if c.PrivPass != "" {
			q("defPrivType", strings.ToUpper(firstNonEmpty(c.PrivProto, "AES")))
			q("defPrivPassphrase", c.PrivPass)
		}
		q("defContext", context)
	}
	return b.String()
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// Value is one varbind. Raw holds octet strings as bytes; Text the printable
// form for everything else (numbers, IP addresses, OIDs).
type Value struct {
	OID  string
	Raw  []byte
	Text string
	Hex  bool
}

// String returns octet strings as text with control characters dropped.
func (v Value) String() string {
	if !v.Hex {
		return v.Text
	}
	var b strings.Builder
	for _, r := range string(bytes.TrimRight(v.Raw, "\x00")) {
		if r == '\n' || r == '\t' {
			b.WriteRune(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// Int parses a numeric value (INTEGER, Counter, Gauge, Timeticks).
func (v Value) Int() int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(v.Text), 10, 64)
	return n
}

// Uint parses an unsigned numeric value (Counter64).
func (v Value) Uint() uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(v.Text), 10, 64)
	return n
}

// MAC formats a 6-byte octet string as aa:bb:cc:dd:ee:ff ("" otherwise).
func (v Value) MAC() string {
	if len(v.Raw) != 6 {
		return ""
	}
	return FormatMAC(v.Raw)
}

func FormatMAC(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02x", x)
	}
	return strings.Join(parts, ":")
}

// Runner runs the net-snmp tools. Bin is the directory holding them (empty =
// PATH); tests point it at fake scripts.
type Runner struct {
	Bin            string
	Timeout        time.Duration // per request
	Retries        int
	MaxRepetitions int
	// Walk deadline for a whole table.
	WalkDeadline time.Duration
}

func (r Runner) tool(name string) string {
	if r.Bin == "" {
		return name
	}
	return filepath.Join(r.Bin, name)
}

func (r Runner) base() []string {
	t := r.Timeout
	if t <= 0 {
		t = 3 * time.Second
	}
	retries := r.Retries
	if retries < 0 {
		retries = 0
	}
	// -On numeric OIDs, -Oe numeric enums, -Ot raw timeticks, -Ox octet
	// strings in hex, -m "" no MIBs (so output never depends on which MIB
	// files happen to be installed). The "= TYPE: value" form is kept so a
	// number is never mistaken for a hex byte.
	return []string{
		"-m", "", "-On", "-Oe", "-Ot", "-Ox",
		"-t", strconv.Itoa(int(t / time.Second)), "-r", strconv.Itoa(retries),
	}
}

var ErrTimeout = errors.New("no response from agent")
var ErrAuth = errors.New("agent refused the credential")
var ErrNoContext = errors.New("agent has no such SNMP context")

// cleanStderr drops net-snmp's informational lines (it announces the
// directories it creates under our private persistentDir).
func cleanStderr(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.Contains(l, "Created directory:") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "\n")
}

// Walk returns every varbind under oid. A missing table returns no rows and
// no error.
func (r Runner) Walk(ctx context.Context, host string, cred Credential, context, oid string) ([]Value, error) {
	args := r.base()
	m := r.MaxRepetitions
	if m <= 0 {
		m = 25
	}
	args = append(args, fmt.Sprintf("-Cr%d", m), host, oid)
	return r.run(ctx, "snmpbulkwalk", cred, context, args)
}

// Get fetches single OIDs.
func (r Runner) Get(ctx context.Context, host string, cred Credential, oids ...string) ([]Value, error) {
	args := append(r.base(), host)
	args = append(args, oids...)
	return r.run(ctx, "snmpget", cred, "", args)
}

func (r Runner) run(ctx context.Context, tool string, cred Credential, vctx string, args []string) ([]Value, error) {
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "netsleuth-snmp-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	conf := "persistentDir " + dir + "\n" + cred.conf(vctx)
	if err := os.WriteFile(filepath.Join(dir, "snmp.conf"), []byte(conf), 0o600); err != nil {
		return nil, err
	}
	dl := r.WalkDeadline
	if dl <= 0 {
		dl = 90 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, dl)
	defer cancel()
	cmd := exec.CommandContext(cctx, r.tool(tool), args...)
	// Only our private config: no ~/.snmp, no /etc/snmp, no MIB loading.
	cmd.Env = []string{"SNMPCONFPATH=" + dir, "MIBS=", "MIBDIRS=", "HOME=" + dir, "PATH=" + os.Getenv("PATH")}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	runErr := cmd.Run()
	vals, perr := Parse(out.Bytes())
	stderr := cleanStderr(errb.String())
	if cctx.Err() == context.DeadlineExceeded {
		return vals, fmt.Errorf("%s %s: gave up after %s", tool, args[len(args)-1], dl)
	}
	if runErr != nil || stderr != "" {
		low := strings.ToLower(stderr)
		switch {
		case strings.Contains(low, "timeout") || strings.Contains(low, "no response"):
			return vals, ErrTimeout
		case strings.Contains(low, "unknown context") || strings.Contains(low, "bad context"):
			return vals, fmt.Errorf("%w: %s", ErrNoContext, firstLine(stderr))
		case strings.Contains(low, "authentication") || strings.Contains(low, "unknown user") ||
			strings.Contains(low, "decryption") || strings.Contains(low, "unknown security name") ||
			strings.Contains(low, "authorization"):
			return vals, fmt.Errorf("%w (%s)", ErrAuth, firstLine(stderr))
		case runErr != nil && len(vals) == 0:
			if stderr == "" {
				stderr = runErr.Error()
			}
			return nil, fmt.Errorf("%s: %s", tool, firstLine(stderr))
		}
	}
	return vals, perr
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Parse reads `-On -Ox` output: lines ".1.3.6... = TYPE: value"; hex strings
// may continue on the following lines.
func Parse(out []byte) ([]Value, error) {
	var vals []Value
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var cur *Value
	var hexBuf strings.Builder
	flush := func() {
		if cur == nil {
			return
		}
		if cur.Hex {
			b, err := hex.DecodeString(strings.ReplaceAll(hexBuf.String(), " ", ""))
			if err != nil {
				b = []byte(strings.TrimSpace(hexBuf.String()))
			}
			cur.Raw = b
		}
		vals = append(vals, *cur)
		cur = nil
		hexBuf.Reset()
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \r")
		if strings.HasPrefix(line, ".") && len(line) > 1 && line[1] >= '0' && line[1] <= '9' {
			flush()
			oid, rest, ok := strings.Cut(line, " = ")
			if !ok {
				oid, rest, _ = strings.Cut(line, " ")
			}
			oid = strings.TrimSpace(oid)
			rest = strings.TrimSpace(rest)
			if isNoSuch(rest) {
				continue
			}
			typ, val, hasType := strings.Cut(rest, ": ")
			if !hasType {
				if strings.HasSuffix(rest, ":") { // "Hex-STRING:" with an empty value
					typ, val, hasType = strings.TrimSuffix(rest, ":"), "", true
				} else {
					typ, val = "", rest
				}
			}
			v := Value{OID: oid}
			switch typ {
			case "Hex-STRING", "BITS", "Opaque":
				v.Hex = true
				hexBuf.WriteString(val)
			case "STRING":
				v.Hex = true
				v.Raw = []byte(strings.Trim(val, `"`))
				vals = append(vals, v)
				continue
			case "OID":
				v.Text = strings.TrimSpace(val)
			case "":
				if val == `""` {
					v.Hex, v.Raw = true, []byte{}
					vals = append(vals, v)
					continue
				}
				v.Text = strings.Trim(val, `"`)
			default: // INTEGER, Counter32/64, Gauge32, Timeticks, IpAddress, Network Address
				v.Text = numericPart(val)
			}
			cur = &v
			continue
		}
		if cur != nil && cur.Hex && looksHex(strings.TrimSpace(line)) {
			hexBuf.WriteString(" " + strings.TrimSpace(line))
		}
	}
	flush()
	return vals, sc.Err()
}

// numericPart drops anything net-snmp may print after a number (units, or
// the "(n)" of an enum when -Oe was ignored).
func numericPart(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '('); i >= 0 && strings.HasSuffix(s, ")") {
		s = s[i+1 : len(s)-1]
	}
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

func isNoSuch(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "no such object") || strings.Contains(s, "no such instance") ||
		strings.Contains(s, "no more variables")
}

// looksHex: groups of two hex digits separated by single spaces.
func looksHex(s string) bool {
	if s == "" {
		return false
	}
	for _, f := range strings.Fields(s) {
		if len(f) != 2 {
			return false
		}
		if _, err := strconv.ParseUint(f, 16, 8); err != nil {
			return false
		}
	}
	return true
}

// Table groups a walk by column: map[column][index]Value, where the column is
// the OID component right after base and the index is the rest.
func Table(vals []Value, base string) map[string]map[string]Value {
	base = normOID(base) + "."
	out := map[string]map[string]Value{}
	for _, v := range vals {
		oid := normOID(v.OID)
		if !strings.HasPrefix(oid, base) {
			continue
		}
		col, idx, ok := strings.Cut(oid[len(base):], ".")
		if !ok {
			continue
		}
		if out[col] == nil {
			out[col] = map[string]Value{}
		}
		out[col][idx] = v
	}
	return out
}

// Column returns one column of a walk keyed by index (the part after base).
func Column(vals []Value, base string) map[string]Value {
	base = normOID(base) + "."
	out := map[string]Value{}
	for _, v := range vals {
		if oid := normOID(v.OID); strings.HasPrefix(oid, base) {
			out[oid[len(base):]] = v
		}
	}
	return out
}

func normOID(s string) string { return strings.Trim(strings.TrimSpace(s), ".") }

// Keys returns the sorted keys of a column (numeric-aware).
func Keys(m map[string]Value) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Slice(k, func(i, j int) bool { return OIDLess(k[i], k[j]) })
	return k
}

// OIDLess compares dotted numeric strings component by component.
func OIDLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, e1 := strconv.Atoi(as[i])
		y, e2 := strconv.Atoi(bs[i])
		if e1 != nil || e2 != nil {
			if as[i] != bs[i] {
				return as[i] < bs[i]
			}
			continue
		}
		if x != y {
			return x < y
		}
	}
	return len(as) < len(bs)
}

// IndexBytes decodes an OID index made of decimal octets (a MAC in an FDB
// index, an IP in an ARP index).
func IndexBytes(idx string) []byte {
	parts := strings.Split(idx, ".")
	b := make([]byte, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return nil
		}
		b = append(b, byte(n))
	}
	return b
}
