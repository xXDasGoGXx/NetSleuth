package inventory

import (
	"bufio"
	"encoding/csv"
	"io"
	"os"
	"strings"
)

// OUI maps the first three bytes of a MAC to the maker, from the IEEE
// registry file that Debian ships in the ieee-data package
// (/usr/share/ieee-data/oui.csv). Longer MA-M / MA-S blocks (oui28/oui36)
// are read too when present, and win over the 24-bit block.
type OUI struct {
	m map[string]string // key: upper-case hex prefix of 6, 7 or 9 digits
}

// DefaultOUIFiles are tried in order; missing files are skipped.
var DefaultOUIFiles = []string{
	"/usr/share/ieee-data/oui.csv",
	"/usr/share/ieee-data/mam.csv",
	"/usr/share/ieee-data/oui36.csv",
}

func LoadOUI(paths ...string) *OUI {
	o := &OUI{m: map[string]string{}}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		o.read(f)
		f.Close()
	}
	return o
}

func (o *OUI) read(r io.Reader) {
	br := bufio.NewReader(r)
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return
		}
		if err != nil || len(rec) < 3 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(rec[1]))
		if len(key) < 6 || key == "ASSIGNMENT" {
			continue
		}
		o.m[key] = tidyVendor(rec[2])
	}
}

// Add registers one prefix (tests, or labels from the config).
func (o *OUI) Add(prefix, vendor string) {
	if o.m == nil {
		o.m = map[string]string{}
	}
	o.m[strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(prefix))] = vendor
}

func (o *OUI) Len() int {
	if o == nil {
		return 0
	}
	return len(o.m)
}

// virtualPrefixes are locally administered prefixes that hypervisors and
// container engines use for their guests: not a phone's private address.
var virtualPrefixes = map[string]string{
	"525400": "QEMU/KVM virtual machine",
	"0242":   "Docker container",
}

// Lookup returns the maker and whether the MAC is locally administered
// (a "private"/randomized address as phones and laptops use per network).
func (o *OUI) Lookup(mac string) (string, bool) {
	h := strings.ToUpper(strings.ReplaceAll(mac, ":", ""))
	if len(h) != 12 {
		return "", false
	}
	for p, v := range virtualPrefixes {
		if strings.HasPrefix(h, p) {
			return v, false
		}
	}
	random := false
	if b := h[1]; b == '2' || b == '6' || b == 'A' || b == 'E' {
		random = true
	}
	if o == nil {
		return "", random
	}
	for _, n := range []int{9, 7, 6} {
		if v, ok := o.m[h[:n]]; ok {
			return v, random
		}
	}
	return "", random
}

var vendorTrim = []string{", Inc.", " Inc.", ", Inc", " Inc", ", Ltd.", " Ltd.", " Co.,Ltd.", " Co., Ltd.", " Co.,Ltd", " Corporation",
	" Corp.", " Corp", " LLC", " GmbH", " AG", " S.A.", " B.V.", " Limited", " Technologies", " Technology", " Systems"}

func tidyVendor(s string) string {
	s = strings.TrimSpace(s)
	for changed := true; changed; {
		changed = false
		for _, t := range vendorTrim {
			if len(s) > len(t)+2 && strings.EqualFold(s[len(s)-len(t):], t) {
				s = strings.TrimSpace(s[:len(s)-len(t)])
				changed = true
			}
		}
	}
	return strings.TrimRight(s, ",")
}
