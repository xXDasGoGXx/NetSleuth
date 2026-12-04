// Package config reads netsleuth.json. Secrets are never in the file: each
// credential names the environment variables that hold them, so the file can
// live in Git and the secrets in the container's .env.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/alerts"
	"github.com/xXDasGoGXx/NetSleuth/internal/snmp"
)

type Credential struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	CommunityEnv string `json:"community_env,omitempty"`
	User         string `json:"user,omitempty"`
	AuthProto    string `json:"auth_proto,omitempty"`
	AuthPassEnv  string `json:"auth_pass_env,omitempty"`
	PrivProto    string `json:"priv_proto,omitempty"`
	PrivPassEnv  string `json:"priv_pass_env,omitempty"`
	// Optional: skip this credential (with a note) while its variables are
	// not set, instead of refusing to start. For a device added later.
	Optional bool `json:"optional,omitempty"`
}

type Alerts struct {
	alerts.Config
	SMTPUserEnv     string `json:"smtp_user_env,omitempty"`
	SMTPPasswordEnv string `json:"smtp_password_env,omitempty"`
	NtfyTokenEnv    string `json:"ntfy_token_env,omitempty"`
}

type File struct {
	Listen         string            `json:"listen"`
	StateDir       string            `json:"state_dir"`
	Interval       string            `json:"interval"`
	Seeds          []string          `json:"seeds"`
	DiscoverRanges []string          `json:"discover_ranges"`
	Exclude        []string          `json:"exclude,omitempty"`
	Credentials    []Credential      `json:"credentials"`
	DNSServer      string            `json:"dns_server,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Alerts         Alerts            `json:"alerts"`
	SNMPTimeout    string            `json:"snmp_timeout,omitempty"`
	MaxDevices     int               `json:"max_devices,omitempty"`
	Name           string            `json:"name,omitempty"` // shown in titles and alert subjects
}

// Config is the loaded, checked configuration with secrets filled in.
type Config struct {
	File
	IntervalDur time.Duration
	Timeout     time.Duration
	Ranges      []*net.IPNet
	Creds       []snmp.Credential
	Skipped     []string // optional credentials left out, and why
	AlertCfg    alerts.Config
	ExcludeSet  map[string]bool
	LabelsByMAC map[string]string
}

func Load(path string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b, path, getenv)
}

// EnvJSON names the environment variable that may hold the whole config
// (handy in a compose file whose container has a read-only filesystem).
const EnvJSON = "NETSLEUTH_CONFIG_JSON"

// Parse reads a config from JSON bytes; source names it in error messages.
func Parse(b []byte, source string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	var f File
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return build(f, getenv)
}

func build(f File, getenv func(string) string) (*Config, error) {
	c := &Config{File: f, ExcludeSet: map[string]bool{}, LabelsByMAC: map[string]string{}}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8788"
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/netsleuth"
	}
	if c.Name == "" {
		c.Name = "your network"
	}
	var err error
	c.IntervalDur, err = time.ParseDuration(firstNonEmpty(c.Interval, "5m"))
	if err != nil || c.IntervalDur < time.Minute {
		return nil, errors.New("interval must be a duration of at least 1m (for example 5m)")
	}
	c.Timeout, err = time.ParseDuration(firstNonEmpty(c.SNMPTimeout, "3s"))
	if err != nil || c.Timeout < time.Second {
		return nil, errors.New("snmp_timeout must be at least 1s")
	}
	if len(c.Seeds) == 0 {
		return nil, errors.New("seeds: list at least one device address to start from")
	}
	for _, s := range c.Seeds {
		host := s
		if h, port, err := net.SplitHostPort(s); err == nil && port != "" {
			host = h
		}
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("seeds: %q is not an IP address (or IP:port)", s)
		}
	}
	for _, r := range c.DiscoverRanges {
		_, n, err := net.ParseCIDR(r)
		if err != nil {
			return nil, fmt.Errorf("discover_ranges: %q: %w", r, err)
		}
		c.Ranges = append(c.Ranges, n)
	}
	for _, e := range c.Exclude {
		c.ExcludeSet[e] = true
	}
	for mac, l := range c.Labels {
		hw, err := net.ParseMAC(mac)
		if err != nil {
			return nil, fmt.Errorf("labels: %q is not a MAC address", mac)
		}
		c.LabelsByMAC[hw.String()] = l
	}
	if len(c.Credentials) == 0 {
		return nil, errors.New("credentials: add at least one SNMP credential")
	}
	names := map[string]bool{}
	for _, cr := range c.Credentials {
		if cr.Name == "" || names[cr.Name] {
			return nil, fmt.Errorf("credentials: every credential needs a unique name (%q)", cr.Name)
		}
		names[cr.Name] = true
		env := func(field, name string) (string, error) {
			if name == "" {
				return "", nil
			}
			v := getenv(name)
			if v == "" {
				return "", fmt.Errorf("credential %q: %s %s is not set in the environment", cr.Name, field, name)
			}
			return v, nil
		}
		if cr.Optional {
			var missing []string
			for _, e := range []string{cr.CommunityEnv, cr.AuthPassEnv, cr.PrivPassEnv} {
				if e != "" && getenv(e) == "" {
					missing = append(missing, e)
				}
			}
			if len(missing) > 0 {
				c.Skipped = append(c.Skipped, fmt.Sprintf("credential %q skipped: %s not set", cr.Name, strings.Join(missing, ", ")))
				continue
			}
		}
		sc := snmp.Credential{Name: cr.Name, Version: cr.Version, User: cr.User, AuthProto: cr.AuthProto, PrivProto: cr.PrivProto}
		if sc.Community, err = env("community_env", cr.CommunityEnv); err != nil {
			return nil, err
		}
		if sc.AuthPass, err = env("auth_pass_env", cr.AuthPassEnv); err != nil {
			return nil, err
		}
		if sc.PrivPass, err = env("priv_pass_env", cr.PrivPassEnv); err != nil {
			return nil, err
		}
		if err := sc.Validate(); err != nil {
			return nil, err
		}
		c.Creds = append(c.Creds, sc)
	}
	if len(c.Creds) == 0 {
		return nil, errors.New("credentials: none usable (" + strings.Join(c.Skipped, "; ") + ")")
	}
	c.AlertCfg = c.Alerts.Config
	c.AlertCfg.SMTPUser = getenv(c.Alerts.SMTPUserEnv)
	c.AlertCfg.SMTPPassword = getenv(c.Alerts.SMTPPasswordEnv)
	c.AlertCfg.NtfyToken = getenv(c.Alerts.NtfyTokenEnv)
	if err := c.AlertCfg.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
