// Package alerts sends NetSleuth's warnings by email, ntfy or a webhook.
// Alerts are opt-in: nothing leaves the host unless a destination is set.
// Adapted from HostSleuth (same author, MIT).
package alerts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/model"
)

type Config struct {
	EmailTo      string `json:"email_to,omitempty"`
	EmailFrom    string `json:"email_from,omitempty"`
	SMTPAddr     string `json:"smtp,omitempty"`          // host:port
	SMTPTLSName  string `json:"smtp_tls_name,omitempty"` // certificate name when SMTPAddr is an IP
	SMTPUser     string `json:"-"`
	SMTPPassword string `json:"-"`
	NtfyURL      string `json:"ntfy,omitempty"`
	NtfyToken    string `json:"-"`
	WebhookURL   string `json:"webhook,omitempty"`
	NewNodes     bool   `json:"new_nodes,omitempty"` // also alert when an unknown device joins
	MaxPerHour   int    `json:"max_per_hour,omitempty"`
}

func (c Config) Enabled() bool {
	return (c.EmailTo != "" && c.SMTPAddr != "") || c.NtfyURL != "" || c.WebhookURL != ""
}

func (c Config) Validate() error {
	if c.EmailTo != "" && c.SMTPAddr == "" {
		return errors.New("alerts: email_to needs smtp host:port")
	}
	if c.SMTPAddr != "" {
		if _, _, err := net.SplitHostPort(c.SMTPAddr); err != nil {
			return fmt.Errorf("alerts: smtp must be host:port: %w", err)
		}
	}
	for _, u := range []string{c.NtfyURL, c.WebhookURL} {
		if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("alerts: URL must start with http:// or https://: %q", u)
		}
	}
	return nil
}

func (c Config) Destinations() []string {
	var out []string
	if c.EmailTo != "" && c.SMTPAddr != "" {
		out = append(out, "email")
	}
	if c.NtfyURL != "" {
		out = append(out, "ntfy")
	}
	if c.WebhookURL != "" {
		out = append(out, "webhook")
	}
	return out
}

// Select keeps warnings, recoveries (a device answering again, a port coming
// back) and, when asked for, new devices on the network.
func Select(events []model.Event, newNodes bool) []model.Event {
	var out []model.Event
	for _, e := range events {
		switch {
		case e.Severity == "warning" || e.Severity == "critical":
			out = append(out, e)
		case e.Kind == "device_up" || e.Kind == "port_up":
			e.Severity = "recovered"
			out = append(out, e)
		case newNodes && (e.Kind == "new_node" || e.Kind == "new_device"):
			e.Severity = "new"
			out = append(out, e)
		}
	}
	return out
}

type Alerter struct {
	Config Config
	Host   string

	mu         sync.Mutex
	sent       []time.Time
	recent     map[string]time.Time
	suppressed int
	now        func() time.Time
	deliver    func(ctx context.Context, subject, body string, events []model.Event) error
}

func New(cfg Config, host string) *Alerter {
	if cfg.MaxPerHour <= 0 {
		cfg.MaxPerHour = 6
	}
	a := &Alerter{Config: cfg, Host: host, recent: map[string]time.Time{}, now: time.Now}
	a.deliver = a.send
	return a
}

// Notify sends one message for the alert-worthy events of one snapshot.
// The same summary is not repeated within 6 hours, and at most MaxPerHour
// messages go out per hour; what is held back is counted in the next one.
func (a *Alerter) Notify(ctx context.Context, events []model.Event) (bool, error) {
	picked := Select(events, a.Config.NewNodes)
	a.mu.Lock()
	now := a.now()
	fresh := picked[:0:0]
	for _, e := range picked {
		key := e.Severity + "|" + e.Summary
		if t, ok := a.recent[key]; ok && now.Sub(t) < 6*time.Hour {
			continue
		}
		a.recent[key] = now
		fresh = append(fresh, e)
	}
	for k, t := range a.recent {
		if now.Sub(t) >= 6*time.Hour {
			delete(a.recent, k)
		}
	}
	if len(fresh) == 0 {
		a.mu.Unlock()
		return false, nil
	}
	kept := a.sent[:0]
	for _, t := range a.sent {
		if now.Sub(t) < time.Hour {
			kept = append(kept, t)
		}
	}
	a.sent = kept
	if len(a.sent) >= a.Config.MaxPerHour {
		a.suppressed += len(fresh)
		a.mu.Unlock()
		return false, nil
	}
	a.sent = append(a.sent, now)
	held := a.suppressed
	a.suppressed = 0
	a.mu.Unlock()

	subject, body := AlertMessage(a.Host, fresh, held)
	return true, a.deliver(ctx, subject, body, fresh)
}

func AlertMessage(host string, events []model.Event, held int) (string, string) {
	if host == "" {
		host = "your network"
	}
	first := events[0].Summary
	if len(first) > 120 {
		first = first[:117] + "..."
	}
	subject := fmt.Sprintf("NetSleuth on %s: %s", host, first)
	if len(events) > 1 {
		subject += fmt.Sprintf(" (+%d more)", len(events)-1)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "NetSleuth noticed on %s:\n\n", host)
	for i, e := range events {
		if i == 30 {
			fmt.Fprintf(&b, "... and %d more\n", len(events)-30)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s (%s)\n", e.Severity, e.Summary, e.Time.Local().Format("2006-01-02 15:04"))
	}
	if held > 0 {
		fmt.Fprintf(&b, "\n%d earlier change(s) were held back by the hourly limit; see Events in NetSleuth.\n", held)
	}
	b.WriteString("\nOpen NetSleuth for the details.\n")
	return subject, b.String()
}

func (a *Alerter) send(ctx context.Context, subject, body string, events []model.Event) error {
	var errs []string
	c := a.Config
	if c.EmailTo != "" && c.SMTPAddr != "" {
		if err := sendAlertEmail(c, subject, body); err != nil {
			errs = append(errs, "email: "+err.Error())
		}
	}
	client := &http.Client{Timeout: 15 * time.Second}
	if c.NtfyURL != "" {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.NtfyURL, strings.NewReader(body))
		req.Header.Set("Title", subject)
		req.Header.Set("Tags", "rotating_light")
		req.Header.Set("Priority", "4")
		if c.NtfyToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.NtfyToken)
		}
		if err := doAlertRequest(client, req); err != nil {
			errs = append(errs, "ntfy: "+err.Error())
		}
	}
	if c.WebhookURL != "" {
		short := subject + "\n" + body
		if len(short) > 1900 {
			short = short[:1900]
		}
		payload, _ := json.Marshal(map[string]any{"text": short, "content": short, "subject": subject, "host": a.Host, "events": events})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.WebhookURL, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if err := doAlertRequest(client, req); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func doAlertRequest(client *http.Client, req *http.Request) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func sendAlertEmail(c Config, subject, body string) error {
	host, _, _ := net.SplitHostPort(c.SMTPAddr)
	from := c.EmailFrom
	if from == "" {
		from = c.EmailTo
	}
	conn, err := net.DialTimeout("tcp", c.SMTPAddr, 15*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if ok, _ := cl.Extension("STARTTLS"); ok {
		name := host
		if c.SMTPTLSName != "" {
			name = c.SMTPTLSName
		}
		if err := cl.StartTLS(&tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if c.SMTPUser != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.SMTPUser, c.SMTPPassword, host)); err != nil {
			return fmt.Errorf("login: %w", err)
		}
	}
	if err := cl.Mail(from); err != nil {
		return err
	}
	for _, to := range strings.Split(c.EmailTo, ",") {
		if to = strings.TrimSpace(to); to != "" {
			if err := cl.Rcpt(to); err != nil {
				return err
			}
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := "netsleuth.local"
	if at := strings.LastIndex(from, "@"); at >= 0 {
		domain = from[at+1:]
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		from, c.EmailTo, strings.ReplaceAll(subject, "\n", " "), time.Now().Format(time.RFC1123Z), hex.EncodeToString(id), domain,
		strings.ReplaceAll(body, "\n", "\r\n"))
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
