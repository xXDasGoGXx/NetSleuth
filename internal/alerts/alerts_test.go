package alerts

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xXDasGoGXx/NetSleuth/internal/model"
)

func TestSelectAndLimit(t *testing.T) {
	ev := []model.Event{
		{Severity: "info", Kind: "node_moved", Summary: "moved"},
		{Severity: "warning", Kind: "device_down", Summary: "rtr stopped answering"},
		{Severity: "info", Kind: "device_up", Summary: "rtr answers again"},
		{Severity: "info", Kind: "new_node", Summary: "New device"},
	}
	if got := Select(ev, false); len(got) != 2 || got[1].Severity != "recovered" {
		t.Fatalf("%+v", got)
	}
	if got := Select(ev, true); len(got) != 3 {
		t.Fatalf("new nodes: %+v", got)
	}
	a := New(Config{WebhookURL: "http://x", MaxPerHour: 1}, "home")
	var sent []string
	a.deliver = func(ctx context.Context, subject, body string, events []model.Event) error {
		sent = append(sent, subject)
		return nil
	}
	now := time.Now()
	a.now = func() time.Time { return now }
	a.Notify(context.Background(), ev)
	a.Notify(context.Background(), ev) // same summaries: deduplicated
	a.Notify(context.Background(), []model.Event{{Severity: "warning", Summary: "other"}})
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "NetSleuth on home: rtr stopped answering (+1 more)") {
		t.Fatalf("%v", sent)
	}
	if a.suppressed != 1 {
		t.Errorf("held back: %d", a.suppressed)
	}
}

func TestEmail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { c.Write([]byte(s + "\r\n")) }
		w("220 test")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					w("250 ok")
					got <- data.String()
					continue
				}
				data.WriteString(line)
				continue
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				w("250 test")
			case strings.HasPrefix(line, "DATA"):
				inData = true
				w("354 go")
			case strings.HasPrefix(line, "QUIT"):
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	a := New(Config{EmailTo: "me@example.org", SMTPAddr: ln.Addr().String()}, "home")
	ok, err := a.Notify(context.Background(), []model.Event{{Time: time.Now(), Severity: "warning", Kind: "port_down", Summary: "core Te4/0/39 went down."}})
	if !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	msg := <-got
	for _, want := range []string{"Subject: NetSleuth on home: core Te4/0/39 went down.", "Date: ", "Message-ID: <", "[warning] core Te4/0/39"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in\n%s", want, msg)
		}
	}
}
