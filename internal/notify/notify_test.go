package notify

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/netguard"
)

func samplePayload() Payload {
	rc := int64(42)
	return Payload{
		MonitorID:   "m1",
		MonitorName: "orders",
		Reason:      model.NotifyOpened,
		Status:      model.StatusAlert,
		Findings:    []model.Finding{{Signal: model.SignalFreshness, Severity: model.SeverityAlert, Code: "stale", Message: "too old"}},
		CheckedAt:   time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC),
		RowCount:    &rc,
	}
}

func TestSendWebhooks(t *testing.T) {
	var (
		mu      sync.Mutex
		gotBody []byte
		gotSig  string
		gotTS   string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = b
		gotSig = r.Header.Get("X-QuietPulse-Signature")
		gotTS = r.Header.Get("X-QuietPulse-Timestamp")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := samplePayload()

	t.Run("slack", func(t *testing.T) {
		code, err := Send(context.Background(), Channel{Kind: ChannelSlack, WebhookURL: srv.URL, AllowPrivateIPs: true}, p)
		if err != nil || code != 200 {
			t.Fatalf("slack send: code=%d err=%v", code, err)
		}
		mu.Lock()
		body := string(gotBody)
		mu.Unlock()
		if !strings.Contains(body, `"text":`) || !strings.Contains(body, "orders") {
			t.Fatalf("unexpected slack body: %s", body)
		}
	})

	t.Run("discord", func(t *testing.T) {
		code, err := Send(context.Background(), Channel{Kind: ChannelDiscord, WebhookURL: srv.URL, AllowPrivateIPs: true}, p)
		if err != nil || code != 200 {
			t.Fatalf("discord send: code=%d err=%v", code, err)
		}
		mu.Lock()
		body := string(gotBody)
		mu.Unlock()
		if !strings.Contains(body, `"content":`) || !strings.Contains(body, "stale") {
			t.Fatalf("unexpected discord body: %s", body)
		}
	})

	t.Run("generic_webhook_hmac", func(t *testing.T) {
		secret := "whsec_super_secret"
		code, err := Send(context.Background(), Channel{
			Kind: ChannelWebhook, WebhookURL: srv.URL, WebhookSecret: secret, AllowPrivateIPs: true,
		}, p)
		if err != nil || code != 200 {
			t.Fatalf("webhook send: code=%d err=%v", code, err)
		}
		mu.Lock()
		body, sig, ts := gotBody, gotSig, gotTS
		mu.Unlock()
		if ts == "" || sig == "" {
			t.Fatalf("missing signature headers: ts=%q sig=%q", ts, sig)
		}
		if want := SignWebhook(secret, ts, body); sig != want {
			t.Fatalf("signature mismatch: got %q want %q", sig, want)
		}
	})

	t.Run("ssrf_blocked_and_no_secret_leak", func(t *testing.T) {
		secret := "top-secret-token"
		_, err := Send(context.Background(), Channel{
			Kind: ChannelWebhook, WebhookURL: srv.URL + "?token=" + secret, WebhookSecret: secret, AllowPrivateIPs: false,
		}, p)
		if !errors.Is(err, netguard.ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress, got %v", err)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), srv.URL) {
			t.Fatalf("error leaked secret or url: %v", err)
		}
	})

	t.Run("non_2xx_fails", func(t *testing.T) {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer bad.Close()
		code, err := Send(context.Background(), Channel{Kind: ChannelSlack, WebhookURL: bad.URL, AllowPrivateIPs: true}, p)
		if err == nil || code != 500 {
			t.Fatalf("expected 500 error, got code=%d err=%v", code, err)
		}
	})
}

type smtpTranscript struct {
	mu   sync.Mutex
	cmds []string
	data string
}

func (tr *smtpTranscript) addCmd(c string) {
	tr.mu.Lock()
	tr.cmds = append(tr.cmds, c)
	tr.mu.Unlock()
}

func (tr *smtpTranscript) setData(d string) {
	tr.mu.Lock()
	tr.data = d
	tr.mu.Unlock()
}

func (tr *smtpTranscript) snapshot() ([]string, string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := make([]string, len(tr.cmds))
	copy(out, tr.cmds)
	return out, tr.data
}

func startFakeSMTP(t *testing.T) (string, int, *smtpTranscript, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tr := &smtpTranscript{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				_, _ = io.WriteString(c, "220 localhost ESMTP test\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					tr.addCmd(trimmed)
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"):
						_, _ = io.WriteString(c, "250-localhost\r\n250 AUTH PLAIN\r\n")
					case strings.HasPrefix(upper, "AUTH PLAIN"):
						_, _ = io.WriteString(c, "235 2.7.0 Authentication successful\r\n")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						_, _ = io.WriteString(c, "250 2.1.0 Ok\r\n")
					case strings.HasPrefix(upper, "RCPT TO:"):
						_, _ = io.WriteString(c, "250 2.1.5 Ok\r\n")
					case upper == "DATA":
						_, _ = io.WriteString(c, "354 End data with <CR><LF>.<CR><LF>\r\n")
						var body strings.Builder
						for {
							dl, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if strings.TrimRight(dl, "\r\n") == "." {
								break
							}
							body.WriteString(dl)
						}
						tr.setData(body.String())
						_, _ = io.WriteString(c, "250 2.0.0 Ok: queued\r\n")
					case upper == "QUIT":
						_, _ = io.WriteString(c, "221 2.0.0 Bye\r\n")
						return
					default:
						_, _ = io.WriteString(c, "500 unknown command\r\n")
					}
				}
			}(conn)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port, tr, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestSendEmail(t *testing.T) {
	p := samplePayload()

	t.Run("crlf_header_injection_rejected", func(t *testing.T) {
		badCh := Channel{Kind: ChannelEmail, SMTPHost: "127.0.0.1", SMTPPort: 587, From: "a@b.com\r\nBcc: evil@x.com", To: "c@d.com", AllowPrivateIPs: true}
		if _, err := Send(context.Background(), badCh, p); err == nil {
			t.Fatal("expected CRLF rejection for From")
		}
		badPayload := p
		badPayload.MonitorName = "orders\nBcc: evil@x.com"
		if _, err := Send(context.Background(), Channel{Kind: ChannelEmail, SMTPHost: "127.0.0.1", From: "a@b.com", To: "c@d.com", AllowPrivateIPs: true}, badPayload); err == nil {
			t.Fatal("expected CRLF rejection for MonitorName")
		}
	})

	t.Run("local_tcp_smtp_dialog_allow_private", func(t *testing.T) {
		host, port, tr, stop := startFakeSMTP(t)
		defer stop()

		ch := Channel{
			Kind: ChannelEmail, SMTPHost: host, SMTPPort: port,
			SMTPUser: "user", SMTPPass: "smtp-secret-pass",
			From: "alerts@quietpulse.test", To: "ops@quietpulse.test",
			AllowPrivateIPs: true,
		}
		if _, err := Send(context.Background(), ch, p); err != nil {
			t.Fatalf("send email failed: %v", err)
		}
		cmds, data := tr.snapshot()
		joined := strings.Join(cmds, "|")
		for _, want := range []string{"EHLO", "AUTH PLAIN", "MAIL FROM:<alerts@quietpulse.test>", "RCPT TO:<ops@quietpulse.test>", "DATA", "QUIT"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("missing SMTP command %q in %q", want, joined)
			}
		}
		if !strings.Contains(data, "Subject: ") || !strings.Contains(data, "MIME-Version: 1.0") || !strings.Contains(data, "stale") {
			t.Fatalf("unexpected email body: %q", data)
		}
	})

	t.Run("reject_plaintext_smtp_when_allow_private_false", func(t *testing.T) {
		host, port, tr, stop := startFakeSMTP(t)
		defer stop()

		ch := Channel{
			Kind: ChannelEmail, SMTPHost: host, SMTPPort: port,
			SMTPUser: "user", SMTPPass: "smtp-secret-pass",
			From: "alerts@quietpulse.test", To: "ops@quietpulse.test",
			AllowPrivateIPs: false,
		}
		// Public Send blocks loopback via netguard SSRF before dialing.
		if _, err := Send(context.Background(), ch, p); !errors.Is(err, netguard.ErrBlockedAddress) {
			t.Fatalf("expected SSRF block, got %v", err)
		}
		// Even if a connection reaches a server without STARTTLS when AllowPrivateIPs=false, plaintext auth/mail is refused.
		err := sendEmail(context.Background(), ch, p, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
		if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("expected STARTTLS requirement error, got %v", err)
		}
		if strings.Contains(err.Error(), "smtp-secret-pass") {
			t.Fatalf("error leaked SMTPPass: %v", err)
		}
		cmds, _ := tr.snapshot()
		if strings.Contains(strings.Join(cmds, "|"), "MAIL FROM") {
			t.Fatalf("unexpected MAIL FROM sent over plaintext when AllowPrivateIPs=false: %v", cmds)
		}
	})
}
