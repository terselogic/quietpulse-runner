package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/terselogic/quietpulse-runner/internal/model"
	"github.com/terselogic/quietpulse-runner/internal/netguard"
)

const sendTimeout = 10 * time.Second

// ChannelKind identifies a notification transport.
type ChannelKind string

const (
	ChannelSlack   ChannelKind = "slack"
	ChannelDiscord ChannelKind = "discord"
	ChannelWebhook ChannelKind = "webhook"
	ChannelEmail   ChannelKind = "email"
)

// Channel configures a notification destination.
type Channel struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	Kind            ChannelKind `json:"kind"`
	WebhookURL      string      `json:"webhook_url,omitempty"`
	WebhookSecret   string      `json:"webhook_secret,omitempty"`
	SMTPHost        string      `json:"smtp_host,omitempty"`
	SMTPPort        int         `json:"smtp_port,omitempty"`
	SMTPUser        string      `json:"smtp_user,omitempty"`
	SMTPPass        string      `json:"smtp_pass,omitempty"`
	From            string      `json:"from,omitempty"`
	To              string      `json:"to,omitempty"`
	AllowPrivateIPs bool        `json:"allow_private_ips,omitempty"`
}

// Payload carries alert or recovery details delivered to a notification channel.
type Payload struct {
	MonitorID   string             `json:"monitor_id"`
	MonitorName string             `json:"monitor_name"`
	Reason      model.NotifyReason `json:"reason"`
	Status      model.Status       `json:"status"`
	Findings    []model.Finding    `json:"findings"`
	CheckedAt   time.Time          `json:"checked_at"`
	RowCount    *int64             `json:"row_count,omitempty"`
	FreshnessAt *time.Time         `json:"freshness_at,omitempty"`
	Error       *string            `json:"error,omitempty"`
}

// SignWebhook computes the v1 HMAC-SHA256 webhook signature header value.
func SignWebhook(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Send dispatches a notification payload to the configured channel within a 10s timeout.
func Send(ctx context.Context, ch Channel, p Payload) (int, error) {
	sendCtx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	switch ch.Kind {
	case ChannelSlack, ChannelDiscord, ChannelWebhook:
		return sendWebhook(sendCtx, ch, p)
	case ChannelEmail:
		dial := netguard.NewDialContext(&net.Dialer{Timeout: sendTimeout}, netguard.Options{AllowPrivateIPs: ch.AllowPrivateIPs})
		return 0, sendEmail(sendCtx, ch, p, dial)
	default:
		return 0, fmt.Errorf("unsupported channel kind: %s", ch.Kind)
	}
}

func sendWebhook(ctx context.Context, ch Channel, p Payload) (int, error) {
	opts := netguard.Options{AllowPrivateIPs: ch.AllowPrivateIPs}
	u, err := netguard.ValidateHTTPURL(ch.WebhookURL, opts)
	if err != nil {
		return 0, sanitizeNetErr("webhook url", err)
	}
	var bodyObj any
	switch ch.Kind {
	case ChannelSlack:
		bodyObj = map[string]string{"text": formatText(p)}
	case ChannelDiscord:
		bodyObj = map[string]string{"content": formatText(p)}
	default:
		if p.Findings == nil {
			p.Findings = []model.Finding{}
		}
		bodyObj = p
	}
	body, err := json.Marshal(bodyObj)
	if err != nil {
		return 0, errors.New("failed to encode webhook payload")
	}
	client := netguard.NewHTTPClient(sendTimeout, opts, -1)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("failed to build webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	if ch.Kind == ChannelWebhook && ch.WebhookSecret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-QuietPulse-Timestamp", ts)
		req.Header.Set("X-QuietPulse-Signature", SignWebhook(ch.WebhookSecret, ts, body))
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, sanitizeNetErr("webhook", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func sendEmail(ctx context.Context, ch Channel, p Payload, dial dialFunc) error {
	for _, s := range []string{ch.From, ch.To, p.MonitorName, ch.SMTPHost, ch.SMTPUser, ch.SMTPPass} {
		if strings.ContainsAny(s, "\r\n\x00") {
			return errors.New("invalid characters in email header fields")
		}
	}
	smtpHost := strings.TrimSpace(ch.SMTPHost)
	if smtpHost == "" || strings.TrimSpace(ch.From) == "" || strings.TrimSpace(ch.To) == "" {
		return errors.New("missing required email channel configuration")
	}
	fromAddr, err := mail.ParseAddress(ch.From)
	if err != nil {
		return errors.New("invalid from address")
	}
	toAddr, err := mail.ParseAddress(ch.To)
	if err != nil {
		return errors.New("invalid to address")
	}
	port := ch.SMTPPort
	if port == 0 {
		port = 587
	} else if port < 1 || port > 65535 {
		return errors.New("invalid smtp port")
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(smtpHost, strconv.Itoa(port)))
	if err != nil {
		return sanitizeNetErr("smtp dial", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	tlsCfg := &tls.Config{ServerName: smtpHost, MinVersion: tls.VersionTLS12}
	if port == 465 {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return errors.New("smtp tls handshake failed")
		}
		conn = tlsConn
	}
	c, err := smtp.NewClient(conn, smtpHost)
	if err != nil {
		_ = conn.Close()
		return errors.New("smtp handshake failed")
	}
	defer func() { _ = c.Close() }()
	if port != 465 {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return errors.New("smtp starttls failed")
			}
		} else if !ch.AllowPrivateIPs {
			return errors.New("smtp server does not support STARTTLS")
		}
	}
	if ch.SMTPUser != "" {
		if err := c.Auth(smtp.PlainAuth("", ch.SMTPUser, ch.SMTPPass, smtpHost)); err != nil {
			return errors.New("smtp authentication failed")
		}
	}
	if err := c.Mail(fromAddr.Address); err != nil {
		return errors.New("smtp MAIL command failed")
	}
	if err := c.Rcpt(toAddr.Address); err != nil {
		return errors.New("smtp RCPT command failed")
	}
	w, err := c.Data()
	if err != nil {
		return errors.New("smtp DATA command failed")
	}
	subj := mime.QEncoding.Encode("utf-8", fmt.Sprintf("[QuietPulse] %s (%s) - %s", p.MonitorName, p.Status, p.Reason))
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n", fromAddr.Address, toAddr.Address, subj, formatText(p))
	if _, err := io.WriteString(w, msg); err != nil {
		_ = w.Close()
		return errors.New("smtp write failed")
	}
	if err := w.Close(); err != nil {
		return errors.New("smtp commit failed")
	}
	_ = c.Quit()
	return nil
}

func formatText(p Payload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[QuietPulse] %s (%s) - %s", p.MonitorName, p.Status, p.Reason)
	for _, f := range p.Findings {
		fmt.Fprintf(&b, "\n- [%s] %s: %s", f.Severity, f.Code, f.Message)
	}
	if p.RowCount != nil {
		fmt.Fprintf(&b, "\nrow_count: %d", *p.RowCount)
	}
	if p.Error != nil && *p.Error != "" {
		fmt.Fprintf(&b, "\nerror: %s", *p.Error)
	}
	return b.String()
}

func sanitizeNetErr(op string, err error) error {
	switch {
	case errors.Is(err, netguard.ErrBlockedAddress):
		return fmt.Errorf("%s blocked: %w", op, netguard.ErrBlockedAddress)
	case errors.Is(err, context.DeadlineExceeded), os.IsTimeout(err):
		return fmt.Errorf("%s timeout", op)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s canceled", op)
	default:
		return fmt.Errorf("%s failed", op)
	}
}
