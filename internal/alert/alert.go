// Package alert sends monitoring notifications by webhook or e-mail.
package alert

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"time"
)

const timeout = 20 * time.Second

// Webhook posts the alert as JSON. "text" suits Slack and Mattermost, "content" Discord.
func Webhook(ctx context.Context, target, subject, body string) error {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("webhook: invalid URL")
	}
	text := subject + "\n\n" + body
	content := []rune(text)
	if len(content) > 1900 { // Discord rejects messages over 2000 characters
		content = append(content[:1900], []rune("...")...)
	}
	payload, err := json.Marshal(map[string]string{"text": text, "content": string(content)})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return errors.New("webhook: invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// The URL usually holds a secret: keep it out of the logs.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: %s", resp.Status)
	}
	return nil
}

// SMTP holds the mail server settings.
type SMTP struct {
	Addr, User, Password, From string
}

// Send delivers a plain text message over TLS (port 465) or STARTTLS.
func (s SMTP) Send(ctx context.Context, to, subject, body string) error {
	host, port, err := net.SplitHostPort(s.Addr)
	if err != nil {
		return errors.New("smtp: SENTINEL_SMTP_ADDR must be host:port")
	}
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return errors.New("smtp: invalid SENTINEL_SMTP_FROM")
	}
	rcpt, err := mail.ParseAddress(to)
	if err != nil {
		return errors.New("smtp: invalid recipient")
	}

	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if port == "465" {
		conn = tls.Client(conn, conf)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	defer c.Close()
	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(conf); err != nil {
				return fmt.Errorf("smtp: %w", err)
			}
		}
	}
	if s.User != "" {
		// PlainAuth refuses to send the password over an unencrypted connection.
		if err := c.Auth(smtp.PlainAuth("", s.User, s.Password, host)); err != nil {
			return fmt.Errorf("smtp: %w", err)
		}
	}
	if err := errors.Join(c.Mail(from.Address), c.Rcpt(rcpt.Address)); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
		from, rcpt, mime.QEncoding.Encode("utf-8", subject), time.Now().Format(time.RFC1123Z))
	qp := quotedprintable.NewWriter(w)
	_, werr := qp.Write([]byte(body + "\n"))
	if err := errors.Join(werr, qp.Close(), w.Close()); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	return c.Quit()
}
