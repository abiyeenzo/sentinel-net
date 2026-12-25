package alert

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebhookHidesURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	target := srv.URL + "/secret-token"
	if err := Webhook(context.Background(), target, "s", "b"); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("got %v", err)
	}
	srv.Close()
	if err := Webhook(context.Background(), target, "s", "b"); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("got %v", err)
	}
	if err := Webhook(context.Background(), "file:///etc/passwd", "s", "b"); err == nil {
		t.Fatal("scheme accepted")
	}
}

func TestSMTP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	message := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		say("220 test")
		var data strings.Builder
		inData := false
		for sc := bufio.NewScanner(c); sc.Scan(); {
			line := sc.Text()
			switch {
			case inData && line == ".":
				inData = false
				message <- data.String()
				say("250 ok")
			case inData:
				data.WriteString(line + "\n")
			case line == "DATA":
				inData = true
				say("354 go")
			case line == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	s := SMTP{Addr: l.Addr().String(), From: "Sentinel <sentinel@example.com>"}
	if err := s.Send(context.Background(), "admin@example.com", "Réseau modifié", "Port 22 ouvert"); err != nil {
		t.Fatal(err)
	}
	if got := <-message; !strings.Contains(got, "Subject: =?utf-8?q?R=C3=A9seau") || !strings.Contains(got, "Port 22 ouvert") {
		t.Fatalf("got %s", got)
	}
	if err := s.Send(context.Background(), "x@example.com\r\nBcc: y@example.com", "s", "b"); err == nil {
		t.Fatal("header injection accepted")
	}
}
