package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestCSPHostInjection(t *testing.T) {
	for host, ok := range map[string]bool{"painel.exemplo.com": true, "10.0.0.5:8080": true, "[::1]:8080": true,
		"x; script-src *": false, "a b": false, "evil.com;default-src": false, "": false} {
		if reHostHeader.MatchString(host) != ok {
			t.Errorf("%q: esperado %v", host, ok)
		}
	}
}

func TestBlockedDest(t *testing.T) {
	for ip, want := range map[string]bool{"127.0.0.1": true, "169.254.169.254": true, "::1": true, "0.0.0.0": true,
		"fe80::1": true, "::ffff:127.0.0.1": true, "203.0.113.10": false, "10.0.0.5": false} {
		if blockedDest(netip.MustParseAddr(ip)) != want {
			t.Errorf("%s: esperado %v", ip, want)
		}
	}
	// conexão de verdade para 127.0.0.1 é recusada pelo transporte
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, err := (&http.Client{Transport: safeTransport}).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "bloqueado") {
		t.Fatalf("esperava bloqueio, veio %v", err)
	}
}

func TestLimiterZeroValueAndCleanup(t *testing.T) {
	var l limiter // sem inicializar: não pode dar panic
	for i := 0; i < 5; i++ {
		if !l.try("1.2.3.4") {
			t.Fatalf("tentativa %d recusada cedo demais", i+1)
		}
	}
	if l.try("1.2.3.4") {
		t.Fatal("deveria bloquear depois de 5 erros")
	}
	l.try("5.6.7.8")
	l.forgive("5.6.7.8")
	if len(l.m) != 1 {
		t.Fatalf("IP sem erro não deve ficar no mapa: %d", len(l.m))
	}
}
