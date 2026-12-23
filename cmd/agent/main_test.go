package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckRedirect(t *testing.T) {
	https := httptest.NewRequest("GET", "https://painel.exemplo.com/x", nil)
	if err := checkRedirect(https, make([]*http.Request, 9)); err != nil {
		t.Fatalf("9 saltos: %v", err)
	}
	if checkRedirect(https, make([]*http.Request, 10)) == nil {
		t.Fatal("o 11º pedido deveria ser recusado")
	}
	if checkRedirect(httptest.NewRequest("GET", "http://painel.exemplo.com/x", nil), make([]*http.Request, 1)) == nil {
		t.Fatal("redirecionamento para http:// deveria ser recusado")
	}
}
