package main

import "testing"

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{"https://painel.exemplo.com", "http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if err := checkURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, ruim := range []string{"http://painel.exemplo.com", "http://10.0.0.5", "http://localhost.exemplo.com", "painel.exemplo.com", "ftp://x", ""} {
		if checkURL(ruim) == nil {
			t.Errorf("%q deveria ser recusado", ruim)
		}
	}
}
