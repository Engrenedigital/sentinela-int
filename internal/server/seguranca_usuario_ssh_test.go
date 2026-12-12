package server

import "testing"

// Regressão #12: o usuário SSH do cadastro entra em scripts root; só nome Unix é aceito.
func TestSegurancaUsuarioSSHValidado(t *testing.T) {
	for _, u := range []string{"deploy'; echo QA_INJECTED; : '", "a b", "x$(id)", "u;id", "Root", "-x", "a\nb", "u\"x"} {
		in := serverInput{Name: "x", Host: "10.0.0.1", User: u, AuthType: "password"}
		if in.clean() == "" {
			t.Errorf("usuário %q deveria ser recusado", u)
		}
	}
	for _, u := range []string{"root", "deploy", "ubuntu", "_svc", "web-1", "a.b", " ubuntu "} {
		in := serverInput{Name: "x", Host: "10.0.0.1", User: u, AuthType: "password"}
		if msg := in.clean(); msg != "" {
			t.Errorf("usuário %q deveria ser aceito, veio %q", u, msg)
		}
	}
}
