package report

import (
	"fmt"
	"net/netip"
	"net/url"
)

// CheckPanelURL recusa um endereço do painel pelo qual o token do agente iria sem TLS.
// http:// só para a própria máquina (desenvolvimento). Painel e agente usam a mesma regra:
// o painel não instala um agente que se recusaria a subir.
func CheckPanelURL(raw string) error {
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "https" {
		return nil
	}
	if err == nil && u.Scheme == "http" {
		if ip, e := netip.ParseAddr(u.Hostname()); u.Hostname() == "localhost" || (e == nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("endereço do painel %q recusado: use https://", raw)
}
