package server

import (
	"strings"
	"testing"

	"sentinela/internal/report"
)

// avisosDisco manda um relatório por uso (em GB, num disco de 100) e conta os avisos de disco gravados.
func avisosDisco(t *testing.T, a *App, usos ...float64) (n int) {
	t.Helper()
	for _, u := range usos {
		enviaRelatorio(t, a, report.Report{DiskUsedGB: u, DiskTotalGB: 100})
	}
	a.store.View(func(d *Data) {
		for _, e := range d.Events {
			if e.Kind == "alert" && strings.Contains(e.Detail, "disco /") {
				n++
			}
		}
	})
	return n
}

func TestDiscoOscilandoAvisaUmaVez(t *testing.T) {
	a, _ := appRelatorio(t, true)
	if n := avisosDisco(t, a, 80, 89.5, 90.5, 89.5, 90.5, 86, 91); n != 1 {
		t.Fatalf("avisos: %d, quer 1", n)
	}
}

func TestDiscoAvisaDeNovoDepoisDeEsvaziar(t *testing.T) {
	a, _ := appRelatorio(t, true)
	if n := avisosDisco(t, a, 80, 91, 84, 91); n != 2 {
		t.Fatalf("avisos: %d, quer 2", n)
	}
}

func TestDiscoPrimeiroRelatorioCheioNaoAvisa(t *testing.T) {
	a, _ := appRelatorio(t, true)
	if n := avisosDisco(t, a, 95, 89, 95); n != 0 {
		t.Fatalf("avisos: %d, quer 0", n)
	}
}

// Um relatório sem o tamanho do disco não conta como disco vazio.
func TestDiscoLeituraFalhaNaoRearma(t *testing.T) {
	a, _ := appRelatorio(t, true)
	avisosDisco(t, a, 80, 91)
	enviaRelatorio(t, a, report.Report{})
	if n := avisosDisco(t, a, 91); n != 1 {
		t.Fatalf("avisos: %d, quer 1", n)
	}
}
