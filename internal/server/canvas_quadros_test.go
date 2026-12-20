package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const quadroOK = `{"title":"Produção","text":"linha 1\nlinha 2","color":"#3fb950","x":10,"y":-20,"w":420,"h":280}`

func quadroDecode(t *testing.T, body []byte) Note {
	t.Helper()
	var n Note
	if err := json.Unmarshal(body, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func netmapNotes(t *testing.T, a *App, sid string) []Note {
	t.Helper()
	w := reqSessao(a.Handler(), "GET", "/api/netmap", sid, "")
	if w.Code != 200 {
		t.Fatalf("netmap: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"notes":`) {
		t.Fatalf("netmap sem o campo notes: %s", w.Body)
	}
	var out struct {
		Canvas struct {
			Notes []Note `json:"notes"`
		} `json:"canvas"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Canvas.Notes
}

func TestQuadrosCriarEditarApagar(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	if n := netmapNotes(t, a, sid); n == nil || len(n) != 0 {
		t.Fatalf("netmap vazio deveria devolver [] (veio %v)", n)
	}
	if strings.Contains(reqSessao(h, "GET", "/api/netmap", sid, "").Body.String(), `"notes":null`) {
		t.Fatal("notes saiu como null")
	}
	w := reqSessao(h, "POST", "/api/canvas/notes", sid, quadroOK)
	if w.Code != 200 {
		t.Fatalf("criar: %d %s", w.Code, w.Body)
	}
	n := quadroDecode(t, w.Body.Bytes())
	if !strings.HasPrefix(n.ID, "note:") || n.Title != "Produção" || n.Text != "linha 1\nlinha 2" || n.W != 420 || n.Y != -20 {
		t.Fatalf("quadro criado errado: %+v", n)
	}
	if got := netmapNotes(t, a, sid); len(got) != 1 || got[0] != n {
		t.Fatalf("netmap: %+v", got)
	}
	// editar
	edit := `{"id":"` + n.ID + `","title":"Staging","text":"","color":"#4cc2ff","x":0,"y":0,"w":500,"h":300}`
	if w = reqSessao(h, "POST", "/api/canvas/notes", sid, edit); w.Code != 200 {
		t.Fatalf("editar: %d %s", w.Code, w.Body)
	}
	if got := netmapNotes(t, a, sid); len(got) != 1 || got[0].Title != "Staging" || got[0].W != 500 || got[0].ID != n.ID {
		t.Fatalf("depois de editar: %+v", got)
	}
	// id inexistente
	if w = reqSessao(h, "POST", "/api/canvas/notes", sid, strings.Replace(edit, n.ID, "note:naoexiste", 1)); w.Code != 404 {
		t.Fatalf("editar inexistente: %d", w.Code)
	}
	if got := netmapNotes(t, a, sid); len(got) != 1 {
		t.Fatalf("404 não pode criar quadro: %+v", got)
	}
	// apagar
	if w = reqSessao(h, "DELETE", "/api/canvas/notes/"+strings.TrimPrefix(n.ID, "note:"), sid, ""); w.Code != 200 {
		t.Fatalf("apagar: %d", w.Code)
	}
	if got := netmapNotes(t, a, sid); got == nil || len(got) != 0 {
		t.Fatalf("depois de apagar: %v", got)
	}
}

func TestQuadrosValidacao(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	com := func(campo, valor string) string { // troca um campo do JSON válido
		var m map[string]any
		json.Unmarshal([]byte(quadroOK), &m)
		var v any
		json.Unmarshal([]byte(valor), &v)
		m[campo] = v
		b, _ := json.Marshal(m)
		return string(b)
	}
	casos := map[string]string{
		"título 61":        com("title", `"`+strings.Repeat("a", 61)+`"`),
		"texto 501":        com("text", `"`+strings.Repeat("a", 501)+`"`),
		"cor sem #":        com("color", `"3fb950"`),
		"cor curta":        com("color", `"#fff"`),
		"cor injetada":     com("color", `"red;x"`),
		"x grande":         com("x", `100001`),
		"y pequeno":        com("y", `-100001`),
		"w pequeno":        com("w", `159`),
		"w grande":         com("w", `6001`),
		"h pequeno":        com("h", `119`),
		"h grande":         com("h", `6001`),
		"w zero":           com("w", `0`),
		"1e999 (infinito)": strings.Replace(quadroOK, `"w":420`, `"w":1e999`, 1),
	}
	for nome, body := range casos {
		if w := reqSessao(h, "POST", "/api/canvas/notes", sid, body); w.Code != 422 && w.Code != 400 {
			t.Errorf("%s: esperava recusa, veio %d", nome, w.Code)
		}
	}
	if got := netmapNotes(t, a, sid); len(got) != 0 {
		t.Fatalf("quadro inválido foi gravado: %+v", got)
	}
	// 422 de verdade nos casos de faixa
	if w := reqSessao(h, "POST", "/api/canvas/notes", sid, com("w", `159`)); w.Code != 422 {
		t.Errorf("w=159: %d", w.Code)
	}
	// limites exatos valem; conta caracteres, não bytes (60 "é" = 120 bytes)
	ok := com("title", `"`+strings.Repeat("é", 60)+`"`)
	ok = strings.Replace(ok, `"w":420`, `"w":160`, 1)
	ok = strings.Replace(ok, `"h":280`, `"h":6000`, 1)
	if w := reqSessao(h, "POST", "/api/canvas/notes", sid, ok); w.Code != 200 {
		t.Errorf("limites exatos: %d %s", w.Code, w.Body)
	}
	if w := reqSessao(h, "POST", "/api/canvas/notes", sid, com("text", `"`+strings.Repeat("ç", 500)+`"`)); w.Code != 200 {
		t.Errorf("500 caracteres multibyte: %d %s", w.Code, w.Body)
	}
}

func TestQuadrosLimiteDe100(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	for i := 0; i < 100; i++ {
		if w := reqSessao(h, "POST", "/api/canvas/notes", sid, quadroOK); w.Code != 200 {
			t.Fatalf("quadro %d: %d %s", i, w.Code, w.Body)
		}
	}
	if w := reqSessao(h, "POST", "/api/canvas/notes", sid, quadroOK); w.Code != 422 {
		t.Fatalf("101º quadro: %d", w.Code)
	}
	// editar continua valendo com a lista cheia
	n := netmapNotes(t, a, sid)[0]
	if w := reqSessao(h, "POST", "/api/canvas/notes", sid, `{"id":"`+n.ID+`","title":"x","text":"","color":"#4cc2ff","x":0,"y":0,"w":200,"h":200}`); w.Code != 200 {
		t.Fatalf("editar com 100: %d", w.Code)
	}
}

func TestQuadrosExigemLogin(t *testing.T) {
	a, h := appSessao(t, t.TempDir())
	if w := reqSessao(h, "POST", "/api/canvas/notes", "", quadroOK); w.Code != 401 {
		t.Fatalf("criar sem login: %d", w.Code)
	}
	if w := reqSessao(h, "POST", "/api/canvas/notes", "sessao-falsa", quadroOK); w.Code != 401 {
		t.Fatalf("criar com sessão falsa: %d", w.Code)
	}
	sid := a.sess.create()
	w := reqSessao(h, "POST", "/api/canvas/notes", sid, quadroOK)
	n := quadroDecode(t, w.Body.Bytes())
	if w = reqSessao(h, "DELETE", "/api/canvas/notes/"+strings.TrimPrefix(n.ID, "note:"), "", ""); w.Code != 401 {
		t.Fatalf("apagar sem login: %d", w.Code)
	}
	if got := netmapNotes(t, a, sid); len(got) != 1 {
		t.Fatalf("o quadro devia continuar: %+v", got)
	}
}

// canvasSalvo devolve o JSON do canvas guardado, para comparar antes e depois.
func canvasSalvo(t *testing.T, a *App) string {
	t.Helper()
	var out []byte
	a.store.View(func(d *Data) { out, _ = json.Marshal(d.canvas()) })
	return string(out)
}

func layoutComQuadro(t *testing.T) (*App, http.Handler, string, Note) {
	t.Helper()
	a, h := appSessao(t, t.TempDir())
	sid := a.sess.create()
	w := reqSessao(h, "POST", "/api/canvas/notes", sid, quadroOK)
	if w.Code != 200 {
		t.Fatalf("criar: %d %s", w.Code, w.Body)
	}
	if w := reqSessao(h, "PUT", "/api/canvas/pos", sid, `{"svc:a":{"x":1,"y":2},"svc:b":{"x":3,"y":4}}`); w.Code != 200 {
		t.Fatalf("pos: %d", w.Code)
	}
	return a, h, sid, quadroDecode(t, w.Body.Bytes())
}

func TestLayoutGravaPosicoesEQuadrosJuntos(t *testing.T) {
	a, h, sid, n := layoutComQuadro(t)
	body := `{"pos":{"svc:a":{"x":100,"y":200},"svc:c":{"x":5,"y":6}},"notes":[{"id":"` + n.ID + `","x":50,"y":60,"w":700,"h":500}]}`
	if w := reqSessao(h, "PUT", "/api/canvas/layout", sid, body); w.Code != 200 {
		t.Fatalf("layout: %d %s", w.Code, w.Body)
	}
	want := n
	want.X, want.Y, want.W, want.H = 50, 60, 700, 500
	if got := netmapNotes(t, a, sid); len(got) != 1 || got[0] != want {
		t.Fatalf("quadro: %+v", got)
	}
	a.store.View(func(d *Data) {
		p := d.canvas().Pos
		if p["svc:a"] != (Point{X: 100, Y: 200}) || p["svc:b"] != (Point{X: 3, Y: 4}) || p["svc:c"] != (Point{X: 5, Y: 6}) {
			t.Fatalf("posições: %+v", p)
		}
	})
}

func TestLayoutResetSoltaONo(t *testing.T) {
	a, h, sid, _ := layoutComQuadro(t)
	if w := reqSessao(h, "PUT", "/api/canvas/layout", sid, `{"pos":{"svc:a":{"x":0,"y":0,"reset":true}},"notes":[]}`); w.Code != 200 {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	a.store.View(func(d *Data) {
		p := d.canvas().Pos
		if _, ok := p["svc:a"]; ok || len(p) != 1 {
			t.Fatalf("posições: %+v", p)
		}
	})
}

func TestLayoutItemInvalidoNaoGravaNada(t *testing.T) {
	a, h, sid, n := layoutComQuadro(t)
	antes := canvasSalvo(t, a)
	bom := `{"id":"` + n.ID + `","x":50,"y":60,"w":700,"h":500}`
	pos := `"pos":{"svc:a":{"x":100,"y":200},"svc:b":{"x":0,"y":0,"reset":true}}`
	casos := map[string]struct {
		body string
		code int
	}{
		"quadro inexistente":  {`{` + pos + `,"notes":[` + bom + `,{"id":"note:naoexiste","x":0,"y":0,"w":300,"h":300}]}`, 404},
		"largura pequena":     {`{` + pos + `,"notes":[{"id":"` + n.ID + `","x":0,"y":0,"w":159,"h":300}]}`, 422},
		"altura grande":       {`{` + pos + `,"notes":[{"id":"` + n.ID + `","x":0,"y":0,"w":300,"h":6001}]}`, 422},
		"quadro fora da área": {`{` + pos + `,"notes":[{"id":"` + n.ID + `","x":100001,"y":0,"w":300,"h":300}]}`, 422},
		"nó fora da área":     {`{"pos":{"svc:a":{"x":1,"y":1},"svc:b":{"x":100001,"y":0}},"notes":[` + bom + `]}`, 422},
		"id de nó inválido":   {`{"pos":{"svc:a":{"x":1,"y":1},"a b":{"x":0,"y":0}},"notes":[` + bom + `]}`, 422},
	}
	for nome, c := range casos {
		if w := reqSessao(h, "PUT", "/api/canvas/layout", sid, c.body); w.Code != c.code {
			t.Errorf("%s: esperava %d, veio %d %s", nome, c.code, w.Code, w.Body)
		}
		if depois := canvasSalvo(t, a); depois != antes {
			t.Fatalf("%s: gravou algo\nantes  %s\ndepois %s", nome, antes, depois)
		}
	}
}

func TestLayoutExigeLogin(t *testing.T) {
	a, h, _, n := layoutComQuadro(t)
	antes := canvasSalvo(t, a)
	body := `{"pos":{"svc:a":{"x":9,"y":9}},"notes":[{"id":"` + n.ID + `","x":0,"y":0,"w":300,"h":300}]}`
	for _, sid := range []string{"", "sessao-falsa"} {
		if w := reqSessao(h, "PUT", "/api/canvas/layout", sid, body); w.Code != 401 {
			t.Fatalf("sid %q: %d", sid, w.Code)
		}
	}
	if canvasSalvo(t, a) != antes {
		t.Fatal("gravou sem login")
	}
}
