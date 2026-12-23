package web

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
)

// Opt-in: Chrome is not a Go test dependency. CI also runs this explicitly.
func TestBrowserWorkflowRegression(t *testing.T) {
	t.Parallel()
	if os.Getenv("HUNTDECK_BROWSER_TESTS") != "1" {
		t.Skip("set HUNTDECK_BROWSER_TESTS=1 to run Chrome UI regression tests")
	}
	path, err := browser.Find("")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, err := browser.Start(ctx, browser.Options{Path: path, Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	p, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnv(t)
	e.addReports(t)
	visit := func(path, ready string) {
		t.Helper()
		if err := p.Navigate(ctx, e.srv.URL+path); err != nil {
			t.Fatal(err)
		}
		if _, err := p.WaitFor(ctx, ready, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	eval := func(js string) {
		t.Helper()
		if err := p.Eval(ctx, js, nil); err != nil {
			t.Fatal(err)
		}
	}
	visit("/programs/fake/acme?tab=scope", `document.querySelector('form[action$="/scope/add"]') && 'ready'`)
	eval(`(()=>{const f=document.querySelector('form[action$="/scope/add"]');f.querySelector('[name=identifier]').value='local.example.net';f.requestSubmit()})()`)
	if _, err := p.WaitFor(ctx, `document.body.innerText.includes('local.example.net') && document.querySelector('form[action$="/edit"]') && 'saved'`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, width := range []int{1400, 390} {
		if err := p.SetViewport(ctx, width, 900); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := p.Eval(ctx, `(()=>{const rows=[...document.querySelectorAll('.scope-table tbody tr')];return rows.length>1&&rows.every(r=>r.cells.length===rows[0].cells.length)})()`, &ok); err != nil || !ok {
			t.Fatalf("scope table columns at %d: %v", width, err)
		}
	}
	visit("/settings/portability", `document.querySelector('textarea[name=data]') && 'ready'`)
	eval(`(()=>{const f=document.querySelector('form[action$="/import"]');f.querySelector('textarea').value='{"format":"huntdeck-portable","version":1,"saved_views":[{"name":"Browser preview","page":"/programs","query":"q=acme"}]}';f.requestSubmit(f.querySelector('[name=preview]'))})()`)
	if _, err := p.WaitFor(ctx, `document.body.textContent.includes('nothing saved') && 'preview'`, 10*time.Second); err != nil {
		var text string
		_ = p.Eval(ctx, `document.body.innerText.slice(0,2000)`, &text)
		t.Fatalf("%v; synthetic page: %s", err, text)
	}
	views, err := e.store.SavedViews(ctx, "")
	if err != nil || len(views) != 0 {
		t.Fatal("browser preview wrote data")
	}
	visit("/recon", `document.querySelector('[data-palette-open]') && 'ready'`)
	eval(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'k',ctrlKey:true,bubbles:true}))`)
	eval(`(()=>{const i=document.querySelector('#palette-q');i.value='acme';i.dispatchEvent(new Event('input',{bubbles:true}))})()`)
	if _, err := p.WaitFor(ctx, `document.querySelector('#palette-list li') && 'hits'`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	eval(`document.querySelector('dialog.palette').close()`)
	// Domain scans use the same program/job pipeline, never run any tools in a UI test.
	eval(`(()=>{const f=document.querySelector('form[action="/recon/domains"]');f.closest('details')?.setAttribute('open','');f.querySelector('[name=domains]').value='example.com\nexample.net';f.querySelector('[name=directory]').value='browser-recon';f.querySelector('[name=authorized]').checked=true;f.requestSubmit()})()`)
	if _, err := p.WaitFor(ctx, `document.body.textContent.includes('browser-recon') && 'queued'`, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	visit("/reports/import", `document.querySelector('textarea[name=data]') && 'ready'`)
	eval(`(()=>{const f=document.querySelector('form[action="/reports/import"]');f.querySelector('textarea').value='[{"platform":"independent","program":"Acme","title":"Browser import","state":"accepted","severity":"medium","submitted":"2026-01-15"}]';f.requestSubmit(f.querySelector('[name=preview]'))})()`)
	if _, err := p.WaitFor(ctx, `document.body.textContent.includes('Nothing saved') && document.querySelector('table.rlist .rstate') && 'report preview'`, 10*time.Second); err != nil {
		var text string
		_ = p.Eval(ctx, `document.body.innerText.slice(0,2000)`, &text)
		t.Fatalf("%v; synthetic page: %s", err, text)
	}
	visit("/programs/fake/acme/recon/preview", `document.body.textContent.includes('Recon preview') && 'ready'`)
	var count string
	if err := p.Eval(ctx, `String(document.querySelectorAll('form[action="/recon/start"]').length)`, &count); err != nil || count != strconv.Itoa(1) {
		t.Fatalf("preview queue form: %s %v", count, err)
	}
}
