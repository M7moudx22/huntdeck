package bugcrowd

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// oktaSite is Bugcrowd's sign-in as Chrome meets it, on one server: the
// site on 127.0.0.1, Okta on localhost. Okta asks for a passkey first
// (failing, as it does in a browser that has none), then offers the
// methods to pick from as its classic widget lays them out.
func oktaSite(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><title>Sign In</title><body><div class="okta-sign-in">%s</div></body>`, body)
	}
	row := func(name, key, href string) string {
		return `<div class="authenticator-row clearfix"><div class="authenticator-description"><h3 class="authenticator-label">` + name +
			`</h3></div><div class="authenticator-button" data-se="` + key + `"><a class="button select-factor link-button" data-se="button" href="` + href + `">Select</a></div></div>`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		host, port, _ := net.SplitHostPort(r.Host)
		if r.URL.Path != "/favicon.ico" {
			mu.Lock()
			seen = append(seen, host+r.URL.Path)
			mu.Unlock()
		}
		okta := "http://localhost:" + port
		switch {
		case host == "127.0.0.1" && r.URL.Path == "/user/sign_in":
			http.Redirect(w, r, okta+"/signin", http.StatusFound)
		case host == "127.0.0.1":
			page(w, `<h1>Dashboard</h1>`)
		case r.URL.Path == "/signin":
			page(w, `<form method="post" action="/password"><input name="identifier"><input type="checkbox" name="rememberMe"></form>`)
		case r.URL.Path == "/password":
			page(w, `<form method="post" action="/passkey"><input type="password" name="credentials.passcode"></form>`)
		case r.URL.Path == "/passkey":
			if r.Method == http.MethodPost && r.Form.Get("credentials.passcode") != testPassword {
				page(w, `<div class="o-form-error-container"><div role="alert">Password is incorrect</div></div><form><input type="password" name="credentials.passcode"></form>`)
				return
			}
			page(w, `<h2>Verify with Security Key or Biometric Authenticator</h2>
				<div class="o-form-error-container"><div class="okta-form-infobox-error" role="alert">The operation either timed out or was not allowed.</div></div>
				<button>Retry</button><a href="/cant">Can't verify?</a>
				<a class="link js-switchAuthenticator" data-se="switchAuthenticator" href="/choose">Verify with something else</a>`)
		case r.URL.Path == "/choose":
			page(w, `<h2>Verify it's you with a security method</h2><div class="authenticator-list">`+
				row("Security Key or Biometric Authenticator", "webauthn", "/passkey")+row("Bugcrowd Legacy OTP", "custom_otp", "/code")+`</div>`)
		case r.URL.Path == "/code":
			page(w, `<form method="post" action="/done"><input name="credentials.passcode"></form>`)
		case r.URL.Path == "/done":
			now := time.Now()
			cur, _ := totp.Code(testSecret, now)
			prev, _ := totp.Code(testSecret, now.Add(-totp.Period))
			if c := r.Form.Get("credentials.passcode"); c != cur && c != prev {
				page(w, `<div class="o-form-error-container"><div role="alert">Invalid code</div></div><form><input name="credentials.passcode"></form>`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "_bugcrowd_session", Value: "s1", Path: "/"})
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// Okta asking for a passkey first: the login verifies with something
// else, picks the authenticator app (Bugcrowd Legacy OTP) and types its
// code.
func TestBrowserLoginSwitchesFromPasskey(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}
	srv, seen := oktaSite(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	host := weblogin.NewHost(weblogin.Chrome{Headless: true})
	defer func() { _ = host.Close() }()
	jar, _ := cookiejar.New(nil)
	c, err := New(Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret, Browser: host, Jar: jar,
		LoginState: filepath.Join(t.TempDir(), "login.json"), BaseURL: "http://127.0.0.1:" + port,
		IdentityURL: "http://127.0.0.1:" + port, OktaURL: "http://localhost:" + port})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.browserLogin(context.Background()); err != nil {
		t.Fatalf("%v (pages %v)", err, *seen)
	}
	path := strings.Join(*seen, " ")
	if !strings.Contains(path, "localhost/passkey localhost/choose localhost/code localhost/done") {
		t.Errorf("pages %s, want the passkey page, then the choice, the app's code and in", path)
	}
}
