package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

type ownerReloginFixture struct {
	t          *testing.T
	modern     bool
	captcha    bool
	secondStep bool
	origin     string
	mu         sync.Mutex
	next       int
	sessions   map[string]bool
	refreshes  map[string]bool
	access     map[string]bool
	challenges map[string]bool
	loginCount int
	logouts    int
	rotations  int
}

func (fixture *ownerReloginFixture) user() map[string]any {
	return map[string]any{"id": 1, "username": "root", "role": 100, "status": 1}
}

func (fixture *ownerReloginFixture) token(prefix string) string {
	fixture.next++
	return prefix + strconv.Itoa(fixture.next)
}

func (fixture *ownerReloginFixture) respond(w http.ResponseWriter, status int, success bool, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": success, "data": data})
}

func (fixture *ownerReloginFixture) issue(w http.ResponseWriter) {
	if fixture.modern {
		refresh, access := fixture.token("refresh-"), fixture.token("expired-access-")
		fixture.refreshes[refresh] = true
		fixture.access[access] = false
		http.SetCookie(w, &http.Cookie{Name: "newapi_refresh", Value: refresh, Path: "/api/user/auth", HttpOnly: true})
		fixture.respond(w, http.StatusOK, true, map[string]any{"access_token": access, "user": fixture.user()})
		return
	}
	session := fixture.token("legacy-")
	fixture.sessions[session] = true
	http.SetCookie(w, &http.Cookie{Name: "newapi_session", Value: session, Path: "/", HttpOnly: true})
	fixture.respond(w, http.StatusOK, true, map[string]any{"id": 1})
}

func (fixture *ownerReloginFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	for _, cookie := range r.Cookies() {
		if cookie.Name == ownerCookieName {
			fixture.t.Error("owner browser cookie was forwarded to the NewAPI fixture")
		}
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/status":
		fixture.respond(w, http.StatusOK, true, map[string]any{
			"turnstile_check": fixture.captcha, "turnstile_site_key": "fixture-public-site-key",
		})
	case "GET /api/user/login/encryption-key":
		if !fixture.modern {
			http.NotFound(w, r)
		} else {
			fixture.respond(w, http.StatusOK, true, map[string]any{"enabled": false})
		}
	case "POST /api/user/login":
		var input struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || input.Username != "root" || input.Password != "fixture-password" ||
			fixture.captcha && r.URL.Query().Get("turnstile") != "fixture-captcha" {
			fixture.respond(w, http.StatusUnauthorized, false, nil)
			return
		}
		fixture.loginCount++
		if fixture.secondStep {
			challenge := fixture.token("flow-")
			fixture.challenges[challenge] = true
			if fixture.modern {
				fixture.respond(w, http.StatusOK, true, map[string]any{
					"require_verification": true, "flow_token": challenge,
					"methods": []any{map[string]any{"method": "2fa", "available": true}},
				})
			} else {
				http.SetCookie(w, &http.Cookie{Name: "legacy_challenge", Value: challenge, Path: "/api/user/login", HttpOnly: true})
				fixture.respond(w, http.StatusOK, true, map[string]any{"require_2fa": true})
			}
			return
		}
		fixture.issue(w)
	case "POST /api/user/login/2fa", "POST /api/user/login/verify":
		var input struct {
			FlowToken string `json:"flow_token"`
			Method    string `json:"method"`
			Code      string `json:"code"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || input.Code != "fixture-code" {
			fixture.respond(w, http.StatusUnauthorized, false, nil)
			return
		}
		challenge := input.FlowToken
		if fixture.modern {
			if r.URL.Path != "/api/user/login/verify" || input.Method != "2fa" {
				fixture.respond(w, http.StatusBadRequest, false, nil)
				return
			}
		} else {
			cookie, err := r.Cookie("legacy_challenge")
			if err != nil || r.URL.Path != "/api/user/login/2fa" {
				fixture.respond(w, http.StatusUnauthorized, false, nil)
				return
			}
			challenge = cookie.Value
		}
		if !fixture.challenges[challenge] {
			fixture.respond(w, http.StatusUnauthorized, false, nil)
			return
		}
		delete(fixture.challenges, challenge)
		fixture.issue(w)
	case "GET /api/user/self":
		authenticated := false
		if fixture.modern {
			authenticated = fixture.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		} else if cookie, err := r.Cookie("newapi_session"); err == nil {
			authenticated = fixture.sessions[cookie.Value]
		}
		if !authenticated || r.Header.Get("New-Api-User") != "1" {
			fixture.respond(w, http.StatusUnauthorized, false, nil)
			return
		}
		fixture.respond(w, http.StatusOK, true, fixture.user())
	case "POST /api/user/auth/refresh":
		cookie, err := r.Cookie("newapi_refresh")
		if !fixture.modern || err != nil || !fixture.refreshes[cookie.Value] ||
			r.Header.Get("Origin") != fixture.origin || r.Header.Get("Authorization") != "" {
			fixture.respond(w, http.StatusUnauthorized, false, nil)
			return
		}
		access := fixture.token("valid-access-")
		fixture.access[access] = true
		fixture.rotations++
		fixture.respond(w, http.StatusOK, true, map[string]any{"access_token": access, "user": fixture.user()})
	case "GET /api/user/logout":
		if fixture.modern {
			fixture.t.Error("modern session used legacy logout")
		}
		if cookie, err := r.Cookie("newapi_session"); err == nil {
			delete(fixture.sessions, cookie.Value)
		}
		fixture.logouts++
		fixture.respond(w, http.StatusOK, true, nil)
	case "POST /api/user/auth/logout":
		if !fixture.modern || r.Header.Get("Origin") != fixture.origin {
			fixture.t.Error("modern logout did not retain configured NewAPI origin")
		}
		if cookie, err := r.Cookie("newapi_refresh"); err == nil {
			delete(fixture.refreshes, cookie.Value)
		}
		delete(fixture.access, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		fixture.logouts++
		fixture.respond(w, http.StatusOK, true, nil)
	default:
		fixture.t.Errorf("unexpected fixture request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func ownerReloginRequest(t *testing.T, client *http.Client, method, target, csrf string, value any) (int, json.RawMessage) {
	t.Helper()
	var body io.Reader
	if value != nil {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if value != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, encoded
}

func TestOwnerNewAPILogoutAndReloginWithUnchangedCredentials(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, modern := range []bool{false, true} {
		for _, secondStep := range []bool{false, true} {
			name := fmt.Sprintf("modern_%t_captcha_and_2fa_%t", modern, secondStep)
			t.Run(name, func(t *testing.T) {
				fixture := &ownerReloginFixture{
					t: t, modern: modern, captcha: secondStep, secondStep: secondStep,
					sessions: map[string]bool{}, refreshes: map[string]bool{}, access: map[string]bool{}, challenges: map[string]bool{},
				}
				upstream := httptest.NewServer(fixture)
				defer upstream.Close()
				fixture.origin = upstream.URL
				origin, err := url.Parse(upstream.URL)
				if err != nil {
					t.Fatal(err)
				}
				service := &dashboardService{config: Config{Mode: "live", NewAPIUpstream: origin}}
				service.ownerAuth = newOwnerAuth(service)
				service.ownerAuth.secureMode = "false"
				router := gin.New()
				router.Use(ownerAuthMiddleware(service))
				registerOwnerAuthRoutes(router, service)
				owner := httptest.NewServer(router)
				defer owner.Close()
				jar, err := cookiejar.New(nil)
				if err != nil {
					t.Fatal(err)
				}
				client := &http.Client{Jar: jar}
				for round := 0; round < 2; round++ {
					// A distinct native-site caller proves the same fixture credentials
					// remain accepted before each site-admin login.
					nativeJar, err := cookiejar.New(nil)
					if err != nil {
						t.Fatal(err)
					}
					native := &http.Client{Jar: nativeJar}
					nativeURL := upstream.URL + "/api/user/login"
					if secondStep {
						nativeURL += "?turnstile=fixture-captcha"
					}
					status, data := ownerReloginRequest(t, native, http.MethodPost, nativeURL, "", map[string]any{
						"username": "root", "password": "fixture-password",
					})
					var nativeResult ownerNewAPIEnvelope
					if status != http.StatusOK || json.Unmarshal(data, &nativeResult) != nil || !nativeResult.Success {
						t.Fatalf("native-site credential control failed in round %d: status=%d", round+1, status)
					}
					status, data = ownerReloginRequest(t, client, http.MethodGet, owner.URL+"/api/auth/session", "", nil)
					var session struct {
						Success bool `json:"success"`
						Data    struct {
							Authenticated        bool   `json:"authenticated"`
							CSRF                 string `json:"csrf_token"`
							RequiresVerification bool   `json:"requires_verification"`
							ChallengeID          string `json:"challenge_id"`
						} `json:"data"`
					}
					if status != http.StatusOK || json.Unmarshal(data, &session) != nil ||
						!session.Success || session.Data.Authenticated || len(session.Data.CSRF) < 32 {
						t.Fatalf("round %d anonymous session is not usable: status=%d %s", round+1, status, data)
					}
					payload := map[string]any{"username": "root", "password": "fixture-password"}
					if secondStep {
						payload["captcha_token"] = "fixture-captcha"
					}
					status, data = ownerReloginRequest(t, client, http.MethodPost, owner.URL+"/api/auth/login", session.Data.CSRF, payload)
					if status != http.StatusOK || json.Unmarshal(data, &session) != nil || !session.Success {
						t.Fatalf("round %d site-admin login rejected native-accepted credentials: status=%d %s", round+1, status, data)
					}
					if secondStep {
						if !session.Data.RequiresVerification || session.Data.ChallengeID == "" {
							t.Fatalf("round %d omitted native 2FA challenge", round+1)
						}
						status, data = ownerReloginRequest(t, client, http.MethodPost, owner.URL+"/api/auth/verify", session.Data.CSRF, map[string]any{
							"challenge_id": session.Data.ChallengeID, "method": "2fa", "code": "fixture-code",
						})
						if status != http.StatusOK || json.Unmarshal(data, &session) != nil || !session.Success {
							t.Fatalf("round %d site-admin native verification failed: status=%d %s", round+1, status, data)
						}
					}
					if !session.Data.Authenticated {
						t.Fatalf("round %d did not authenticate after all native checks", round+1)
					}
					status, data = ownerReloginRequest(t, client, http.MethodPost, owner.URL+"/api/auth/logout", session.Data.CSRF, nil)
					if status != http.StatusOK {
						t.Fatalf("round %d logout failed: status=%d %s", round+1, status, data)
					}
				}
				fixture.mu.Lock()
				defer fixture.mu.Unlock()
				if fixture.loginCount != 4 || fixture.logouts != 2 || modern && fixture.rotations != 2 {
					t.Fatalf("authentication flow was not fully exercised: logins=%d logouts=%d refreshes=%d",
						fixture.loginCount, fixture.logouts, fixture.rotations)
				}
			})
		}
	}
}

func TestOwnerLoginDistinguishesOperationalRejectionsWithoutLeakingSecrets(t *testing.T) {
	cases := []struct {
		name, body, code string
		upstream, status int
	}{
		{"missing endpoint", `{"success":false}`, "newapi_login_endpoint", 404, 502},
		{"wrong method", `{"success":false}`, "newapi_login_endpoint", 405, 502},
		{"redirect", `{"success":false}`, "newapi_login_endpoint", 302, 502},
		{"HTML redirect", `<html>Moved temporarily</html>`, "newapi_login_endpoint", 302, 502},
		{"password disabled", `{"success":false,"message":"Password login has been disabled by administrator"}`, "newapi_password_login_disabled", 200, 503},
		{"database", `{"success":false,"message":[{"key":"Database error, please contact the administrator","params":{"dsn":"mysql://root:db-secret@db","token":"hidden-refresh-token"}}]}`, "newapi_login_database", 200, 503},
		{"invalid parameters", `{"success":false,"message":{"key":"Invalid parameters","params":{"username":"private_user","password":"fixture-password"}}}`, "newapi_login_parameters", 200, 502},
		{"captcha", `{"success":false,"message":"Turnstile token is empty"}`, "newapi_login_captcha", 200, 400},
		{"credentials", `{"success":false,"message":"Username or password is incorrect, or user has been banned"}`, "newapi_login_rejected", 200, 401},
		{"unknown private reason", `{"success":false,"message":"private_user fixture-password db-secret hidden-refresh-token Bearer hidden-session"}`, "newapi_login_rejected", 200, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, `{"success":true,"data":{"turnstile_check":false}}`)
				case "/api/user/login/encryption-key":
					fmt.Fprint(w, `{"success":true,"data":{"enabled":false}}`)
				case "/api/user/login":
					if tc.upstream == http.StatusFound {
						w.Header().Set("Location", "https://not-the-configured-origin.example/login")
					}
					w.WriteHeader(tc.upstream)
					fmt.Fprint(w, tc.body)
				default:
					t.Errorf("unexpected authentication request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer upstream.Close()
			origin, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			service := &dashboardService{config: Config{Mode: "live", NewAPIUpstream: origin}}
			router := gin.New()
			registerOwnerAuthRoutes(router, service)
			owner := httptest.NewServer(router)
			defer owner.Close()
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Jar: jar}
			_, data := ownerReloginRequest(t, client, http.MethodGet, owner.URL+"/api/auth/session", "", nil)
			var session struct {
				Data struct {
					CSRF string `json:"csrf_token"`
				} `json:"data"`
			}
			if err := json.Unmarshal(data, &session); err != nil {
				t.Fatal(err)
			}
			var captured bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&captured)
			defer log.SetOutput(previous)
			status, data := ownerReloginRequest(t, client, http.MethodPost, owner.URL+"/api/auth/login", session.Data.CSRF,
				map[string]string{"username": "private_user", "password": "fixture-password"})
			var result struct {
				Error string `json:"error"`
				Code  string `json:"code"`
			}
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if status != tc.status || result.Code != tc.code {
				t.Fatalf("upstream rejection was misreported: status=%d code=%q want=%d/%s", status, result.Code, tc.status, tc.code)
			}
			logCode := tc.code
			if tc.name == "credentials" {
				logCode = "newapi_credentials_rejected"
			}
			if !strings.Contains(captured.String(), "owner_login_rejected") ||
				!strings.Contains(captured.String(), "origin="+upstream.URL) ||
				!strings.Contains(captured.String(), "reason="+logCode) {
				t.Fatal("login diagnostic did not identify the effective origin and safe failure category")
			}
			for _, secret := range []string{"private_user", "fixture-password", "db-secret", "hidden-refresh-token", "Bearer hidden-session"} {
				if strings.Contains(string(data), secret) || strings.Contains(captured.String(), secret) {
					t.Fatal("upstream authentication detail leaked through the diagnostic")
				}
			}
		})
	}
}
