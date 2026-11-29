package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type ownerTestSession struct {
	cookie *http.Cookie
	csrf   string
}

func loginOwnerTestSession(t *testing.T, router http.Handler) ownerTestSession {
	t.Helper()
	readSession := func(response *httptest.ResponseRecorder, authenticated bool) ownerTestSession {
		t.Helper()
		var body struct {
			Success bool `json:"success"`
			Data    struct {
				Authenticated bool   `json:"authenticated"`
				CSRF          string `json:"csrf_token"`
			} `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
			!body.Success || body.Data.Authenticated != authenticated || len(body.Data.CSRF) < 32 {
			t.Fatalf("owner session response = %d %s", response.Code, response.Body.String())
		}
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == ownerCookieName {
				if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
					t.Fatal("owner session cookie lost browser protections")
				}
				return ownerTestSession{cookie: cookie, csrf: body.Data.CSRF}
			}
		}
		t.Fatal("owner session cookie is missing")
		return ownerTestSession{}
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/auth/session", nil))
	anonymous := readSession(response, false)
	request := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"root","password":"123456"}`))
	request.Header.Set("Content-Type", "application/json")
	anonymous.authorize(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	authenticated := readSession(response, true)
	if authenticated.cookie.Value == anonymous.cookie.Value || authenticated.csrf == anonymous.csrf {
		t.Fatal("owner login did not rotate the anonymous session and CSRF token")
	}
	return authenticated
}

func (session ownerTestSession) authorize(request *http.Request) {
	request.AddCookie(session.cookie)
	request.Header.Set("X-CSRF-Token", session.csrf)
}

func (session ownerTestSession) handler(router http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		session.authorize(request)
		router.ServeHTTP(w, request)
	})
}

func ownerTestNewAPIUpstream(t *testing.T) *url.URL {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/api/status":
			_, _ = w.Write([]byte(`{"success":true,"data":{"turnstile_check":false}}`))
		case request.Method == http.MethodGet && request.URL.Path == "/api/user/login/encryption-key":
			_, _ = w.Write([]byte(`{"success":true,"data":{"enabled":false}}`))
		case request.Method == http.MethodPost && request.URL.Path == "/api/user/login":
			var credentials struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if json.NewDecoder(request.Body).Decode(&credentials) != nil ||
				credentials.Username != "root" || credentials.Password != "123456" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "newapi_session", Value: "owner-fixture", Path: "/", HttpOnly: true})
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":1}}`))
		case request.Method == http.MethodGet && request.URL.Path == "/api/user/self":
			cookie, err := request.Cookie("newapi_session")
			if err != nil || cookie.Value != "owner-fixture" || request.Header.Get("New-Api-User") != "1" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":1,"username":"root","role":100,"status":1}}`))
		default:
			t.Errorf("unexpected owner authentication request: %s %s", request.Method, request.URL.Path)
			http.NotFound(w, request)
		}
	}))
	t.Cleanup(upstream.Close)
	origin, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	return origin
}
