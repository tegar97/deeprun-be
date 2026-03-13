package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestRegisterLoginAndMeFlow(t *testing.T) {
	server := newTestServer(t)
	handler := server.routes()

	registerBody := `{"name":"Tegar","email":"tegar@example.com","password":"supersecret"}`
	registerReq := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(registerBody))
	registerRec := httptest.NewRecorder()
	handler.ServeHTTP(registerRec, registerReq)

	if registerRec.Code != http.StatusCreated {
		t.Fatalf("expected register status %d, got %d: %s", http.StatusCreated, registerRec.Code, registerRec.Body.String())
	}

	var registerRes authResponse
	if err := json.Unmarshal(registerRec.Body.Bytes(), &registerRes); err != nil {
		t.Fatalf("failed to decode register response: %v", err)
	}
	if registerRes.Token == "" {
		t.Fatal("expected register token")
	}
	if registerRes.User.Email != "tegar@example.com" {
		t.Fatalf("unexpected registered email: %s", registerRes.User.Email)
	}
	if registerRes.User.Balance != 0 {
		t.Fatalf("expected initial balance 0, got %d", registerRes.User.Balance)
	}

	loginBody := `{"email":"tegar@example.com","password":"supersecret"}`
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(loginBody))
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected login status %d, got %d: %s", http.StatusOK, loginRec.Code, loginRec.Body.String())
	}

	var loginRes authResponse
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginRes); err != nil {
		t.Fatalf("failed to decode login response: %v", err)
	}
	if loginRes.Token == "" {
		t.Fatal("expected login token")
	}
	if loginRes.User.Balance != 0 {
		t.Fatalf("expected login balance 0, got %d", loginRes.User.Balance)
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+loginRes.Token)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)

	if meRec.Code != http.StatusOK {
		t.Fatalf("expected me status %d, got %d: %s", http.StatusOK, meRec.Code, meRec.Body.String())
	}

	var meRes struct {
		User publicUser `json:"user"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meRes); err != nil {
		t.Fatalf("failed to decode me response: %v", err)
	}
	if meRes.User.ID != loginRes.User.ID {
		t.Fatalf("expected me user id %s, got %s", loginRes.User.ID, meRes.User.ID)
	}
	if meRes.User.Balance != 0 {
		t.Fatalf("expected me balance 0, got %d", meRes.User.Balance)
	}
}

func TestRegisterRejectsDuplicateEmail(t *testing.T) {
	server := newTestServer(t)
	handler := server.routes()

	body := `{"name":"Tegar","email":"duplicate@example.com","password":"supersecret"}`

	firstReq := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(body))
	firstRec := httptest.NewRecorder()
	handler.ServeHTTP(firstRec, firstReq)

	secondReq := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(body))
	secondRec := httptest.NewRecorder()
	handler.ServeHTTP(secondRec, secondReq)

	if secondRec.Code != http.StatusConflict {
		t.Fatalf("expected duplicate status %d, got %d: %s", http.StatusConflict, secondRec.Code, secondRec.Body.String())
	}
}

func TestLoginRejectsWrongPassword(t *testing.T) {
	server := newTestServer(t)
	handler := server.routes()

	registerBody := `{"name":"Tegar","email":"wrongpass@example.com","password":"supersecret"}`
	registerReq := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(registerBody))
	registerRec := httptest.NewRecorder()
	handler.ServeHTTP(registerRec, registerReq)

	loginBody := `{"email":"wrongpass@example.com","password":"badpassword"}`
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(loginBody))
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected wrong password status %d, got %d: %s", http.StatusUnauthorized, loginRec.Code, loginRec.Body.String())
	}
}

func TestMeRejectsMissingToken(t *testing.T) {
	server := newTestServer(t)
	handler := server.routes()

	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected missing token status %d, got %d: %s", http.StatusUnauthorized, rec.Code, rec.Body.String())
	}
}

func TestAddBalanceUpdatesAuthenticatedUser(t *testing.T) {
	server := newTestServer(t)
	handler := server.routes()

	registerBody := `{"name":"Tegar","email":"balance@example.com","password":"supersecret"}`
	registerReq := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(registerBody))
	registerRec := httptest.NewRecorder()
	handler.ServeHTTP(registerRec, registerReq)

	if registerRec.Code != http.StatusCreated {
		t.Fatalf("expected register status %d, got %d: %s", http.StatusCreated, registerRec.Code, registerRec.Body.String())
	}

	var registerRes authResponse
	if err := json.Unmarshal(registerRec.Body.Bytes(), &registerRes); err != nil {
		t.Fatalf("failed to decode register response: %v", err)
	}

	addBalanceReq := httptest.NewRequest(http.MethodPost, "/api/users/balance/add", bytes.NewBufferString(`{"amount":5000}`))
	addBalanceReq.Header.Set("Authorization", "Bearer "+registerRes.Token)
	addBalanceRec := httptest.NewRecorder()
	handler.ServeHTTP(addBalanceRec, addBalanceReq)

	if addBalanceRec.Code != http.StatusOK {
		t.Fatalf("expected add balance status %d, got %d: %s", http.StatusOK, addBalanceRec.Code, addBalanceRec.Body.String())
	}

	var addBalanceRes struct {
		User publicUser `json:"user"`
	}
	if err := json.Unmarshal(addBalanceRec.Body.Bytes(), &addBalanceRes); err != nil {
		t.Fatalf("failed to decode add balance response: %v", err)
	}
	if addBalanceRes.User.Balance != 5000 {
		t.Fatalf("expected balance 5000, got %d", addBalanceRes.User.Balance)
	}
}

func TestAddBalanceRejectsNonPositiveAmount(t *testing.T) {
	server := newTestServer(t)
	handler := server.routes()

	registerBody := `{"name":"Tegar","email":"balance2@example.com","password":"supersecret"}`
	registerReq := httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewBufferString(registerBody))
	registerRec := httptest.NewRecorder()
	handler.ServeHTTP(registerRec, registerReq)

	if registerRec.Code != http.StatusCreated {
		t.Fatalf("expected register status %d, got %d: %s", http.StatusCreated, registerRec.Code, registerRec.Body.String())
	}

	var registerRes authResponse
	if err := json.Unmarshal(registerRec.Body.Bytes(), &registerRes); err != nil {
		t.Fatalf("failed to decode register response: %v", err)
	}

	addBalanceReq := httptest.NewRequest(http.MethodPost, "/api/users/balance/add", bytes.NewBufferString(`{"amount":0}`))
	addBalanceReq.Header.Set("Authorization", "Bearer "+registerRes.Token)
	addBalanceRec := httptest.NewRecorder()
	handler.ServeHTTP(addBalanceRec, addBalanceReq)

	if addBalanceRec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid amount status %d, got %d: %s", http.StatusBadRequest, addBalanceRec.Code, addBalanceRec.Body.String())
	}
}

func newTestServer(t *testing.T) *authServer {
	t.Helper()

	store, err := newUserStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatalf("failed to create user store: %v", err)
	}

	return &authServer{
		store:     store,
		jwtSecret: []byte("test-secret"),
		tokenTTL:  time.Hour,
	}
}
