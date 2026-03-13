package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	defaultPort        = "8080"
	defaultJWTSecret   = "change-this-secret-in-production"
	defaultUsersFile   = "data/users.json"
	defaultTokenExpiry = 24 * time.Hour
)

type user struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	Balance      int64     `json:"balance"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
}

type userStore struct {
	mu    sync.RWMutex
	path  string
	users []user
}

type authServer struct {
	store     *userStore
	jwtSecret []byte
	tokenTTL  time.Duration
}

type registerRequest struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type addBalanceRequest struct {
	Amount int64 `json:"amount"`
}

type authResponse struct {
	Token string     `json:"token"`
	User  publicUser `json:"user"`
}

type publicUser struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Balance   int64     `json:"balance"`
	CreatedAt time.Time `json:"created_at"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func main() {
	port := envOrDefault("PORT", defaultPort)
	usersPath := envOrDefault("USERS_FILE", defaultUsersFile)
	jwtSecret := envOrDefault("JWT_SECRET", defaultJWTSecret)

	store, err := newUserStore(usersPath)
	if err != nil {
		log.Fatalf("failed to initialize user store: %v", err)
	}

	server := &authServer{
		store:     store,
		jwtSecret: []byte(jwtSecret),
		tokenTTL:  defaultTokenExpiry,
	}

	log.Printf("auth server listening on :%s", port)
	if jwtSecret == defaultJWTSecret {
		log.Printf("warning: using default JWT secret; set JWT_SECRET in production")
	}

	if err := http.ListenAndServe(":"+port, server.routes()); err != nil {
		log.Fatalf("server stopped: %v", err)
	}
}

func (s *authServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/api/auth/register", s.handleRegister)
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/me", s.handleMe)
	mux.HandleFunc("/api/users/balance/add", s.handleAddBalance)
	return mux
}

func (s *authServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *authServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}

	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Email = normalizeEmail(req.Email)

	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "name is required"})
		return
	}
	if req.Email == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "email is required"})
		return
	}
	if len(req.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "password must be at least 8 characters"})
		return
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to hash password"})
		return
	}

	newUser := user{
		ID:           newID(),
		Name:         req.Name,
		Email:        req.Email,
		Balance:      0,
		PasswordHash: string(passwordHash),
		CreatedAt:    time.Now().UTC(),
	}

	if err := s.store.createUser(newUser); err != nil {
		switch {
		case errors.Is(err, errUserExists):
			writeJSON(w, http.StatusConflict, errorResponse{Error: "email already registered"})
		default:
			writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to create user"})
		}
		return
	}

	token, err := s.createToken(newUser)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to create token"})
		return
	}

	writeJSON(w, http.StatusCreated, authResponse{
		Token: token,
		User:  toPublicUser(newUser),
	})
}

func (s *authServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}

	req.Email = normalizeEmail(req.Email)
	if req.Email == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "email and password are required"})
		return
	}

	existingUser, ok := s.store.findByEmail(req.Email)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid email or password"})
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(existingUser.PasswordHash), []byte(req.Password)); err != nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid email or password"})
		return
	}

	token, err := s.createToken(existingUser)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to create token"})
		return
	}

	writeJSON(w, http.StatusOK, authResponse{
		Token: token,
		User:  toPublicUser(existingUser),
	})
}

func (s *authServer) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}

	tokenString, err := bearerToken(r.Header.Get("Authorization"))
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: err.Error()})
		return
	}

	userID, err := s.parseToken(tokenString)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid token"})
		return
	}

	existingUser, ok := s.store.findByID(userID)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "user not found"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]publicUser{
		"user": toPublicUser(existingUser),
	})
}

func (s *authServer) handleAddBalance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}

	tokenString, err := bearerToken(r.Header.Get("Authorization"))
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: err.Error()})
		return
	}

	userID, err := s.parseToken(tokenString)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid token"})
		return
	}

	var req addBalanceRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}

	if req.Amount <= 0 {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "amount must be greater than 0"})
		return
	}

	updatedUser, err := s.store.addBalance(userID, req.Amount)
	if err != nil {
		switch {
		case errors.Is(err, errUserNotFound):
			writeJSON(w, http.StatusNotFound, errorResponse{Error: "user not found"})
		default:
			writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to update balance"})
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]publicUser{
		"user": toPublicUser(updatedUser),
	})
}

func newUserStore(path string) (*userStore, error) {
	store := &userStore{path: path}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}

	if err := store.load(); err != nil {
		return nil, err
	}

	return store, nil
}

func (s *userStore) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	bytes, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.users = []user{}
			return nil
		}
		return err
	}

	if len(bytes) == 0 {
		s.users = []user{}
		return nil
	}

	var users []user
	if err := json.Unmarshal(bytes, &users); err != nil {
		return err
	}

	s.users = users
	return nil
}

var errUserExists = errors.New("user already exists")
var errUserNotFound = errors.New("user not found")

func (s *userStore) createUser(newUser user) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existingUser := range s.users {
		if existingUser.Email == newUser.Email {
			return errUserExists
		}
	}

	s.users = append(s.users, newUser)
	return s.saveLocked()
}

func (s *userStore) findByEmail(email string) (user, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, existingUser := range s.users {
		if existingUser.Email == email {
			return existingUser, true
		}
	}

	return user{}, false
}

func (s *userStore) findByID(id string) (user, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, existingUser := range s.users {
		if existingUser.ID == id {
			return existingUser, true
		}
	}

	return user{}, false
}

func (s *userStore) addBalance(id string, amount int64) (user, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.users {
		if s.users[i].ID == id {
			s.users[i].Balance += amount
			if err := s.saveLocked(); err != nil {
				return user{}, err
			}
			return s.users[i], nil
		}
	}

	return user{}, errUserNotFound
}

func (s *userStore) saveLocked() error {
	payload, err := json.MarshalIndent(s.users, "", "  ")
	if err != nil {
		return err
	}

	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, payload, 0600); err != nil {
		return err
	}

	return os.Rename(tmpPath, s.path)
}

func (s *authServer) createToken(user user) (string, error) {
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"sub":   user.ID,
		"email": user.Email,
		"exp":   now.Add(s.tokenTTL).Unix(),
		"iat":   now.Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(s.jwtSecret)
}

func (s *authServer) parseToken(tokenString string) (string, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %s", token.Method.Alg())
		}
		return s.jwtSecret, nil
	})
	if err != nil || !token.Valid {
		return "", errors.New("invalid token")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", errors.New("invalid token claims")
	}

	subject, ok := claims["sub"].(string)
	if !ok || subject == "" {
		return "", errors.New("missing subject")
	}

	return subject, nil
}

func decodeJSON(r *http.Request, dst interface{}) error {
	defer r.Body.Close()

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(dst); err != nil {
		return errors.New("invalid JSON payload")
	}

	if decoder.More() {
		return errors.New("invalid JSON payload")
	}

	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
}

func bearerToken(header string) (string, error) {
	if header == "" {
		return "", errors.New("missing authorization header")
	}

	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", errors.New("invalid authorization header")
	}

	return strings.TrimSpace(parts[1]), nil
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func toPublicUser(user user) publicUser {
	return publicUser{
		ID:        user.ID,
		Name:      user.Name,
		Email:     user.Email,
		Balance:   user.Balance,
		CreatedAt: user.CreatedAt,
	}
}

func newID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("user_%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
