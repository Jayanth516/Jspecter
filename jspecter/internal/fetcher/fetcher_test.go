package fetcher

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGetSendsHeadersAndReturnsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") != "1" {
			w.WriteHeader(400)
			return
		}
		w.Write([]byte("var a=1;"))
	}))
	defer srv.Close()
	c, err := New(Options{Headers: map[string]string{"X-Test": "1"}, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Get(context.Background(), srv.URL)
	if err != nil || r.Status != 200 || string(r.Body) != "var a=1;" {
		t.Fatalf("unexpected: %v %+v", err, r)
	}
}

func TestNon200IsNotAnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c, _ := New(Options{})
	r, err := c.Get(context.Background(), srv.URL)
	if err != nil || r.Status != 404 {
		t.Fatalf("404 must be returned as a status, got %v %+v", err, r)
	}
}

func TestTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("a", 100)))
	}))
	defer srv.Close()
	c, _ := New(Options{MaxBytes: 10})
	if _, err := c.Get(context.Background(), srv.URL); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestOutOfScopeRedirectNotFollowed(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("secret page"))
	}))
	defer other.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer src.Close()
	c, _ := New(Options{FollowRedirects: true, InScope: func(string) bool { return false }})
	r, err := c.Get(context.Background(), src.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != http.StatusFound || strings.Contains(string(r.Body), "secret page") {
		t.Fatalf("out-of-scope redirect must not be followed, got %d %q", r.Status, r.Body)
	}
}
