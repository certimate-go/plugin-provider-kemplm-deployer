package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDeployUpsertsAndDoesNotUploadAfterFailedListing(t *testing.T) {
	payload := fixture(t)
	var installed atomic.Bool
	var uploads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accessv2" || r.Method != http.MethodPost {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request struct {
			Command  string `json:"cmd"`
			Key      string `json:"apikey"`
			Name     string `json:"cert"`
			Material string `json:"data"`
			Replace  *int   `json:"replace"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Key != "correct" {
			_, _ = io.WriteString(w, `{"status":"fail","message":"included-key"}`)
			return
		}
		switch request.Command {
		case "listcert":
			if installed.Load() {
				_, _ = io.WriteString(w, `{"status":"ok","cert":[{"name":"fixture.example"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"status":"ok","cert":[]}`)
			}
		case "addcert":
			wantReplace := 0
			if installed.Load() {
				wantReplace = 1
			}
			if request.Replace == nil || *request.Replace != wantReplace || request.Name != "fixture.example" {
				t.Error("certificate name or replace flag incorrect")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pem, err := base64.StdEncoding.DecodeString(request.Material)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, err := tls.X509KeyPair(pem, pem); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uploads.Add(1)
			installed.Store(true)
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	for _, key := range []string{"incorrect", "correct", "correct"} {
		req := fixtureRequest(t, &payload, map[string]any{"serverUrl": server.URL, "apiKey": key}, "{}")
		res, err := (&deployer{}).Process(t.Context(), req, nil)
		if key == "incorrect" {
			if err == nil || !strings.Contains(err.Error(), "listcert") || strings.Contains(err.Error(), "included-key") || uploads.Load() > 0 {
				t.Fatalf("expected safe list failure before upload, got %v", err)
			}
		} else if err != nil || res == nil || res.Deploy == nil {
			t.Fatalf("valid deploy failed: %v", err)
		}
	}
	if got := uploads.Load(); got != 2 {
		t.Fatalf("expected insert and replacement, got %d successful uploads", got)
	}
}
