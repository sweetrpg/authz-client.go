package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// nameStub answers /authz/check as an editor and /profile with the given profile body.
func nameStub(t *testing.T, profile string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/authz/check" {
			_, _ = w.Write([]byte(`{"allowed":true,"roles":["editor"],"sub":"auth0|editor-1"}`))
			return
		}
		_, _ = w.Write([]byte(profile))
	}))
}

func TestResolveProfile_returnsTheNameFromTheSameResponse(t *testing.T) {
	server := nameStub(t, `{"user_id":"u-1","name":"Ada Lovelace"}`)
	defer server.Close()

	id, name := NewClient("", server.URL).ResolveProfile(context.Background(), "good-token")

	if id != "u-1" || name != "Ada Lovelace" {
		t.Errorf("ResolveProfile() = %q, %q; want u-1, Ada Lovelace", id, name)
	}
}

func TestResolveProfile_emptyWithoutAToken(t *testing.T) {
	id, name := NewClient("", "http://unused").ResolveProfile(context.Background(), "")
	if id != "" || name != "" {
		t.Errorf("ResolveProfile() = %q, %q; want empty", id, name)
	}
}

func viewerNameOf(t *testing.T, middleware func(*Client) gin.HandlerFunc, profile string) string {
	t.Helper()
	server := nameStub(t, profile)
	defer server.Close()
	var got string
	gin.SetMode(gin.TestMode)
	r := gin.New()
	rg := r.Group("/test")
	rg.Use(middleware(NewClient(server.URL, server.URL)))
	rg.GET("/", func(c *gin.Context) {
		got = ViewerName(c)
		c.String(http.StatusOK, "ok")
	})
	if w := performRequest(r, "Bearer good-token"); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	return got
}

func TestViewerName_setByRequireAnyRole(t *testing.T) {
	got := viewerNameOf(t, func(c *Client) gin.HandlerFunc { return RequireAnyRole(c, "catalog-api", RoleEditor) },
		`{"user_id":"u-1","name":"Ada Lovelace"}`)
	if got != "Ada Lovelace" {
		t.Errorf("ViewerName(c) = %q, want Ada Lovelace", got)
	}
}

func TestViewerName_setByResolveViewer(t *testing.T) {
	got := viewerNameOf(t, func(c *Client) gin.HandlerFunc { return ResolveViewer(c, "catalog-api") },
		`{"user_id":"u-1","name":"Ada Lovelace"}`)
	if got != "Ada Lovelace" {
		t.Errorf("ViewerName(c) = %q, want Ada Lovelace", got)
	}
}

func TestViewerName_emptyWhenTheProfileHasNoName(t *testing.T) {
	got := viewerNameOf(t, func(c *Client) gin.HandlerFunc { return RequireAnyRole(c, "catalog-api", RoleEditor) },
		`{"user_id":"u-1"}`)
	if got != "" {
		t.Errorf("ViewerName(c) = %q, want empty", got)
	}
}

func TestViewerName_absent(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if got := ViewerName(c); got != "" {
		t.Errorf("ViewerName() = %q, want empty", got)
	}
}

func TestResolveProfile_edgePaths(t *testing.T) {
	long := strings.Repeat("n", 100000)
	tests := []struct {
		name     string
		status   int
		body     string
		wantID   string
		wantName string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"user_id":"u-1","name":"Ada"}`, "", ""},
		{"no profile", http.StatusNotFound, `{"user_id":"u-1","name":"Ada"}`, "", ""},
		{"server error", http.StatusInternalServerError, `{"user_id":"u-1","name":"Ada"}`, "", ""},
		{"invalid json", http.StatusOK, `{"user_id":`, "", ""},
		{"null name", http.StatusOK, `{"user_id":"u-1","name":null}`, "u-1", ""},
		{"number name", http.StatusOK, `{"user_id":"u-1","name":42}`, "u-1", ""},
		{"object name", http.StatusOK, `{"user_id":"u-1","name":{"first":"Ada"}}`, "u-1", ""},
		{"array name", http.StatusOK, `{"user_id":"u-1","name":["Ada"]}`, "u-1", ""},
		{"control characters kept as stored", http.StatusOK, `{"user_id":"u-1","name":"A\u0000d\na\t<b>"}`, "u-1", "A\x00d\na\t<b>"},
		{"very long name kept as stored", http.StatusOK, `{"user_id":"u-1","name":"` + long + `"}`, "u-1", long},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := NewClient("", server.URL)

			id, name := client.ResolveProfile(context.Background(), "good-token")

			if id != tc.wantID || name != tc.wantName {
				t.Errorf("ResolveProfile() = %q, %d-char name; want %q, %d-char name", id, len(name), tc.wantID, len(tc.wantName))
			}
			if got := client.ResolveUserID(context.Background(), "good-token"); got != tc.wantID {
				t.Errorf("ResolveUserID() = %q, want %q (a bad name must never change the user id)", got, tc.wantID)
			}
		})
	}
}
