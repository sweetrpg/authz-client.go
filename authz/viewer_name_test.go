package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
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
