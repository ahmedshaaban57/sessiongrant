package httpapi

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The console's files arrive whole with and without compression, and a browser
// that has this version is told so instead of getting it again.
func TestAssetsCompressedAndCached(t *testing.T) {
	h := http.NewServeMux()
	h.HandleFunc("GET /assets/{file}", (&Server{}).asset)
	get := func(name string, hdr map[string]string) *http.Response {
		r := httptest.NewRequest("GET", "/assets/"+name, nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result()
	}
	for name := range assetTypes {
		want, err := consoleFS.ReadFile("console/" + name)
		if err != nil {
			t.Fatal(err)
		}
		plain := get(name, nil)
		if b, _ := io.ReadAll(plain.Body); string(b) != string(want) || plain.Header.Get("Content-Encoding") != "" {
			t.Fatalf("%s: the plain answer is not the file", name)
		}
		packed := get(name, map[string]string{"Accept-Encoding": "gzip, br"})
		if packed.Header.Get("Content-Encoding") != "gzip" || packed.Header.Get("Vary") != "Accept-Encoding" || packed.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: headers %v", name, packed.Header)
		}
		z, err := gzip.NewReader(packed.Body)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(z); string(b) != string(want) {
			t.Fatalf("%s: the compressed answer is not the file", name)
		}
		tag := packed.Header.Get("ETag")
		if tag == plain.Header.Get("ETag") {
			t.Fatalf("%s: both forms have the ETag %s", name, tag)
		}
		if again := get(name, map[string]string{"Accept-Encoding": "gzip", "If-None-Match": tag}); again.StatusCode != http.StatusNotModified {
			t.Fatalf("%s: asked again with its ETag: %d", name, again.StatusCode)
		}
		if old := get(name, map[string]string{"Accept-Encoding": "gzip", "If-None-Match": `"an-older-version"`}); old.StatusCode != http.StatusOK {
			t.Fatalf("%s: an older version was accepted: %d", name, old.StatusCode)
		}
	}
	if r := get("server.go", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown file: %d", r.StatusCode)
	}
}
