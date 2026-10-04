package scan

import "testing"

func TestParseGrype(t *testing.T) {
	b := []byte(`{"matches":[{"vulnerability":{"id":"CVE-1","severity":"High"},"artifact":{"name":"x","version":"1"}},{"vulnerability":{"id":"CVE-2","severity":"Low"},"artifact":{"name":"y","version":"2"}}]}`)
	n, sev, err := ParseGrype(b)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || sev["high"] != 1 || sev["low"] != 1 {
		t.Fatalf("unexpected: n=%d sev=%v", n, sev)
	}
}
