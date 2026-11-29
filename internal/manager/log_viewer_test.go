package manager

import (
	"bytes"
	"testing"
)

func TestLogViewerSplitRecord(t *testing.T) {
	var out bytes.Buffer
	v := logViewer{out: &out}
	for _, part := range []string{`{"MESSAGE":"time=2026-11-29T08:17:41.123Z level=WA`, `RN msg=\"stream closed\" error=\"EOF\\npeer closed\""}` + "\n"} {
		if _, err := v.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	want := "▶ 26-11-29 08:17:41 WARN  stream closed\n│                         error=EOF\n│                         peer closed\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
}
