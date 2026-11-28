package tunnel

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"testing"
)

func TestLinkOnlyContainsOverrides(t *testing.T) {
	j := Join{V: 2, Name: "office", Endpoint: defaultEndpoint, Transport: defaultTransport, Carrier: defaultCarrier, Path: defaultPath, Key: make([]byte, 32), Pin: make([]byte, 32)}
	for _, override := range []bool{false, true} {
		if override {
			j.Endpoint = "example.test:9443"
			j.Transport = "tcpmux"
			j.Carrier = "tls"
			j.Path = ""
		}
		link := j.link()
		data, err := base64.StdEncoding.DecodeString(link)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"endpoint", "transport", "carrier"} {
			if _, ok := fields[key]; ok != override {
				t.Errorf("%s included=%v, overrides=%v", key, ok, override)
			}
		}
		if _, ok := fields["path"]; ok {
			t.Error("unexpected path override")
		}
		decoded, err := decodeJoin(link)
		if err != nil || !reflect.DeepEqual(j, decoded) {
			t.Fatalf("link round trip: %v", err)
		}
	}
}
