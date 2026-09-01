package api_test

import (
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/protobuf/proto"
)

func TestResourceRoundTrip(t *testing.T) {
	in := &apiv1.Resource{Kind: "role", Name: "dev", Spec: []byte(`{"x":1}`), Revision: 7}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out apiv1.Resource
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Kind != "role" || out.Name != "dev" || out.Revision != 7 || string(out.Spec) != `{"x":1}` {
		t.Fatalf("round-trip mismatch: %+v", &out)
	}
}
