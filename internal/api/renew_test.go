package api_test

import (
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/protobuf/proto"
)

func TestRenewRoundTrip(t *testing.T) {
	in := &apiv1.RenewRequest{Csr: []byte{1, 2, 3}}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out apiv1.RenewRequest
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Csr) != 3 {
		t.Fatalf("round-trip mismatch: %+v", &out)
	}
}
