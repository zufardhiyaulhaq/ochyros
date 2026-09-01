package api_test

import (
	"testing"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/protobuf/proto"
)

func TestJoinRoundTrip(t *testing.T) {
	in := &apiv1.JoinRequest{Token: "id.secret", Csr: []byte{1, 2, 3}, HostId: "node-1"}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out apiv1.JoinRequest
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Token != "id.secret" || out.HostId != "node-1" || len(out.Csr) != 3 {
		t.Fatalf("round-trip mismatch: %+v", &out)
	}
}
