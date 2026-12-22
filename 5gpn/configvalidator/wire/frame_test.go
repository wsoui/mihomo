package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestStrictFraming(t *testing.T) {
	type envelope struct {
		Version int    `json:"version"`
		Payload string `json:"payload"`
	}
	for _, raw := range []string{`{"version":1,"version":2}`, `{"version":1,"extra":0}`, `{"payload":"x","payload":"y"}`, `{"version":1} {}`, "{\"payload\":\"\xff\"}", `{"version":1`, `{"payload":{"nested":1,"nested":2}}`, `{"Version":1}`, `{"version":1,"VERSION":2}`, `{"version":null}`, `null`, `[]`} {
		var dst envelope
		if Decode([]byte(raw), &dst) == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	var buffer bytes.Buffer
	want := envelope{1, "synthetic secret"}
	if err := Write(&buffer, want, 1024); err != nil {
		t.Fatal(err)
	}
	frame := append([]byte(nil), buffer.Bytes()...)
	var got envelope
	if err := Read(&buffer, &got, 1024); err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	for _, raw := range [][]byte{nil, {0, 0, 0, 0}, frame[:3], frame[:len(frame)-1], append(append([]byte{}, frame...), frame...), append(append([]byte{}, frame...), 0)} {
		if Read(bytes.NewReader(raw), &got, 1024) == nil {
			t.Fatalf("accepted invalid frame length %d", len(raw))
		}
	}
	var over [4]byte
	binary.BigEndian.PutUint32(over[:], 1025)
	if Read(bytes.NewReader(over[:]), &got, 1024) == nil {
		t.Fatal("oversize accepted")
	}
	if Write(&buffer, want, 1) == nil {
		t.Fatal("oversize output accepted")
	}
}

func TestNestedControlSpellingAndBudget(t *testing.T) {
	type binding struct {
		Dialect string `json:"dialect"`
	}
	type envelope struct {
		Binding binding `json:"binding"`
		Items   []int   `json:"items"`
	}
	for _, raw := range []string{`{"binding":{"Dialect":"x"}}`, `{"binding":{"dialect":"x","DIALECT":"y"}}`, `{"binding":null}`} {
		var dst envelope
		if Decode([]byte(raw), &dst) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	var dst envelope
	if Decode([]byte(`{"binding":{"dialect":"x"},"items":[1,2]}`), &dst) != nil {
		t.Fatal("exact fields rejected")
	}
	if Decode([]byte(`{}`), nil) == nil {
		t.Fatal("nil destination accepted")
	}
	if Decode([]byte(`{}`), envelope{}) == nil {
		t.Fatal("non-pointer destination accepted")
	}
	var ptr *envelope
	if Decode([]byte(`{}`), ptr) == nil {
		t.Fatal("nil pointer accepted")
	}
	raw := append([]byte(`{"items":[`), bytes.Repeat([]byte("0,"), 100000)...)
	raw = append(raw, []byte("0]}")...)
	if Decode(raw, &dst) == nil {
		t.Fatal("token budget exceeded")
	}
}
