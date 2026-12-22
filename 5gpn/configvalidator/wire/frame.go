// Package wire implements bounded, closed JSON framing without application
// semantics. Requests are one frame followed by a write-half-close, replies one
// frame followed by EOF. A second frame or trailing byte is always rejected.
package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

var ErrFrame = errors.New("invalid bounded JSON frame")

// Decode rejects duplicate keys before decoding a closed control envelope.
func Decode(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return ErrFrame
	}
	typ := reflect.TypeOf(dst)
	if typ == nil || typ.Kind() != reflect.Pointer || reflect.ValueOf(dst).IsNil() {
		return ErrFrame
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	count := 0
	var walk func(int, reflect.Type) error
	walk = func(depth int, typ reflect.Type) error {
		count++
		if depth > 32 || count > 100000 {
			return ErrFrame
		}
		for typ != nil && typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		token, err := dec.Token()
		// Null is not a control value. In particular, encoding/json otherwise
		// silently decodes null into a zero-valued integer/string/struct.
		if err != nil || token == nil {
			return ErrFrame
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			if typ == nil || typ.Kind() != reflect.Struct {
				return ErrFrame
			}
			fields := map[string]reflect.Type{}
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				if f.PkgPath != "" || f.Anonymous {
					continue
				}
				name := strings.Split(f.Tag.Get("json"), ",")[0]
				if name == "-" {
					continue
				}
				if name == "" {
					name = f.Name
				}
				fields[name] = f.Type
			}
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				s, ok := key.(string)
				fieldType, exact := fields[s]
				// Match spelling exactly, not encoding/json's case-insensitive
				// fallback (which also allows case-variant duplicate controls).
				if err != nil || !ok || seen[s] || !exact {
					return ErrFrame
				}
				seen[s] = true
				if err = walk(depth+1, fieldType); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return ErrFrame
			}
		case '[':
			if typ == nil || (typ.Kind() != reflect.Slice && typ.Kind() != reflect.Array) {
				return ErrFrame
			}
			for dec.More() {
				if err := walk(depth+1, typ.Elem()); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return ErrFrame
			}
		default:
			return ErrFrame
		}
		return nil
	}
	if err := walk(0, typ.Elem()); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrFrame
	}
	closed := json.NewDecoder(bytes.NewReader(raw))
	closed.DisallowUnknownFields()
	if err := closed.Decode(dst); err != nil {
		return ErrFrame
	}
	return nil
}

func Write(w io.Writer, v any, limit uint32) error {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || uint64(len(raw)) > uint64(limit) {
		return ErrFrame
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	if _, err = io.Copy(w, bytes.NewReader(header[:])); err != nil {
		return err
	}
	_, err = io.Copy(w, bytes.NewReader(raw))
	return err
}
func Read(r io.Reader, dst any, limit uint32) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return ErrFrame
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > limit {
		return ErrFrame
	}
	raw := make([]byte, int(n))
	if _, err := io.ReadFull(r, raw); err != nil {
		return ErrFrame
	}
	var tail [1]byte
	nread, err := r.Read(tail[:])
	if nread != 0 || err != io.EOF {
		return ErrFrame
	}
	return Decode(raw, dst)
}
