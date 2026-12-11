package postgres

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// pgText returns s as a value a PostgreSQL text column, and a string inside
// jsonb, will take.
//
// The server refuses two things a Go string can hold: bytes that are not valid
// UTF-8 (22021) and U+0000 (22021 in text, 22P05 in jsonb). Both arrive from
// the network without anything in between objecting. net/http accepts header
// bytes 0x80-0xFF, so a User-Agent can be any of them, and %00 in a request
// path decodes to a NUL that r.URL.Path carries. On the audit path a refused
// value is not a row with something odd in it: it is no row, and the caller
// chose that.
//
// Replaced with U+FFFD rather than removed. A removed byte leaves a value that
// reads as though it had been sent that way, and the point of the row is what
// was sent; the replacement character says something was there that the column
// could not hold.
func pgText(s string) string {
	if utf8.ValidString(s) && strings.IndexByte(s, 0) < 0 {
		// Fast path: nearly every value, and no allocation.
		return s
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
}

// pgMetadata returns audit metadata as a document the jsonb column will take.
//
// encoding/json already writes invalid UTF-8 as U+FFFD, so what is left to
// refuse the document is NUL: it is legal JSON as \u0000 and jsonb rejects it
// anywhere, in a key as readily as in a value. The walk covers the shapes call
// sites build by hand. Anything else -- a struct, a typed slice -- is taken
// through encoding/json once and walked as what it encodes to, which is what
// the driver would have sent anyway.
//
// A copy, never the caller's map: the entry belongs to the caller, and a batch
// that is retried is handed the same entry again.
func pgMetadata(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		// nil stays nil so the column stays NULL.
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[pgText(k)] = pgJSONValue(v)
	}
	return out
}

// pgJSONValue repairs one metadata value. See pgMetadata.
func pgJSONValue(v interface{}) interface{} {
	switch t := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return v
	case string:
		return pgText(t)
	case map[string]interface{}:
		return pgMetadata(t)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = pgJSONValue(e)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, e := range t {
			out[i] = pgText(e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, e := range t {
			out[pgText(k)] = pgText(e)
		}
		return out
	}

	raw, err := json.Marshal(v)
	if err == nil && bytes.Contains(raw, []byte(`\u0000`)) {
		var generic interface{}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err = dec.Decode(&generic); err == nil {
			return pgJSONValue(generic)
		}
	}
	if err != nil {
		// A value encoding/json cannot write would fail the whole insert in the
		// driver. Its type is worth more in the row than nothing is. The decode
		// reads back what Marshal wrote and shares its depth limit, so it is the
		// Marshal that fails; the decode's error is read all the same.
		return fmt.Sprintf("unencodable %T", v)
	}
	return v
}
