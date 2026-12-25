package handler

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/42-v/vault42/internal/httputil"
)

// WriteJSON writes a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, status int, data any) {
	httputil.WriteJSON(w, status, data)
}

// WriteError writes a JSON error response with the given status code and message.
func WriteError(w http.ResponseWriter, status int, message string) {
	httputil.WriteError(w, status, message)
}

// errBodyContentType is decodeJSON's refusal of a body that is not labeled
// application/json: no Content-Type, a form type, any other media type, or a
// label that does not parse as a media type at all. Callers answer it with
// 415 unsupported_media_type (refusedMediaType).
var errBodyContentType = errors.New("request body is not labeled application/json")

// requireJSONContentType is the check decodeJSON makes before it reads a byte,
// for the handlers that hand the body to a parser of their own (the WebAuthn
// finish routes).
//
// Only application/json is accepted, with any parameters (charset). A body
// labeled with one of the three content types an HTML form can submit is what
// login CSRF needs: a cross-site <form enctype="text/plain"> whose input name
// and value split a JSON object around the "=" the encoding inserts -- name
// {"email":"a@evil","password":"pw and value x"} -- submits
// {"email":"a@evil","password":"pw=x"} plus a CRLF the decoder reads as
// whitespace. It needs no preflight and is a top-level navigation, so the
// browser stores the __Host-refresh_token cookie the response sets even though
// it is SameSite=Strict, and the victim's browser is signed in to the attacker's
// account. Refusing only the form types left a body with no Content-Type
// decoded, so the routes leaned on SameSite and the __Host- prefix for that
// case (V42C-18). Requiring the JSON label instead means a simple, preflight-free
// request can never reach a JSON route, whatever it omits.
//
// A malformed parameter still yields the media type, and is judged by it:
// "application/json; charset" is a sloppy JSON client and passes. Only a media
// type that does not parse at all is refused for that alone.
func requireJSONContentType(r *http.Request) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		return errBodyContentType
	}
	if mt != "application/json" {
		return errBodyContentType
	}
	return nil
}

// refusedMediaType answers 415 unsupported_media_type, in the error shape every
// other refusal uses, when err is decodeJSON's content-type refusal, and
// reports whether it did. Every caller of decodeJSON asks it first, so the
// refusal is the same on every JSON route, whatever 400 the caller gives a body
// that does not decode.
func refusedMediaType(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, errBodyContentType) {
		return false
	}
	WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
	return true
}

// decodeJSON decodes a JSON request body into dst. Unknown fields are rejected
// to enforce strict API contracts — clients must not send unrecognized fields.
//
// The body must be labeled application/json (requireJSONContentType); anything
// else is errBodyContentType, which the caller answers with refusedMediaType.
//
// Anything after the JSON value is refused too, so a body has one reading.
func decodeJSON(r *http.Request, dst any) error {
	if err := requireJSONContentType(r); err != nil {
		return err
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON body")
	}
	return nil
}
