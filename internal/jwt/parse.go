package jwt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// ParseOption configures parse-time behavior.
type ParseOption func(*validationConfig)

// WithValidMethods narrows the set of accepted "alg" header values to methods.
//
// It only ever narrows. The hard allowlist is the signature switch in
// [ParseWithClaims], which implements RS256 and ES256 and rejects everything
// else through its default branch; naming an algorithm here that the switch
// does not implement does not make it verifiable. Omitting the option leaves
// that switch as the sole gate rather than disabling algorithm checking.
func WithValidMethods(methods []string) ParseOption {
	return func(cfg *validationConfig) {
		cfg.validMethods = methods
	}
}

// WithIssuer requires iss to match the expected issuer.
func WithIssuer(iss string) ParseOption {
	return func(cfg *validationConfig) {
		cfg.expectedIssuer = iss
	}
}

// WithAudience requires aud to contain the expected audience.
func WithAudience(aud string) ParseOption {
	return func(cfg *validationConfig) {
		cfg.expectedAud = aud
	}
}

// WithExpirationRequired requires the exp claim to be present.
func WithExpirationRequired() ParseOption {
	return func(cfg *validationConfig) {
		cfg.requireExp = true
	}
}

// WithIssuedAt enables iat validation (iat <= now).
func WithIssuedAt() ParseOption {
	return func(cfg *validationConfig) {
		cfg.verifyIat = true
	}
}

// WithoutClaimsValidation skips all claims validation (useful for DPoP).
func WithoutClaimsValidation() ParseOption {
	return func(cfg *validationConfig) {
		cfg.skipValidation = true
	}
}

// splitToken splits a JWT into exactly 3 segments. Returns an error if the
// token does not contain exactly two delimiters.
func splitToken(raw string) (header, payload, sig string, err error) {
	h, remain, ok := strings.Cut(raw, ".")
	if !ok {
		return "", "", "", ErrTokenMalformed
	}
	p, remain, ok := strings.Cut(remain, ".")
	if !ok {
		return "", "", "", ErrTokenMalformed
	}
	// Reject if there are more dots
	_, _, extra := strings.Cut(remain, ".")
	if extra {
		return "", "", "", ErrTokenMalformed
	}
	return h, p, remain, nil
}

// ParseWithClaims parses and fully validates a JWT string, in this order:
// segment/header decoding, the caller's optional algorithm allowlist, the
// signature switch that is the real algorithm gate, and finally claims
// validation.
//
// The fail-closed guarantee lives in the signature switch below, not in the
// [WithValidMethods] allowlist: the switch implements RS256 and ES256 and its
// default branch rejects every other alg as unverifiable, so "none" and the
// symmetric algorithms behind CVE-2015-9235 are refused even when no allowlist
// is configured. [WithValidMethods] narrows that set earlier and with a
// clearer error; it can never widen it.
//
// On any error the returned *Token may be non-nil but its Valid field is
// false and its claims are unverified, attacker-controlled data. Callers must
// branch on err, never on the token being non-nil.
func ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc, opts ...ParseOption) (*Token, error) {
	cfg := &validationConfig{}
	for _, opt := range opts {
		opt(cfg)
	}

	// Split token
	headerSeg, payloadSeg, sigSeg, err := splitToken(tokenString)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid segment count", ErrTokenMalformed)
	}

	// Decode header
	headerBytes, err := decodeSegment(headerSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: bad header encoding", ErrTokenMalformed)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: bad header JSON", ErrTokenMalformed)
	}

	// Optional caller allowlist. An empty validMethods does not disable
	// algorithm verification: it defers the decision to the signature switch
	// below, whose default branch rejects everything that is not RS256 or
	// ES256. That switch is where "none" and the symmetric algorithms die, so
	// this block can only tighten the accepted set, never loosen it.
	alg, _ := header["alg"].(string)
	if alg == "" {
		return nil, fmt.Errorf("%w: missing alg", ErrTokenUnverifiable)
	}
	if len(cfg.validMethods) > 0 {
		valid := false
		for _, m := range cfg.validMethods {
			if m == alg {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("%w: alg %q not allowed", ErrTokenSignatureInvalid, alg)
		}
	}

	// Decode claims
	claimsBytes, err := decodeSegment(payloadSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: bad claims encoding", ErrTokenMalformed)
	}
	if err := decodeClaims(claimsBytes, claims); err != nil {
		return nil, err
	}

	// Decode signature
	sigBytes, err := decodeSegment(sigSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: bad signature encoding", ErrTokenMalformed)
	}

	token := &Token{
		Header:    header,
		Claims:    claims,
		Signature: sigBytes,
		Raw:       tokenString,
	}

	// Get verification key
	if keyFunc == nil {
		return token, fmt.Errorf("%w: no keyfunc provided", ErrTokenUnverifiable)
	}
	key, err := keyFunc(token)
	if err != nil {
		return token, fmt.Errorf("%w: keyfunc error: %w", ErrTokenUnverifiable, err)
	}

	// The hard algorithm allowlist. Only the cases below can verify a
	// signature; the default branch is the fail-closed guarantee that an
	// unrecognized alg (including "none" and any HMAC variant, which would
	// otherwise let a public JWKS key be replayed as a shared secret) is
	// refused. token.Valid stays false on every branch that returns here.
	signingString := headerSeg + "." + payloadSeg
	switch alg {
	case "RS256":
		pubKey, ok := key.(*rsa.PublicKey)
		if !ok {
			return token, fmt.Errorf("%w: expected *rsa.PublicKey", ErrInvalidKeyType)
		}
		if err := VerifyRS256(signingString, sigBytes, pubKey); err != nil {
			return token, fmt.Errorf("%w", ErrTokenSignatureInvalid)
		}
	case "ES256":
		pubKey, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return token, fmt.Errorf("%w: expected *ecdsa.PublicKey", ErrInvalidKeyType)
		}
		if err := VerifyES256(signingString, sigBytes, pubKey); err != nil {
			return token, fmt.Errorf("%w", ErrTokenSignatureInvalid)
		}
	default:
		return token, fmt.Errorf("%w: unsupported algorithm %q", ErrTokenUnverifiable, alg)
	}

	// Validate claims
	if !cfg.skipValidation {
		if err := validateClaims(claims, cfg); err != nil {
			return token, err
		}
	}

	token.Valid = true
	return token, nil
}

// ParseUnverified parses a JWT without signature verification or claims validation.
// Only use for header inspection (e.g., DPoP jwk extraction).
func ParseUnverified(tokenString string, claims Claims) (*Token, error) {
	headerSeg, payloadSeg, sigSeg, err := splitToken(tokenString)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid segment count", ErrTokenMalformed)
	}

	// Decode header
	headerBytes, err := decodeSegment(headerSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: bad header encoding", ErrTokenMalformed)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: bad header JSON", ErrTokenMalformed)
	}

	// Decode claims
	claimsBytes, err := decodeSegment(payloadSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: bad claims encoding", ErrTokenMalformed)
	}
	if err := decodeClaims(claimsBytes, claims); err != nil {
		return nil, err
	}

	// Decode signature (best-effort, don't fail on bad sig encoding for unverified parse)
	sigBytes, _ := decodeSegment(sigSeg)

	return &Token{
		Header:    header,
		Claims:    claims,
		Signature: sigBytes,
		Raw:       tokenString,
		Valid:     false,
	}, nil
}

// decodeClaims unmarshals a claims payload into claims, with a refusal on each
// side of the unmarshal: before it, of member names encoding/json would fold
// into one field; after it, of a timestamp a map-backed Claims type accepted
// but cannot read (see MapClaims.refuseUnreadableTimestamps).
func decodeClaims(payload []byte, claims Claims) error {
	if err := refuseAmbiguousClaimNames(payload); err != nil {
		return err
	}
	if err := json.Unmarshal(payload, claims); err != nil {
		return fmt.Errorf("%w: bad claims JSON", ErrTokenMalformed)
	}
	if c, ok := claims.(timestampRefuser); ok {
		return c.refuseUnreadableTimestamps()
	}
	return nil
}

// timestampRefuser is implemented by a Claims type whose unmarshal accepts a
// timestamp claim of any JSON type, so a value it cannot read has to be refused
// after the fact. RegisteredClaims does not need it: NumericDate.UnmarshalJSON
// already fails the whole unmarshal on such a value.
type timestampRefuser interface {
	refuseUnreadableTimestamps() error
}

// refuseAmbiguousClaimNames rejects a payload in which one object, at any
// depth, names the same member twice under names that encoding/json folds
// together.
//
// encoding/json matches a struct tag case-insensitively and takes the LAST
// match, so {"exp":0,"eXP":<future>} unmarshals into RegisteredClaims with the
// future expiry and the real "exp" discarded. A token that has expired then
// verifies. The same trick moves "aud" and "iss", which are the two claims
// validateClaims compares against configured values, so an audience check can
// pass on a claim the payload never carried under that name -- and a caller
// reading claims.Audience back sees a value the signer did not put in "aud".
//
// A duplicate is not something a legitimate issuer emits; RFC 8259 leaves
// duplicate member names undefined and RFC 7519 s4 says a claim name occurs
// once. Refusing is therefore free, and it is the only reading on which two
// verifiers cannot disagree about what a token says.
//
// Case-folded rather than exact, because the exact-duplicate case is already
// last-wins in every JSON implementation and agrees with itself; it is the
// case-insensitive struct match that makes two DIFFERENT names collide into
// one field.
//
// The fold is encoding/json's own (foldClaimName), not strings.ToLower. ToLower
// leaves "ſ" (U+017F) and the Kelvin sign alone, but encoding/json folds them to
// S and K, so {"iss":"a","iſs":"b"} passed a ToLower check and then set Issuer
// to "b".
//
// Every object is checked, not only the top level, because typed claims nest:
// VaultClaims carries cnf.jkt, the DPoP key binding, and
// {"cnf":{"jkt":"A","JKT":"B"}} reads as B here and as A to a verifier that
// matches names exactly.
func refuseAmbiguousClaimNames(payload []byte) error {
	dec := json.NewDecoder(bytes.NewReader(payload))

	// One frame per open object or array. names is nil for an array; for an
	// object it maps each folded member name to the spelling first seen, and
	// wantName says whether the next token is a member name or a value.
	type frame struct {
		names    map[string]string
		wantName bool
	}
	var open []frame

	for {
		tok, err := dec.Token()
		if err != nil {
			// io.EOF included: the walk returns as soon as the top-level value
			// ends, so running out of input first means it never did.
			return fmt.Errorf("%w: bad claims JSON", ErrTokenMalformed)
		}

		if n := len(open); n > 0 && open[n-1].names != nil && open[n-1].wantName {
			if tok != json.Delim('}') {
				// encoding/json reports a non-string member name as a syntax
				// error from Token, so tok is a string here; a branch on the
				// assertion would be a statement no input reaches.
				name, _ := tok.(string)
				folded := foldClaimName(name)
				if first, dup := open[n-1].names[folded]; dup {
					return fmt.Errorf("%w: claims name %q and %q differ only by case, and a JSON "+
						"decoder matches them to one field", ErrTokenMalformed, first, name)
				}
				open[n-1].names[folded] = name
				open[n-1].wantName = false
				continue
			}
			open = open[:n-1]
		} else {
			switch tok {
			case json.Delim('{'):
				open = append(open, frame{names: make(map[string]string), wantName: true})
				continue
			case json.Delim('['):
				open = append(open, frame{})
				continue
			case json.Delim(']'):
				open = open[:len(open)-1]
			}
		}

		// A value has just ended: a scalar, or an object or array that closed.
		// The top-level one ending is the end of the walk; trailing input is
		// left for the unmarshal, which rejects it.
		if len(open) == 0 {
			return nil
		}
		if top := &open[len(open)-1]; top.names != nil {
			top.wantName = true
		}
	}
}

// foldClaimName folds a member name the way encoding/json does when it matches
// one to a struct field: every rune becomes the smallest rune in its Unicode
// simple-fold orbit. Two names that fold equal here are names encoding/json
// sends to the same field.
func foldClaimName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		b.WriteRune(r)
	}
	return b.String()
}
