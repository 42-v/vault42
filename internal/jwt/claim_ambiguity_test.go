package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// signRawPayload signs payload byte for byte. SignRS256WithHeader goes through
// json.Marshal, which cannot produce the duplicate or wrong-typed members these
// tests need a real signature over.
func signRawPayload(t *testing.T, key *rsa.PrivateKey, payload string) string {
	t.Helper()
	signing := encodeSegment([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encodeSegment([]byte(payload))
	sig, err := SignRS256Bytes(signing, key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signing + "." + encodeSegment(sig)
}

func newAmbiguityTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// The duplicate-name guard folded with strings.ToLower, which is not the fold
// encoding/json matches struct tags with. "ſ" (U+017F, long s) and "K" (U+212A,
// Kelvin sign) are already lower case to ToLower, but encoding/json folds them to
// S and K, so a payload carrying iss and iſs passed the guard and then set
// Issuer from whichever came last.
func TestRefuseAmbiguousClaimNamesFoldsLikeEncodingJSON(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"long s in iss", `{"iss":"vault","iſs":"evil"}`},
		{"long s in sub", `{"sub":"alice","ſub":"mallory"}`},
		{"Kelvin sign in a nested jkt", `{"cnf":{"jkt":"real","j` + "K" + `t":"evil"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := refuseAmbiguousClaimNames([]byte(tc.payload))
			if !errors.Is(err, ErrTokenMalformed) {
				t.Fatalf("refuseAmbiguousClaimNames(%s) = %v, want ErrTokenMalformed", tc.payload, err)
			}
		})
	}

	// The premise, checked against the decoder rather than asserted in a
	// comment: if encoding/json stopped folding ſ, the payload above would be
	// harmless and this test would be guarding nothing.
	var rc RegisteredClaims
	if err := json.Unmarshal([]byte(`{"iss":"vault","iſs":"evil"}`), &rc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rc.Issuer != "evil" {
		t.Fatalf("encoding/json no longer matches iſs to iss (Issuer = %q); revisit the fold", rc.Issuer)
	}
}

// A collision one level down moves a nested field the same way a top-level one
// moves iss. The guard walked only the top-level object.
func TestRefuseAmbiguousClaimNamesChecksNestedObjects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"object member", `{"sub":"alice","cnf":{"jkt":"real","JKT":"evil"}}`},
		{"object inside an array", `{"sub":"alice","x":[1,{"a":1,"A":2}]}`},
		{"deeper object", `{"a":{"b":{"c":1,"C":2}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := refuseAmbiguousClaimNames([]byte(tc.payload))
			if !errors.Is(err, ErrTokenMalformed) {
				t.Fatalf("refuseAmbiguousClaimNames(%s) = %v, want ErrTokenMalformed", tc.payload, err)
			}
		})
	}

	var nested struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	if err := json.Unmarshal([]byte(`{"cnf":{"jkt":"real","JKT":"evil"}}`), &nested); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if nested.Cnf.JKT != "evil" {
		t.Fatalf("encoding/json no longer takes the last case-folded match (jkt = %q); revisit the guard",
			nested.Cnf.JKT)
	}
}

// The counterweight: a name is only ambiguous within its own object. The same
// spelling in two different objects, or in an object and its parent, is two
// fields and must still verify, or every token with a nested claim breaks.
func TestRefuseAmbiguousClaimNamesAllowsTheSameNameInDifferentObjects(t *testing.T) {
	for _, payload := range []string{
		`{"jkt":"a","cnf":{"jkt":"b"}}`,
		`{"a":{"b":1},"c":{"B":2}}`,
		`{"x":[{"a":1},{"A":2}]}`,
		`{"s":"ſ","k":["K","k"]}`,
		`{"sub":"alice","aud":["a","b"],"exp":1,"nbf":null}`,
	} {
		if err := refuseAmbiguousClaimNames([]byte(payload)); err != nil {
			t.Errorf("refuseAmbiguousClaimNames(%s) = %v, want nil", payload, err)
		}
	}
}

// MapClaims read a present but unusable nbf as absent, and validateClaims reads
// an absent nbf as "valid now". RegisteredClaims refuses the same bytes at
// unmarshal (NumericDate.UnmarshalJSON). oauth2.VerifyIDToken parses federated
// id_tokens into MapClaims, so a not-before the IdP stated as a string or out of
// range was skipped, and the token verified before the IdP said it should.
func TestParseWithClaimsRefusesUnreadableMapClaimsTimestamps(t *testing.T) {
	key := newAmbiguityTestKey(t)
	keyFunc := func(*Token) (any, error) { return &key.PublicKey, nil }
	future := time.Now().Add(time.Hour).Unix()

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"nbf as a date string", `{"sub":"alice","exp":` + itoa(future) + `,"nbf":"2999-01-01"}`},
		{"nbf as a quoted number", `{"sub":"alice","exp":` + itoa(future) + `,"nbf":"32503680000"}`},
		{"nbf beyond the range", `{"sub":"alice","exp":` + itoa(future) + `,"nbf":1e99}`},
		{"nbf as an object", `{"sub":"alice","exp":` + itoa(future) + `,"nbf":{}}`},
		{"exp as a string", `{"sub":"alice","exp":"never"}`},
		{"exp beyond the range", `{"sub":"alice","exp":1e99}`},
		{"iat as a string", `{"sub":"alice","exp":` + itoa(future) + `,"iat":"later"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := signRawPayload(t, key, tc.payload)

			claims := MapClaims{}
			_, err := ParseWithClaims(raw, &claims, keyFunc, WithValidMethods([]string{"RS256"}))
			if !errors.Is(err, ErrTokenMalformed) {
				t.Fatalf("ParseWithClaims(%s) = %v, want ErrTokenMalformed: the claim reads as "+
					"absent and its check is skipped", tc.payload, err)
			}

			// The typed path already refused these; the two must agree.
			if _, err := ParseWithClaims(raw, &RegisteredClaims{}, keyFunc); err == nil {
				t.Errorf("RegisteredClaims accepted %s; the premise that it refuses is wrong", tc.payload)
			}

			if _, err := ParseUnverified(raw, &MapClaims{}); !errors.Is(err, ErrTokenMalformed) {
				t.Errorf("ParseUnverified(%s) = %v, want ErrTokenMalformed", tc.payload, err)
			}
		})
	}
}

// The counterweight: what MapClaims could always read must still verify, and a
// JSON null stays an absent claim, as it is for RegisteredClaims.
func TestParseWithClaimsStillAcceptsReadableMapClaimsTimestamps(t *testing.T) {
	key := newAmbiguityTestKey(t)
	keyFunc := func(*Token) (any, error) { return &key.PublicKey, nil }
	now := time.Now().Unix()

	for _, payload := range []string{
		`{"sub":"alice","exp":` + itoa(now+3600) + `,"nbf":` + itoa(now-60) + `,"iat":` + itoa(now-60) + `}`,
		`{"sub":"alice","exp":` + itoa(now+3600) + `,"nbf":0,"iat":0}`,
		`{"sub":"alice","exp":` + itoa(now+3600) + `,"nbf":null,"iat":null}`,
		`{"sub":"alice","exp":` + itoa(now+3600) + `.5}`,
	} {
		claims := MapClaims{}
		raw := signRawPayload(t, key, payload)
		if _, err := ParseWithClaims(raw, &claims, keyFunc, WithIssuedAt(), WithExpirationRequired()); err != nil {
			t.Errorf("ParseWithClaims(%s) = %v, want nil", payload, err)
		}
	}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
