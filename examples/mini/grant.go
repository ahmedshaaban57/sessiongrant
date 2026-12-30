package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"
)

// Grant is one permission: this device may open this service until then.
type Grant struct {
	ID      string
	Device  string
	Service string
	Ends    time.Time
}

// Letter is anything the server says, with its signature.
type Letter struct {
	Body []byte
	Sig  []byte
}

func seal(key ed25519.PrivateKey, v any) (Letter, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return Letter{}, err
	}
	return Letter{Body: body, Sig: ed25519.Sign(key, body)}, nil
}

func open(pub ed25519.PublicKey, l Letter, v any) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, l.Body, l.Sig) {
		return errors.New("this was not signed by our server")
	}
	return json.Unmarshal(l.Body, v)
}
