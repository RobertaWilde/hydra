// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package jwt is able to generate and validate json web tokens.
// Follows https://tools.ietf.org/html/draft-ietf-oauth-json-web-token-32

package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"strings"

	"github.com/go-jose/go-jose/v3"

	"github.com/ory/x/errorsx"

	"github.com/pkg/errors"
)

type Signer interface {
	Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error)
	Validate(ctx context.Context, token string) (string, error)
	Hash(ctx context.Context, in []byte) ([]byte, error)
	Decode(ctx context.Context, token string) (*Token, error)
	GetSignature(ctx context.Context, token string) (string, error)
	GetSigningMethodLength(ctx context.Context) int
}

var SHA256HashSize = crypto.SHA256.Size()

type GetPrivateKeyFunc func(ctx context.Context) (interface{}, error)

// GetKeyFunc resolves the verification key for a parsed but unverified token.
// It receives the token headers, which allows callers to select the key named
// by the "kid" header from a key set.
type GetKeyFunc func(ctx context.Context, token *Token) (interface{}, error)

// DefaultSigner is responsible for generating and validating JWT challenges
type DefaultSigner struct {
	GetPrivateKey GetPrivateKeyFunc
	GetKey        GetKeyFunc
}

// Generate generates a new authorize code or returns an error. set secret
func (j *DefaultSigner) Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error) {
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return "", "", err
	}

	switch t := key.(type) {
	case *jose.JSONWebKey:
		return generateToken(claims, header, jose.SignatureAlgorithm(t.Algorithm), t)
	case jose.JSONWebKey:
		return generateToken(claims, header, jose.SignatureAlgorithm(t.Algorithm), t)
	case *rsa.PrivateKey:
		return generateToken(claims, header, jose.RS256, t)
	case *ecdsa.PrivateKey:
		return generateToken(claims, header, jose.ES256, t)
	case ed25519.PrivateKey:
		return generateToken(claims, header, jose.EdDSA, t)
	case *ed25519.PrivateKey:
		return generateToken(claims, header, jose.EdDSA, *t)
	case jose.OpaqueSigner:
		switch tt := t.Public().Key.(type) {
		case *rsa.PrivateKey:
			alg := jose.RS256
			if len(t.Algs()) > 0 {
				alg = t.Algs()[0]
			}

			return generateToken(claims, header, alg, t)
		case *ecdsa.PrivateKey:
			alg := jose.ES256
			if len(t.Algs()) > 0 {
				alg = t.Algs()[0]
			}

			return generateToken(claims, header, alg, t)
		default:
			return "", "", errors.Errorf("unsupported private / public key pairs: %T, %T", t, tt)
		}
	default:
		return "", "", errors.Errorf("unsupported private key type: %T", t)
	}
}

// Validate validates a token and returns its signature or an error if the token is not valid.
func (j *DefaultSigner) Validate(ctx context.Context, token string) (string, error) {
	if _, err := j.Decode(ctx, token); err != nil {
		return "", err
	}

	return getTokenSignature(token)
}

// Decode will decode a JWT token
func (j *DefaultSigner) Decode(ctx context.Context, token string) (*Token, error) {
	return ParseWithClaims(token, MapClaims{}, func(token *Token) (interface{}, error) {
		return j.verificationKey(ctx, token)
	})
}

func (j *DefaultSigner) verificationKey(ctx context.Context, token *Token) (interface{}, error) {
	var (
		key interface{}
		err error
	)
	if j.GetKey != nil {
		key, err = j.GetKey(ctx, token)
	} else {
		key, err = j.GetPrivateKey(ctx)
	}
	if err != nil {
		return nil, err
	}

	return publicKey(key), nil
}

// publicKey normalizes keys to a *jose.JSONWebKey containing only public key
// material. The JWT parser handles both private and public keys, but go-jose
// only verifies with public key types. Returning a JWK also avoids pointer
// conversions for slice-typed keys such as ed25519.PublicKey.
func publicKey(key interface{}) interface{} {
	switch k := key.(type) {
	case nil:
		return nil
	case *jose.JSONWebKey:
		return publicJSONWebKey(k)
	case jose.JSONWebKey:
		return publicJSONWebKey(&k)
	case *rsa.PrivateKey:
		return &jose.JSONWebKey{Key: &k.PublicKey}
	case *ecdsa.PrivateKey:
		return &jose.JSONWebKey{Key: &k.PublicKey}
	case ed25519.PrivateKey:
		return &jose.JSONWebKey{Key: k.Public()}
	case *ed25519.PrivateKey:
		return &jose.JSONWebKey{Key: k.Public()}
	case jose.OpaqueSigner:
		return &jose.JSONWebKey{Key: k.Public().Key}
	default:
		return &jose.JSONWebKey{Key: key}
	}
}

func publicJSONWebKey(key *jose.JSONWebKey) *jose.JSONWebKey {
	if key == nil {
		return nil
	}
	if public := key.Public(); public.Key != nil {
		return &public
	}

	// go-jose does not understand crypto.Signer / HSM keys, so extract the
	// public half manually.
	switch k := key.Key.(type) {
	case crypto.Signer:
		public := *key
		public.Key = k.Public()
		return &public
	case jose.OpaqueSigner:
		public := *key
		public.Key = k.Public().Key
		return &public
	default:
		return key
	}
}

// GetSignature will return the signature of a token
func (j *DefaultSigner) GetSignature(ctx context.Context, token string) (string, error) {
	return getTokenSignature(token)
}

// Hash will return a given hash based on the byte input or an error upon fail
func (j *DefaultSigner) Hash(ctx context.Context, in []byte) ([]byte, error) {
	return hashSHA256(in)
}

// GetSigningMethodLength will return the length of the signing method
func (j *DefaultSigner) GetSigningMethodLength(ctx context.Context) int {
	return SHA256HashSize
}

func generateToken(claims MapClaims, header Mapper, signingMethod jose.SignatureAlgorithm, privateKey interface{}) (rawToken string, sig string, err error) {
	if header == nil || claims == nil {
		err = errors.New("either claims or header is nil")
		return
	}

	token := NewWithClaims(signingMethod, claims)
	token.Header = assign(token.Header, header.ToMap())

	rawToken, err = token.SignedString(privateKey)
	if err != nil {
		return
	}

	sig, err = getTokenSignature(rawToken)
	return
}

func decodeToken(token string, verificationKey interface{}) (*Token, error) {
	keyFunc := func(*Token) (interface{}, error) { return verificationKey, nil }
	return ParseWithClaims(token, MapClaims{}, keyFunc)
}

func validateToken(tokenStr string, verificationKey interface{}) (string, error) {
	_, err := decodeToken(tokenStr, verificationKey)
	if err != nil {
		return "", err
	}
	return getTokenSignature(tokenStr)
}

func getTokenSignature(token string) (string, error) {
	split := strings.Split(token, ".")
	if len(split) != 3 {
		return "", errors.New("header, body and signature must all be set")
	}
	return split[2], nil
}

func hashSHA256(in []byte) ([]byte, error) {
	hash := sha256.New()
	_, err := hash.Write(in)
	if err != nil {
		return []byte{}, errorsx.WithStack(err)
	}
	return hash.Sum([]byte{}), nil
}

func assign(a, b map[string]interface{}) map[string]interface{} {
	for k, w := range b {
		if _, ok := a[k]; ok {
			continue
		}
		a[k] = w
	}
	return a
}
