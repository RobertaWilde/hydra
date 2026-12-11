// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwk

import (
	"context"
	"net"

	"github.com/go-jose/go-jose/v3"
	"github.com/pkg/errors"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/josex"
)

type (
	JWTSigner interface {
		GetPublicKeyID(ctx context.Context) (string, error)
		GetPublicKey(ctx context.Context) (jose.JSONWebKey, error)
		jwt.Signer
	}
	DefaultJWTSigner struct {
		*jwt.DefaultSigner
		r     InternalRegistry
		setID string
	}
	AccessTokenSignerProvider interface {
		AccessTokenJWTSigner() JWTSigner
	}
	OpenIDSignerProvider interface {
		OpenIDJWTSigner() JWTSigner
	}
)

func NewDefaultJWTSigner(r InternalRegistry, setID string) *DefaultJWTSigner {
	j := &DefaultJWTSigner{r: r, setID: setID, DefaultSigner: &jwt.DefaultSigner{}}
	j.DefaultSigner.GetPrivateKey = j.getPrivateKey
	j.DefaultSigner.GetKey = j.getVerificationKey
	return j
}

func (j *DefaultJWTSigner) getKeys(ctx context.Context) (private *jose.JSONWebKey, err error) {
	private, err = GetOrGenerateKeys(ctx, j.r, j.setID, string(jose.RS256))
	if err == nil {
		return private, nil
	}

	return nil, j.wrapKeyError(err)
}

func (j *DefaultJWTSigner) wrapKeyError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errors.WithStack(fosite.ErrServerError.
			WithWrap(err).
			WithHintf(`Could not load the signing keys for "%s" because the request was canceled or timed out. This usually indicates a database timeout, a temporarily unavailable database, or a canceled upstream request.`, j.setID))
	}

	var netError net.Error
	if errors.As(err, &netError) {
		return errors.WithStack(fosite.ErrServerError.
			WithHintf(`Could not ensure that signing keys for "%s" exists. A network error occurred, see error for specific details.`, j.setID))
	}

	return errors.WithStack(fosite.ErrServerError.
		WithWrap(err).
		WithHintf(`Could not ensure that signing keys for "%s" exists. If you are running against a persistent SQL database this is most likely because your "secrets.system" ("SECRETS_SYSTEM" environment variable) is not set or changed. When running with an SQL database backend you need to make sure that the secret is set and stays the same, unless when doing key rotation. This may also happen when you forget to run "hydra migrate sql up -e".`, j.setID))
}

// getVerificationKey selects the key named by the token's "kid" header. This
// keeps tokens signed with an older key valid after a key rotation, as long as
// that key remains in the set.
func (j *DefaultJWTSigner) getVerificationKey(ctx context.Context, token *jwt.Token) (interface{}, error) {
	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		return j.getKeys(ctx)
	}

	keySet, err := j.r.KeyManager().GetKey(ctx, j.setID, kid)
	if err != nil {
		if errors.Is(err, x.ErrNotFound) {
			// The set may not exist yet. Preserve the previous behavior of
			// ensuring a key exists instead of reporting the set as missing.
			return j.getKeys(ctx)
		}
		return nil, j.wrapKeyError(err)
	} else if len(keySet.Keys) == 0 {
		return nil, j.wrapKeyError(x.ErrNotFound)
	}

	return &keySet.Keys[0], nil
}

func (j *DefaultJWTSigner) GetPublicKeyID(ctx context.Context) (string, error) {
	private, err := j.getKeys(ctx)
	if err != nil {
		return "", errors.WithStack(err)
	}
	return josex.ToPublicKey(private).KeyID, nil
}

func (j *DefaultJWTSigner) GetPublicKey(ctx context.Context) (jose.JSONWebKey, error) {
	private, err := j.getKeys(ctx)
	if err != nil {
		return jose.JSONWebKey{}, errors.WithStack(err)
	}
	return josex.ToPublicKey(private), nil
}

func (j *DefaultJWTSigner) getPrivateKey(ctx context.Context) (any, error) {
	return j.getKeys(ctx)
}
