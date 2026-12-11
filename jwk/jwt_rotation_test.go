// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwk_test

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/hydra/v2/internal/testhelpers"
	. "github.com/ory/hydra/v2/jwk"
)

func TestJWTStrategyValidatesTokensByKeyIDAfterRotation(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256", "ES512", "EdDSA"} {
		t.Run("alg="+alg, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			reg := testhelpers.NewRegistryMemory(t)
			m := reg.KeyManager()

			_, err := m.GenerateAndPersistKeySet(ctx, "rotation-set", "old", alg, "sig")
			require.NoError(t, err)

			signer := NewDefaultJWTSigner(reg, "rotation-set")
			oldToken, _, err := signer.Generate(ctx, jwt.MapClaims{"foo": "bar"}, &jwt.Headers{})
			require.NoError(t, err)

			_, err = m.GenerateAndPersistKeySet(ctx, "rotation-set", "new", alg, "sig")
			require.NoError(t, err)

			newToken, _, err := signer.Generate(ctx, jwt.MapClaims{"foo": "bar"}, &jwt.Headers{})
			require.NoError(t, err)

			_, err = signer.Validate(ctx, oldToken)
			require.NoError(t, err, "tokens signed with the previous key must stay valid")
			_, err = signer.Validate(ctx, newToken)
			require.NoError(t, err)

			var wg sync.WaitGroup
			errs := make(chan error, 128)
			for range 128 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := signer.Validate(ctx, oldToken)
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				require.NoError(t, err)
			}
		})
	}
}
