// Package idpmetadata provides rotation-safe management for multi-tenant IdP
// metadata.
//
// The package is intentionally dependency-free. It parses SAML 2.0 metadata,
// keeps the last known-good document as an immutable snapshot, coordinates
// concurrent refreshes per tenant, and verifies login proofs against the
// certificates published by the active and immediately previous metadata
// generations.
//
// A typical login path calls Manager.Current to obtain a snapshot and then
// Manager.VerifySignature or Manager.VerifyLogin. A background rotation calls
// Manager.Refresh. Failed fetches, parsing errors, and validation errors do
// not replace the active snapshot. Manager.Rollback restores the previous
// retained generation when a bad document was committed through another
// controlled path.
package idpmetadata
