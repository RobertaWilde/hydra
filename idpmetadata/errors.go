package idpmetadata

import (
	"errors"
	"fmt"
)

var (
	// ErrTenantNotFound is returned when no tenant is registered for an ID.
	ErrTenantNotFound = errors.New("idpmetadata: tenant is not registered")

	// ErrNoSnapshot is returned before a tenant has a successfully loaded document.
	ErrNoSnapshot = errors.New("idpmetadata: tenant has no active metadata snapshot")

	// ErrInvalidMetadata indicates that a metadata document cannot be parsed or
	// does not contain the fields required for login verification.
	ErrInvalidMetadata = errors.New("idpmetadata: invalid IdP metadata")

	// ErrMetadataExpired indicates that the metadata validity window has passed.
	ErrMetadataExpired = errors.New("idpmetadata: IdP metadata is expired")

	// ErrMetadataTooLarge indicates that the response exceeds the configured limit.
	ErrMetadataTooLarge = errors.New("idpmetadata: IdP metadata exceeds the size limit")

	// ErrNoValidCertificate indicates that no signing certificate is currently valid.
	ErrNoValidCertificate = errors.New("idpmetadata: metadata contains no valid signing certificate")

	// ErrEntityIDMismatch indicates that the document entity ID differs from registration.
	ErrEntityIDMismatch = errors.New("idpmetadata: IdP entity ID does not match tenant configuration")

	// ErrNoRollback is returned when no previous snapshot is retained.
	ErrNoRollback = errors.New("idpmetadata: no rollback snapshot is available")

	// ErrLoginRejected indicates that a login proof failed validation or signature verification.
	ErrLoginRejected = errors.New("idpmetadata: login proof rejected")
)

// RefreshFailure records the stage at which a metadata refresh failed.
type RefreshFailure struct {
	Tenant TenantID
	Stage  string
	Cause  error
}

func (e *RefreshFailure) Error() string {
	if e.Cause == nil {
		return fmt.Sprintf("idpmetadata: refresh tenant %q failed at %s", e.Tenant, e.Stage)
	}
	return fmt.Sprintf("idpmetadata: refresh tenant %q failed at %s: %v", e.Tenant, e.Stage, e.Cause)
}

func (e *RefreshFailure) Unwrap() error {
	return e.Cause
}

// LoginError explains why a login proof was rejected.
type LoginError struct {
	Tenant TenantID
	Reason string
	Cause  error
}

func (e *LoginError) Error() string {
	if e.Cause == nil {
		return fmt.Sprintf("%s: tenant=%q reason=%s", ErrLoginRejected, e.Tenant, e.Reason)
	}
	return fmt.Sprintf("%s: tenant=%q reason=%s: %v", ErrLoginRejected, e.Tenant, e.Reason, e.Cause)
}

func (e *LoginError) Unwrap() error {
	return errors.Join(ErrLoginRejected, e.Cause)
}
