package main

import (
	"errors"
	"net"
	"os"
	"strings"

	"github.com/majd/ipatool/v2/pkg/appstore"
)

// Only these fixed labels cross the protocol. Never emit Error(), metadata,
// URLs, response bodies or account identifiers. Prefixes match pinned main.
func errorCode(err error) string {
	if errors.Is(err, appstore.ErrPasswordTokenExpired) {
		return "auth_required"
	}
	if errors.Is(err, appstore.ErrLicenseRequired) {
		return "license_required"
	}
	groups := []struct {
		code     string
		prefixes []string
	}{
		{"apple_assets_failed", []string{"load anisette assets:", "resolve macOS ", "read macOS ", "extract frameworks from macOS ", "extract AppleMediaServices from macOS ", "cache Apple SAP assets:"}},
		{"apple_runtime_failed", []string{"open anisette runtime:", "prepare store runtime:", "load Store runtime:", "failed to initialize SAP action signer:"}},
		{"apple_bag_failed", []string{"get Store authentication bag:", "failed to get bag:"}},
		{"apple_provisioning_failed", []string{"prepare Apple authentication:", "complete Apple Store provisioning:", "generate Apple Store provisioning kbsync:", "prepare Store AMD proof:"}},
		{"worker_storage_failed", []string{"save Apple authentication state:", "save Store AMD state:", "failed to save account in keychain:"}},
		{"apple_auth_response_failed", []string{"apple returned no usable authentication response", "apple rate limited authentication", "apple requested a wait longer than", "account is disabled", "apple did not complete verification"}},
	}
	for _, group := range groups {
		for current := err; current != nil; current = errors.Unwrap(current) {
			for _, prefix := range group.prefixes {
				if strings.HasPrefix(current.Error(), prefix) {
					return group.code
				}
			}
		}
	}
	var network net.Error
	if errors.As(err, &network) {
		return "worker_network_failed"
	}
	var path *os.PathError
	if errors.As(err, &path) {
		return "worker_storage_failed"
	}
	var response *appstore.Error
	if errors.As(err, &response) {
		return "apple_auth_response_failed"
	}
	return "apple_operation_failed"
}
