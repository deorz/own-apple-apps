package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/majd/ipatool/v2/pkg/appstore"
)

func TestErrorCodesNeverExposeUnderlyingSecrets(t *testing.T) {
	secret := "synthetic@example.test password=do-not-emit code=001234"
	cases := []struct {
		err  error
		want string
	}{
		{errors.New(secret), "apple_operation_failed"},
		{fmt.Errorf("get Store authentication bag: %w", errors.New(secret)), "apple_bag_failed"},
		{fmt.Errorf("prepare Apple authentication: %w", fmt.Errorf("load anisette assets: %w", errors.New(secret))), "apple_assets_failed"},
		{fmt.Errorf("prepare Apple authentication: %w", fmt.Errorf("open anisette runtime: %w", errors.New(secret))), "apple_runtime_failed"},
		{fmt.Errorf("prepare Apple authentication: %w", errors.New(secret)), "apple_provisioning_failed"},
		{appstore.NewErrorWithMetadata(errors.New(secret), map[string]string{"cookie": secret}), "apple_auth_response_failed"},
		{&net.DNSError{Err: secret, Name: secret}, "worker_network_failed"},
		{&os.PathError{Op: "open", Path: secret, Err: os.ErrPermission}, "worker_storage_failed"},
		{fmt.Errorf("wrapped: %w", appstore.ErrPasswordTokenExpired), "auth_required"},
		{fmt.Errorf("wrapped: %w", appstore.ErrLicenseRequired), "license_required"},
	}
	for _, test := range cases {
		if got := errorCode(test.err); got != test.want {
			t.Errorf("got %q want %q", got, test.want)
		}
	}
}
