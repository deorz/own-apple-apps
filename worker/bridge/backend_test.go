package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"testing"

	"github.com/majd/ipatool/v2/pkg/appstore"
	"github.com/majd/ipatool/v2/pkg/util/operatingsystem"
)

// This pins a required upstream integration contract: the portable framework
// backend must also be selected by the direct API constructor on Linux. It does
// not call Login or prove that an Apple account can authenticate.
func TestDirectConstructorSelectsFrameworkBackendWithoutNetwork(t *testing.T) {
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	dials := 0
	http.DefaultTransport = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("network forbidden in constructor test")
	}}
	client := appstore.NewAppStore(appstore.Args{
		Machine:         identity{"02:11:22:33:44:55", t.TempDir()},
		OperatingSystem: operatingsystem.New(),
	})
	backend := reflect.ValueOf(client).Elem().FieldByName("authBackend")
	if !backend.IsValid() || backend.Kind() != reflect.Pointer || backend.IsNil() {
		t.Fatalf("%s/%s constructor did not select the framework backend", runtime.GOOS, runtime.GOARCH)
	}
	if dials != 0 {
		t.Fatal("constructor attempted a network request")
	}
}
