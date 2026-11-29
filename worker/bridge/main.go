// A narrow, secret-safe protocol around the pinned ipatool library.
// Unlike CLI download/list-purchases, this never retries a stored password.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/byteness/keyring"
	cookiejar "github.com/juju/persistent-cookiejar"
	"github.com/majd/ipatool/v2/pkg/appstore"
	"github.com/majd/ipatool/v2/pkg/keychain"
	"github.com/majd/ipatool/v2/pkg/util/operatingsystem"
)

type request struct {
	Account  string `json:"account"`
	Password string `json:"password"`
	Code     string `json:"code"`
	Machine  string `json:"machine"`
	AppID    int64  `json:"app_store_id"`
}

type identity struct{ address, home string }

func (m identity) MacAddress() (string, error) { return m.address, nil }
func (m identity) HomeDirectory() string       { return m.home }
func (m identity) ReadPassword(int) ([]byte, error) {
	return nil, errors.New("interactive_input_disabled")
}

func emit(state, code string) {
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"state": state, "error_code": code})
}

func run() error {
	if err := bindLifetime(); err != nil {
		return err
	}
	if len(os.Args) != 5 {
		return errors.New("invalid_configuration")
	}
	action, directory, output := os.Args[1], os.Args[2], os.Args[3]
	fd, err := strconv.Atoi(os.Args[4])
	if err != nil {
		return err
	}
	keyFile := os.NewFile(uintptr(fd), "keyring-key")
	if keyFile == nil {
		return errors.New("key_unavailable")
	}
	key, err := io.ReadAll(io.LimitReader(keyFile, 4097))
	_ = keyFile.Close()
	if err != nil || len(key) < 32 || len(key) > 4096 {
		return errors.New("invalid_key")
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 4096), 16384)
	if !input.Scan() {
		return errors.New("missing_request")
	}
	var req request
	if err := json.Unmarshal(input.Bytes(), &req); err != nil {
		return err
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	ring, err := keyring.Open(keyring.Config{
		AllowedBackends: []keyring.BackendType{keyring.FileBackend},
		ServiceName:     "ownapps-ipatool", FileDir: filepath.Join(directory, "keyring"),
		FilePasswordFunc: keyring.FixedStringPrompt(string(key)),
	})
	if err != nil {
		return err
	}
	jar, err := cookiejar.New(&cookiejar.Options{Filename: filepath.Join(directory, "cookies")})
	if err != nil {
		return err
	}
	store := appstore.NewAppStore(appstore.Args{
		CookieJar: jar, OperatingSystem: operatingsystem.New(),
		Keychain: keychain.New(keychain.Args{Keyring: ring, Label: "ownapps-ipatool"}),
		Machine:  identity{req.Machine, directory},
	})
	if action == "login" {
		if req.Account == "" || req.Password == "" {
			return errors.New("invalid_input")
		}
		result, loginErr := store.Login(appstore.LoginInput{Email: req.Account, Password: req.Password})
		if errors.Is(loginErr, appstore.ErrAuthCodeRequired) {
			emit("awaiting_2fa", "")
			if !input.Scan() {
				return errors.New("input_interrupted")
			}
			var code request
			if json.Unmarshal(input.Bytes(), &code) != nil || len(code.Code) != 6 || strings.IndexFunc(code.Code, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return errors.New("invalid_code")
			}
			result, loginErr = store.Login(appstore.LoginInput{Email: req.Account, Password: req.Password, AuthCode: code.Code})
			code.Code = ""
		}
		req.Password = ""
		if loginErr != nil {
			return loginErr
		}
		saved, err := store.AccountInfo()
		if err != nil || result.Account.Email == "" || saved.Account.Email != result.Account.Email || saved.Account.DirectoryServicesID != result.Account.DirectoryServicesID {
			return errors.New("account_mismatch")
		}
		// A phone login may canonically return the account's email address.
		if strings.Contains(req.Account, "@") && !strings.EqualFold(req.Account, result.Account.Email) {
			return errors.New("account_mismatch")
		}
		emit("authenticated", "")
		return nil
	}
	account, err := store.AccountInfo()
	if err != nil {
		return err
	}
	switch action {
	case "check":
		// Read-only Apple request; no password retry, output/history discarded.
		_, err = store.OwnedApps(appstore.OwnedAppsInput{Account: account.Account, Page: 1, Limit: 1, Platform: appstore.PlatformIPhone})
		if err == nil {
			emit("authenticated", "")
		}
		return err
	case "download":
		if req.AppID <= 0 {
			return errors.New("invalid_app_id")
		}
		result, err := store.Download(appstore.DownloadInput{Context: context.Background(), Account: account.Account,
			App: appstore.App{ID: req.AppID}, OutputPath: output, Platform: appstore.PlatformIPhone})
		if err != nil {
			return err
		}
		if err := store.ReplicateSinf(appstore.ReplicateSinfInput{Sinfs: result.Sinfs, PackagePath: result.DestinationPath}); err != nil {
			return err
		}
		emit("downloaded", "")
		return nil
	default:
		return errors.New("invalid_action")
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		if build, ok := debug.ReadBuildInfo(); ok {
			for _, dependency := range build.Deps {
				if dependency.Path == "github.com/majd/ipatool/v2" {
					fmt.Printf("ownapps-bridge ipatool %s (main)\n", dependency.Version)
					return
				}
			}
		}
		fmt.Println("ownapps-bridge ipatool build version unavailable")
		return
	}
	if err := run(); err != nil {
		emit("failed", errorCode(err))
		os.Exit(1)
	}
}
