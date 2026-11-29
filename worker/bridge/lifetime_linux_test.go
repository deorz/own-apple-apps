//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLifetimeHelper(t *testing.T) {
	switch os.Getenv("OWNAPPS_TEST_LIFETIME") {
	case "child":
		if err := bindLifetime(); err != nil {
			os.Exit(2)
		}
		fmt.Println(os.Getpid())
		for {
			time.Sleep(time.Hour)
		}
	case "parent":
		child := exec.Command(os.Args[0], "-test.run=^TestLifetimeHelper$")
		child.Env = append(os.Environ(), "OWNAPPS_TEST_LIFETIME=child")
		child.Stdout = os.Stdout
		if child.Start() != nil {
			os.Exit(2)
		}
		for {
			time.Sleep(time.Hour)
		}
	}
}

func TestBridgeDiesWhenItsParentDies(t *testing.T) {
	parent := exec.Command(os.Args[0], "-test.run=^TestLifetimeHelper$")
	parent.Env = append(os.Environ(), "OWNAPPS_TEST_LIFETIME=parent")
	output, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = parent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Process.Kill(); _ = parent.Wait() }()
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- strings.TrimSpace(line) }()
	var childPID int
	select {
	case line := <-ready:
		childPID, err = strconv.Atoi(line)
		if err != nil || childPID <= 1 {
			t.Fatal("child did not confirm lifetime binding")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child startup timed out")
	}
	if err = parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", childPID))
		if os.IsNotExist(err) || strings.Contains(string(data), "State:\tZ") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if child, err := os.FindProcess(childPID); err == nil {
		_ = child.Kill()
	}
	t.Fatal("bound child survived its parent")
}
