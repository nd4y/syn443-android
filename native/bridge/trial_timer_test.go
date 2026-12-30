// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux && cgo && !android

package bridge

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Use only disposable copies of this test binary. The parent has no deadline
// timer of its own. A timeout by CommandContext can never count as a pass.
func TestTrialKernelDeadlineRetiresOnlyItsOwnProcess(t *testing.T) {
	const env = "SYN443_TEST_TRIAL_CHILD"
	if stage := os.Getenv(env); stage == "blocked" || stage == "stopped" {
		if _, ok := os.LookupEnv("SYN443_TEST_TRIAL_CHILD_PID"); !ok ||
			os.Getenv("SYN443_TEST_TRIAL_CHILD_PID") != strconv.Itoa(os.Getppid()) {
			t.Fatal("missing parent")
		}
		var marker string
		if _, err := fmt.Fscan(os.Stdin, &marker); err != nil || marker != "own-child" {
			t.Fatal("missing handshake")
		}
		if armTrialProcessTimer(0) || armTrialProcessTimer(bootMillis()-1) || armTrialProcessTimer(bootMillis()+600_000) {
			t.Fatal("invalid deadline accepted")
		}
		deadline := bootMillis() + 700
		if !armTrialProcessTimer(deadline) {
			t.Fatal("cannot arm the trial timer")
		}
		fmt.Println("ready", deadline)
		if stage == "stopped" {
			if err := syscall.Kill(os.Getpid(), syscall.SIGSTOP); err != nil {
				t.Fatal("cannot suspend test child")
			}
		}
		time.Sleep(15 * time.Second)
		t.Fatal("child escaped its deadline")
	}

	for _, stage := range []string{"blocked", "stopped"} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTrialKernelDeadlineRetiresOnlyItsOwnProcess$")
		child.Env = append(os.Environ(), env+"="+stage, "SYN443_TEST_TRIAL_CHILD_PID="+strconv.Itoa(os.Getpid()))
		child.Stdin = strings.NewReader("own-child\n")
		var stdout bytes.Buffer
		child.Stdout = &stdout
		launched := bootMillis()
		err := child.Run()
		ended := bootMillis()
		expired := ctx.Err() != nil
		cancel()
		if expired || err == nil || child.ProcessState == nil {
			t.Fatal("no independent kernel exit", stage)
		}
		status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
		var deadline int64
		var ready string
		if n, err := fmt.Fscan(&stdout, &ready, &deadline); n != 2 || err != nil || ready != "ready" ||
			!ok || !status.Signaled() || status.Signal() != syscall.SIGKILL ||
			deadline < launched+700 || ended < deadline || ended-deadline > 4_000 {
			t.Fatal("wrong process result or deadline", stage)
		}
	}
}
