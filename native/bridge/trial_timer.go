// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux && cgo

package bridge

/*
#cgo linux,!android LDFLAGS: -lrt
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

// No controller, handler, JVM or Go scheduling is needed to deliver this
// process-directed expiration. There is deliberately no PID parameter.
// Keep the timer until this process exits, even if SDK start or close hangs.
static int syn443_trial_expire_self(int64_t deadline_ms) {
    struct sigevent event = {0};
    struct itimerspec expiry = {0};
    timer_t timer;
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGKILL;
    expiry.it_value.tv_sec = (time_t)(deadline_ms / 1000);
    expiry.it_value.tv_nsec = (long)((deadline_ms % 1000) * 1000000);
    if (timer_create(CLOCK_BOOTTIME, &event, &timer) != 0) return 0;
    if (timer_settime(timer, TIMER_ABSTIME, &expiry, NULL) != 0) {
        timer_delete(timer);
        return 0;
    }
    return 1;
}
*/
import "C"

func armTrialProcessTimer(deadline int64) bool {
	now := bootMillis()
	if now <= 0 || deadline <= now || deadline > 9007199254740991 || deadline-now > 120000 {
		return false
	}
	return C.syn443_trial_expire_self(C.int64_t(deadline)) == 1
}
