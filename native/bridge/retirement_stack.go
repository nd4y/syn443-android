// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import "runtime"

// Internal AAR codes. No PCs, arguments or dynamically discovered symbols
// cross the binding. There is only one registered runtime per Android host.
const (
	stopUnknown int32 = iota
	stopCancel
	stopCancelRoutes
	stopCancelAdaptive
	stopClose
	stopCloseBox
	stopCloseOverlay
	stopCloseGRPC
)

const stopStackLimit = 256

// RetirementStack is sampled once on a disposable thread in the retiring
// process. It takes no runtime-owner locks. Incomplete and ambiguous profiles
// deliberately give no attribution. A frozen process is handled by Android.
func (e *Runtime) RetirementStack() (code int32) {
	if e == nil || runtime.NumGoroutine() > stopStackLimit {
		return stopUnknown
	}
	defer func() {
		if recover() != nil {
			code = stopUnknown
		}
	}()
	var records [stopStackLimit]runtime.StackRecord
	n, ok := runtime.GoroutineProfile(records[:])
	if !ok {
		return stopUnknown
	}
	for i := 0; i < n; i++ {
		frames := runtime.CallersFrames(records[i].Stack())
		var path stopPath
		for {
			frame, more := frames.Next()
			if next := path.visit(frame.Function); next != stopUnknown {
				if code != stopUnknown {
					return stopUnknown
				}
				code = next
				break
			}
			if !more {
				break
			}
		}
	}
	return code
}

// Walk one goroutine from leaf to root. Require the bridge close or cancel
// frame on this same stack. A reader elsewhere is not evidence of the cause.
type stopPath struct {
	routes, adaptive, box, overlay, grpc bool
}

func (s *stopPath) visit(fn string) int32 {
	switch fn {
	case "io.syn443/bridge.(*routeRunner).stop", "io.syn443/bridge.(*routeRunner).retire":
		s.routes = true
	case "io.syn443/bridge.(*privateAdaptiveOwner).Close":
		s.adaptive = true
	case "github.com/sagernet/sing-box.(*Box).Close":
		s.box = true
	case "io.syn443/engine-netbird.(*Deferred).Close", "io.syn443/engine-netbird.(*Outbound).Close":
		s.overlay = true
	case "google.golang.org/grpc.(*ClientConn).Close":
		s.grpc = true
	case "io.syn443/bridge.(*Runtime).Cancel":
		switch {
		case s.routes:
			return stopCancelRoutes
		case s.adaptive:
			return stopCancelAdaptive
		default:
			return stopCancel
		}
	case "io.syn443/bridge.(*Runtime).Close":
		switch {
		case s.grpc:
			return stopCloseGRPC
		case s.overlay:
			return stopCloseOverlay
		case s.box:
			return stopCloseBox
		default:
			return stopClose
		}
	}
	return stopUnknown
}
