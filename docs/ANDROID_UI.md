# Android UI defaults

SYN443 starts in a deterministic Material 3 dark palette, independently of the system
night mode. The root Surface paints the complete app background; text, controls,
dialogs and future screens inherit the same theme. The platform launch/window theme
is dark too, including system-bar icon contrast. Do not silently switch to a light
palette or dynamic wallpaper colors. Theme defaults never modify the Android system setting.

Respect safe drawing insets and cutouts; provide scrolling on small viewports. CI
emulators explicitly use light system mode and check rendered dark-background luminance,
title contrast (at least 4.5:1), bounds below system bars and interactive controls.
Physical validation is recorded privately; raw screenshots and device logs stay outside GitHub.

The application manifest supplies one dark window theme for every activity. Android
12 and later use the same opaque color for the system splash. The seven Compose
activities read this color for their background and surface. The instrumentation
suite resolves each installed activity's theme in both light and dark resource
configurations and compares the rendered home surface with the launch color.

The home screen shows a first sign-in action for signed-out users. On generic
installs it opens signed invitation review. On managed installs it starts browser
authentication. The VPN state and primary action stay above diagnostic, account
management and support actions. Connect requires a known status. Stop stays available while the user
intends the VPN to run, including recovery and permission waits. A rejected Connect does
not launch the system permission prompt. The last connection state is marked unavailable
if the controller cannot provide a fresh status.

The Routes and diagnostics section contains policy, route, NetBird, system VPN, resource
and engine details. It starts collapsed. The synthetic route model has a separate
collapsed developer section in debug builds. The emulator evidence gate requires both
home layout and primary action tests on APIs 29, 35 and 37. Startup transitions,
the complete accessibility matrix and physical UI-01/AC81 acceptance remain partial.

`LargeTextViewportTest` adds seven scoped UI-01/AC81 presentation checks: the primary
VPN action, admin inventory, reviewed editor publication, local comparison confirmation,
diagnostic archive controls, NetBird status/paging and chat composer. Each composes the
existing injectable product component in a real 320 dp viewport and changes only its
local Compose font scale from 1 to 2. The test reads the actual component's text layout,
requires the expected density and increased rendered text height, then checks reachable,
enabled, labelled click actions with unclipped bounds and minimum 48 dp targets.
Publication and local-apply dialogs are checked in their own window, which retains its
platform width rather than inheriting the parent fixture's 320 dp constraint.

All snapshots and callbacks are synthetic. Composition and text resizing must produce
no action; navigation, publish, local apply, export, NetBird request and send remain
explicit owned callbacks. No network, account, provider, persistent data or global
display setting is used. Existing normal-size tests stay unchanged. Seven exact named
outcomes are required on every API29/35/37 emulator, pending execution in GitHub Actions.
This is not acceptance of all seven Activities or their startup transitions, real cutout
geometry, the complete per-control contrast matrix or physical accessibility behavior.
