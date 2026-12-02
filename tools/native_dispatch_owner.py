"""Exact pending-owner outcomes; no candidate execution or device acceptance."""
import re

OWNER = 'io.syn443.host.NativeDispatchOwnerTest'
METHODS = {
    'reservesOnePendingOwnerWithoutChargingOrStarting',
    'rejectsForeignAndForgedReceiptsAcrossEveryProof',
    'bindAndDispatchAreOneShotAndCarryExactHost',
    'currentGenerationAndDispatchEpochMustMatch',
    'newNetworkAtDispatchDoesNotInvalidateOrdinaryBinding',
    'pendingRevocationNeedsExplicitDispatcherAbort',
    'boundAbortRequiresHostExitAndIdentityRelease',
    'transferredOwnerCannotReleaseFromPidOrTimeoutObservation',
    'lateBindAndReadyCannotReviveRevokedReceipt',
    'oldStopAndProofCannotRevokeOrReleaseReplacement',
    'ownedExitAndAbortProofsAreIdempotentInEitherOrder',
    'concurrentReservationsAndTerminalProofsHaveSingleWinner',
}
EMULATOR = ('io.syn443.android.VpnLifecycleTest', 'unreadableNativeHandshakeUnbindsAndRetiresBeforeReplacement')


def verify(root, identities):
    file = root / 'core/host-lifecycle/src/test/kotlin/io/syn443/host/NativeDispatchOwnerTest.kt'
    methods = re.findall(r'@Test\s+fun\s+(\w+)', file.read_text(encoding='utf-8'))
    assert len(methods) == len(METHODS) and set(methods) == METHODS, 'Dispatch owner source inventory changed'
    actual = [name for owner, name in identities if owner == OWNER]
    assert len(actual) == len(METHODS) and set(actual) == METHODS, 'Missing exact dispatch owner outcome'


def verify_emulator(root, identities):
    file = root / 'app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt'
    methods = re.findall(r'@Test\s+fun\s+(\w+)', file.read_text(encoding='utf-8'))
    assert methods.count(EMULATOR[1]) == 1, 'Missing source handshake retirement root'
    assert identities.count(EMULATOR) == 1, 'Missing exact actual handshake retirement outcome'
