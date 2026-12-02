"""Required negative seam evidence, not a native-owner integration claim."""
import re

OWNER = 'io.syn443.identity.LocalTrialPendingDispatchTest'
METHOD = 'admittedPendingStartSurvivesStopAndExpiryUntilExplicitExecutorAbort'


def verify(root, identities):
    path = root / 'core/identity/src/test/kotlin/io/syn443/identity/LocalTrialPendingDispatchTest.kt'
    methods = re.findall(r'@Test\s+fun\s+(\w+)', path.read_text(encoding='utf-8'))
    assert methods == [METHOD], 'Pending dispatch source root changed'
    assert [(c, n) for c, n in identities if c == OWNER] == [(OWNER, METHOD)], 'Missing exact pending-dispatch abort outcome'
