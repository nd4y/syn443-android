package io.syn443.identity

import org.junit.Assert.*
import org.junit.Test

class LocalTrialScopeTest {
    @Test fun transportGuardOwnsExactlyOneChildUntilReturn() {
        val scope = IdentityScope()
        val other = IdentityScope()
        assertFalse(scope.isCancelled)
        val first = scope.request { child ->
            assertTrue(scope.ownsRequest(child))
            assertFalse(other.ownsRequest(child))
            other.request { foreign ->
                assertFalse(scope.ownsRequest(foreign))
                assertTrue(other.ownsRequest(foreign))
            }
            child
        }
        assertFalse(scope.ownsRequest(first))
        scope.request { second ->
            assertFalse(scope.ownsRequest(first))
            assertTrue(scope.ownsRequest(second))
        }
    }

    @Test fun cancellationImmediatelyRetiresAChildAndItsParentOperation() {
        val scope = IdentityScope()
        val failure = assertThrows(DeliveryException::class.java) {
            scope.request { child ->
                assertTrue(scope.ownsRequest(child))
                scope.cancel()
                assertTrue(scope.isCancelled)
                assertFalse(scope.ownsRequest(child))
            }
        }
        assertEquals(DeliveryFailure.CANCELLED, failure.reason)
        assertThrows(DeliveryException::class.java) { scope.request { fail("cancelled scope reopened") } }
    }

    @Test fun retiredChildCannotAuthorizeTransferEvenWhileItsParentIsAlive() {
        val scope = IdentityScope()
        scope.request { child ->
            child.cancel()
            assertFalse(scope.ownsRequest(child))
            assertFalse(scope.isCancelled)
        }
    }
}
