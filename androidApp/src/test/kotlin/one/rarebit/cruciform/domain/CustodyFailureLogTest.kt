package one.rarebit.cruciform.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The bounded way out of a retryable custody failure (custody-android's README): a reset may be
 * offered only once the device key has been unavailable in at least three app starts and for
 * more than a day. The same rule heyarr's and Mnemosyne's `CustodyFailureLog` apply.
 */
class CustodyFailureLogTest {
    private var now = 1_000_000L
    private val store = InMemoryCustodyFailureStore()

    /** One app start: a new process, so a new once-per-process guard over the same store. */
    private fun start() = CustodyFailureLog(store, { now }, OncePerProcess())

    @Test
    fun aResetIsOfferedOnlyAfterThreeStartsAndMoreThanADay() {
        assertFalse(start().onFailure())
        assertFalse(start().onFailure())
        val third = start()
        assertFalse("three starts, but within the day", third.onFailure())
        now += CustodyFailureLog.MIN_AGE_SECONDS
        assertFalse("exactly a day is not more than a day", third.onFailure())
        now += 1
        assertTrue(third.onFailure())
    }

    @Test
    fun twoStartsNeverOfferAResetHoweverLong() {
        start().onFailure()
        val second = start()
        now += 30 * CustodyFailureLog.MIN_AGE_SECONDS
        assertFalse(second.onFailure())
    }

    @Test
    fun manyFailuresInOneProcessAreOneStart() {
        val process = start()
        repeat(5) { process.onFailure() }
        assertEquals(1, store.starts)
        now += 3 * CustodyFailureLog.MIN_AGE_SECONDS
        assertFalse("one start, however many failures", process.onFailure())
    }

    @Test
    fun theProcessGuardClaimsOnce() {
        val guard = OncePerProcess()
        assertTrue(guard.claim())
        assertFalse(guard.claim())
    }

    @Test
    fun aSuccessForgetsTheRun() {
        repeat(3) { start().onFailure() }
        now += CustodyFailureLog.MIN_AGE_SECONDS + 1
        assertTrue(start().onFailure())
        start().clear()
        assertEquals(0L, store.firstSeenAt)
        assertEquals(0, store.starts)
        assertFalse(start().onFailure())
    }

    @Test
    fun resetIsAllowedOnlyWhereItIsOffered() {
        assertTrue(IdentityState.resetAllowed(IdentityState.CustodyLost(CustodyLostException.Reason.WRAP_KEY_MISSING)))
        assertTrue(IdentityState.resetAllowed(IdentityState.CustodyUnavailable(offerReset = true)))
        assertFalse(IdentityState.resetAllowed(IdentityState.CustodyUnavailable(offerReset = false)))
        assertFalse(IdentityState.resetAllowed(IdentityState.None))
        assertFalse(IdentityState.resetAllowed(IdentityState.Loading))
    }

    @Test
    fun onlyUnavailableIsRetryable() {
        for (reason in CustodyLostException.Reason.entries) {
            assertEquals(reason.name, reason == CustodyLostException.Reason.KEY_UNAVAILABLE, reason.retryable)
        }
        for (custody in DeviceCustody.entries) {
            assertEquals(custody.name, custody == DeviceCustody.PRESENT, custody.lostReason() == null)
        }
    }
}
