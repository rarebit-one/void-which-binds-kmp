package one.rarebit.cruciform.domain

import kotlinx.coroutines.test.runTest
import one.rarebit.cruciform.platform.ApprovalPolicyStore
import one.rarebit.cruciform.platform.IdentityStore
import one.rarebit.cruciform.testing.FakeBiometric
import one.rarebit.cruciform.testing.FakeTransport
import one.rarebit.cruciform.testing.InMemoryPrefs
import one.rarebit.cruciform.testing.InMemorySealer
import one.rarebit.cruciform.testing.SoftwareDeviceKeys
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.policy.ApprovalPolicy
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.test.assertIs

/**
 * Cruciform fails closed on lost custody (#161), as the relying-party apps do: a device key
 * that cannot be used is never replaced behind the user's back, on refresh, in a flow or in
 * background work. A lost key shows [IdentityState.CustodyLost] until a user-confirmed reset;
 * a retryable failure shows [IdentityState.CustodyUnavailable] with a retry, and a reset only
 * past the bounded way out (at least three app starts and more than a day).
 *
 * Over the engine's seams ([SoftwareDeviceKeys] keeps the hardware store's custody rules);
 * the real keystore's custody is the library's (custody-android `RootKeyStore*Test`).
 */
class DeviceCustodyTest {
    private val prefs = InMemoryPrefs()
    private val sealer = InMemorySealer()
    private val store = IdentityStore(prefs, sealer)
    private val policyStore = ApprovalPolicyStore(InMemoryPrefs())
    private val keys = SoftwareDeviceKeys(HardwareBacking.TEE)
    private val failures = InMemoryCustodyFailureStore()
    private val biometric = FakeBiometric()
    private var now = NOW

    /** One app start on this phone: a new process, so a new engine and a new once-per-process guard. */
    private fun start() = DeviceVoidbindEngine(
        store = store,
        policyStore = policyStore,
        transport = FakeTransport(),
        biometric = biometric,
        relay = { RELAY },
        notify = { NOTIFY },
        clock = { now },
        membershipRps = emptyList(),
        deviceKeys = keys,
        defaultDeviceName = { "Test Phone" },
        custodyFailures = failures,
        thisProcess = OncePerProcess(),
    )

    /** An enrolled phone: an identity created here, its key provisioned once. */
    private suspend fun enrolled(): String {
        val secret = ready(start().createIdentity()).rawSecret
        assertEquals(1, keys.provisions)
        return secret
    }

    private suspend fun refreshed(): DeviceVoidbindEngine = start().also { ready(it.refresh()) }

    // An enrolled phone here keeps a recovery copy (the strong biometric succeeds), which the
    // custody screens offer before a reset; a phone with no identity keeps none.
    private fun lost(reason: CustodyLostException.Reason, copy: Boolean = true) =
        IdentityState.CustodyLost(reason, holdsRecoverySecret = copy)

    private fun unavailable(offerReset: Boolean, copy: Boolean = true) =
        IdentityState.CustodyUnavailable(offerReset, holdsRecoverySecret = copy)

    /** Every call that needs the device key, on a phone whose key cannot be used: each fails, none mints. */
    private suspend fun assertEveryKeyPathRefuses(engine: DeviceVoidbindEngine, secret: String) {
        val results = listOf(
            engine.registerForPush(ENDPOINT), // run on every app open: background work
            engine.renewMembership(),
            engine.devices(),
            engine.fetchLoginRequest(ScannedCode.WebLogin(RP, "L-1", "$RP/login/L-1")),
            engine.startPairInvite(),
            engine.joinPairInvite(ScannedCode.PairInvite(RELAY, "s-1", "void-which-binds:pair?s=s-1")),
            engine.createIdentity(),
            engine.restoreIdentity(secret),
            engine.forgetRecoverySecret(),
        )
        for (r in results) assertEquals(EngineFailure.Kind.DEVICE_KEY, failure(r).kind)
    }

    // --- a lost key: shown, never replaced -------------------------------------------

    @Test
    fun `a lost wrap key shows the lost state and never mints`() = runTest {
        val secret = enrolled()
        val pub = keys.publicKey.copyOf()
        val before = HashMap(prefs.values)
        keys.custodyOverride = DeviceCustody.WRAP_KEY_MISSING // app data restored onto another phone

        val engine = refreshed()

        assertEquals(lost(CustodyLostException.Reason.WRAP_KEY_MISSING), engine.identity.value)
        assertEveryKeyPathRefuses(engine, secret)
        assertEquals(lost(CustodyLostException.Reason.WRAP_KEY_MISSING), engine.identity.value)
        assertEquals("no new key, whatever was called", 1, keys.provisions)
        assertEquals(0, keys.deletes)
        assertArrayEquals(pub, keys.publicKey)
        assertEquals("the installed identity is untouched", before, prefs.values)
        assertEquals("a lost key is not a retry: nothing counts toward the way out", 0, failures.starts)
    }

    @Test
    fun `a corrupt seed shows the lost state and never mints`() = runTest {
        val secret = enrolled()
        keys.custodyOverride = DeviceCustody.CORRUPT

        val engine = refreshed()

        assertEquals(lost(CustodyLostException.Reason.KEY_CORRUPT), engine.identity.value)
        assertEveryKeyPathRefuses(engine, secret)
        assertEquals(1, keys.provisions)
        assertEquals(0, keys.deletes)
    }

    @Test
    fun `an identity whose key file is gone is lost, not provisioned again`() = runTest {
        val secret = enrolled()
        keys.custodyOverride = DeviceCustody.NONE

        val engine = refreshed()

        assertEquals(lost(CustodyLostException.Reason.KEY_MISSING), engine.identity.value)
        assertEveryKeyPathRefuses(engine, secret)
        assertEquals(1, keys.provisions)
    }

    @Test
    fun `a key file this phone cannot use is lost even before an identity exists`() = runTest {
        keys.custodyOverride = DeviceCustody.CORRUPT

        val engine = refreshed()

        assertEquals(lost(CustodyLostException.Reason.KEY_CORRUPT, copy = false), engine.identity.value)
        assertEquals(EngineFailure.Kind.DEVICE_KEY, failure(engine.createIdentity()).kind)
        assertEquals(0, keys.provisions)
        assertFalse(store.isProvisioned())
    }

    @Test
    fun `a key lost mid-session is caught by the next step and replaces Home`() = runTest {
        enrolled()
        val engine = refreshed()
        assertIs<IdentityState.Active>(engine.identity.value)
        keys.custodyOverride = DeviceCustody.WRAP_KEY_MISSING // the lock screen was removed

        val f = failure(engine.registerForPush(ENDPOINT))

        assertEquals(DEVICE_KEY_LOST_FAILURE, f)
        assertEquals(lost(CustodyLostException.Reason.WRAP_KEY_MISSING), engine.identity.value)
        assertEquals(1, keys.provisions)
    }

    @Test
    fun `a key the keystore refuses for good when signing is lost`() = runTest {
        enrolled()
        val engine = refreshed()
        keys.signFailure = CustodyLostException(CustodyLostException.Reason.KEY_UNDECRYPTABLE, "invalidated")

        val f = failure(engine.renewMembership())

        assertEquals(DEVICE_KEY_LOST_FAILURE, f)
        assertEquals(lost(CustodyLostException.Reason.KEY_UNDECRYPTABLE), engine.identity.value)
        assertEquals(1, keys.provisions)
    }

    // --- a retryable failure: a retry, and a reset only past the bounded way out -------

    @Test
    fun `a retryable failure never offers a reset early`() = runTest {
        enrolled()
        keys.custodyOverride = DeviceCustody.UNAVAILABLE
        val waiting = unavailable(false)

        val first = refreshed()
        assertEquals(waiting, first.identity.value)
        repeat(5) { ready(first.refresh()) } // "Try again", rotations: one start however often
        assertEquals(waiting, first.identity.value)
        assertEquals(1, failures.starts)
        assertEquals(EngineFailure.Kind.NOT_YET, failure(first.resetDevice()).kind)

        assertEquals(waiting, refreshed().identity.value)
        val third = refreshed()
        assertEquals("three starts, but within the day", waiting, third.identity.value)
        now += CustodyFailureLog.MIN_AGE_SECONDS
        ready(third.refresh())
        assertEquals("exactly a day is not more than a day", waiting, third.identity.value)
        assertEquals(EngineFailure.Kind.NOT_YET, failure(third.resetDevice()).kind)

        assertEquals("nothing deleted, nothing minted", 0, keys.deletes)
        assertEquals(1, keys.provisions)

        now += 1
        ready(third.refresh())
        assertEquals(unavailable(true), third.identity.value)
    }

    @Test
    fun `a day of failures in one app start never offers a reset`() = runTest {
        enrolled()
        keys.custodyOverride = DeviceCustody.UNAVAILABLE
        val engine = refreshed()

        now += 3 * CustodyFailureLog.MIN_AGE_SECONDS
        ready(engine.refresh())

        assertEquals(unavailable(false), engine.identity.value)
        assertEquals(EngineFailure.Kind.NOT_YET, failure(engine.resetDevice()).kind)
        assertEquals(0, keys.deletes)
    }

    @Test
    fun `try again opens the same key once it is back`() = runTest {
        enrolled()
        val pub = keys.publicKey.copyOf()
        keys.custodyOverride = DeviceCustody.UNAVAILABLE
        val engine = refreshed()
        assertIs<IdentityState.CustodyUnavailable>(engine.identity.value)

        keys.custodyOverride = null
        ready(engine.refresh())

        val state = active(engine)
        assertEquals("dev · ${shortFingerprint(pub)}", state.device.label)
        assertEquals(1, keys.provisions)
    }

    @Test
    fun `a key that opens but will not sign stays usable, then reaches the way out`() = runTest {
        enrolled()
        keys.signFailure = CustodyLostException(CustodyLostException.Reason.KEY_UNAVAILABLE, "keystore busy")

        repeat(2) {
            val engine = refreshed()
            assertEquals(DEVICE_KEY_UNAVAILABLE_FAILURE, failure(engine.renewMembership()))
            assertIs<IdentityState.Active>(engine.identity.value)
        }
        now += CustodyFailureLog.MIN_AGE_SECONDS + 1
        val third = refreshed()
        assertEquals(DEVICE_KEY_UNAVAILABLE_FAILURE, failure(third.renewMembership()))

        assertEquals(unavailable(true), third.identity.value)
        assertEquals(1, keys.provisions)
    }

    @Test
    fun `a signature ends the run of failures`() = runTest {
        enrolled()
        keys.custodyOverride = DeviceCustody.UNAVAILABLE
        refreshed()
        refreshed()
        assertEquals(2, failures.starts)

        keys.custodyOverride = null
        ready(refreshed().renewMembership())

        assertEquals(0, failures.starts)
        assertEquals(0L, failures.firstSeenAt)
    }

    // --- the confirmed reset --------------------------------------------------------

    @Test
    fun `a confirmed reset re-provisions`() = runTest {
        enrolled()
        val oldPub = keys.publicKey.copyOf()
        keys.custodyOverride = DeviceCustody.WRAP_KEY_MISSING
        val engine = refreshed()

        ready(engine.resetDevice())

        assertEquals(1, keys.deletes)
        assertEquals(IdentityState.None, engine.identity.value)
        assertFalse(store.isProvisioned())
        assertTrue("no sealed key or recovery copy of the old identity is left", sealer.secrets.isEmpty())

        // Set up again: a brand-new device key, minted only now.
        ready(engine.createIdentity())
        assertEquals(2, keys.provisions)
        assertNotEquals(KeyRef.ed25519(oldPub).render(), KeyRef.ed25519(keys.publicKey).render())
        assertEquals("dev · ${shortFingerprint(keys.publicKey)}", active(engine).device.label)
    }

    @Test
    fun `a reset past the bounded way out re-provisions too`() = runTest {
        enrolled()
        keys.custodyOverride = DeviceCustody.UNAVAILABLE
        repeat(2) { refreshed() }
        now += CustodyFailureLog.MIN_AGE_SECONDS + 1
        val engine = refreshed()
        assertEquals(unavailable(true), engine.identity.value)

        ready(engine.resetDevice())

        assertEquals(1, keys.deletes)
        assertEquals(IdentityState.None, engine.identity.value)
        assertEquals("the run of failures is over", 0, failures.starts)
    }

    @Test
    fun `a reset confirmed after the key came back deletes nothing`() = runTest {
        enrolled()
        keys.custodyOverride = DeviceCustody.WRAP_KEY_MISSING
        val engine = refreshed()
        keys.custodyOverride = null // the screen still says lost; the phone no longer is

        assertEquals(EngineFailure.Kind.NOT_YET, failure(engine.resetDevice()).kind)

        assertEquals(0, keys.deletes)
        assertIs<IdentityState.Active>(engine.identity.value)
        assertTrue(store.isProvisioned())
    }

    // --- failures that only show when signing: the reset must still work (review of #162) -----

    @Test
    fun `a key lost at signing can be reset, and the reset re-provisions`() = runTest {
        enrolled()
        val engine = refreshed()
        keys.signFailure = CustodyLostException(CustodyLostException.Reason.KEY_UNDECRYPTABLE, "invalidated")
        failure(engine.renewMembership())
        assertEquals(lost(CustodyLostException.Reason.KEY_UNDECRYPTABLE), engine.identity.value)

        // The key still OPENS, so loading alone reads healthy: the signing verdict must stand.
        ready(engine.resetDevice())

        assertEquals(1, keys.deletes)
        assertEquals(IdentityState.None, engine.identity.value)
        keys.signFailure = null // the next hardware key is a new one
        ready(engine.createIdentity())
        assertEquals(2, keys.provisions)
        assertIs<IdentityState.Active>(engine.identity.value)
    }

    @Test
    fun `a key that will not sign past the bounded way out can be reset, and the reset re-provisions`() = runTest {
        enrolled()
        keys.signFailure = CustodyLostException(CustodyLostException.Reason.KEY_UNAVAILABLE, "keystore busy")
        repeat(2) { failure(refreshed().renewMembership()) }
        now += CustodyFailureLog.MIN_AGE_SECONDS + 1
        val engine = refreshed()
        failure(engine.renewMembership())
        assertEquals(unavailable(true), engine.identity.value)

        ready(engine.resetDevice())

        assertEquals(1, keys.deletes)
        assertEquals(IdentityState.None, engine.identity.value)
        keys.signFailure = null
        ready(engine.createIdentity())
        assertEquals(2, keys.provisions)
    }

    @Test
    fun `a key that will not sign, but not yet past the bounded way out, is not reset`() = runTest {
        enrolled()
        val engine = refreshed()
        keys.signFailure = CustodyLostException(CustodyLostException.Reason.KEY_UNAVAILABLE, "keystore busy")
        failure(engine.renewMembership())

        assertEquals(EngineFailure.Kind.NOT_YET, failure(engine.resetDevice()).kind)

        assertEquals(0, keys.deletes)
        assertEquals(unavailable(false), engine.identity.value)
    }

    @Test
    fun `a signature after a signing failure makes a stale reset confirmation do nothing`() = runTest {
        enrolled()
        val engine = refreshed()
        keys.signFailure = CustodyLostException(CustodyLostException.Reason.KEY_UNDECRYPTABLE, "invalidated")
        failure(engine.renewMembership())
        assertEquals(lost(CustodyLostException.Reason.KEY_UNDECRYPTABLE), engine.identity.value)

        keys.signFailure = null
        ready(engine.renewMembership()) // a real signature: the key works after all

        assertEquals(EngineFailure.Kind.NOT_YET, failure(engine.resetDevice()).kind)
        assertEquals(0, keys.deletes)
        assertIs<IdentityState.Active>(engine.identity.value)
    }

    // --- the recovery copy and per-site trust around a reset (review of #162) -----------

    @Test
    fun `the recovery copy can be shown from the lost state, without the device key`() = runTest {
        val secret = enrolled()
        keys.custodyOverride = DeviceCustody.WRAP_KEY_MISSING
        val engine = refreshed()
        assertEquals(lost(CustodyLostException.Reason.WRAP_KEY_MISSING, copy = true), engine.identity.value)

        val shown = ready(engine.revealRecoverySecret())

        assertEquals(secret, shown.rawSecret)
        assertEquals("Show recovery secret", biometric.prompts.last())
        assertEquals(1, keys.provisions)
        assertEquals(0, keys.deletes)
    }

    @Test
    fun `a phone that kept no recovery copy is told so on the custody screen`() = runTest {
        biometric.strong = one.rarebit.cruciform.platform.StrongAuth.CANCELLED // declines to keep a copy
        enrolled()
        keys.custodyOverride = DeviceCustody.CORRUPT

        assertEquals(lost(CustodyLostException.Reason.KEY_CORRUPT, copy = false), refreshed().identity.value)
    }

    @Test
    fun `a reset forgets every site's trust, so the new identity asks again`() = runTest {
        enrolled()
        val engine = refreshed()
        ready(engine.setAlwaysAsk(SITE, alwaysAsk = false)) // trusted on first use
        assertEquals(ApprovalPolicy.TrustedTofu, policyStore.get(SITE)?.policy)
        keys.custodyOverride = DeviceCustody.WRAP_KEY_MISSING
        ready(engine.refresh())

        ready(engine.resetDevice())

        assertTrue(policyStore.all().isEmpty())
        assertEquals(ApprovalPolicy.AlwaysAsk, ready(engine.sitePolicy(SITE)).policy)
    }

    // --- an existing healthy install --------------------------------------------------

    @Test
    fun `an existing healthy install opens unchanged`() = runTest {
        enrolled()
        val pub = keys.publicKey.copyOf()
        val identity = active(refreshed()).identity
        val before = HashMap(prefs.values)
        val sealed = sealer.secrets.mapValues { it.value.toList() }

        val engine = refreshed() // the next app start, on this version

        val state = active(engine)
        assertEquals(identity, state.identity)
        assertEquals("dev · ${shortFingerprint(pub)}", state.device.label)
        assertEquals(1, keys.provisions)
        assertEquals(0, keys.deletes)
        assertEquals("not one identity value rewritten", before, prefs.values)
        assertEquals(sealed, sealer.secrets.mapValues { it.value.toList() })
        assertEquals(0, failures.starts)
    }

    @Test
    fun `a fresh install provisions exactly once, and only when asked`() = runTest {
        val engine = refreshed()
        assertEquals(IdentityState.None, engine.identity.value)
        assertEquals("opening the app makes no key", 0, keys.provisions)

        ready(engine.createIdentity())

        assertEquals(1, keys.provisions)
        assertIs<IdentityState.Active>(engine.identity.value)
    }

    private fun shortFingerprint(pub: ByteArray) =
        one.rarebit.voidwhichbinds.crypto.Hex.encode(pub).uppercase().take(8).chunked(4).joinToString(" ")

    private companion object {
        const val NOW = 1_800_000_000L
        const val RELAY = "https://relay.example.test/pair"
        const val NOTIFY = "https://notify.example.test"
        const val RP = "https://rp.example.test"
        const val ENDPOINT = "https://push.example.test/up/abc"
        const val SITE = "rp.example.test"
    }
}
