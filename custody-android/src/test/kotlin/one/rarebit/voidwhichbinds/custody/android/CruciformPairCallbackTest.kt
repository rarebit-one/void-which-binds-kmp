package one.rarebit.voidwhichbinds.custody.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The two URIs of the same-phone one-tap enrolment (ADR-0008): what we report to
 * Cruciform once we have joined and derived the SAS, and the `pair-done` landing it opens to
 * bring us back. Both have to match the filters on the other side exactly — a near-miss is an
 * invisible no-op.
 */
class CruciformPairCallbackTest {

    private val dev = "ed25519:" + "cd".repeat(32)

    @Test
    fun buildsTheJoinedReportCruciformFilterMatches() {
        // The `:` of `ed25519:` is reserved, so it travels as `%3A`: the receiver percent-decodes
        // every value before comparing, byte for byte against the relay reveal.
        assertEquals(
            "cruciform://pair-joined?session=sessA&dev=ed25519%3A" + "cd".repeat(32) + "&sas=1234567",
            CruciformPairCallback.joinedUri("sessA", dev, "1234567"),
        )
    }

    @Test
    fun percentEncodesEveryValueWithNoPlusForASpace() {
        val uri = CruciformPairCallback.joinedUri("a b&c", dev, "123 4567")
        assertTrue(uri.contains("session=a%20b%26c"))
        assertTrue(uri.contains("sas=123%204567"))
        assertTrue("no form-encoded spaces", !uri.contains("+"))
    }

    @Test
    fun refusesToReportSomethingIncomplete() {
        for (bad in listOf(
            { CruciformPairCallback.joinedUri("", dev, "1234567") },
            { CruciformPairCallback.joinedUri("s", "", "1234567") },
            { CruciformPairCallback.joinedUri("s", dev, "") },
        )) {
            try {
                bad()
                error("expected a refusal")
            } catch (_: IllegalArgumentException) {
                // as expected: never report a half-filled tuple
            }
        }
    }

    @Test
    fun theNullAnnouncerNeverClaimsDelivery() {
        assertTrue(!CruciformAnnouncer.None.announceJoined("s", dev, "1234567"))
    }

    // --- the return leg, for each app's scheme --------------------------------

    @Test
    fun routesTheDoneLanding() {
        for (p in listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)) {
            val scheme = p.pairScheme
            assertEquals(
                PairDeepLink.Done("sessA"),
                PairDeepLink.route(p, PairDeepLink.ACTION_VIEW, "$scheme://pair-done?session=sessA"),
            )
            assertEquals(
                PairDeepLink.Done(null),
                PairDeepLink.route(p, PairDeepLink.ACTION_VIEW, "$scheme://pair-done"),
            )
        }
    }

    @Test
    fun theDoneLandingDoesNotStealTheInviteRoute() {
        for (p in listOf(CustodyProfile.HEYARR, CustodyProfile.MNEMOSYNE)) {
            val scheme = p.pairScheme
            val invite = PairDeepLink.route(
                p,
                PairDeepLink.ACTION_VIEW,
                "$scheme://pair?invite=void-which-binds%3Apair%3Fv%3D4",
            )
            assertTrue(invite is PairDeepLink.Invalid || invite is PairDeepLink.Invite)
            val done = PairDeepLink.route(p, PairDeepLink.ACTION_VIEW, "$scheme://pair-done?session=x")
            assertTrue(done is PairDeepLink.Done)
            assertNull(PairDeepLink.route(p, PairDeepLink.ACTION_VIEW, "$scheme://pair-donex?session=x"))
        }
    }
}
