package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.Invite
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

/**
 * `<scheme>://pair?invite=…` — Cruciform's reverse same-phone handoff (ADR-0006), for each app's
 * scheme. The invite must come out byte-identical to what the library minted, everything that is
 * not ours must be ignored (not refused), and neither app may take the other's links.
 */
@RunWith(Parameterized::class)
class PairDeepLinkTest(private val profile: CustodyProfile) {
    private val scheme = profile.pairScheme
    private val other = InstalledLayout.PROFILES.single { it !== profile }

    private val usr = "ed25519:" + "ab".repeat(32)
    private val invite = Invite.encode("http://relay.example:8788", "s3ss10n", ByteArray(32) { it.toByte() }, usr)

    private fun route(uri: String?, action: String? = PairDeepLink.ACTION_VIEW) =
        PairDeepLink.route(profile, action, uri)

    /** Exactly what Cruciform's `RpPairHandoff.percentEncode` produces (RFC 3986, uppercase, no `+`). */
    private fun encode(s: String): String = CruciformPairCallback.encode(s)

    private val link get() = "$scheme://pair?invite=${encode(invite)}"

    @Test fun `the URIs are the scheme the app's manifest filters`() {
        assertEquals("$scheme://pair", PairDeepLink.inviteUri(profile))
        assertEquals("$scheme://pair-done", PairDeepLink.doneUri(profile))
    }

    @Test fun `the return leg reads a refusal with Cruciform's wording, and is plain done otherwise`() {
        val refused = route(
            "$scheme://pair-done?session=abc123&outcome=refused&reason=the%20SAS%20differed%3A%20%3D",
        ) as PairDeepLink.Done
        assertEquals("abc123", refused.session)
        assertTrue(refused.refused)
        assertEquals("the SAS differed: =", refused.reason)
        val done = route("$scheme://pair-done?session=abc123") as PairDeepLink.Done
        assertEquals(PairDeepLink.Done("abc123"), done)
        assertTrue(!done.refused)
    }

    @Test fun `a Cruciform link yields the byte-identical invite`() {
        assertEquals(PairDeepLink.Invite(invite), route(link))
        assertEquals(PairDeepLink.Invite(invite), route("$scheme://pair/?invite=${encode(invite)}"))
    }

    @Test fun `whitespace around the URI and extra query keys are tolerated`() {
        assertEquals(PairDeepLink.Invite(invite), route("  $link&x=1\n"))
        assertEquals(PairDeepLink.Invite(invite), route("$scheme://pair?x=1&invite=${encode(invite)}"))
    }

    @Test fun `not ours is null, never an error`() {
        assertNull(route(link, action = "android.intent.action.MAIN"))
        assertNull(route(null))
        assertNull(route("$scheme://login"))
        assertNull(route("$scheme://pairing?invite=x"))
        assertNull(route("void-which-binds:pair?v=4"))
        assertNull(route("https://$scheme/pair?invite=x"))
    }

    @Test fun `the other app's scheme is never ours`() {
        val theirs = other.pairScheme
        assertNull(route("$theirs://pair?invite=${encode(invite)}"))
        assertNull(route("$theirs://pair-done?session=abc123"))
        // And the other way round: this app's link is not the other app's.
        assertNull(PairDeepLink.route(other, PairDeepLink.ACTION_VIEW, link))
    }

    @Test fun `ours but missing or garbled invite is Invalid with a reason`() {
        val none = route("$scheme://pair") as PairDeepLink.Invalid
        assertTrue(none.message, none.message.contains("no invite"))
        assertTrue(none.message, none.message.contains("Send to ${profile.appLabel}"))
        val empty = route("$scheme://pair?invite=") as PairDeepLink.Invalid
        assertTrue(empty.message, empty.message.contains("scan", ignoreCase = true))
        val truncated = route("$scheme://pair?invite=void-which-binds%3Apair%3Fv%3D4%2") as PairDeepLink.Invalid
        assertTrue(truncated.message, truncated.message.contains("garbled"))
    }

    @Test fun `a login tuple or a gen1 v3 invite through this door is refused by the library parser`() {
        val login = route(
            "$scheme://pair?invite=${encode("void-which-binds:login?id=a&rp=http%3A%2F%2Fh")}",
        ) as PairDeepLink.Invalid
        assertTrue(login.message, login.message.contains("LOGIN"))
        val v3 = route("$scheme://pair?invite=${encode(invite.replace("v=4", "v=3"))}") as PairDeepLink.Invalid
        assertTrue(v3.message, v3.message.contains("version"))
    }

    @Test fun `percent decoding keeps a plus literal and refuses non-ASCII`() {
        assertEquals("a+b c", PairDeepLink.percentDecode("a+b%20c"))
        assertEquals("é", PairDeepLink.percentDecode("%C3%A9"))
        try {
            PairDeepLink.percentDecode("é")
            throw AssertionError("expected refusal")
        } catch (_: IllegalArgumentException) {
            // as expected
        }
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles() = InstalledLayout.PROFILES
    }
}
