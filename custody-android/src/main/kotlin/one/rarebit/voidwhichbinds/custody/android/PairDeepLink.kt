package one.rarebit.voidwhichbinds.custody.android

/**
 * The **same-phone pairing handoff** the Cruciform authenticator fires at a relying-party app
 * (ADR-0006): after its "Add a device" mints a v4 invite it cannot show us as a QR — we share the
 * screen — so it opens the app's own pair-callback URI instead:
 *
 *     <scheme>://pair?invite=<percent-encoded void-which-binds:pair?v=4&relay=…&session=…&salt=…&usr=… tuple>
 *
 * The scheme is the app's ([CustodyProfile.pairScheme]: `heyarr-mobile`, `mnemosyne`), the one its
 * manifest filters and advertises to Cruciform in `one.rarebit.voidwhichbinds.rp.pair_scheme`.
 * Each app routes ONLY its own scheme, so two apps on one phone never take each other's links.
 *
 * The invite is the byte-identical QR tuple, so once decoded it goes through [PairInvite.check]
 * — the library's `Invite.decode` — exactly as a scan or paste would, and then into the same
 * `DevicePairing.begin` join path. The link carries no secret and no result: joining only runs
 * the relay handshake to a SAS; the admission is released by the human confirming that SAS on
 * Cruciform, behind its biometric. The `cruciform://pair-joined` report sent back
 * ([CruciformPairCallback]) is Cruciform's scheme, the same for every app.
 *
 * Pure Kotlin over the intent's `action` + `dataString` (no `android.net.Uri`, which is
 * unavailable to JVM unit tests). The URI is untrusted input from another app.
 */
sealed interface PairDeepLink {
    /** A well-formed handoff: [inviteQr] is the trimmed invite ready for the join path. */
    data class Invite(val inviteQr: String) : PairDeepLink

    /** Ours (`<scheme>://pair…`) but unusable; [message] says why, for the screen. */
    data class Invalid(val message: String) : PairDeepLink

    /**
     * `<scheme>://pair-done?session=…` — the RETURN leg of the same-phone one-tap enrolment
     * (ADR-0008). Cruciform opens it after it has signed and delivered the admission, purely to
     * bring the human back to the app, enrolled. It carries the session id only and grants
     * nothing: the admission arrived sealed over the relay and the app's own pipeline is what
     * verified and stored it, so the link is a navigation hint, never evidence that anything
     * succeeded.
     */
    data class Done(
        val session: String?,
        /**
         * `outcome=refused`: Cruciform compared this phone's one-tap report against the relay
         * reveal and they disagreed, so it signed nothing. [reason] is its wording, verbatim.
         * Still a navigation hint, not evidence — the pairing is failed on the strength of the
         * relay session never producing an admission; this only says so now instead of at the
         * session's expiry.
         */
        val outcome: String? = null,
        val reason: String? = null,
    ) : PairDeepLink {
        val refused: Boolean get() = outcome == OUTCOME_REFUSED
    }

    companion object {
        const val ACTION_VIEW = "android.intent.action.VIEW"
        const val HOST = "pair"
        const val DONE_HOST = "pair-done"
        const val PARAM = "invite"
        const val PARAM_SESSION = "session"
        const val PARAM_OUTCOME = "outcome"
        const val PARAM_REASON = "reason"
        const val OUTCOME_REFUSED = "refused"

        private const val HEX_RADIX_OFFSET = 10

        /** `<scheme>://pair`, the invite leg's URI for [profile]. */
        fun inviteUri(profile: CustodyProfile): String = "${profile.pairScheme}://$HOST"

        /** `<scheme>://pair-done`, the return leg's URI for [profile]. */
        fun doneUri(profile: CustodyProfile): String = "${profile.pairScheme}://$DONE_HOST"

        /**
         * Route an incoming intent for [profile]'s app. Returns null when the intent is not a
         * `<scheme>://pair` or `…://pair-done` VIEW at all (a launcher start, the app's other
         * callbacks, another app's scheme), so the caller can ignore it; [Invalid] when it is ours
         * but the invite is missing or refused by the library's parser.
         */
        @Suppress("ReturnCount") // One early exit per way a URI can fail to be ours.
        fun route(profile: CustodyProfile, action: String?, dataString: String?): PairDeepLink? {
            if (action != ACTION_VIEW) return null
            val uri = dataString?.trim() ?: return null
            val donePrefix = doneUri(profile)
            // `pair-done` first: it shares the `…//pair` prefix, and the invite route below
            // deliberately refuses a trailing `-done`.
            if (uri.startsWith(donePrefix)) return routeDone(uri.substring(donePrefix.length))
            val prefix = inviteUri(profile)
            if (!uri.startsWith(prefix)) return null
            val rest = uri.substring(prefix.length)
            // `<scheme>://pair`, `…/pair/`, `…/pair?…` — nothing else (e.g. `pairing`) is ours.
            if (!isPathEnd(rest)) return null
            val raw = queryParam(queryOf(rest), PARAM)
                ?: return Invalid(
                    "The link from Cruciform carried no invite. " +
                        "Tap \"Send to ${profile.appLabel}\" again on its Add-a-device screen.",
                )
            val decoded = try {
                percentDecode(raw)
            } catch (e: IllegalArgumentException) {
                return Invalid("The invite in the link is garbled (${e.message}). Send it again from Cruciform.")
            }
            return when (val checked = PairInvite.check(decoded)) {
                is PairInvite.Valid -> Invite(checked.inviteQr)
                is PairInvite.Invalid -> Invalid(checked.message)
            }
        }

        /** The return leg, [rest] being what follows `<scheme>://pair-done`; null for `pair-donex`. */
        private fun routeDone(rest: String): PairDeepLink? {
            if (!isPathEnd(rest)) return null
            val query = queryOf(rest)
            fun decoded(key: String): String? = queryParam(query, key)
                ?.let { runCatching { percentDecode(it) }.getOrNull() }?.takeIf { it.isNotEmpty() }
            return Done(decoded(PARAM_SESSION), decoded(PARAM_OUTCOME), decoded(PARAM_REASON))
        }

        /** True when [rest] ends the host: nothing, a query, or a path. */
        private fun isPathEnd(rest: String): Boolean = rest.isEmpty() || rest[0] == '?' || rest[0] == '/'

        private fun queryOf(rest: String): String {
            val q = rest.indexOf('?')
            return if (q < 0) "" else rest.substring(q + 1)
        }

        /** First value of [key] in a `k=v&k=v` query, raw (still percent-encoded), or null. */
        @Suppress("ReturnCount")
        private fun queryParam(query: String, key: String): String? {
            if (query.isEmpty()) return null
            for (pair in query.split('&')) {
                val eq = pair.indexOf('=')
                val k = if (eq < 0) pair else pair.substring(0, eq)
                if (k == key) return if (eq < 0) "" else pair.substring(eq + 1)
            }
            return null
        }

        /**
         * RFC 3986 percent-decoding (`%XX` → byte, UTF-8). A `+` is left as-is: the sender encodes
         * a space as `%20` (Cruciform's `RpPairHandoff.percentEncode`) and an invite never contains
         * one anyway, so `+` must not be turned into a space.
         */
        @Suppress("MagicNumber") // `%XX` nibbles and the ASCII bound.
        internal fun percentDecode(s: String): String {
            val out = ByteArray(s.length)
            var n = 0
            var i = 0
            while (i < s.length) {
                val c = s[i]
                if (c == '%') {
                    require(i + 2 < s.length) { "truncated percent-escape" }
                    val hi = hexVal(s[i + 1])
                    val lo = hexVal(s[i + 2])
                    out[n++] = ((hi shl 4) or lo).toByte()
                    i += 3
                } else {
                    require(c.code < 0x80) { "non-ASCII character in the encoded invite" }
                    out[n++] = c.code.toByte()
                    i++
                }
            }
            return out.copyOf(n).decodeToString()
        }

        private fun hexVal(c: Char): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + HEX_RADIX_OFFSET
            in 'A'..'F' -> c - 'A' + HEX_RADIX_OFFSET
            else -> throw IllegalArgumentException("bad percent-escape digit '$c'")
        }
    }
}
