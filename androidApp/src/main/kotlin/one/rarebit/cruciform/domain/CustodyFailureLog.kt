package one.rarebit.cruciform.domain

import android.content.Context
import android.content.SharedPreferences
import java.util.concurrent.atomic.AtomicBoolean

/** Where [CustodyFailureLog] keeps its two numbers across app starts. */
interface CustodyFailureStore {
    /** When the current run of retryable custody failures was first seen (unix seconds), or 0 for none. */
    var firstSeenAt: Long

    /** How many app starts in a row found the device key unavailable. */
    var starts: Int
}

/** For tests and previews: forgets everything with the process. */
class InMemoryCustodyFailureStore : CustodyFailureStore {
    override var firstSeenAt = 0L
    override var starts = 0
}

/**
 * True the first time it is asked in this process, false ever after. An app start is a new
 * process: an Activity recreation (a rotation, a return from a relying-party app) is the same
 * start, so it must not count again.
 */
class OncePerProcess {
    private val claimed = AtomicBoolean(false)

    fun claim(): Boolean = claimed.compareAndSet(false, true)

    companion object {
        /** The one guard [CustodyFailureLog] uses on the phone: lives as long as the process. */
        val custodyStarts = OncePerProcess()
    }
}

/**
 * The bounded way out of a retryable custody failure that will not clear (custody-android's
 * README, "Retry or reset", which heyarr and Mnemosyne apply too): only after the device key
 * has been unavailable in at least [MIN_STARTS] app starts, and for more than [MIN_AGE_SECONDS],
 * may the app offer a reset, behind an explicit confirmation. Opening the key and signing with
 * it both report here, so a key that opens but will not sign still reaches the way out. Only a
 * successful signature (or a reset) forgets the run. Nothing resets on its own.
 */
class CustodyFailureLog(
    private val store: CustodyFailureStore,
    private val clock: () -> Long,
    private val thisProcess: OncePerProcess = OncePerProcess.custodyStarts,
) {
    /** The key was unavailable (open or sign). True when a reset may now be offered. */
    fun onFailure(): Boolean {
        if (store.firstSeenAt == 0L) store.firstSeenAt = clock()
        // The first failure in a process is that app start's; later ones in it are not new starts.
        if (thisProcess.claim()) store.starts += 1
        return persistent()
    }

    /** Whether a reset may be offered now, without counting a failure. */
    fun offersReset(): Boolean = persistent()

    /** The device key signed (or custody was reset): the run of failures is over. */
    fun clear() {
        if (store.firstSeenAt != 0L) store.firstSeenAt = 0L
        if (store.starts != 0) store.starts = 0
    }

    private fun persistent() = store.starts >= MIN_STARTS && clock() - store.firstSeenAt > MIN_AGE_SECONDS

    companion object {
        const val MIN_STARTS = 3
        const val MIN_AGE_SECONDS = 24L * 60 * 60
    }
}

/** [CustodyFailureStore] in app-private SharedPreferences. Two numbers; nothing secret. */
class PrefsCustodyFailureStore(context: Context) : CustodyFailureStore {
    private val prefs: SharedPreferences = context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    override var firstSeenAt: Long
        get() = prefs.getLong(KEY_FIRST_SEEN, 0L)
        set(value) = prefs.edit().putLong(KEY_FIRST_SEEN, value).apply()

    override var starts: Int
        get() = prefs.getInt(KEY_STARTS, 0)
        set(value) = prefs.edit().putInt(KEY_STARTS, value).apply()

    private companion object {
        // A new file beside the identity's: nothing existing moves. Backups exclude every pref file.
        const val FILE = "void-which-binds.custody-health"
        const val KEY_FIRST_SEEN = "unavailable_since"
        const val KEY_STARTS = "unavailable_starts"
    }
}
