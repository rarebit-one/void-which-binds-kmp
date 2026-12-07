// Compose components are PascalCase by convention; layout spacing is literal dp.
// A screen reads top to bottom as one composable, and its callbacks are hoisted one per action.
@file:Suppress(
    "FunctionNaming",
    "MagicNumber",
    "ktlint:standard:function-naming",
    "LongMethod",
    "LongParameterList",
)

package one.rarebit.cruciform.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.KeyOff
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import one.rarebit.cruciform.domain.CustodyLostException
import one.rarebit.cruciform.domain.IdentityState
import one.rarebit.cruciform.ui.components.DangerButton
import one.rarebit.cruciform.ui.components.IconCircle
import one.rarebit.cruciform.ui.components.OutlineButton
import one.rarebit.cruciform.ui.components.PrimaryButton
import one.rarebit.cruciform.ui.components.ScreenPadding
import one.rarebit.cruciform.ui.components.VSpace
import one.rarebit.cruciform.ui.theme.VbColors

/**
 * This phone's device key cannot be used (#161). Cruciform never makes a new key behind the
 * user's back: a lost key ([IdentityState.CustodyLost]) says so and offers "Set up again"; an
 * unreachable one ([IdentityState.CustodyUnavailable]) offers "Try again", and a reset only past
 * the bounded way out. Either reset runs only after the confirmation below. A recovery copy kept on
 * the phone is sealed apart from the device key, so it usually still opens: it is offered first
 * ([onShowRecovery]), because the reset deletes it.
 */
@Composable
fun DeviceKeyScreen(
    state: IdentityState,
    busy: Boolean,
    note: String?,
    onRetry: () -> Unit,
    onShowRecovery: () -> Unit,
    onReset: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var confirming by remember { mutableStateOf(false) }
    val lost = state as? IdentityState.CustodyLost
    val canReset = IdentityState.resetAllowed(state)
    val holdsCopy = holdsRecoveryCopy(state)

    if (confirming && canReset) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            confirmButton = {
                TextButton(onClick = {
                    confirming = false
                    onReset()
                }) { Text("Set up again", color = VbColors.Coral) }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
            title = { Text("Set this phone up again?") },
            text = { Text(resetWarning(holdsCopy)) },
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(ScreenPadding)
            .padding(top = 64.dp, bottom = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        val accent = if (lost != null) VbColors.Coral else VbColors.Amber
        IconCircle(
            icon = if (lost != null) Icons.Rounded.KeyOff else Icons.Rounded.Sync,
            tint = accent,
            background = accent.copy(alpha = 0.14f),
            diameter = 76,
            iconSize = 36,
        )
        VSpace(24)
        Text(
            if (lost != null) "This phone's device key is gone" else "Can't reach this phone's device key",
            style = MaterialTheme.typography.headlineMedium,
            color = VbColors.TextPrimary,
            textAlign = TextAlign.Center,
        )
        VSpace(14)
        Text(
            if (lost != null) lostExplanation(lost.reason) else UNAVAILABLE_EXPLANATION,
            style = MaterialTheme.typography.bodyLarge,
            color = VbColors.TextSecondary,
            textAlign = TextAlign.Center,
        )
        if (note != null) {
            VSpace(14)
            Text(
                note,
                style = MaterialTheme.typography.bodyMedium,
                color = VbColors.Amber,
                textAlign = TextAlign.Center,
            )
        }
        VSpace(32)
        if (lost == null) {
            PrimaryButton("Try again", onClick = onRetry, enabled = !busy, modifier = Modifier.fillMaxWidth())
            VSpace(12)
        }
        if (holdsCopy) {
            OutlineButton(
                "Show recovery secret",
                onClick = onShowRecovery,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            )
            VSpace(12)
        }
        if (canReset) {
            val label = if (lost != null) "Set up again" else "Reset this phone"
            DangerButton(label, onClick = { confirming = true }, enabled = !busy, modifier = Modifier.fillMaxWidth())
        }
    }
}

/** Whether a custody [state] still has a recovery copy on the phone to offer. */
private fun holdsRecoveryCopy(state: IdentityState): Boolean = when (state) {
    is IdentityState.CustodyLost -> state.holdsRecoverySecret
    is IdentityState.CustodyUnavailable -> state.holdsRecoverySecret
    else -> false
}

/** What the reset deletes, said plainly: past it, only the written secret or another device remains. */
private fun resetWarning(holdsCopy: Boolean): String {
    val copy = if (holdsCopy) {
        "The recovery copy kept on this phone is deleted too: write it down first with \"Show recovery secret\". "
    } else {
        ""
    }
    return "This deletes this phone's device key and its copy of your identity. It can't be undone. $copy" +
        "Afterwards you need your written recovery secret, or another of your devices, to get your identity " +
        "back on this phone. Without either, the identity is gone. Your other devices keep listing this " +
        "phone until you remove it from one of them."
}

private fun lostExplanation(reason: CustodyLostException.Reason): String {
    val why = when (reason) {
        CustodyLostException.Reason.WRAP_KEY_MISSING ->
            "The phone's secure hardware no longer holds the key that protects it. That happens when app " +
                "data is moved to another phone, the screen lock is removed, or the keystore is wiped."

        CustodyLostException.Reason.KEY_CORRUPT -> "The stored key is damaged and can't be read."

        CustodyLostException.Reason.KEY_MISSING -> "Your identity is on this phone, but its device key is not."

        CustodyLostException.Reason.KEY_UNDECRYPTABLE -> "The phone's secure hardware refuses to use the key any more."

        CustodyLostException.Reason.KEY_UNAVAILABLE -> UNAVAILABLE_EXPLANATION
    }
    return "$why This phone can no longer sign in or approve for your identity, and Cruciform will not " +
        "make a new key on its own."
}

private const val UNAVAILABLE_EXPLANATION =
    "Nothing is known to be lost: the key couldn't be read just now. Unlock the phone and try again."
