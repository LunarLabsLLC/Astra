package gg.scala.astra.core

import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.EntryKind
import gg.scala.astra.ffi.EntryView
import gg.scala.astra.ffi.PasswordStrength

object AccountText {
    fun title(entry: EntryView): String = entry.customName ?: entry.issuer ?: entry.label

    fun subtitle(entry: EntryView): String? {
        val title = title(entry)
        return listOfNotNull(entry.issuer, entry.label).filterNot { it == title }.joinToString(" · ").ifEmpty { null }
    }

    fun monogram(title: String): String {
        val words = title.trim().split(Regex("\\s+"), limit = 3).filter { it.isNotBlank() }
        return words.take(2).joinToString("") { it.substring(0, it.offsetByCodePoints(0, 1)) }.uppercase().ifEmpty { "?" }
    }

    fun codeSettings(entry: EntryView): String = when (val kind = entry.kind) {
        is EntryKind.Totp -> "Time-based, ${entry.digits} digits, ${kind.periodSeconds} seconds"
        is EntryKind.Hotp -> "Counter-based, ${entry.digits} digits"
    }
}

object CodeText {
    const val EXPIRING_SECONDS = 5

    fun grouped(code: String): String =
        if (code.length <= 4) code else code.substring(0, code.length / 2) + " " + code.substring(code.length / 2)
}

object RecoveryKeyText {
    fun groups(grouped: String): List<String> = grouped.split("-").filter { it.isNotEmpty() }
}

object PasswordText {
    fun strength(strength: PasswordStrength): String = when (strength) {
        PasswordStrength.WEAK -> "Weak"
        PasswordStrength.FAIR -> "Fair"
        PasswordStrength.STRONG -> "Strong"
        PasswordStrength.VERY_STRONG -> "Very strong"
    }

    fun bars(strength: PasswordStrength): Int = strength.ordinal + 1

    const val TOO_WEAK = "Use at least 8 characters with 5 different characters."
    const val MISMATCH = "These don't match. Type the same password in both fields."
}

object Messages {
    const val COPIED = "Copied. Astra will try to clear it after 30 seconds."
    const val CLIPBOARD_SECONDS = 30
    const val WRONG_PASSWORD = "That isn't your master password. The vault is still locked."
    const val WRONG_RECOVERY_KEY = "That Recovery Key doesn't open this vault. The vault is still locked."
    const val MISTYPED_RECOVERY_KEY =
        "That Recovery Key is mistyped. Check each group against your copy. The vault is still locked."
    const val UNLOCK_FAILED = "Astra couldn't unlock the vault. It is still locked."
    const val INVALID_KEY =
        "This isn't a valid setup key. Keys use the letters A to Z and the digits 2 to 7, so look for a 0, 1, 8 or 9. Nothing has been added."
    const val NO_ACCOUNT = "Add the account, such as your email address or username on the site."
    const val NOT_SETUP_LINK = "That isn't a setup link. Setup links start with otpauth://."
    const val NOT_SETUP_CODE = "That QR code isn't a sign-in setup code. Nothing was added."
    const val BAD_ACCOUNT_TEXT =
        "Astra can't keep that service or account. It is too long, or pasted text brought characters that don't show. Type it again."
    const val NO_RECOVERY_KEY_WAY_BACK = "Without your Recovery Key, Astra can't open this vault. Scala Studios can't either."
    const val RECOVERY_KEY_STEP =
        "It opens this vault if this phone loses its key. Astra keeps a copy in this vault and shows it each time you unlock, until you confirm you've saved it or skip. Then Astra deletes its copy and can't show the key again."

    const val KEY_UPDATE_HELD =
        "Astra is still updating your encryption keys, so nothing was changed. Open Sync in Settings and choose Finish the key update, then try again."

    fun failure(error: Throwable, otherwise: String) = if (error is AstraException.RotationRequired) KEY_UPDATE_HELD else otherwise

    fun added(service: String, place: String) = "$service added to $place."

    fun duplicate(name: String, place: String) = "$name is already in $place. Nothing was added."

    fun duplicateInTrash(name: String) = "$name is already in Astra, in Trash. Nothing was added."

    fun accounts(count: Int) = if (count == 1) "1 account" else "$count accounts"

    fun notSetUpAgain(check: String, hasPassword: Boolean) = Notice(
        "${check.replaceFirstChar { it.uppercase() }} couldn't be set up again",
        if (hasPassword) "Astra will ask for your master password next time." else "Astra will ask for your Recovery Key next time.",
    )
}
