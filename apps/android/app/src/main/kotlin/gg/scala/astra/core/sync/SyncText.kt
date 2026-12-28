package gg.scala.astra.core.sync

import gg.scala.astra.ffi.AstraException
import gg.scala.astra.ffi.Credential
import java.net.URI
import java.text.DateFormat
import java.util.Date

object SyncText {
    const val DEFAULT_SERVER = "https://sync.lunarlabs.dev/astra"

    const val WRONG_PASSWORD = "That password isn’t right."
    const val WRONG_RECOVERY_KEY = "That Recovery Key isn’t right. Check each group against your copy."
    const val PAIRING_UNAVAILABLE = "Pairing needs a master password or Recovery Key on this phone. Approve from another device."

    fun addressError(address: String): String? = when {
        address.toByteArray().size > 2048 -> "That server address is too long."
        !address.startsWith("https://") -> "The server address must start with https://."
        address.any { it.code !in 0x21..0x7e } || address.any { it in "@?#\\" } ->
            "Enter only the server address, without a username, query or fragment."
        runCatching { URI(address).host }.getOrNull().isNullOrEmpty() -> "Enter a valid HTTPS server address."
        else -> null
    }

    fun isUploadLimit(error: AstraException): Boolean =
        error is AstraException.SyncUploadTooLarge || (error is AstraException.SyncHttp && error.status.toInt() == 413)

    fun failure(error: AstraException, server: String): String = when {
        error is AstraException.SyncTransport -> "Astra couldn’t reach ${host(server)}. Check your connection and try again."
        error is AstraException.SyncHttp && error.status.toInt() == 429 -> "Too many requests. Wait a few minutes and try again."
        isUploadLimit(error) -> "Sync reached a size limit. Your codes still work on this phone."
        error is AstraException.SyncHeadMoved -> "The sync data changed while Astra was checking it. Try again."
        error is AstraException.Unsupported -> "This server isn’t compatible with this version of Astra."
        error is AstraException.PairingIncomplete ->
            "The new device may already have been added. Try again to finish pairing."
        error is AstraException.RecoveryKeyUnconfirmed -> "Create a Recovery Key for this vault before turning on sync."
        else -> "Astra couldn’t complete the sync request."
    }

    fun pairingFailure(error: AstraException, server: String, credential: Credential?): String = when {
        error is AstraException.PairingExpired -> "This pairing code expired. Start pairing again on the new device."
        error is AstraException.PairingUsed -> "This pairing code was already used. Start pairing again on the new device."
        credential is Credential.Password && error is AstraException.WrongCredential -> WRONG_PASSWORD
        credential is Credential.RecoveryKey && (error is AstraException.WrongCredential ||
            error is AstraException.RecoveryKeyMistyped || error is AstraException.InvalidInput) -> WRONG_RECOVERY_KEY
        else -> failure(error, server)
    }

    fun deleteFailure(error: AstraException, server: String): String = when (error) {
        is AstraException.Unsupported -> "This server doesn’t support deleting sync accounts."
        is AstraException.DeviceRevoked -> "This phone was revoked. Delete the sync account from another device."
        else -> failure(error, server)
    }

    fun host(server: String): String = runCatching { URI(server).host }.getOrNull() ?: server

    fun receipt(milliseconds: ULong?): String {
        milliseconds ?: return "Not synced yet"
        return "Last synced " + DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(milliseconds.toLong()))
    }
}
