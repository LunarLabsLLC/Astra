package gg.scala.astra.core.sync

import gg.scala.astra.ffi.AstraException
import java.net.URI
import java.text.DateFormat
import java.util.Date

object SyncText {
    const val DEFAULT_SERVER = "https://sync.lunarlabs.dev/astra"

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
            "Astra couldn’t finish sending the pairing data. The new device may already have been added."
        error is AstraException.RecoveryKeyUnconfirmed -> "Create a Recovery Key for this vault before turning on sync."
        else -> "Astra couldn’t complete the sync request."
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
