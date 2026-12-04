package gg.scala.astra.core.sync

import gg.scala.astra.ffi.SyncMethod
import gg.scala.astra.ffi.SyncRequest
import gg.scala.astra.ffi.SyncResponse
import gg.scala.astra.ffi.SyncTransport
import gg.scala.astra.ffi.SyncTransportException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.URL
import java.util.Base64
import javax.net.ssl.HttpsURLConnection

/**
 * @author Luna
 * @date 2026-12-03
 */
class HttpSyncTransport(private val server: String) : SyncTransport {

    override fun send(request: SyncRequest): SyncResponse {
        if (!accepts(server, request.url)) throw SyncTransportException.Failed()
        val connection = try {
            URL(request.url).openConnection() as? HttpsURLConnection ?: throw SyncTransportException.Failed()
        } catch (_: IOException) {
            throw SyncTransportException.Failed()
        }
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.requestMethod = when (request.method) {
                SyncMethod.GET -> "GET"
                SyncMethod.POST -> "POST"
                SyncMethod.DELETE -> "DELETE"
            }
            connection.setRequestProperty("Accept", CBOR)
            request.proof?.let { connection.setRequestProperty("Astra-Proof", it) }
            request.mailboxReadSecret?.let { connection.setRequestProperty("Authorization", "Bearer " + base64Url(it)) }
            if (request.method == SyncMethod.POST) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", CBOR)
                connection.setFixedLengthStreamingMode(request.body.size)
                connection.outputStream.use { it.write(request.body) }
            }
            val status = connection.responseCode
            if (status !in 0..UShort.MAX_VALUE.toInt() || connection.contentLengthLong > MAX_BYTES) {
                throw SyncTransportException.Failed()
            }
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            val body = stream?.use { read(it) } ?: ByteArray(0)
            return SyncResponse(status.toUShort(), body)
        } catch (error: SyncTransportException) {
            throw error
        } catch (_: Exception) {
            throw SyncTransportException.Failed()
        } finally {
            connection.disconnect()
        }
    }

    private fun read(stream: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            if (out.size() + count > MAX_BYTES) throw SyncTransportException.Failed()
            out.write(buffer, 0, count)
        }
        return out.toByteArray()
    }

    companion object {
        private const val CBOR = "application/cbor"
        private const val TIMEOUT_MS = 15_000
        private const val MAX_BYTES = 2 * 1024 * 1024

        fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        fun accepts(server: String, url: String): Boolean {
            if (!url.startsWith(server.trimEnd('/') + "/v1/")) return false
            val uri = runCatching { URI(url) }.getOrNull() ?: return false
            return uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.rawUserInfo == null &&
                uri.rawFragment == null && uri.toASCIIString() == url
        }
    }
}
