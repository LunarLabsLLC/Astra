package gg.scala.astra.core

import gg.scala.astra.core.keys.DeviceKeys
import gg.scala.astra.core.keys.StagedKey
import gg.scala.astra.core.keys.UnlockMethod
import gg.scala.astra.ffi.DeviceKey
import gg.scala.astra.ffi.DeviceKeyException
import gg.scala.astra.ffi.ProtectionLevel
import gg.scala.astra.ffi.WrappingKey
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * @author Luna
 * @date 2026-12-03
 */
class FakeDeviceKeys : DeviceKeys {
    private val secrets = mutableMapOf<String, SecretKey>()
    private var committed: Pair<String, UnlockMethod>? = null
    var refuse: DeviceKeyException? = null
    var level = ProtectionLevel.SOFTWARE
    var prompts = 0

    override val method: UnlockMethod?
        get() = committed?.second

    override fun stage(method: UnlockMethod): StagedKey {
        val alias = "fake-" + secrets.size
        secrets[alias] = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        return StagedKey(alias, method, DeviceKey.Wrapping(SoftwareKey(alias)))
    }

    override fun commit(staged: StagedKey) {
        committed = staged.alias to staged.method
    }

    override fun discard(staged: StagedKey) {
        secrets.remove(staged.alias)
    }

    override fun load(): DeviceKey? = committed?.first?.takeIf { it in secrets }?.let { DeviceKey.Wrapping(SoftwareKey(it)) }

    override fun delete() {
        secrets.clear()
    }

    override suspend fun authenticate(reason: String, method: UnlockMethod) {
        prompts++
        refuse?.let { throw it }
    }

    private inner class SoftwareKey(private val alias: String) : WrappingKey {
        private fun key() = secrets[alias] ?: throw DeviceKeyException.Invalidated()

        override fun wrap(aad: ByteArray, key: ByteArray): ByteArray {
            val iv = ByteArray(12).also(SecureRandom()::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(), GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return iv + cipher.doFinal(key)
        }

        override fun unwrap(aad: ByteArray, wrapped: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, wrapped, 0, 12))
            cipher.updateAAD(aad)
            return try {
                cipher.doFinal(wrapped, 12, wrapped.size - 12)
            } catch (_: Exception) {
                throw DeviceKeyException.Failed()
            }
        }

        override fun protectionLevel(): ProtectionLevel = level
    }
}
