package gg.scala.astra.core.keys

import gg.scala.astra.ffi.DeviceKey

enum class UnlockMethod { BIOMETRY, SCREEN_LOCK }

/**
 * @author Luna
 * @date 2026-12-03
 */
class StagedKey(val alias: String, val method: UnlockMethod, val key: DeviceKey)

interface DeviceKeys {
    val method: UnlockMethod?

    fun stage(method: UnlockMethod): StagedKey

    fun commit(staged: StagedKey)

    fun discard(staged: StagedKey)

    fun load(): DeviceKey?

    fun delete()

    suspend fun authenticate(reason: String, method: UnlockMethod)
}
