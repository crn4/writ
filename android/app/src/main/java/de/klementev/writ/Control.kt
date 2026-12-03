package de.klementev.writ

import android.content.Context
import android.content.Intent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext

class Control(private val context: Context) {
    val store = Store(context)
    private val statusFlow = MutableStateFlow<CoreStatus?>(null)
    val status: StateFlow<CoreStatus?> = statusFlow
    private val errorFlow = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = errorFlow
    private val configuredFlow = MutableStateFlow(false)
    val configured: StateFlow<Boolean> = configuredFlow
    private val networkFlow = MutableStateFlow("")
    val network: StateFlow<String> = networkFlow

    fun load() {
        configuredFlow.value = try {
            store.configured
        } catch (_: Exception) {
            false
        }
        networkFlow.value = try {
            store.loadPackage()?.let { Core.inspectPackage(it, store.loadKeys()).network } ?: ""
        } catch (_: Exception) {
            ""
        }
    }

    fun poll() {
        statusFlow.value = if (Tunnel.vpn.value == VpnState.CONNECTED) Core.currentStatus() else null
    }

    fun setError(e: String?) {
        errorFlow.value = e
    }

    fun start() {
        errorFlow.value = null
        if (!store.configured) {
            errorFlow.value = "join a network first"
            return
        }
        context.startForegroundService(Intent(context, WritVpn::class.java))
    }

    fun stop() {
        context.startService(Intent(context, WritVpn::class.java).setAction(WritVpn.ACTION_STOP))
    }

    val off: Boolean get() = Tunnel.vpn.value == VpnState.OFF

    suspend fun startOver(): Boolean {
        errorFlow.value = null
        stop()
        for (i in 0 until 50) {
            if (Tunnel.vpn.value == VpnState.OFF) break
            delay(200)
        }
        if (Tunnel.vpn.value != VpnState.OFF) {
            errorFlow.value = "the VPN did not turn off; try again"
            return false
        }
        return try {
            withContext(Dispatchers.IO) { Core.resetLedger(store.directory().path) }
            Tunnel.clearFailure()
            true
        } catch (e: Exception) {
            errorFlow.value = e.message
            false
        }
    }

    suspend fun choose(gateways: List<String>) {
        errorFlow.value = null
        try {
            withContext(Dispatchers.IO) {
                store.saveGateways(gateways)
                if (Tunnel.vpn.value == VpnState.CONNECTED) Core.reloadRoutes()
            }
        } catch (e: Exception) {
            errorFlow.value = e.message
        }
        poll()
    }

    suspend fun checkNow() = withContext(Dispatchers.IO) { Core.wakeCore() }

    suspend fun leave() = withContext(Dispatchers.IO) { leaveNow() }

    private fun leaveNow() {
        if (!off) throw CoreError("turn the VPN off first")
        store.leave()
        load()
    }
}
