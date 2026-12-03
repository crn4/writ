package de.klementev.writ

import org.json.JSONArray
import org.json.JSONObject

class CoreError(message: String) : Exception(message)

object Core {
    init {
        System.loadLibrary("writ")
    }

    @JvmStatic private external fun keys(): ByteArray
    @JvmStatic private external fun inspect(pkg: ByteArray?, keys: ByteArray?): ByteArray
    @JvmStatic private external fun start(dir: ByteArray, pkg: ByteArray, keys: ByteArray, fd: Int)
    @JvmStatic private external fun stop()
    @JvmStatic private external fun reset(dir: ByteArray)
    @JvmStatic private external fun wake()
    @JvmStatic private external fun pathChanged()
    @JvmStatic private external fun waitChange(after: Long, ms: Int): Long
    @JvmStatic private external fun reload()
    @JvmStatic private external fun status(): ByteArray
    @JvmStatic private external fun systemDNS(list: ByteArray)
    @JvmStatic private external fun joinStart(dir: ByteArray, ticket: ByteArray, keys: ByteArray, name: ByteArray): ByteArray
    @JvmStatic private external fun joinConfirm(code: ByteArray): ByteArray
    @JvmStatic private external fun joinCancel()

    private inline fun <T> call(body: () -> T): T =
        try {
            body()
        } catch (e: IllegalStateException) {
            throw CoreError(e.message ?: "the core failed")
        }

    fun generateKeys(): ByteArray = call { keys() }

    fun inspectPackage(pkg: ByteArray, keys: ByteArray?): PackageInfo = call { PackageInfo.of(JSONObject(inspect(pkg, keys).decodeToString())) }

    fun startCore(dir: String, pkg: ByteArray, keys: ByteArray, fd: Int) = call { start(dir.encodeToByteArray(), pkg, keys, fd) }

    fun stopCore() = stop()

    fun resetLedger(dir: String) = call { reset(dir.encodeToByteArray()) }

    fun wakeCore() = wake()

    fun networkChanged() = pathChanged()

    fun waitForChange(after: Long, ms: Int): Long = waitChange(after, ms)

    fun reloadRoutes() = call { reload() }

    fun currentStatus(): CoreStatus? =
        try {
            CoreStatus.of(JSONObject(call { status() }.decodeToString()))
        } catch (_: Exception) {
            null
        }

    fun setSystemDNS(servers: List<String>) = call { systemDNS(servers.joinToString(" ").encodeToByteArray()) }

    fun joinBegin(dir: String, ticket: String, keys: ByteArray, name: String): JoinCodes = call {
        val o = JSONObject(joinStart(dir.encodeToByteArray(), ticket.encodeToByteArray(), keys, name.encodeToByteArray()).decodeToString())
        JoinCodes(o.getString("device"), o.getString("host"))
    }

    fun joinFinish(code: String): JoinResult = call {
        val o = JSONObject(joinConfirm(code.encodeToByteArray()).decodeToString())
        JoinResult(o.getString("outcome"), o.optLongOrNull("height"), o.optLongOrNull("not_after"), o.optStringOrNull("network"))
    }

    fun joinAbort() = joinCancel()
}

fun JSONObject.optStringOrNull(key: String): String? = if (has(key) && !isNull(key)) getString(key) else null

fun JSONObject.optLongOrNull(key: String): Long? = if (has(key) && !isNull(key)) getLong(key) else null

fun JSONObject.optBoolOrNull(key: String): Boolean? = if (has(key) && !isNull(key)) getBoolean(key) else null

inline fun <T> JSONArray?.mapObjects(f: (JSONObject) -> T): List<T> {
    if (this == null) return emptyList()
    return (0 until length()).map { f(getJSONObject(it)) }
}

fun JSONArray?.strings(): List<String> {
    if (this == null) return emptyList()
    return (0 until length()).map { getString(it) }
}

data class JoinCodes(val device: String, val host: String)

data class JoinResult(val outcome: String, val height: Long?, val notAfter: Long?, val network: String?)

data class PackageInfo(
    val network: String,
    val chainId: String,
    val anchor: String,
    val trustHeight: Long,
    val trustHash: String,
    val server: String,
    val serverName: String,
    val endpoint: String,
    val prefix: String,
    val address: String?,
    val relay: String?,
    val mtu: Int,
    val virtualDns: String,
) {
    companion object {
        fun of(o: JSONObject) = PackageInfo(
            o.getString("network"), o.getString("chain_id"), o.getString("anchor"), o.getLong("trust_height"), o.getString("trust_hash"),
            o.getString("server"), o.getString("server_name"), o.getString("endpoint"), o.getString("prefix"),
            o.optStringOrNull("address")?.takeIf { it.isNotEmpty() }, o.optStringOrNull("relay")?.takeIf { it.isNotEmpty() }, o.getInt("mtu"), o.getString("virtual_dns"),
        )
    }
}

data class RouteEntry(val gateway: String, val name: String?, val prefix: String, val state: String)

data class PrefixEntry(val prefix: String, val state: String)

data class GatewayEntry(val gateway: String, val name: String?, val on: Boolean, val blocked: String?, val prefixes: List<PrefixEntry>)

data class DeviceEntry(val name: String, val ipv6: String, val ipv4: String, val handshake: Long, val relayed: Boolean, val state: String)

data class AnchorEntry(val url: String, val lastTry: Long, val lastOk: Long, val error: String, val fails: Long)

data class GatewayDNS(val asked: Long, val answered: Long, val late: Long, val lastMs: Long, val lateAt: Long?, val answeredAt: Long?) {
    fun silent(now: Long): Boolean {
        val late = lateAt ?: return false
        if (now < late || now - late >= 120) return false
        return late >= (answeredAt ?: 0)
    }
}

data class CoreStatus(
    val running: Boolean,
    val error: String?,
    val fresh: Boolean,
    val up: Boolean,
    val devices: List<DeviceEntry>,
    val anchors: List<AnchorEntry>,
    val freshLeft: Long?,
    val lastRound: Long?,
    val roundOk: Boolean?,
    val version: String?,
    val protocol: Long?,
    val height: Long,
    val trustedHeight: Long,
    val standing: String,
    val refusal: String?,
    val code: String?,
    val conflicts: Long,
    val address: String?,
    val ipv4: String?,
    val relay: String?,
    val relayRegistered: Boolean?,
    val routes: List<RouteEntry>,
    val gateways: List<GatewayEntry>,
    val routesError: String?,
    val dns: String?,
    val dnsAddress: String?,
    val dnsServers: List<String>,
    val dnsGateway: GatewayDNS?,
    val heapBytes: Long,
    val goMemoryBytes: Long,
    val goroutines: Long,
    val log: List<String>,
) {
    companion object {
        fun of(o: JSONObject) = CoreStatus(
            running = o.optBoolean("running"),
            error = o.optStringOrNull("error"),
            fresh = o.optBoolean("fresh"),
            up = o.optBoolean("up"),
            devices = o.optJSONArray("devices").mapObjects {
                DeviceEntry(it.optString("name"), it.optString("ipv6"), it.optString("ipv4"), it.optLong("handshake"), it.optBoolean("relayed"), it.optString("state"))
            },
            anchors = o.optJSONArray("anchors").mapObjects {
                AnchorEntry(it.optString("url"), it.optLong("last_try"), it.optLong("last_ok"), it.optString("error"), it.optLong("fails"))
            },
            freshLeft = o.optLongOrNull("fresh_left"),
            lastRound = o.optLongOrNull("last_round"),
            roundOk = o.optBoolOrNull("round_ok"),
            version = o.optStringOrNull("version"),
            protocol = o.optLongOrNull("protocol"),
            height = o.optLong("height"),
            trustedHeight = o.optLong("trusted_height"),
            standing = o.optString("standing"),
            refusal = o.optStringOrNull("refusal"),
            code = o.optStringOrNull("code"),
            conflicts = o.optLong("conflicts"),
            address = o.optStringOrNull("address")?.takeIf { it.isNotEmpty() },
            ipv4 = o.optStringOrNull("ipv4")?.takeIf { it.isNotEmpty() },
            relay = o.optStringOrNull("relay")?.takeIf { it.isNotEmpty() },
            relayRegistered = o.optBoolOrNull("relay_registered"),
            routes = o.optJSONArray("routes").mapObjects { RouteEntry(it.optString("gateway"), it.optStringOrNull("name"), it.optString("prefix"), it.optString("state")) },
            gateways = o.optJSONArray("gateways").mapObjects {
                GatewayEntry(it.optString("gateway"), it.optStringOrNull("name"), it.optBoolean("on"), it.optStringOrNull("blocked"),
                    it.optJSONArray("prefixes").mapObjects { p -> PrefixEntry(p.optString("prefix"), p.optString("state")) })
            },
            routesError = o.optStringOrNull("routes_error"),
            dns = o.optStringOrNull("dns"),
            dnsAddress = o.optStringOrNull("dns_address"),
            dnsServers = o.optJSONArray("dns_servers").strings(),
            dnsGateway = o.optJSONObject("dns_gateway")?.let {
                GatewayDNS(it.optLong("asked"), it.optLong("answered"), it.optLong("late"), it.optLong("last_ms"), it.optLongOrNull("late_at"), it.optLongOrNull("answered_at"))
            },
            heapBytes = o.optLong("heap_bytes"),
            goMemoryBytes = o.optLong("go_memory_bytes"),
            goroutines = o.optLong("goroutines"),
            log = o.optJSONArray("log").strings(),
        )
    }
}
