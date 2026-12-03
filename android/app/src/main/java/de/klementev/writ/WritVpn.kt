package de.klementev.writ

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.net.Inet6Address
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger
import java.net.InetAddress
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class VpnState { OFF, CONNECTING, CONNECTED, STOPPING }

object Tunnel {
    private val state = MutableStateFlow(VpnState.OFF)
    val vpn: StateFlow<VpnState> = state
    private val lastFailure = MutableStateFlow<String?>(null)
    val failure: StateFlow<String?> = lastFailure

    internal fun set(s: VpnState) {
        state.value = s
    }

    internal fun failed(message: String?) {
        lastFailure.value = message
    }

    fun clearFailure() {
        lastFailure.value = null
    }
}

class WritVpn : VpnService() {
    private val ops = Executors.newSingleThreadExecutor()
    private val session = AtomicInteger()
    @Volatile private var lastStart = 0
    private var active = false
    private var info: PackageInfo? = null
    private var pkg: ByteArray? = null
    private var keys: ByteArray? = null
    private var previous: Routing? = null
    private var applied: Routing? = null
    private var underlying: List<String> = emptyList()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var screen: BroadcastReceiver? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            if (Tunnel.vpn.value != VpnState.OFF) Tunnel.set(VpnState.STOPPING)
            post { shutdown(null, startId) }
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION, notification("Connecting…", ""), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        post {
            lastStart = startId
            begin()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        post { shutdown(null, lastStart) }
    }

    override fun onDestroy() {
        post { shutdown(null, lastStart) }
        ops.shutdown()
        super.onDestroy()
    }

    private fun post(task: () -> Unit) {
        try {
            ops.execute(task)
        } catch (_: RejectedExecutionException) {
        }
    }

    private fun begin() {
        if (active) return
        active = true
        val mine = session.incrementAndGet()
        Tunnel.clearFailure()
        Tunnel.set(VpnState.CONNECTING)
        try {
            val store = Store(this)
            val p = store.loadPackage() ?: throw CoreError("no network package")
            val k = store.loadKeys() ?: throw CoreError("no keys")
            val i = try {
                Core.inspectPackage(p, k)
            } catch (e: CoreError) {
                throw CoreError("[package] ${e.message}")
            }
            pkg = p
            keys = k
            info = i
            previous = store.loadRouting()
            watchNetworks()
            watchScreen()
            startCore(store, previous ?: Routing(null, emptyList()))
            Thread({ watch(mine) }, "writ-watch").start()
        } catch (e: Exception) {
            shutdown(e.message ?: e.toString(), lastStart)
        }
    }

    private fun watch(mine: Int) {
        var seen = 0L
        while (session.get() == mine) {
            seen = Core.waitForChange(seen, 30_000)
            if (session.get() != mine) return
            post { evaluate(mine) }
        }
    }

    private fun evaluate(mine: Int) {
        if (!active || session.get() != mine) return
        try {
            val s = Core.currentStatus()
            if (s != null && !s.running && s.standing != "stopped") {
                val reason = s.refusal?.let { "ledger refused: $it" } ?: s.error ?: "the core stopped"
                shutdown("[${s.code ?: "failed"}] $reason", lastStart)
                return
            }
            updateNotification(s)
            val store = Store(this)
            val next = RoutePlan.next(s, previous, store.chosenGateways().isNotEmpty()) ?: return
            previous = next
            if (next != applied) startCore(store, next)
        } catch (e: Exception) {
            shutdown(e.message ?: e.toString(), lastStart)
        }
    }

    private fun startCore(store: Store, r: Routing) {
        val i = info ?: throw CoreError("no network package")
        val p = pkg ?: throw CoreError("no network package")
        val k = keys ?: throw CoreError("no keys")
        val dir = store.directory().path
        val pfd = establish(i, r) ?: throw CoreError("Android did not allow the VPN: turn it on in the app")
        val fd = try {
            Core.stopCore()
            Core.setSystemDNS(underlying)
            pfd.detachFd()
        } catch (e: Exception) {
            pfd.close()
            throw e
        }
        Core.startCore(dir, p, k, fd)
        applied = r
        Tunnel.set(VpnState.CONNECTED)
        store.saveRouting(r)
    }

    private fun establish(i: PackageInfo, r: Routing): ParcelFileDescriptor? {
        val address = i.address ?: throw CoreError("[package] the package gives no address for these keys")
        val (base, bits) = Addresses.prefix(i.prefix) ?: throw CoreError("[package] bad network prefix ${i.prefix}")
        val b = Builder()
            .setSession("writ · ${i.network}")
            .setMtu(i.mtu)
            .addAddress(address, 128)
            .addRoute(base, bits)
            .addAddress(r.ipv4 ?: UNASSIGNED, 32)
            .addRoute("100.64.0.0", 10)
            .addDnsServer(i.virtualDns)
            .addDisallowedApplication(packageName)
            .setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
        for (p in r.prefixes) {
            val (a, n) = Addresses.prefix(p) ?: throw CoreError("bad route $p")
            b.addRoute(a, n)
        }
        return b.establish()
    }

    private fun watchNetworks() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = post { changed(lp) }
            override fun onLost(network: Network) = post { changed(null) }
        }
        callback = cb
        cm.registerDefaultNetworkCallback(cb)
    }

    private fun changed(lp: LinkProperties?) {
        if (!active) return
        val now = lp?.let { resolvers(it) } ?: emptyList()
        if (now != underlying) {
            underlying = now
            Core.setSystemDNS(now)
        }
        Core.networkChanged()
    }

    private fun resolvers(lp: LinkProperties): List<String> {
        val index = lp.interfaceName?.let { java.net.NetworkInterface.getByName(it)?.index }
        return lp.dnsServers.mapNotNull { Addresses.resolver(it, index) }.distinct()
    }

    private fun watchScreen() {
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                post { if (active) Core.wakeCore() }
            }
        }
        screen = r
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction("android.os.action.DEVICE_IDLE_MODE_CHANGED")
        }
        registerReceiver(r, filter, RECEIVER_NOT_EXPORTED)
    }

    private fun shutdown(failure: String?, startId: Int) {
        if (active) {
            active = false
            session.incrementAndGet()
            Tunnel.set(VpnState.STOPPING)
            Core.stopCore()
            callback?.let {
                try {
                    getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it)
                } catch (_: Exception) {
                }
            }
            callback = null
            screen?.let {
                try {
                    unregisterReceiver(it)
                } catch (_: Exception) {
                }
            }
            screen = null
            underlying = emptyList()
            Core.setSystemDNS(emptyList())
            applied = null
            pkg = null
            keys = null
            if (failure != null) Tunnel.failed(failure)
        }
        Tunnel.set(VpnState.OFF)
        if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun updateNotification(s: CoreStatus?) {
        if (!active) return
        val sum = PhoneSummary.of(VpnState.CONNECTED, s, System.currentTimeMillis() / 1000, null, true)
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification(sum.title, sum.detail))
    }

    private fun notification(title: String, text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW).apply { setShowBadge(false) })
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, WritVpn::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        val network = info?.network?.let { " · $it" } ?: ""
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle("writ$network · $title")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "Turn off", stop).build())
            .build()
    }

    companion object {
        const val ACTION_STOP = "de.klementev.writ.STOP"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private const val UNASSIGNED = "192.0.0.8"
    }
}

object RoutePlan {
    fun next(s: CoreStatus?, previous: Routing?, chosen: Boolean): Routing? {
        if (s == null || !s.running) return null
        if (s.up) return Routing(s.ipv4, s.routes.map { it.prefix }.distinct())
        return Routing(previous?.ipv4 ?: s.ipv4, if (chosen) previous?.prefixes ?: s.routes.map { it.prefix }.distinct() else emptyList())
    }
}

object Addresses {
    fun prefix(text: String): Pair<String, Int>? {
        val parts = text.split("/")
        if (parts.size != 2) return null
        val bits = parts[1].toIntOrNull() ?: return null
        val max = if (parts[0].contains(':')) 128 else 32
        if (bits < 0 || bits > max) return null
        return parts[0] to bits
    }

    fun resolver(a: InetAddress, index: Int?): String? {
        if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isMulticastAddress) return null
        val text = a.hostAddress?.substringBefore('%') ?: return null
        if (a is Inet6Address && a.isLinkLocalAddress) {
            val zone = a.scopeId.takeIf { it > 0 } ?: index ?: return null
            return "$text%$zone"
        }
        return text
    }
}
