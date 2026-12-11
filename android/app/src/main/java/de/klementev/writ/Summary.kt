package de.klementev.writ

object Words {
    fun age(seconds: Long): String = when {
        seconds < 0 -> "0 s"
        seconds < 60 -> "$seconds s"
        seconds < 3600 -> "${seconds / 60} min"
        seconds < 86400 -> "${seconds / 3600} h"
        else -> "${seconds / 86400} d"
    }

    fun ago(seconds: Long) = age(seconds) + " ago"

    fun clock(seconds: Long): String {
        val s = maxOf(seconds, 0)
        return "%d:%02d".format(s / 60, s % 60)
    }
}

enum class Tone { OK, BUSY, WARN, ERROR, OFF }

enum class Fix { START_OVER, GATEWAYS_OFF, NEW_PACKAGE }

data class Problem(val tone: Tone, val title: String, val body: String, val fix: Fix?)

data class PhoneSummary(val tone: Tone, val title: String, val detail: String, val problem: Problem?) {
    companion object {
        fun of(vpn: VpnState, s: CoreStatus?, now: Long, failure: String?, configured: Boolean): PhoneSummary {
            when (vpn) {
                VpnState.CONNECTING -> return PhoneSummary(Tone.BUSY, "Connecting…", "Starting the tunnel", null)
                VpnState.STOPPING -> return PhoneSummary(Tone.BUSY, "Turning off…", "", null)
                VpnState.OFF -> {
                    if (!configured) return PhoneSummary(Tone.OFF, "Not set up", "Join a network below", null)
                    return PhoneSummary(Tone.OFF, "Off", "Turn on to reach your devices", failure?.let { stopped(coded(it)) })
                }
                VpnState.CONNECTED -> {}
            }
            if (s == null) return PhoneSummary(Tone.BUSY, "Connecting…", "Waiting for the tunnel", null)
            if (s.standing == "refused" || s.error != null || s.code == "expired") {
                val p = stopped(s.code to if (s.standing == "refused") "ledger refused: " + (s.refusal ?: "unknown") else s.error ?: "")
                return PhoneSummary(Tone.ERROR, p.title, "Not connected", p)
            }
            if (!s.running) return PhoneSummary(Tone.ERROR, "Stopped", "Not connected", null)
            if (s.standing == "pending" || (!s.fresh && s.lastRound == 0L)) {
                return PhoneSummary(Tone.BUSY, "Connecting…", "First check of the network",
                    Problem(Tone.BUSY, "Catching up with the network",
                        "Access starts after the first successful check. Usually about 2.5 minutes. If it never ends, paste a newer network package, or use Start over in Details.", null))
            }
            if (!s.fresh) {
                val p = if (AnchorList.ownReference(s.anchors)) {
                    Problem(Tone.WARN, "Restart the phone",
                        "Its saved time reference is ahead of the network, so no anchor's answer counts and traffic is paused. Restarting the phone clears it; if it does not, Start over is in Details.", null)
                } else {
                    Problem(Tone.WARN, "Traffic paused",
                        "writ only passes traffic while this phone has recently confirmed who is in the network. Retrying now. If it stays paused for long, Start over is in Details.", null)
                }
                return PhoneSummary(Tone.WARN, "Paused: out of date", checked(s, now), p)
            }
            if (!s.up) return PhoneSummary(Tone.WARN, "Not in the network", "Up to date, but this phone has no place in the network", null)
            return PhoneSummary(Tone.OK, "Connected", checked(s, now), null)
        }

        fun coded(text: String): Pair<String?, String> {
            if (!text.startsWith("[")) return null to text
            val end = text.indexOf(']')
            if (end < 0) return null to text
            return text.substring(1, end) to text.substring(end + 1).trim()
        }

        fun stopped(coded: Pair<String?, String>): Problem {
            val (code, reason) = coded
            return when (code) {
                "expired" -> Problem(Tone.ERROR, "Trust expired",
                    "This phone was offline longer than the network allows, so it can't check the network on its own any more. On the Mac run writ chain bundle and paste the new package; the keys stay the same.",
                    Fix.NEW_PACKAGE)
                "update" -> Problem(Tone.ERROR, "Update the app",
                    "The network switched to rules this version of the app does not know, so it stopped following the network. Install the new version; the keys and this phone's history stay.", null)
                "package" -> Problem(Tone.ERROR, "The network package can't be used",
                    "$reason Make a new package on the Mac with writ chain bundle and paste it; the keys and this phone's history stay.", Fix.NEW_PACKAGE)
                "root" -> Problem(Tone.ERROR, "The package doesn't match the network",
                    "Its trusted block is not on the network's chain. Make a new package on the Mac with writ chain bundle and paste it; this phone's history is kept. If a new package does not help, the network was rebuilt: use Start over in Details.",
                    Fix.NEW_PACKAGE)
                "busy" -> Problem(Tone.WARN, "The network is busy",
                    "No anchor gave this phone the network's history this time ($reason). Check that the phone is online, then turn the VPN on again in a minute; nothing was saved, so the next start asks again.", null)
                "refused", "conflict", "diverged" -> Problem(Tone.ERROR, "Start over",
                    "This phone's copy of the network's history was refused ($reason). Start over fetches it again; the keys and the package stay.", Fix.START_OVER)
                else -> Problem(Tone.ERROR, "Stopped",
                    "$reason If this repeats, Start over fetches the network's history on this phone again; the keys and the package stay.", Fix.START_OVER)
            }
        }

        fun checked(s: CoreStatus, now: Long): String {
            val at = s.lastRound
            if (at == null || at <= 0) return "Not checked yet"
            if (s.roundOk == false) return "Last check failed ${Words.ago(now - at)} · retrying"
            return if (s.fresh) "Up to date · checked ${Words.ago(now - at)}" else "Last check ${Words.ago(now - at)}"
        }
    }
}

enum class Contact(val section: String) {
    ONLINE("Recent contact"), OFFLINE("Earlier"), NEVER("No contact yet");

    fun line(d: DeviceEntry, now: Long): String {
        val path = if (d.relayed) "via relay" else "direct"
        return when (this) {
            ONLINE -> "Contact ${Words.ago(now - d.handshake)} · $path"
            OFFLINE -> "Last contact ${Words.ago(now - d.handshake)}"
            NEVER -> "No contact yet"
        }
    }

    companion object {
        fun of(d: DeviceEntry): Contact = when (d.state) {
            "online" -> ONLINE
            "offline" -> OFFLINE
            "never" -> NEVER
            else -> if (d.handshake == 0L) NEVER else OFFLINE
        }
    }
}

val DeviceEntry.shortName: String
    get() = name.substringBefore('.').ifEmpty { ipv6 }

fun DeviceEntry.matches(query: String): Boolean {
    val q = query.trim().lowercase()
    return q.isEmpty() || listOf(name, ipv6, ipv4).any { it.lowercase().contains(q) }
}

enum class AnchorState(val section: String) {
    FAILING("Not answering"), NOT_ASKED("Not asked yet"), ANSWERING("Answering");

    companion object {
        fun of(a: AnchorEntry): AnchorState = when {
            a.lastTry == 0L -> NOT_ASKED
            a.error in listOf("", "ahead", "late") -> ANSWERING
            else -> FAILING
        }
    }
}

class AnchorList(anchors: List<AnchorEntry>) {
    val all: List<AnchorEntry> = anchors.withIndex().sortedWith { a, b ->
        val (x, y) = a.value to b.value
        val (sx, sy) = AnchorState.of(x) to AnchorState.of(y)
        when {
            sx != sy -> sx.ordinal - sy.ordinal
            sx == AnchorState.FAILING && (x.lastOk == 0L) != (y.lastOk == 0L) -> if (x.lastOk == 0L) -1 else 1
            sx == AnchorState.FAILING && x.fails != y.fails -> y.fails.compareTo(x.fails)
            sx == AnchorState.FAILING && x.lastOk != y.lastOk -> x.lastOk.compareTo(y.lastOk)
            else -> a.index - b.index
        }
    }.map { it.value }

    val answering get() = all.count { AnchorState.of(it) == AnchorState.ANSWERING }
    val failing get() = all.filter { AnchorState.of(it) == AnchorState.FAILING }
    val notAsked get() = all.count { AnchorState.of(it) == AnchorState.NOT_ASKED }
    val summary: String
        get() {
            val asked = all.size - notAsked
            if (asked == 0 && notAsked > 0) return "not asked yet"
            return "$answering of $asked answering" + if (notAsked > 0) " · $notAsked not asked yet" else ""
        }
    val menu get() = failing.take(SHORT_LIST)
    val moreLine: String? get() = (failing.size - menu.size).let { if (it > 0) "+$it more not answering" else null }

    fun sections(query: String): List<Pair<AnchorState, List<AnchorEntry>>> {
        val kept = all.filter { matches(it, query) }
        return AnchorState.entries.mapNotNull { s -> kept.filter { AnchorState.of(it) == s }.takeIf { it.isNotEmpty() }?.let { s to it } }
    }

    companion object {
        const val SHORT_LIST = 3

        fun ownReference(anchors: List<AnchorEntry>) = 3 * anchors.count { it.error == "reference" } > anchors.size

        fun matches(a: AnchorEntry, query: String): Boolean {
            val q = query.trim().lowercase()
            return q.isEmpty() || a.url.lowercase().contains(q)
        }

        fun host(url: String): String {
            var h = url.substringAfter("://")
            if (h.startsWith("[")) {
                val close = h.indexOf(']')
                if (close > 0) return h.substring(1, close)
            }
            val colon = h.lastIndexOf(':')
            if (colon >= 0) h = h.substring(0, colon)
            return h
        }

        fun line(a: AnchorEntry, now: Long): String {
            val since = if (a.lastOk > 0) " · last answer ${Words.ago(now - a.lastOk)}" else ""
            return when (a.error) {
                "" -> if (a.lastTry > 0) "Answers · checked ${Words.ago(now - a.lastTry)}" else "Not asked yet"
                "ahead" -> "Ahead of this phone · checked ${Words.ago(now - a.lastTry)}"
                "unreachable" -> "Not answering$since"
                "tls" -> "Fails the TLS check$since"
                "reference" -> "Its pulse is not counted: older than this phone's saved time reference allows$since"
                "late" -> "Answered after the time limit, as after this phone slept$since"
                "http 503" -> "Not ready: clock not synchronized, no pulse yet, or its pulse is stale$since"
                "invalid" -> "Its answer fails verification$since"
                "stale" -> "Its pulse is not counted: behind the network or this phone's last check, older than its own clock allows, for a block past the trusting period, or past the trusting period of this phone's last check$since"
                else -> "Answers ${a.error}$since"
            }
        }
    }
}

object Gateways {
    fun name(gw: GatewayEntry): String = gw.name?.substringBefore('.') ?: gw.gateway.take(16)

    fun summary(gw: GatewayEntry): String {
        if (!gw.on && gw.blocked != null) return "Can't be on: ${gw.blocked}"
        if (gw.prefixes.isEmpty()) return "Offers no networks now"
        val n = if (gw.prefixes.size == 1) "1 network" else "${gw.prefixes.size} networks"
        if (!gw.on) return n
        val active = gw.prefixes.count { it.state == "in force" }
        if (active == gw.prefixes.size) return "$n · all active"
        return if (active == 0) "$n · none active" else "$active of $n active"
    }

    fun word(state: String) = when (state) {
        "in force" -> "active"
        "not checked yet" -> "checking…"
        "no Route in force" -> "no longer offered"
        "no Allow to the prefix" -> "no access"
        else -> state
    }

    fun short(state: String) = word(state).let { if (it == state) "not used" else it }

    fun explain(state: String, gateway: String) = when (state) {
        "in force" -> "Traffic to it goes through $gateway."
        "not checked yet" -> "Waiting for the next check."
        "no Route in force" -> "$gateway no longer routes it."
        "no Allow to the prefix" -> "This phone may not reach it. The network owner can allow it."
        else -> ""
    }
}

object StatusWords {
    fun gatewayDNS(g: GatewayDNS, now: Long): String {
        val parts = mutableListOf("${g.answered} of ${g.asked} answered" + if (g.answered > 0) ", last in ${g.lastMs} ms" else "")
        if (g.late > 0) parts += "${g.late} without an answer" + (g.lateAt?.let { ", last ${Words.ago(now - it)}" } ?: "")
        return parts.joinToString("; ")
    }

    fun memory(s: CoreStatus): String {
        fun mb(b: Long) = "%.1f MB".format(b / 1_048_576.0)
        return "Go heap ${mb(s.heapBytes)}, Go total ${mb(s.goMemoryBytes)}, ${s.goroutines} goroutines"
    }
}

fun nameProblem(name: String): String? {
    if (name.isEmpty()) return "Enter a name."
    if (name.contains(' ')) return "Spaces are not allowed: use - instead."
    name.firstOrNull { it !in 'a'..'z' && it !in '0'..'9' && it != '-' }?.let { return "“$it” is not allowed: use a–z, 0–9 and -." }
    if (name.encodeToByteArray().size > 63) return "At most 63 characters."
    return null
}
