package de.klementev.writ

import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SummaryTest {
    private fun status(
        running: Boolean = true, fresh: Boolean = true, up: Boolean = true, standing: String = "member", lastRound: Long? = 100,
        roundOk: Boolean? = true, error: String? = null, code: String? = null, refusal: String? = null, anchors: List<AnchorEntry> = emptyList(),
    ) = CoreStatus(running, error, fresh, up, emptyList(), anchors, 60, lastRound, roundOk, "v", 1, 10, 3, standing, refusal, code, 0,
        "fd00::1", null, null, null, emptyList(), emptyList(), null, "system", null, emptyList(), null, 0, 0, 0, emptyList())

    private fun anchor(url: String, lastTry: Long, lastOk: Long, error: String, fails: Long = 0) = AnchorEntry(url, lastTry, lastOk, error, fails)

    @Test
    fun phoneSummary() {
        val now = 160L
        val cases = listOf(
            Triple(PhoneSummary.of(VpnState.OFF, null, now, null, false), Tone.OFF, "Not set up"),
            Triple(PhoneSummary.of(VpnState.OFF, null, now, null, true), Tone.OFF, "Off"),
            Triple(PhoneSummary.of(VpnState.OFF, null, now, "[expired] trust", true), Tone.OFF, "Off"),
            Triple(PhoneSummary.of(VpnState.CONNECTING, null, now, null, true), Tone.BUSY, "Connecting…"),
            Triple(PhoneSummary.of(VpnState.STOPPING, null, now, null, true), Tone.BUSY, "Turning off…"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, null, now, null, true), Tone.BUSY, "Connecting…"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(), now, null, true), Tone.OK, "Connected"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(up = false), now, null, true), Tone.WARN, "Not in the network"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(fresh = false), now, null, true), Tone.WARN, "Paused: out of date"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(fresh = false, lastRound = 0), now, null, true), Tone.BUSY, "Connecting…"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(standing = "pending"), now, null, true), Tone.BUSY, "Connecting…"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(running = false), now, null, true), Tone.ERROR, "Stopped"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(code = "expired"), now, null, true), Tone.ERROR, "Trust expired"),
            Triple(PhoneSummary.of(VpnState.CONNECTED, status(standing = "refused", refusal = "x"), now, null, true), Tone.ERROR, "Stopped"),
        )
        for ((got, tone, title) in cases) {
            assertEquals(title, got.title)
            assertEquals(title, tone, got.tone)
        }
        assertEquals("Trust expired", PhoneSummary.of(VpnState.OFF, null, now, "[expired] trust", true).problem?.title)
        assertEquals(Fix.START_OVER, PhoneSummary.of(VpnState.OFF, null, now, "[diverged] x", true).problem?.fix)
        assertEquals(Fix.NEW_PACKAGE, PhoneSummary.of(VpnState.OFF, null, now, "[root] x", true).problem?.fix)
        assertNull(PhoneSummary.of(VpnState.CONNECTED, status(), now, null, true).problem)
        assertEquals("Up to date · checked 1 min ago", PhoneSummary.checked(status(), now))
        assertEquals("Last check failed 1 min ago · retrying", PhoneSummary.checked(status(roundOk = false), now))
        val reference = List(2) { anchor("https://a$it:1", 1, 1, "reference") } + anchor("https://b:1", 1, 1, "")
        assertEquals("Restart the phone", PhoneSummary.of(VpnState.CONNECTED, status(fresh = false, anchors = reference), now, null, true).problem?.title)
    }

    @Test
    fun coded() {
        assertEquals("expired" to "trust", PhoneSummary.coded("[expired] trust"))
        assertEquals(null to "plain", PhoneSummary.coded("plain"))
        assertEquals(null to "[open", PhoneSummary.coded("[open"))
    }

    @Test
    fun anchors() {
        for (n in listOf(0, 1, 4, 100)) {
            val list = AnchorList(List(n) { anchor("https://10.0.0.$it:7443", if (it % 3 == 0) 0 else 5, if (it % 2 == 0) 4 else 0, if (it % 4 == 1) "unreachable" else "", it.toLong()) })
            assertEquals(n, list.all.size)
            val states = list.all.map { AnchorState.of(it).ordinal }
            assertEquals(states.sorted(), states)
            assert(list.menu.size <= AnchorList.SHORT_LIST)
        }
        val list = AnchorList(listOf(anchor("https://a:1", 5, 4, ""), anchor("https://b:1", 5, 0, "tls", 3), anchor("https://c:1", 0, 0, "")))
        assertEquals("1 of 2 answering · 1 not asked yet", list.summary)
        assertEquals("not asked yet", AnchorList(listOf(anchor("https://c:1", 0, 0, ""))).summary)
        assertEquals("b", AnchorList.host(list.all.first().url))
        assertEquals("2001:db8::1", AnchorList.host("https://[2001:db8::1]:7443"))
    }

    @Test
    fun names() {
        assertNull(nameProblem("android-1"))
        for (bad in listOf("", "My Phone", "a_b", "Ä", "a".repeat(64))) assert(nameProblem(bad) != null) { bad }
    }

    @Test
    fun addresses() {
        assertEquals("100.64.0.0" to 10, Addresses.prefix("100.64.0.0/10"))
        assertNull(Addresses.prefix("100.64.0.0/33"))
        assertNull(Addresses.prefix("100.64.0.0"))
        assertEquals("192.168.0.1", Addresses.resolver(InetAddress.getByName("192.168.0.1"), null))
        assertEquals("fe80:0:0:0:0:0:0:1%12", Addresses.resolver(InetAddress.getByName("fe80::1"), 12))
        assertNull(Addresses.resolver(InetAddress.getByName("fe80::1"), null))
        assertEquals("100.100.100.100", Addresses.resolver(InetAddress.getByName("100.100.100.100"), null))
        assertNull(Addresses.resolver(InetAddress.getByName("127.0.0.1"), null))
        assertNull(Addresses.resolver(InetAddress.getByName("::"), null))
    }

    @Test
    fun routes() {
        val ipv4 = status().copy(ipv4 = "100.64.0.9", routes = listOf(RouteEntry("g", "gw", "10.1.0.0/16", "in force"), RouteEntry("h", "gw2", "10.1.0.0/16", "x")))
        val prev = Routing("100.64.0.7", listOf("192.168.5.0/24"))
        data class Case(val name: String, val s: CoreStatus?, val previous: Routing?, val chosen: Boolean, val want: Routing?)
        for (c in listOf(
            Case("no status", null, prev, true, null),
            Case("not running", ipv4.copy(running = false), prev, true, null),
            Case("up takes the core's", ipv4, prev, false, Routing("100.64.0.9", listOf("10.1.0.0/16"))),
            Case("stale keeps the previous", ipv4.copy(up = false), prev, true, prev),
            Case("stale without a choice drops prefixes", ipv4.copy(up = false), prev, false, Routing("100.64.0.7", emptyList())),
            Case("stale with nothing before", ipv4.copy(up = false), null, true, Routing("100.64.0.9", listOf("10.1.0.0/16"))),
            Case("stale, nothing before, no choice", ipv4.copy(up = false), null, false, Routing("100.64.0.9", emptyList())),
        )) assertEquals(c.name, c.want, RoutePlan.next(c.s, c.previous, c.chosen))
    }
}
