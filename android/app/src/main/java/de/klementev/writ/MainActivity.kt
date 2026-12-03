package de.klementev.writ

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import android.util.Base64
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private lateinit var control: Control
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) control.start() else control.setError("Android did not allow the VPN")
    }
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        control = Control(applicationContext)
        setContent { WritTheme { App(control, ::turnOn) } }
    }

    override fun onResume() {
        super.onResume()
        control.load()
    }

    private fun turnOn() {
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val consent = VpnService.prepare(this)
        if (consent != null) vpnConsent.launch(consent) else control.start()
    }
}

object Routes {
    const val HOME = "home"
    const val DEVICES = "devices"
    const val GATEWAYS = "gateways"
    const val GATEWAY = "gateway/{id}"
    const val DETAILS = "details"
    const val ANCHORS = "anchors"
    const val ADVANCED = "advanced"
    const val PACKAGE = "package"
    const val JOIN = "join"
}

@Composable
fun App(control: Control, turnOn: () -> Unit) {
    val nav = rememberNavController()
    LaunchedEffect(Unit) {
        while (true) {
            withContext(Dispatchers.IO) { control.poll() }
            delay(2000)
        }
    }
    val vpn by Tunnel.vpn.collectAsState()
    LaunchedEffect(vpn) {
        control.load()
        withContext(Dispatchers.IO) { control.poll() }
    }
    NavHost(nav, startDestination = Routes.HOME) {
        composable(Routes.HOME) { HomeScreen(control, nav, turnOn) }
        composable(Routes.DEVICES) { DevicesScreen(control, nav) }
        composable(Routes.GATEWAYS) { AllGatewaysScreen(control, nav) }
        composable(Routes.GATEWAY) { GatewayScreen(control, nav, it.arguments?.getString("id") ?: "") }
        composable(Routes.DETAILS) { DetailsScreen(control, nav, turnOn) }
        composable(Routes.ANCHORS) { AnchorsScreen(control, nav) }
        composable(Routes.ADVANCED) { AdvancedScreen(control, nav) }
        composable(Routes.PACKAGE) { PackageScreen(control, nav) }
        composable(Routes.JOIN) { JoinScreen(control, nav) }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Screen(
    title: String,
    nav: NavHostController?,
    subtitle: String = "",
    actions: @Composable () -> Unit = {},
    snackbar: SnackbarHostState? = null,
    content: LazyListScope.() -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(title, fontWeight = FontWeight.SemiBold)
                        if (subtitle.isNotEmpty()) Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                },
                navigationIcon = {
                    if (nav != null) IconButton(onClick = { nav.popBackStack() }) { Text("←", fontSize = 22.sp) }
                },
                actions = { actions() },
            )
        },
        snackbarHost = { snackbar?.let { SnackbarHost(it) } },
    ) { pad ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = pad.calculateTopPadding() + 4.dp, bottom = pad.calculateBottomPadding() + 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
    }
}

@Composable
fun Section(header: String? = null, trailing: String? = null, footer: String? = null, content: @Composable () -> Unit) {
    Column {
        if (header != null) {
            Row(Modifier.fillMaxWidth().padding(start = 4.dp, end = 4.dp, bottom = 6.dp)) {
                Text(header, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary, modifier = Modifier.weight(1f))
                if (trailing != null) Text(trailing, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.fillMaxWidth()) { content() }
        }
        if (footer != null) {
            Text(footer, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = 4.dp, end = 4.dp, top = 6.dp))
        }
    }
}

@Composable
fun RowItem(modifier: Modifier = Modifier, onClick: (() -> Unit)? = null, content: @Composable () -> Unit) {
    val m = if (onClick != null) modifier.clickable(onClick = onClick) else modifier
    Box(m.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)) { content() }
}

@Composable
fun Divider() = HorizontalDivider(color = MaterialTheme.colorScheme.outline, modifier = Modifier.padding(start = 16.dp))

@Composable
fun toneColor(t: Tone): Color {
    val s = LocalSignals.current
    return when (t) {
        Tone.OK -> s.success
        Tone.BUSY -> MaterialTheme.colorScheme.primary
        Tone.WARN -> s.warning
        Tone.ERROR -> s.error
        Tone.OFF -> s.muted
    }
}

@Composable
fun Dot(color: Color, hollow: Boolean = false) {
    Box(
        Modifier.size(10.dp).background(if (hollow) Color.Transparent else color, CircleShape)
            .then(if (hollow) Modifier.background(color.copy(alpha = 0.25f), CircleShape) else Modifier),
    )
}

@Composable
fun StateRow(tone: Tone, title: String, detail: String) {
    Row(verticalAlignment = Alignment.Top) {
        Box(Modifier.padding(top = 6.dp)) { Dot(toneColor(tone)) }
        Spacer(Modifier.width(12.dp))
        Column {
            Text(title, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleMedium)
            if (detail.isNotEmpty()) Text(detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun Field(title: String, value: String) {
    RowItem {
        Column {
            Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            SelectionContainer { Text(value, fontFamily = Mono, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable
fun ProblemCard(problem: Problem, control: Control, nav: NavHostController, turnOn: () -> Unit) {
    var confirming by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val tint = toneColor(problem.tone)
    Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = tint.copy(alpha = 0.12f))) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            StateRow(problem.tone, problem.title, problem.body)
            when (problem.fix) {
                Fix.START_OVER -> TextButton(onClick = { confirming = true }) { Text("Start over…", fontWeight = FontWeight.SemiBold) }
                Fix.GATEWAYS_OFF -> TextButton(onClick = { scope.launch { control.choose(emptyList()) } }) { Text("Switch gateways off", fontWeight = FontWeight.SemiBold) }
                Fix.NEW_PACKAGE -> TextButton(onClick = { nav.navigate(Routes.PACKAGE) }) { Text("Paste a new network package", fontWeight = FontWeight.SemiBold) }
                null -> {}
            }
        }
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text("Fetch the network's history again?") },
            text = { Text("The VPN turns off, this phone's copy of the history is removed and fetched again. The keys and the network package stay.") },
            confirmButton = {
                TextButton(onClick = {
                    confirming = false
                    scope.launch {
                        if (control.startOver()) turnOn()
                    }
                }) { Text("Start over", color = LocalSignals.current.error) }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
        )
    }
}

fun now() = System.currentTimeMillis() / 1000

@Composable
fun HomeScreen(control: Control, nav: NavHostController, turnOn: () -> Unit) {
    val vpn by Tunnel.vpn.collectAsState()
    val failure by Tunnel.failure.collectAsState()
    val status by control.status.collectAsState()
    val error by control.error.collectAsState()
    val configured by control.configured.collectAsState()
    val network by control.network.collectAsState()
    var menu by remember { mutableStateOf(false) }
    val summary = PhoneSummary.of(vpn, status, now(), failure, configured)
    val running = vpn != VpnState.OFF
    Screen(
        "writ", null, subtitle = if (network.isEmpty()) "" else "Network $network",
        actions = {
            Box {
                IconButton(onClick = { menu = true }) { Text("⋮", fontSize = 22.sp) }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text("Details") }, onClick = { menu = false; nav.navigate(Routes.DETAILS) })
                    DropdownMenuItem(text = { Text("Advanced") }, onClick = { menu = false; nav.navigate(Routes.ADVANCED) })
                }
            }
        },
    ) {
        item {
            Section {
                RowItem {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("VPN", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                        Switch(checked = running, enabled = configured || running, onCheckedChange = { if (it) turnOn() else control.stop() })
                    }
                }
                Divider()
                RowItem { StateRow(summary.tone, summary.title, summary.detail) }
                status?.anchors?.takeIf { it.isNotEmpty() && (summary.tone == Tone.OK || summary.tone == Tone.WARN) }?.let {
                    Divider()
                    RowItem(onClick = { nav.navigate(Routes.ANCHORS) }) {
                        Text("Anchors · ${AnchorList(it).summary}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        summary.problem?.let { p -> item { ProblemCard(p, control, nav, turnOn) } }
        error?.let { e -> item { ProblemCard(Problem(Tone.ERROR, "Couldn't do that", e, null), control, nav, turnOn) } }
        if (running && status?.up != true && control.store.chosenGateways().isNotEmpty()) {
            item {
                ProblemCard(Problem(Tone.WARN, "Internet names wait for writ",
                    "A gateway is chosen, so this phone asks only the gateway for names, and only once writ is up. Until then names outside the network fail. Switch gateways off to use the internet without them.",
                    Fix.GATEWAYS_OFF), control, nav, turnOn)
            }
        }
        val s = status
        if (s != null && (summary.tone == Tone.OK || summary.tone == Tone.WARN)) {
            gatewaySections(this, control, nav, 3)
            item { DeviceSection(s.devices, nav) }
        }
        if (!configured) {
            item {
                Section(footer = "On the Mac, run writ invite and scan the code it shows.") {
                    RowItem(onClick = { nav.navigate(Routes.JOIN) }) { Text("Join a network", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
                }
            }
        }
    }
}

fun gatewaySections(scope: LazyListScope, control: Control, nav: NavHostController, limit: Int) {
    val s = control.status.value ?: return
    val gateways = s.gateways.sortedByDescending { it.on }
    if (gateways.isEmpty() && s.routesError == null) return
    val chosen = gateways.filter { it.on }.map { it.gateway }
    scope.item {
        Section("Reach networks through", "${chosen.size} of ${gateways.size} in use") {
            gateways.take(limit).forEachIndexed { i, gw ->
                if (i > 0) Divider()
                GatewayRow(gw, chosen, control, nav)
            }
            if (gateways.size > limit) {
                Divider()
                RowItem(onClick = { nav.navigate(Routes.GATEWAYS) }) { Text("All gateways (${gateways.size})", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
            }
        }
    }
    if (chosen.isNotEmpty() && s.ipv4 == null) scope.item {
        ProblemCard(Problem(Tone.WARN, "No IPv4 address yet", "These networks are IPv4, but this phone has no IPv4 address in writ, so their traffic is dropped. Ask the network owner to give it one.", null), control, nav) {}
    }
    if (chosen.isNotEmpty() && s.relay == null) scope.item {
        ProblemCard(Problem(Tone.WARN, "No relay in the network package", "Gateways are reached only through the relay. Make a new package on the Mac with -relay and paste it.", Fix.NEW_PACKAGE), control, nav) {}
    }
    s.routesError?.let { e -> scope.item { ProblemCard(Problem(Tone.ERROR, "Routes not used", e, null), control, nav) {} } }
    if (s.dns == "gateway" && s.dnsGateway?.silent(now()) == true) scope.item {
        ProblemCard(Problem(Tone.WARN, "The gateway's DNS is not answering", "Names outside the network fail until it answers: the gateway may be asleep or off its VPN. Switch the gateway off above to use the internet without it.", null), control, nav) {}
    }
}

@Composable
fun AllGatewaysScreen(control: Control, nav: NavHostController) {
    val status by control.status.collectAsState()
    Screen("Gateways", nav) {
        if (status == null) item { Text("Shown while the VPN is connected.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        gatewaySections(this, control, nav, Int.MAX_VALUE)
    }
}

@Composable
fun GatewayRow(gw: GatewayEntry, chosen: List<String>, control: Control, nav: NavHostController) {
    val scope = rememberCoroutineScope()
    RowItem(onClick = { nav.navigate("gateway/${gw.gateway}") }) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Through ${Gateways.name(gw)}")
                Text(Gateways.summary(gw), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Switch(checked = gw.on, enabled = gw.on || gw.blocked == null, onCheckedChange = { on ->
                scope.launch { control.choose(if (on) chosen + gw.gateway else chosen - gw.gateway) }
            })
        }
    }
}

@Composable
fun GatewayScreen(control: Control, nav: NavHostController, id: String) {
    val status by control.status.collectAsState()
    val scope = rememberCoroutineScope()
    val gateways = status?.gateways ?: emptyList()
    val chosen = gateways.filter { it.on }.map { it.gateway }
    val gw = gateways.firstOrNull { it.gateway == id }
    Screen("Gateway", nav) {
        if (gw == null) {
            item { Text(if (status == null) "Shown while the VPN is connected." else "This gateway is no longer offered.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
            return@Screen
        }
        val name = Gateways.name(gw)
        item {
            Section(footer = "When on, traffic to these networks leaves through $name. Turn it on only where you trust that device.") {
                RowItem {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Use $name")
                            Text(Gateways.summary(gw), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(checked = gw.on, enabled = gw.on || gw.blocked == null, onCheckedChange = { on ->
                            scope.launch { control.choose(if (on) chosen + gw.gateway else chosen - gw.gateway) }
                        })
                    }
                }
            }
        }
        item {
            Section("Networks") {
                if (gw.prefixes.isEmpty()) RowItem { Text("$name offers no networks now", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                gw.prefixes.forEachIndexed { i, p ->
                    if (i > 0) Divider()
                    RowItem {
                        Column {
                            Row {
                                Text(p.prefix, fontFamily = Mono, modifier = Modifier.weight(1f))
                                Text(Gateways.short(p.state), color = if (p.state == "in force") LocalSignals.current.success else MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (p.state != "in force") {
                                val why = Gateways.explain(p.state, name)
                                Text(why.ifEmpty { p.state }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}

const val EXPLAIN_CONTACT = "The phone talks to a device only while you use it, so this shows recent contact, not whether the device is on."

@Composable
fun DeviceSection(devices: List<DeviceEntry>, nav: NavHostController) {
    val now = now()
    val recent = devices.count { Contact.of(it) == Contact.ONLINE }
    val shown = if (devices.size <= SHORT_DEVICES + 1) devices else devices.filter { Contact.of(it) == Contact.ONLINE }.take(SHORT_DEVICES)
    Section("Devices", "$recent of ${devices.size} recent contact", EXPLAIN_CONTACT) {
        if (devices.isEmpty()) RowItem { Text("No devices yet", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        shown.forEachIndexed { i, d ->
            if (i > 0) Divider()
            DeviceRow(d, now)
        }
        if (shown.size < devices.size) {
            Divider()
            RowItem(onClick = { nav.navigate(Routes.DEVICES) }) {
                Column {
                    Text("All devices (${devices.size})", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold)
                    Text("${recent - shown.size} more with recent contact · ${devices.size - recent} earlier", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

const val SHORT_DEVICES = 4

@Composable
fun DeviceRow(d: DeviceEntry, now: Long) {
    val c = Contact.of(d)
    val clip = LocalClipboard()
    var menu by remember { mutableStateOf(false) }
    Box {
        RowItem(onClick = { menu = true }) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Dot(if (c == Contact.ONLINE) LocalSignals.current.success else LocalSignals.current.muted, hollow = c != Contact.ONLINE)
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(d.shortName)
                    Text(c.line(d, now), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(text = { Text("Copy ${d.ipv6}", fontFamily = Mono) }, onClick = { clip(d.ipv6); menu = false })
            if (d.ipv4.isNotEmpty()) DropdownMenuItem(text = { Text("Copy ${d.ipv4}", fontFamily = Mono) }, onClick = { clip(d.ipv4); menu = false })
        }
    }
}

@Composable
fun LocalClipboard(): (String) -> Unit {
    val context = androidx.compose.ui.platform.LocalContext.current
    return { text -> context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("writ", text)) }
}

@Composable
fun DevicesScreen(control: Control, nav: NavHostController) {
    val status by control.status.collectAsState()
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("All") }
    val devices = status?.devices ?: emptyList()
    val keeps: (String, DeviceEntry) -> Boolean = { f, d ->
        when (f) {
            "Recent" -> Contact.of(d) == Contact.ONLINE
            "Earlier" -> Contact.of(d) != Contact.ONLINE
            "Relay" -> Contact.of(d) == Contact.ONLINE && d.relayed
            else -> true
        }
    }
    val kept = devices.filter { keeps(filter, it) && it.matches(query) }
    val now = now()
    Screen("Devices", nav) {
        item {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), placeholder = { Text("Search name or address") }, singleLine = true)
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (f in listOf("All", "Recent", "Earlier", "Relay")) {
                    FilterChip(selected = filter == f, onClick = { filter = f }, label = { Text("$f ${devices.count { keeps(f, it) }}") })
                }
            }
        }
        for (c in Contact.entries) {
            val group = kept.filter { Contact.of(it) == c }
            if (group.isEmpty()) continue
            item {
                Section("${c.section} · ${group.size}") {
                    group.forEachIndexed { i, d ->
                        if (i > 0) Divider()
                        DeviceRow(d, now)
                    }
                }
            }
        }
    }
}

@Composable
fun AnchorRow(a: AnchorEntry, now: Long) {
    val s = AnchorState.of(a)
    val sig = LocalSignals.current
    RowItem {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Dot(when (s) { AnchorState.ANSWERING -> sig.success; AnchorState.FAILING -> sig.warning; AnchorState.NOT_ASKED -> sig.muted }, hollow = s == AnchorState.NOT_ASKED)
            Spacer(Modifier.width(12.dp))
            Column {
                Text(AnchorList.host(a.url), fontFamily = Mono)
                Text(AnchorList.line(a, now), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
fun AnchorsScreen(control: Control, nav: NavHostController) {
    val status by control.status.collectAsState()
    var query by remember { mutableStateOf("") }
    val list = AnchorList(status?.anchors ?: emptyList())
    val now = now()
    Screen("Anchors", nav) {
        item { OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), placeholder = { Text("Search address") }, singleLine = true) }
        if (list.all.isEmpty()) item { Text("Shown while the VPN is on.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        for ((s, group) in list.sections(query)) {
            item {
                Section("${s.section} · ${group.size}") {
                    group.forEachIndexed { i, a ->
                        if (i > 0) Divider()
                        AnchorRow(a, now)
                    }
                }
            }
        }
    }
}

@Composable
fun DetailsScreen(control: Control, nav: NavHostController, turnOn: () -> Unit) {
    val status by control.status.collectAsState()
    val clip = LocalClipboard()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val now = now()
    Screen("Details", nav, snackbar = snackbar) {
        val s = status
        if (s == null) {
            item { Section { RowItem { Text("Shown while the VPN is on.", color = MaterialTheme.colorScheme.onSurfaceVariant) } } }
        } else {
            item {
                Section("Network") {
                    Field("Block", "${s.height}, trusted ${s.trustedHeight}")
                    Field("Last check", PhoneSummary.checked(s, now))
                    if (s.fresh) s.freshLeft?.let { Field("Stays valid", "${Words.clock(it)} more") }
                    Field("Standing", s.standing)
                    s.address?.let { Field("This phone", it) }
                    s.ipv4?.let { Field("This phone, IPv4", it) }
                    s.relay?.let { Field("Relay", "$it, ${if (s.relayRegistered == true) "registered" else "not registered"}") }
                    when (s.dns) {
                        "gateway" -> {
                            Field("DNS", "through the gateway: ${s.dnsServers.joinToString(", ")}")
                            s.dnsGateway?.let { Field("Gateway DNS", StatusWords.gatewayDNS(it, now)) }
                        }
                        "system" -> Field("DNS", "the network's names here; others from ${s.dnsServers.joinToString(", ")}")
                        "server" -> Field("DNS", "the network's names only")
                    }
                    if (s.conflicts > 0) Field("Conflicting roots", "${s.conflicts}")
                    Field("Memory", StatusWords.memory(s))
                    Divider()
                    RowItem(onClick = { scope.launch { control.checkNow() } }) { Text("Check now", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
                }
            }
            if (s.anchors.isNotEmpty()) {
                val list = AnchorList(s.anchors)
                item {
                    Section("Anchors", list.summary) {
                        list.menu.forEachIndexed { i, a ->
                            if (i > 0) Divider()
                            AnchorRow(a, now)
                        }
                        list.moreLine?.let { RowItem { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) } }
                        if (list.menu.isNotEmpty()) Divider()
                        RowItem(onClick = { nav.navigate(Routes.ANCHORS) }) { Text("All anchors (${list.all.size})", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
                    }
                }
            }
        }
        item {
            val lines = aboutLines(s)
            Section("About") {
                lines.forEach { RowItem { Text(it) } }
                Divider()
                RowItem(onClick = {
                    clip(lines.joinToString("\n"))
                    scope.launch { snackbar.showSnackbar("Version info copied") }
                }) { Text("Copy version info", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
            }
        }
        item {
            ProblemCard(Problem(Tone.OFF, "Start over", "Removes this phone's copy of the network's history and fetches it again. The keys and the network package stay.", Fix.START_OVER), control, nav, turnOn)
        }
        if (s != null && s.log.isNotEmpty()) {
            item {
                Section("Log") {
                    RowItem { SelectionContainer { Text(s.log.joinToString("\n"), fontFamily = Mono, fontSize = 10.sp, lineHeight = 13.sp) } }
                }
            }
        }
    }
}

fun aboutLines(s: CoreStatus?): List<String> {
    val app = "writ ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"
    if (s == null) return listOf(app, "Core: shown while the VPN is on")
    return listOf(app, "Core ${s.version ?: "unknown"}", "Protocol ${s.protocol?.toString() ?: "unknown"}")
}

@Composable
fun AdvancedScreen(control: Control, nav: NavHostController) {
    val configured by control.configured.collectAsState()
    val vpn by Tunnel.vpn.collectAsState()
    var confirming by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    Screen("Advanced", nav) {
        item {
            Section(footer = "Paste a newer package from the Mac when the app asks for one.") {
                RowItem(onClick = { nav.navigate(Routes.PACKAGE) }) { Text("Network package") }
            }
        }
        if (configured) {
            item {
                Section(footer = when {
                    vpn != VpnState.OFF -> "Turn the VPN off first."
                    error != null -> error
                    else -> "Deletes this phone's keys, network package and history. To come back, ask the owner for a new invitation; the owner retires the old entry."
                }) {
                    RowItem(onClick = if (vpn == VpnState.OFF) ({ confirming = true }) else null) {
                        Text("Leave this network", color = if (vpn == VpnState.OFF) LocalSignals.current.error else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text("Leave this network?") },
            text = { Text("This phone's keys are deleted for good.") },
            confirmButton = {
                TextButton(onClick = {
                    confirming = false
                    scope.launch {
                        try {
                            control.leave()
                            error = null
                            nav.popBackStack(Routes.HOME, false)
                        } catch (e: Exception) {
                            error = e.message
                        }
                    }
                }) { Text("Leave", color = LocalSignals.current.error) }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
        )
    }
}

@Composable
fun PackageScreen(control: Control, nav: NavHostController) {
    val context = androidx.compose.ui.platform.LocalContext.current
    var saved by remember { mutableStateOf<PackageInfo?>(null) }
    var pasted by remember { mutableStateOf<Pair<ByteArray, PackageInfo>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    fun load() {
        try {
            saved = control.store.loadPackage()?.let { Core.inspectPackage(it, control.store.loadKeys()) }
            error = null
        } catch (e: Exception) {
            error = e.message
        }
    }
    LaunchedEffect(Unit) { load() }
    Screen("Network package", nav) {
        item {
            Section {
                RowItem(onClick = {
                    error = null
                    pasted = null
                    val text = context.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim()
                    val raw = try {
                        text?.let { Base64.decode(it, Base64.DEFAULT) }
                    } catch (_: IllegalArgumentException) {
                        null
                    }
                    if (raw == null) {
                        error = "the clipboard holds no base64 package"
                    } else {
                        try {
                            pasted = raw to Core.inspectPackage(raw, control.store.loadKeys())
                        } catch (e: Exception) {
                            error = e.message
                        }
                    }
                }) { Text("Paste package (base64)", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
            }
        }
        pasted?.let { (raw, info) ->
            item {
                Section("Pasted: compare with what writ chain bundle printed") {
                    PackageFields(info)
                    Divider()
                    RowItem(onClick = {
                        try {
                            if (control.store.loadKeys() == null) throw CoreError("this phone has no keys: join a network with an invitation first")
                            control.store.savePackage(raw)
                            pasted = null
                            load()
                            control.load()
                        } catch (e: Exception) {
                            error = e.message
                        }
                    }) { Text("Save", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold) }
                }
            }
        }
        saved?.let { item { Section("Saved") { PackageFields(it) } } }
        error?.let { item { Text(it, color = LocalSignals.current.error) } }
    }
}

@Composable
fun PackageFields(info: PackageInfo) {
    Field("network", info.network)
    Field("chain", info.chainId)
    Field("anchor", info.anchor)
    Field("trusted block", "${info.trustHeight} ${info.trustHash}")
    Field("server", "${info.serverName} ${info.server}")
    Field("server endpoint", info.endpoint)
    Field("network prefix", info.prefix)
    info.address?.let { Field("this phone", it) }
    info.relay?.let { Field("relay", it) }
}
