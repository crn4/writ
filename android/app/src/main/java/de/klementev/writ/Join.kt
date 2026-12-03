package de.klementev.writ

import android.Manifest
import android.content.pm.PackageManager
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.navigation.NavHostController
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

sealed interface JoinStep {
    data object Name : JoinStep
    data object Scanning : JoinStep
    data object Contacting : JoinStep
    data class Code(val device: String, val host: String, val choices: List<String>) : JoinStep
    data object Signing : JoinStep
    data class Done(val title: String, val body: String) : JoinStep
}

@Composable
fun JoinScreen(control: Control, nav: NavHostController) {
    val context = LocalContext.current
    var name by remember { mutableStateOf("android") }
    var step by remember { mutableStateOf<JoinStep>(JoinStep.Name) }
    var error by remember { mutableStateOf<String?>(null) }
    var attempt by remember { mutableIntStateOf(0) }
    var cameraDenied by remember { mutableStateOf(false) }
    val activity = context as? android.app.Activity
    fun awake(on: Boolean) {
        activity?.window?.let { if (on) it.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) else it.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        cameraDenied = !granted
        if (granted) step = JoinStep.Scanning
    }

    fun fail(e: Throwable) {
        awake(false)
        error = e.message
        step = JoinStep.Done("Not joined", "Nothing was sent to the network. Ask the owner for a new invitation to try again.")
    }

    fun begin(ticket: String) {
        attempt += 1
        val mine = attempt
        error = null
        step = JoinStep.Contacting
        awake(true)
        val label = name
        Thread {
            Core.joinAbort()
            try {
                val keys = control.store.newKeysForJoin()
                val codes = Core.joinBegin(control.store.directory().path, ticket, keys, label)
                activity?.runOnUiThread { if (mine == attempt) step = JoinStep.Code(codes.device, codes.host, choices(codes.host)) }
            } catch (e: Exception) {
                activity?.runOnUiThread { if (mine == attempt) fail(e) }
            }
        }.start()
    }

    fun finish(r: JoinResult) {
        awake(false)
        val by = r.notAfter?.let { java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(it * 1000)) } ?: "soon"
        step = when (r.outcome) {
            "added" -> JoinStep.Done("Added", "This phone is in ${r.network ?: "the network"} at block ${r.height ?: 0}. Turn the VPN on.")
            "cancelled" -> JoinStep.Done("Cancelled", "The owner's computer did not send the Enroll. Nothing is saved.")
            else -> JoinStep.Done(if (r.outcome == "refused") "Refused for now" else "Outcome unknown",
                "The network package is saved. Turn the VPN on: if this phone is not in the network by $by, it was not added; then leave the network in Advanced and ask for a new invitation.")
        }
        control.load()
    }

    fun confirm(code: String) {
        if (step !is JoinStep.Code) return
        val mine = attempt
        step = JoinStep.Signing
        Thread {
            try {
                val r = Core.joinFinish(code)
                activity?.runOnUiThread { if (mine == attempt) finish(r) }
            } catch (e: Exception) {
                activity?.runOnUiThread { if (mine == attempt) fail(e) }
            }
        }.start()
    }

    fun mismatch() {
        if (step !is JoinStep.Code) return
        attempt += 1
        Thread { Core.joinAbort() }.start()
        awake(false)
        error = null
        step = JoinStep.Done("Not joined", "The codes did not match, so nothing was signed. Ask the owner for a new invitation.")
    }

    fun cancel() {
        attempt += 1
        Thread { Core.joinAbort() }.start()
        awake(false)
        step = JoinStep.Name
    }

    DisposableEffect(Unit) {
        onDispose {
            if (step is JoinStep.Contacting || step is JoinStep.Code) Thread { Core.joinAbort() }.start()
            awake(false)
        }
    }

    Screen("Join a network", nav) {
        when (val s = step) {
            JoinStep.Name -> {
                item {
                    val problem = nameProblem(name)
                    Section("This phone's name in the network",
                        footer = problem ?: "Lowercase letters, digits and dashes. The owner sees it before typing the code.") {
                        Box(Modifier.padding(12.dp)) {
                            OutlinedTextField(name, { name = it.lowercase() }, Modifier.fillMaxWidth(), singleLine = true, isError = problem != null)
                        }
                    }
                }
                item {
                    Section(footer = if (cameraDenied) "writ may not use the camera. Allow it in Settings, then scan again." else "On the Mac: writ invite. Each invitation works once.") {
                        RowItem(onClick = if (nameProblem(name) == null) ({
                            error = null
                            if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) step = JoinStep.Scanning
                            else permission.launch(Manifest.permission.CAMERA)
                        }) else null) {
                            Text("Scan the invitation", color = if (nameProblem(name) == null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
            JoinStep.Scanning -> {
                item {
                    Section("Point the camera at the code on the Mac") {
                        QrScanner(Modifier.fillMaxWidth().aspectRatio(1f)) { text -> begin(text) }
                    }
                }
                item { Section { RowItem(onClick = { step = JoinStep.Name }) { Text("Cancel") } } }
            }
            JoinStep.Contacting -> {
                item {
                    Section { RowItem { Column { CircularProgressIndicator(); Text("Waiting for the owner's computer…", Modifier.padding(top = 12.dp)) } } }
                }
                item { Section { RowItem(onClick = { cancel() }) { Text("Cancel") } } }
            }
            is JoinStep.Code -> {
                item {
                    Section("1. Tell the owner this code") {
                        RowItem { Text(s.device, fontFamily = Mono, fontSize = 36.sp, fontWeight = FontWeight.SemiBold) }
                    }
                }
                item {
                    Section("2. Tap the code the owner's computer shows", footer = "One try: a wrong choice ends this invitation. Nothing is signed before the right one.") {
                        s.choices.forEachIndexed { i, c ->
                            if (i > 0) Divider()
                            RowItem(onClick = { if (c == s.host) confirm(s.host) else mismatch() }) { Text(c, fontFamily = Mono, fontSize = 28.sp, color = MaterialTheme.colorScheme.primary) }
                        }
                        Divider()
                        RowItem(onClick = { mismatch() }) { Text("None of these", color = LocalSignals.current.error) }
                    }
                }
            }
            JoinStep.Signing -> item {
                Section { RowItem { Column { CircularProgressIndicator(); Text("Signing; waiting for the network…", Modifier.padding(top = 12.dp)) } } }
            }
            is JoinStep.Done -> item {
                Section(s.title) { RowItem { Text(s.body) } }
            }
        }
        error?.let { e -> item { Text(e, color = LocalSignals.current.error) } }
    }
}

private val random = SecureRandom()

fun choices(host: String): List<String> {
    val all = mutableListOf(host)
    while (all.size < 3) {
        val c = "%06d".format(random.nextInt(1_000_000))
        if (c !in all) all += c
    }
    return all.shuffled(random)
}

@Composable
fun QrScanner(modifier: Modifier, found: (String) -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val done = remember { AtomicBoolean(false) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    DisposableEffect(Unit) { onDispose { executor.shutdown() } }
    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            val view = PreviewView(ctx)
            val future = ProcessCameraProvider.getInstance(ctx)
            future.addListener({
                val provider = future.get()
                val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
                val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                val reader = QRCodeReader()
                val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
                analysis.setAnalyzer(executor) { image ->
                    val text = decode(reader, hints, image)
                    image.close()
                    if (text != null && text.startsWith("writ1:") && done.compareAndSet(false, true)) {
                        ContextCompat.getMainExecutor(context).execute {
                            provider.unbindAll()
                            found(text)
                        }
                    }
                }
                provider.unbindAll()
                provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }, ContextCompat.getMainExecutor(ctx))
            view
        },
    )
}

private fun decode(reader: QRCodeReader, hints: Map<DecodeHintType, Any>, image: ImageProxy): String? {
    val plane = image.planes[0]
    val buf = plane.buffer
    val width = image.width
    val height = image.height
    val stride = plane.rowStride
    val data = ByteArray(stride * height)
    buf.rewind()
    buf.get(data, 0, minOf(data.size, buf.remaining()))
    return try {
        val source = PlanarYUVLuminanceSource(data, stride, height, 0, 0, width, height, false)
        reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text
    } catch (_: Exception) {
        null
    } finally {
        reader.reset()
    }
}
