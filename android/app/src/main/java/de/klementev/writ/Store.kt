package de.klementev.writ

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

class Store(context: Context) {
    private val root = File(context.noBackupFilesDir, "writ")
    private val keysFile = File(context.noBackupFilesDir, "keys.sealed")
    private val routingFile = File(context.noBackupFilesDir, "routing.json")

    fun directory(): File {
        if (!root.isDirectory && !root.mkdirs()) throw CoreError("cannot create $root")
        return root
    }

    private fun packageFile() = File(directory(), "package.json")
    private fun gatewaysFile() = File(directory(), "gateways.json")

    fun loadPackage(): ByteArray? = packageFile().takeIf { it.isFile }?.readBytes()

    fun savePackage(pkg: ByteArray) = atomic(packageFile(), pkg)

    fun removePackage() {
        packageFile().delete()
    }

    fun chosenGateways(): List<String> =
        try {
            JSONObject(gatewaysFile().readText()).getJSONArray("gateways").strings()
        } catch (_: Exception) {
            emptyList()
        }

    fun saveGateways(gateways: List<String>) = atomic(gatewaysFile(), JSONObject().put("gateways", JSONArray(gateways)).toString().encodeToByteArray())

    fun removeGateways() {
        gatewaysFile().delete()
    }

    fun loadRouting(): Routing? =
        try {
            val o = JSONObject(routingFile.readText())
            Routing(o.optStringOrNull("ipv4"), o.getJSONArray("prefixes").strings())
        } catch (_: Exception) {
            null
        }

    fun saveRouting(r: Routing) {
        val o = JSONObject().put("prefixes", JSONArray(r.prefixes))
        r.ipv4?.let { o.put("ipv4", it) }
        atomic(routingFile, o.toString().encodeToByteArray())
    }

    fun loadKeys(): ByteArray? {
        if (!keysFile.isFile) return null
        val sealed = keysFile.readBytes()
        if (sealed.size <= IV) throw CoreError("the saved keys are damaged")
        val c = Cipher.getInstance(CIPHER)
        c.init(Cipher.DECRYPT_MODE, sealingKey(false) ?: throw CoreError("the key that protects the saved keys is gone"),
            GCMParameterSpec(128, sealed, 0, IV))
        return c.doFinal(sealed, IV, sealed.size - IV)
    }

    fun saveKeys(keys: ByteArray) {
        val c = Cipher.getInstance(CIPHER)
        c.init(Cipher.ENCRYPT_MODE, sealingKey(true))
        val iv = c.iv
        if (iv.size != IV) throw CoreError("unexpected IV size ${iv.size}")
        atomic(keysFile, iv + c.doFinal(keys))
    }

    fun removeKeys() {
        keysFile.delete()
        KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(ALIAS)
    }

    fun newKeysForJoin(): ByteArray {
        if (loadPackage() != null) throw CoreError("this phone is already in a network: leave it first")
        val keys = Core.generateKeys()
        saveKeys(keys)
        removeGateways()
        routingFile.delete()
        return keys
    }

    val configured: Boolean
        get() = keysFile.isFile && packageFile().isFile

    fun leave() {
        Core.resetLedger(directory().path)
        removePackage()
        removeGateways()
        routingFile.delete()
        removeKeys()
        for (name in listOf("core.log", "core.log.1")) File(directory(), name).delete()
    }

    private fun sealingKey(create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return g.generateKey()
    }

    private fun atomic(target: File, data: ByteArray) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, target.name + ".tmp")
        tmp.outputStream().use {
            it.write(data)
            it.fd.sync()
        }
        if (!tmp.renameTo(target)) throw CoreError("cannot write $target")
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "writ-keys"
        private const val CIPHER = "AES/GCM/NoPadding"
        private const val IV = 12
    }
}

data class Routing(val ipv4: String?, val prefixes: List<String>)
