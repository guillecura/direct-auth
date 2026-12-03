package io.directauth

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The session kept in the app's SharedPreferences, encrypted with AES-GCM under a key that lives in the Android
 * Keystore and never leaves it (no androidx.security-crypto, which is deprecated). A backup restored on another phone
 * brings the preferences without the key: the text can't be read there, so it is dropped and the person signs in again.
 * Any other Keystore error (busy, not ready yet after a boot) leaves it, and throws: it can be read later.
 */
internal class KeystoreStore(context: Context, private val name: String = "session") : SessionStore {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    override fun read(): String? {
        val stored = prefs.getString(name, null) ?: return null
        return try {
            val bytes = Base64.decode(stored, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, bytes, 0, IV_BYTES))
            cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
            String(cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES), Charsets.UTF_8)
        } catch (e: AEADBadTagException) {
            // Sealed under another key (a backup restored on another phone): never readable here.
            prefs.edit().remove(name).commit()
            null
        } catch (e: IllegalArgumentException) {
            // Not base64, or too short: never readable.
            prefs.edit().remove(name).commit()
            null
        } catch (e: GeneralSecurityException) {
            throw DirectAuthException("storage_failed", message = "The Keystore couldn't open the session now: ${e.javaClass.simpleName}", cause = e)
        }
    }

    override fun write(text: String?) {
        try {
            seal(text)
        } catch (e: GeneralSecurityException) {
            throw DirectAuthException("storage_failed", message = "The Keystore couldn't seal the session: ${e.javaClass.simpleName}", cause = e)
        }
    }

    private fun seal(text: String?) {
        if (text == null) {
            prefs.edit().remove(name).commit()
            return
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // The Keystore picks the IV: a key made for GCM refuses one from outside.
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        val sealed = cipher.iv + cipher.doFinal(text.toByteArray(Charsets.UTF_8))
        // commit, not apply: a rotated refresh token is the only one that works, so it is on disk before anyone uses it.
        if (!prefs.edit().putString(name, Base64.encodeToString(sealed, Base64.NO_WRAP)).commit()) {
            throw DirectAuthException("storage_failed", message = "The session couldn't be written to SharedPreferences")
        }
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val PREFS = "io.directauth"
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "io.directauth.session"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
