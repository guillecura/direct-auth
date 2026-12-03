package io.directauth

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * GitHub's sign-in, the parts without a screen: the authorize URL with a state and a PKCE challenge (S256), kept
 * until GitHub sends the browser back to the app's link, and the way back checked against them.
 */
internal class GitHubFlow(private val keep: (String?) -> Unit, private val kept: () -> String?) {
    private val random = SecureRandom()

    /** The authorize URL for the OAuth app [clientId], whose callback URL is [redirectUri]. */
    fun start(clientId: String, redirectUri: String, scope: String = "read:user user:email"): String {
        val verifier = token(32)
        val state = token(16)
        val challenge = b64url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
        keep(listOf(state, verifier, redirectUri).joinToString("\n"))
        val q = listOf(
            "client_id" to clientId,
            "redirect_uri" to redirectUri,
            "scope" to scope,
            "state" to state,
            "code_challenge" to challenge,
            "code_challenge_method" to "S256",
        ).joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, "UTF-8")}" }
        return "https://github.com/login/oauth/authorize?$q"
    }

    /**
     * The body for `POST /github` from the URL GitHub sent back ([callback]): only for the request this app made
     * (its state), used once. `cancelled` when the person said no, `github_state` otherwise.
     */
    fun finish(callback: String): String {
        val saved = kept()?.split("\n")
        keep(null)
        val query = URI(callback).rawQuery.orEmpty().split("&").filter { it.isNotEmpty() }.associate {
            val (k, v) = (it.split("=", limit = 2) + "").take(2)
            URLDecoder.decode(k, "UTF-8") to URLDecoder.decode(v, "UTF-8")
        }
        if (query["error"] == "access_denied") throw DirectAuthException("cancelled", message = "The person said no on GitHub")
        val code = query["code"]
        if (saved == null || saved.size != 3 || code.isNullOrEmpty() || query["state"] != saved[0]) {
            throw DirectAuthException("github_state", message = "This answer from GitHub isn't for the sign-in this app started")
        }
        return org.json.JSONObject().put("code", code).put("redirectUri", saved[2]).put("codeVerifier", saved[1]).toString()
    }

    private fun token(bytes: Int) = b64url(ByteArray(bytes).also(random::nextBytes))

    companion object {
        private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

        /** base64url without padding (java.util.Base64 needs Android 8; this library runs from 7). */
        fun b64url(data: ByteArray): String {
            val out = StringBuilder()
            var i = 0
            while (i < data.size) {
                val n = (data[i].toInt() and 255 shl 16) or
                    ((if (i + 1 < data.size) data[i + 1].toInt() and 255 else 0) shl 8) or
                    (if (i + 2 < data.size) data[i + 2].toInt() and 255 else 0)
                val chars = minOf(4, (data.size - i) * 4 / 3 + if ((data.size - i) % 3 == 0) 0 else 1)
                for (j in 0 until chars) out.append(ALPHABET[(n shr (18 - 6 * j)) and 63])
                i += 3
            }
            return out.toString()
        }
    }
}
