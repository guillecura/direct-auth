package io.directauth

import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GitHubFlowTest {
    private var pending: String? = null
    private val flow = GitHubFlow(keep = { pending = it }, kept = { pending })

    private fun params(url: String) = URI(url).rawQuery.split("&").associate {
        val (k, v) = it.split("=", limit = 2)
        k to URLDecoder.decode(v, "UTF-8")
    }

    @Test fun theAuthorizeUrlCarriesAStateAndAnS256Challenge() {
        val url = flow.start("gh-client", "https://app.example/github")
        val p = params(url)
        assertTrue(url.startsWith("https://github.com/login/oauth/authorize?"))
        assertEquals("gh-client", p["client_id"])
        assertEquals("https://app.example/github", p["redirect_uri"])
        assertEquals("S256", p["code_challenge_method"])
        val (state, verifier) = pending!!.split("\n")
        assertEquals(state, p["state"])
        assertEquals(GitHubFlow.b64url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray())), p["code_challenge"])
    }

    @Test fun theWayBackIsOnlyForThisRequestAndOnlyOnce() {
        val state = params(flow.start("gh-client", "https://app.example/github"))["state"]!!
        val forged = runCatching { flow.finish("https://app.example/github?code=abc&state=other") }.exceptionOrNull() as DirectAuthException
        assertEquals("github_state", forged.reason)
        assertNull(pending)
        flow.start("gh-client", "https://app.example/github")
        val (state2, verifier) = pending!!.split("\n")
        val body = JSONObject(flow.finish("https://app.example/github?code=abc&state=$state2"))
        assertEquals("abc", body.getString("code"))
        assertEquals(verifier, body.getString("codeVerifier"))
        assertEquals("https://app.example/github", body.getString("redirectUri"))
        val again = runCatching { flow.finish("https://app.example/github?code=abc&state=$state2") }.exceptionOrNull() as DirectAuthException
        assertEquals("github_state", again.reason)
        flow.start("gh-client", "https://app.example/github")
        val no = runCatching { flow.finish("https://app.example/github?error=access_denied&state=x") }.exceptionOrNull() as DirectAuthException
        assertEquals("cancelled", no.reason)
        assertTrue(state.isNotEmpty())
    }

    @Test fun base64urlAsRfc4648Says() {
        val cases = mapOf("" to "", "f" to "Zg", "fo" to "Zm8", "foo" to "Zm9v", "foob" to "Zm9vYg", "fooba" to "Zm9vYmE", "foobar" to "Zm9vYmFy")
        for ((plain, encoded) in cases) assertEquals(encoded, GitHubFlow.b64url(plain.toByteArray()))
        assertEquals("-_8", GitHubFlow.b64url(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
    }
}
