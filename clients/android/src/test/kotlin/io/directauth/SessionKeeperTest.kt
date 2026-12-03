package io.directauth

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionKeeperTest {
    private class Memory(var text: String? = null) : SessionStore {
        val writes = mutableListOf<String?>()
        override fun read(): String? = text
        override fun write(text: String?) {
            this.text = text
            writes += text
        }
    }

    /** A server: each call recorded, its answers queued per path (the last one repeats). */
    private class Server {
        val calls = mutableListOf<String>()
        val answers = mutableMapOf<String, ArrayDeque<Response>>()
        /** Held until completed: the refresh stays under way meanwhile. */
        var gate: CompletableDeferred<Unit>? = null

        fun answer(path: String, status: Int, text: String) {
            answers.getOrPut(path) { ArrayDeque() }.addLast(Response(status, text))
        }

        val transport = Transport { method, path, body, token ->
            calls += "$method $path" + (token?.let { " ($it)" } ?: "") + (body?.let { " $it" } ?: "")
            if (path == "/refresh") gate?.await()
            val queue = answers[path] ?: error("no answer for $path")
            if (queue.size > 1) queue.removeFirst() else queue.first()
        }
    }

    private var now = 1_000_000L

    private fun keeper(server: Server, memory: Memory = Memory()) = SessionKeeper(server.transport, memory) { now }

    /** A kept session whose access token lasts [lastsMs] more. */
    private fun kept(access: String = "a1", refresh: String = "r1", lastsMs: Long = 3_600_000) =
        Memory(sessionOf(sessionJson(access, refresh), now = 0).json().let { text ->
            JSONObject(text).put("expiresAt", now + lastsMs).toString()
        })

    @Test fun startsWithTheKeptSession() {
        val memory = kept()
        val keeper = keeper(Server(), memory)
        assertEquals("u1", keeper.user.value?.id)
    }

    @Test fun aDamagedKeptSessionIsDropped() {
        val memory = Memory("not json")
        val keeper = keeper(Server(), memory)
        assertNull(keeper.user.value)
        assertNull(memory.text)
    }

    @Test fun aSignInIsKept() = runBlocking<Unit> {
        val server = Server().apply { answer("/email/verify", 200, sessionJson(access = "a1", refresh = "r1", created = true)) }
        val memory = Memory()
        val keeper = keeper(server, memory)
        val session = keeper.signIn("/email/verify", """{"email":"ana@example.com","code":"123456"}""")
        assertTrue(session.created)
        assertEquals("u1", keeper.user.value?.id)
        assertEquals("r1", storedSession(memory.text!!)?.refreshToken)
        assertEquals(now + 3_600_000, session.expiresAt)
    }

    @Test fun aRefusedSignInThrowsTheServersReason() = runBlocking<Unit> {
        val server = Server().apply { answer("/email/verify", 401, """{"error":"invalid_code"}""") }
        val keeper = keeper(server)
        val error = runCatching { keeper.signIn("/email/verify", "{}") }.exceptionOrNull() as DirectAuthException
        assertEquals("invalid_code", error.reason)
        assertEquals(401, error.status)
        assertNull(keeper.user.value)
    }

    @Test fun aFreshTokenIsGivenAsItIs() = runBlocking<Unit> {
        val server = Server()
        val keeper = keeper(server, kept(lastsMs = 61_000))
        assertEquals("a1", keeper.accessToken())
        assertTrue(server.calls.isEmpty())
    }

    @Test fun refreshesAMinuteBeforeTheEnd() = runBlocking<Unit> {
        val server = Server().apply { answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2")) }
        val memory = kept(lastsMs = 59_000)
        val keeper = keeper(server, memory)
        assertEquals("a2", keeper.accessToken())
        assertEquals(listOf("POST /refresh {\"refreshToken\":\"r1\"}"), server.calls)
        // The rotated refresh token is on disk, and the new expiry counts from now.
        val stored = storedSession(memory.text!!)!!
        assertEquals("r2", stored.refreshToken)
        assertEquals(now + 3_600_000, stored.expiresAt)
        // And it lasts: no second refresh.
        assertEquals("a2", keeper.accessToken())
        assertEquals(1, server.calls.size)
    }

    @Test fun theRotatedTokenIsKeptBeforeTheCallerGetsIt() = runBlocking<Unit> {
        val server = Server().apply { answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2")) }
        val memory = kept(lastsMs = 0)
        val keeper = keeper(server, memory)
        memory.writes.clear()
        keeper.accessToken()
        assertEquals("r2", storedSession(memory.writes.single()!!)?.refreshToken)
    }

    @Test fun manyCallersShareOneRefresh() = runBlocking<Unit> {
        val server = Server().apply {
            answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2"))
            gate = CompletableDeferred()
        }
        val keeper = keeper(server, kept(lastsMs = 0))
        val callers = List(5) { async { keeper.accessToken() } }
        repeat(10) { yield() } // every caller is waiting on the one refresh
        server.gate!!.complete(Unit)
        assertEquals(List(5) { "a2" }, callers.awaitAll())
        assertEquals(1, server.calls.count { it.startsWith("POST /refresh") })
    }

    @Test fun aForcedRefreshAfterAnotherCountsTheOther() = runBlocking<Unit> {
        // Two requests got a 401 with the same token: the second refresh finds the first one's token.
        val server = Server().apply { answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2")) }
        val keeper = keeper(server, kept())
        assertEquals("a2", keeper.refresh(stale = "a1"))
        assertEquals("a2", keeper.refresh(stale = "a1"))
        assertEquals(1, server.calls.size)
    }

    @Test fun aReusedTokenEndsTheSession() = runBlocking<Unit> {
        val server = Server().apply { answer("/refresh", 401, """{"error":"token_reused"}""") }
        val memory = kept(lastsMs = 0)
        val keeper = keeper(server, memory)
        val error = runCatching { keeper.accessToken() }.exceptionOrNull() as DirectAuthException
        assertEquals("token_reused", error.reason)
        assertTrue(error.sessionEnded)
        assertNull(keeper.user.value)
        assertNull(memory.text)
        // Signed out now: no token, and no more calls.
        assertNull(keeper.accessToken())
        assertEquals(1, server.calls.size)
    }

    @Test fun anEndedOrUnknownSessionIsForgottenToo() = runBlocking<Unit> {
        for (reason in listOf("session_ended", "invalid_token")) {
            val server = Server().apply { answer("/refresh", 401, """{"error":"$reason"}""") }
            val keeper = keeper(server, kept(lastsMs = 0))
            runCatching { keeper.accessToken() }
            assertNull(reason, keeper.user.value)
        }
    }

    @Test fun aPassingFailureKeepsTheSession() = runBlocking<Unit> {
        val server = Server().apply { answer("/refresh", 429, """{"error":"rate_limited"}""") }
        val memory = kept(lastsMs = 0)
        val keeper = keeper(server, memory)
        val error = runCatching { keeper.accessToken() }.exceptionOrNull() as DirectAuthException
        assertEquals("rate_limited", error.reason)
        assertNotNull(keeper.user.value)
        assertEquals("r1", storedSession(memory.text!!)?.refreshToken)
    }

    @Test fun noNetworkKeepsTheSession() = runBlocking<Unit> {
        val memory = kept(lastsMs = 0)
        val keeper = SessionKeeper({ _, _, _, _ -> throw DirectAuthException("network") }, memory) { now }
        val error = runCatching { keeper.accessToken() }.exceptionOrNull() as DirectAuthException
        assertEquals("network", error.reason)
        assertNotNull(keeper.user.value)
    }

    @Test fun anAuthorizedCallSendsTheToken() = runBlocking<Unit> {
        val server = Server().apply { answer("/user", 200, """{"user":${userJson()},"identities":[],"passkeys":[]}""") }
        val keeper = keeper(server, kept())
        keeper.authorized("GET", "/user", null)
        assertEquals(listOf("GET /user (a1)"), server.calls)
    }

    @Test fun aRefusedAccessTokenIsRefreshedOnce() = runBlocking<Unit> {
        val server = Server().apply {
            answer("/user", 401, """{"error":"unauthorized"}""")
            answer("/user", 200, """{"user":${userJson()},"identities":[],"passkeys":[]}""")
            answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2"))
        }
        val keeper = keeper(server, kept())
        keeper.authorized("GET", "/user", null)
        assertEquals(listOf("GET /user (a1)", "POST /refresh {\"refreshToken\":\"r1\"}", "GET /user (a2)"), server.calls)
    }

    @Test fun anAuthorizedCallWithoutASessionIsSignedOut() = runBlocking<Unit> {
        val server = Server()
        val error = runCatching { keeper(server).authorized("GET", "/user", null) }.exceptionOrNull() as DirectAuthException
        assertEquals("signed_out", error.reason)
        assertTrue(server.calls.isEmpty())
    }

    @Test fun theFetchedUserIsKept() = runBlocking<Unit> {
        val memory = kept()
        val keeper = keeper(Server(), memory)
        val renamed = keeper.user.value!!.copy(name = "Ana María")
        keeper.updateUser(renamed, sessionId = "s1")
        assertEquals("Ana María", keeper.user.value?.name)
        assertEquals("Ana María", storedSession(memory.text!!)?.user?.name)
    }

    @Test fun clearForgetsTheSession() = runBlocking<Unit> {
        val memory = kept()
        val keeper = keeper(Server(), memory)
        keeper.clear()
        assertNull(keeper.user.value)
        assertNull(keeper.session.value)
        assertNull(memory.text)
    }

    @Test fun aGuestLinksAnEmailInTheSameSession() = runBlocking {
        val server = Server()
        val keeper = keeper(server)
        server.answer("/guest", 200, """{"user":{"id":"g1","email":null,"phone":null,"name":"Gia","picture":null,"createdAt":1,"isGuest":true},"accessToken":"ag","refreshToken":"rg","expiresIn":3600,"sessionId":"sg","created":true}""")
        server.answer("/link/email", 200, """{"user":{"id":"g1","email":"gia@example.com","phone":null,"name":"Gia","picture":null,"createdAt":1,"isGuest":false,"hasPassword":false},"accessToken":"al","expiresIn":3600}""")
        val guest = keeper.signIn("/guest", JSONObject().put("name", "Gia").toString())
        assertTrue(guest.user.isGuest)
        val user = keeper.change("POST", "/link/email", JSONObject().put("email", "gia@example.com").put("code", "123456").toString())
        assertEquals(false, user.isGuest)
        assertTrue(server.calls.last().startsWith("POST /link/email (ag) "))
        val session = keeper.session.value!!
        assertEquals("sg", session.sessionId)
        assertEquals("rg", session.refreshToken)
        assertEquals("al", session.accessToken)
        assertEquals("gia@example.com", keeper.user.value?.email)
    }

    @Test fun aRefreshUnderWayIsKeptEvenIfItsCallerGoesAway() = runBlocking<Unit> {
        val server = Server().apply {
            answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2"))
            gate = CompletableDeferred()
        }
        val memory = kept(lastsMs = 0)
        val keeper = keeper(server, memory)
        val caller = launch { runCatching { keeper.accessToken() } }
        repeat(10) { yield() } // the refresh is with the server
        caller.cancel()
        server.gate!!.complete(Unit) // the server answers: the old token is spent
        caller.join()
        assertEquals("r2", storedSession(memory.text!!)?.refreshToken)
        assertEquals("r2", keeper.session.value?.refreshToken)
    }

    @Test fun aStoreThatRefusesKeepsTheNewTokenInMemory() = runBlocking<Unit> {
        val server = Server().apply { answer("/refresh", 200, sessionJson(access = "a2", refresh = "r2")) }
        val broken = object : SessionStore {
            var text: String? = kept(lastsMs = 0).text
            var fail = false
            override fun read() = text
            override fun write(text: String?) {
                if (fail) throw java.security.KeyStoreException("busy")
                this.text = text
            }
        }
        val keeper = SessionKeeper(server.transport, broken) { now }
        broken.fail = true
        // The new token works (it lasts), and is the one the next refresh uses.
        assertEquals("a2", keeper.accessToken())
        assertEquals("r2", keeper.session.value?.refreshToken)
        val error = runCatching { keeper.refresh(stale = "a2") }.exceptionOrNull() as DirectAuthException
        assertEquals("storage_failed", error.reason)
        assertEquals("POST /refresh {\"refreshToken\":\"r2\"}", server.calls.last())
    }

    @Test fun aStoreThatCantBeReadAtLaunchIsReadAgainNotForgotten() = runBlocking<Unit> {
        val text = kept().text
        var tries = 0
        var cleared = false
        val store = object : SessionStore {
            override fun read(): String? {
                tries += 1
                if (tries == 1) throw DirectAuthException("storage_failed")
                return text
            }
            override fun write(text: String?) {
                if (text == null) cleared = true
            }
        }
        val keeper = SessionKeeper(Server().transport, store) { now }
        assertNull(keeper.user.value)
        assertEquals("a1", keeper.accessToken())
        assertEquals("u1", keeper.user.value?.id)
        assertEquals(false, cleared)
    }

    @Test fun noAnswerIsTriedOnceMore() = runBlocking<Unit> {
        var calls = 0
        val transport = Transport { _, _, _, _ ->
            calls += 1
            if (calls == 1) throw DirectAuthException("network")
            Response(200, sessionJson(access = "a2", refresh = "r2"))
        }
        val keeper = SessionKeeper(transport, kept(lastsMs = 0)) { now }
        assertEquals("a2", keeper.accessToken())
        assertEquals(2, calls)
    }

    @Test fun aTokenThatStillWorksIsGivenWhenTheRefreshFails() = runBlocking<Unit> {
        val keeper = SessionKeeper({ _, _, _, _ -> throw DirectAuthException("network") }, kept(lastsMs = 30_000)) { now }
        assertEquals("a1", keeper.accessToken())
        val late = SessionKeeper({ _, _, _, _ -> throw DirectAuthException("network") }, kept(lastsMs = 0)) { now }
        assertEquals("network", (runCatching { late.accessToken() }.exceptionOrNull() as DirectAuthException).reason)
    }

    @Test fun aUserFetchedForAnotherSessionIsntKeptWithThisOne() = runBlocking<Unit> {
        val memory = kept()
        val keeper = keeper(Server(), memory)
        val renamed = keeper.user.value!!.copy(name = "Someone Else")
        keeper.updateUser(renamed, sessionId = "an-earlier-session")
        assertEquals("Ana", keeper.user.value?.name)
        keeper.updateUser(renamed, sessionId = "s1")
        assertEquals("Someone Else", keeper.user.value?.name)
    }

    @Test fun eachServerKeepsItsOwnSession() {
        assertEquals("session https://a.example/auth", sessionStoreName("https://a.example/auth/"))
        assertTrue(sessionStoreName("https://a.example/auth") != sessionStoreName("https://b.example/auth"))
    }

    @Test fun aGuestClaimsItsAccountAndKeepsTheSession() = runBlocking<Unit> {
        val server = Server().apply { answer("/guest/claim", 200, sessionJson(access = "ag", refresh = "rg")) }
        val memory = Memory()
        val keeper = keeper(server, memory)
        keeper.signIn("/guest/claim", JSONObject().put("supabaseRefreshToken", "sb").toString())
        assertEquals("rg", storedSession(memory.text!!)?.refreshToken)
        assertEquals("POST /guest/claim {\"supabaseRefreshToken\":\"sb\"}", server.calls.single())
    }
}
