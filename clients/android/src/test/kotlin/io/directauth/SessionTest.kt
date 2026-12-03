package io.directauth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SessionTest {
    @Test fun readsTheServersSession() {
        val session = sessionOf(sessionJson(access = "a1", refresh = "r1", created = true), now = 1_000)
        assertEquals("u1", session.user.id)
        assertEquals("ana@example.com", session.user.email)
        assertNull(session.user.phone) // a JSON null, not the text "null"
        assertEquals("Ana", session.user.name)
        assertEquals(1_764_700_000_000, session.user.createdAt)
        assertEquals("s1", session.sessionId)
        assertEquals(1_000 + 3_600_000L, session.expiresAt)
        assertTrue(session.created)
        assertEquals("a1", session.accessToken)
        assertEquals("r1", session.refreshToken)
    }

    @Test fun aRefreshWithoutTheUserKeepsTheOneItHad() {
        val before = sessionOf(sessionJson(), now = 0)
        val text = """{"accessToken":"a2","refreshToken":"r2","expiresIn":3600,"tokenType":"Bearer","sessionId":"s1"}"""
        val after = sessionOf(text, now = 5_000, previous = before)
        assertEquals(before.user, after.user)
        assertEquals("r2", after.refreshToken)
        assertFalse(after.created)
    }

    @Test fun aSessionWithoutARefreshTokenIsRefused() {
        // Cookie mode leaves it out: a phone has nowhere else to get one.
        val text = """{"user":${userJson()},"accessToken":"a","expiresIn":3600,"sessionId":"s1"}"""
        val error = runCatching { sessionOf(text, now = 0) }.exceptionOrNull() as DirectAuthException
        assertEquals("bad_response", error.reason)
    }

    @Test fun anAnswerThatIsNotASessionIsABadResponse() {
        val error = runCatching { sessionOf("""{"ok":true}""", now = 0) }.exceptionOrNull() as DirectAuthException
        assertEquals("bad_response", error.reason)
        assertEquals(0, error.status)
    }

    @Test fun theKeptSessionReadsBackTheSame() {
        val session = sessionOf(sessionJson(created = true), now = 42)
        val back = storedSession(session.json()) ?: return fail("not read back")
        assertEquals(session.user, back.user)
        assertEquals(session.sessionId, back.sessionId)
        assertEquals(session.expiresAt, back.expiresAt)
        assertEquals(session.accessToken, back.accessToken)
        assertEquals(session.refreshToken, back.refreshToken)
    }

    @Test fun aDamagedKeptSessionReadsAsNone() {
        assertNull(storedSession("{\"user\":"))
        assertNull(storedSession("""{"accessToken":"a"}"""))
    }

    @Test fun theTokensStayOutOfTheText() {
        val text = sessionOf(sessionJson(access = "secret-access", refresh = "secret-refresh"), now = 0).toString()
        assertFalse(text.contains("secret"))
    }

    @Test fun readsTheAccount() {
        val text = """{"user":${userJson()},
            "identities":[{"provider":"google","email":"ana@example.com","createdAt":1,"lastUsedAt":2},{"provider":"passkey","email":null,"createdAt":3,"lastUsedAt":null}],
            "passkeys":[{"id":"k1","name":"Pixel","createdAt":3,"lastUsedAt":null}]}"""
        val account = accountOf(text)
        assertEquals("u1", account.user.id)
        assertEquals(listOf(Identity("google", "ana@example.com", 1, 2), Identity("passkey", null, 3, null)), account.identities)
        assertEquals(listOf(Passkey("k1", "Pixel", 3, null)), account.passkeys)
    }

    @Test fun readsAChallenge() {
        val (id, options) = challengeOf("""{"challengeId":"c1","options":{"challenge":"abc","rpId":"example.com"}}""")
        assertEquals("c1", id)
        assertTrue(options.contains("\"rpId\":\"example.com\""))
    }

    @Test fun readsTheServersError() {
        val error = errorOf(401, """{"error":"invalid_code"}""")
        assertEquals("invalid_code", error.reason)
        assertEquals(401, error.status)
        assertNull(error.retryAfter)
        assertFalse(error.sessionEnded)
    }

    @Test fun keepsRetryAfter() {
        val error = errorOf(429, """{"error":"too_soon"}""", retryAfter = "30")
        assertEquals("too_soon", error.reason)
        assertEquals(30L, error.retryAfter)
    }

    @Test fun anErrorWithoutJsonKeepsItsStatus() {
        val error = errorOf(502, "<html>Bad gateway</html>")
        assertEquals("http_502", error.reason)
        assertEquals(502, error.status)
    }

    @Test fun theEndedReasons() {
        for (reason in listOf("session_ended", "token_reused", "invalid_token")) {
            assertTrue(reason, errorOf(401, """{"error":"$reason"}""").sessionEnded)
        }
        assertFalse(errorOf(401, """{"error":"unauthorized"}""").sessionEnded)
    }
}

internal fun userJson(id: String = "u1") =
    """{"id":"$id","email":"ana@example.com","phone":null,"name":"Ana","picture":null,"createdAt":1764700000000}"""

internal fun sessionJson(access: String = "a1", refresh: String = "r1", expiresIn: Int = 3600, created: Boolean = false, user: String = userJson()) =
    """{"user":$user,"accessToken":"$access","refreshToken":"$refresh","expiresIn":$expiresIn,"tokenType":"Bearer","sessionId":"s1","created":$created}"""
