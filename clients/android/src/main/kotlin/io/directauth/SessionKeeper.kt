package io.directauth

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** An answer from the server: its status, its text, and its `Retry-After` header when it had one. */
internal class Response(val status: Int, val text: String, val retryAfter: String? = null)

/**
 * The calls to the server: [path] under its base URL (`/email/start`), a JSON [body] or none, and the access token
 * for the routes of a signed-in user. Throws only when no answer came (a `network` [DirectAuthException]); a status
 * that says no is an answer.
 */
internal fun interface Transport {
    suspend fun call(method: String, path: String, body: String?, accessToken: String?): Response
}

/** Where the session is kept between launches, as text: encrypted on a phone ([KeystoreStore]), in memory in tests. */
internal interface SessionStore {
    /** The text [write] kept, or null. Throws when it can't be read now (the Keystore busy): it is still there. */
    fun read(): String?

    /** Keeps [text], or forgets it when null; done once it returns. */
    fun write(text: String?)
}

/**
 * The session and the calls that use it: sign-ins keep their session, the access token is refreshed a minute before
 * it ends (one refresh at a time, whoever asks), and a refresh the server refuses for good forgets the session.
 * Every change to the session happens under [lock], so a sign-out can't be undone by a refresh that was under way.
 */
internal class SessionKeeper(
    private val transport: Transport,
    private val store: SessionStore,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val lock = Mutex()
    /** The store couldn't be read at launch (a passing Keystore error): read again when the session is needed. */
    @Volatile private var unread = false
    private val state = MutableStateFlow(load())
    private val userState = MutableStateFlow(state.value?.user)

    val session: StateFlow<Session?> = state.asStateFlow()
    val user: StateFlow<User?> = userState.asStateFlow()

    private fun load(): Session? {
        val text = try {
            store.read()
        } catch (e: Exception) {
            // Not signed out: the session is there, only unreadable for now.
            unread = true
            return null
        } ?: return null
        unread = false
        // One this version can't read is as good as none: the person signs in again.
        return storedSession(text) ?: run {
            runCatching { store.write(null) }
            null
        }
    }

    /** The session, read again from the store if the last try failed. */
    private suspend fun current(): Session? {
        if (!unread) return state.value
        return lock.withLock {
            if (unread && state.value == null) {
                val again = load()
                if (again != null) {
                    state.value = again
                    userState.value = again.user
                }
            }
            state.value
        }
    }

    /**
     * Keeps [session]: in memory first (a rotated refresh token is the only one that works, so this launch uses it
     * whatever the disk says), then on disk. A store that refuses throws `storage_failed`; the session stays.
     */
    private fun set(session: Session?) {
        unread = false
        state.value = session
        userState.value = session?.user
        try {
            store.write(session?.json())
        } catch (e: DirectAuthException) {
            throw e
        } catch (e: Exception) {
            throw DirectAuthException("storage_failed", message = "The session couldn't be kept: ${e.javaClass.simpleName}", cause = e)
        }
    }

    /** `POST` [path] with [body], a route that answers a session: kept, and returned. */
    suspend fun signIn(path: String, body: String): Session {
        val answer = transport.call("POST", path, body, null)
        if (answer.status !in 200..299) throw errorOf(answer.status, answer.text, answer.retryAfter)
        val session = sessionOf(answer.text, clock())
        lock.withLock { withContext(NonCancellable) { set(session) } }
        return session
    }

    /** A call that needs no session: the answer's text, or the server's error thrown. */
    suspend fun call(method: String, path: String, body: String?): String {
        val answer = transport.call(method, path, body, null)
        if (answer.status !in 200..299) throw errorOf(answer.status, answer.text, answer.retryAfter)
        return answer.text
    }

    /**
     * A call as the signed-in user. When the server refuses the access token (`unauthorized`: the signing key changed,
     * the clock is off) it refreshes once and tries again. Throws `signed_out` without a session.
     */
    suspend fun authorized(method: String, path: String, body: String?): String {
        val token = accessToken() ?: throw DirectAuthException("signed_out")
        var answer = transport.call(method, path, body, token)
        if (answer.status == 401 && errorOf(answer.status, answer.text).reason == "unauthorized") {
            val fresh = refresh(stale = token) ?: throw DirectAuthException("signed_out")
            answer = transport.call(method, path, body, fresh)
        }
        if (answer.status !in 200..299) throw errorOf(answer.status, answer.text, answer.retryAfter)
        return answer.text
    }

    /**
     * An access token good for at least another minute: the one kept, or a new one. Null when signed out. Throws when
     * the refresh failed: the server's [DirectAuthException] (with the session forgotten when it ended) or `network`.
     */
    suspend fun accessToken(): String? {
        val session = current() ?: return null
        if (fresh(session)) return session.accessToken
        return try {
            refresh(stale = session.accessToken)
        } catch (e: DirectAuthException) {
            // A passing failure while the token still works for a bit: that token, and a refresh at the next ask.
            val still = state.value
            if (!e.sessionEnded && still != null && clock() < still.expiresAt) still.accessToken else throw e
        }
    }

    /**
     * Swaps the refresh token for a new session, unless another caller did while this one waited: [stale] is the
     * access token the caller found wanting, and a different one that is still fresh is returned as it is. The call
     * and keeping its answer can't be cancelled halfway: the server has spent the old token once it answers, so the
     * new one is kept before anything returns, even for a caller that went away. No answer at all is tried once more.
     */
    suspend fun refresh(stale: String?): String? = lock.withLock {
        val session = state.value ?: return@withLock null
        if (session.accessToken != stale && fresh(session)) return@withLock session.accessToken
        withContext(NonCancellable) {
            val body = JSONObject().put("refreshToken", session.refreshToken).toString()
            val answer = try {
                transport.call("POST", "/refresh", body, null)
            } catch (e: DirectAuthException) {
                if (e.reason != "network") throw e
                transport.call("POST", "/refresh", body, null)
            }
            if (answer.status !in 200..299) {
                val error = errorOf(answer.status, answer.text, answer.retryAfter)
                if (error.reason in ENDED) runCatching { set(null) }
                throw error
            }
            val next = sessionOf(answer.text, clock(), previous = session)
            set(next)
            next.accessToken
        }
    }

    /**
     * A change to the signed-in account ([path] answers `{ user, accessToken, expiresIn }`): the same session, with
     * the user and the access token it answers.
     */
    suspend fun change(method: String, path: String, body: String?): User {
        val before = current() ?: throw DirectAuthException("signed_out")
        val text = authorized(method, path, body)
        return lock.withLock {
            val current = state.value
            if (current == null || current.sessionId != before.sessionId) throw DirectAuthException("signed_out")
            val next = changedSession(text, clock(), current)
            set(next)
            next.user
        }
    }

    /** The user as `GET /user` has them now, kept with the session it was asked in ([sessionId]), not another. */
    suspend fun updateUser(user: User, sessionId: String?) = lock.withLock {
        val session = state.value ?: return@withLock
        if (session.sessionId != sessionId || session.user.id != user.id) return@withLock
        if (session.user != user) set(session.with(user))
    }

    /** Forgets the session on this phone. */
    suspend fun clear() = lock.withLock { set(null) }

    private fun fresh(session: Session) = clock() < session.expiresAt - REFRESH_BEFORE

    companion object {
        /** How long before its end the access token is replaced: a minute, as the server's docs ask. */
        const val REFRESH_BEFORE = 60_000L
    }
}
