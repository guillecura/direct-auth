package io.directauth

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * The signed-in person as the server has them. [email] and [phone] are the verified ones, when known; [name] and
 * [picture] come from Google (or Apple, the first time). The dates are epoch milliseconds.
 */
data class User(
    val id: String,
    val email: String?,
    val phone: String?,
    val name: String?,
    val picture: String?,
    val createdAt: Long,
    val lastSignInAt: Long? = null,
    /** Made with [DirectAuth.signInAsGuest]: nothing to sign in with yet, until a way in is linked (the id stays). */
    val isGuest: Boolean = false,
    val hasPassword: Boolean = false,
)

/**
 * A session on this phone: who signed in, and until when its access token lasts ([expiresAt], epoch milliseconds).
 * [created] is true when the sign-in made a new account (worth an onboarding). The tokens stay inside the library:
 * [DirectAuth.accessToken] gives the access token, refreshed, and the refresh token never leaves it.
 */
class Session internal constructor(
    val user: User,
    val sessionId: String,
    val expiresAt: Long,
    val created: Boolean,
    internal val accessToken: String,
    internal val refreshToken: String,
) {
    internal fun with(user: User): Session = Session(user, sessionId, expiresAt, created, accessToken, refreshToken)

    /** The same session after a change to the account: its user and a new access token, the refresh token kept. */
    internal fun changed(user: User, accessToken: String, expiresAt: Long): Session =
        Session(user, sessionId, expiresAt, created, accessToken, refreshToken)

    /** Without the tokens, so a session in a log shows nobody's keys. */
    override fun toString(): String = "Session(user=$user, sessionId=$sessionId, expiresAt=$expiresAt, created=$created)"
}

/** `GET /user`'s answer ([DirectAuth.fetchUser]): the user, how they sign in, and their passkeys. */
data class Account(val user: User, val identities: List<Identity>, val passkeys: List<Passkey>)

/** One way the user signs in: [provider] is `apple`, `google`, `email` or `phone`; [id] is what [DirectAuth.unlink] takes. */
data class Identity(val provider: String, val email: String?, val createdAt: Long, val lastUsedAt: Long?, val id: String = "")

/** A passkey of the user's, as [DirectAuth.registerPasskey] made it. [name] is the one given there, if any. */
data class Passkey(val id: String, val name: String?, val createdAt: Long, val lastUsedAt: Long? = null)

/**
 * What went wrong. [reason] is the server's (`{ "error": reason }`: `invalid_code`, `expired`, `rate_limited`,
 * `session_ended`…, listed in the server's docs/API.md) with the HTTP [status], or one of this client's, with status 0:
 *
 * - `signed_out`: a call that needs a session, made without one.
 * - `network`: the server couldn't be reached, or the connection broke off.
 * - `bad_response`: the answer isn't a direct-auth server's.
 * - `cancelled`: the person closed Credential Manager's sheet.
 * - `no_credential`: Credential Manager had nothing to offer (no Google account, no passkey for this app).
 * - `credential_failed`: Credential Manager failed otherwise; the cause says how.
 * - `storage_failed`: the session couldn't be written to the phone's storage.
 *
 * [retryAfter] is the seconds a `429` asks to wait, when it says.
 */
class DirectAuthException(
    val reason: String,
    val status: Int = 0,
    val retryAfter: Long? = null,
    message: String? = null,
    cause: Throwable? = null,
) : Exception(message ?: if (status == 0) reason else "$reason ($status)", cause) {
    /** The session is gone on the server: this phone signed out ([DirectAuth.user] turned null). */
    val sessionEnded: Boolean get() = reason in ENDED
}

/** A refresh answered with one of these: the session can't come back, so the phone forgets it. */
internal val ENDED = setOf("session_ended", "token_reused", "invalid_token")

/** The server's error answer, `{ "error": reason }`, as an exception; a body that isn't one keeps the status. */
internal fun errorOf(status: Int, text: String, retryAfter: String? = null): DirectAuthException {
    val reason = runCatching { JSONObject(text).getString("error") }.getOrNull()?.takeIf { it.isNotBlank() }
    return DirectAuthException(
        reason = reason ?: "http_$status",
        status = status,
        retryAfter = retryAfter?.trim()?.toLongOrNull(),
    )
}

/** A session from the server's answer ([text]), its access token lasting `expiresIn` seconds from [now]. */
internal fun sessionOf(text: String, now: Long, previous: Session? = null): Session = parsing {
    val o = JSONObject(text)
    val refreshToken = optString(o, "refreshToken")
        ?: throw DirectAuthException("bad_response", message = "The session has no refresh token (cookie mode is for browsers)")
    // POST /refresh may answer the tokens alone: the user stays the one the phone had.
    val user = if (o.has("user") && !o.isNull("user")) userOf(o.getJSONObject("user")) else previous?.user
        ?: throw DirectAuthException("bad_response", message = "The session has no user")
    Session(
        user = user,
        sessionId = o.getString("sessionId"),
        expiresAt = now + o.getLong("expiresIn") * 1000,
        created = o.optBoolean("created", false),
        accessToken = o.getString("accessToken"),
        refreshToken = refreshToken,
    )
}

/** The session as this phone keeps it: the server's fields, with the expiry as a date instead of a duration. */
internal fun Session.json(): String = JSONObject()
    .put("user", user.json())
    .put("sessionId", sessionId)
    .put("expiresAt", expiresAt)
    .put("created", created)
    .put("accessToken", accessToken)
    .put("refreshToken", refreshToken)
    .toString()

/** A session kept by [json]; null when it can't be read (a format from another version, a damaged file). */
internal fun storedSession(text: String): Session? = try {
    val o = JSONObject(text)
    Session(
        user = userOf(o.getJSONObject("user")),
        sessionId = o.getString("sessionId"),
        expiresAt = o.getLong("expiresAt"),
        created = o.optBoolean("created", false),
        accessToken = o.getString("accessToken"),
        refreshToken = o.getString("refreshToken"),
    )
} catch (e: JSONException) {
    null
}

internal fun User.json(): JSONObject = JSONObject()
    .put("id", id)
    .put("email", email ?: JSONObject.NULL)
    .put("phone", phone ?: JSONObject.NULL)
    .put("name", name ?: JSONObject.NULL)
    .put("picture", picture ?: JSONObject.NULL)
    .put("createdAt", createdAt)
    .put("lastSignInAt", lastSignInAt ?: JSONObject.NULL)
    .put("isGuest", isGuest)
    .put("hasPassword", hasPassword)

internal fun userOf(o: JSONObject): User = User(
    id = o.getString("id"),
    email = optString(o, "email"),
    phone = optString(o, "phone"),
    name = optString(o, "name"),
    picture = optString(o, "picture"),
    createdAt = o.getLong("createdAt"),
    lastSignInAt = optLong(o, "lastSignInAt"),
    isGuest = o.optBoolean("isGuest", false),
    hasPassword = o.optBoolean("hasPassword", false),
)

/** A change to the account's answer (`{ user, accessToken, expiresIn }`), on top of [previous]. */
internal fun changedSession(text: String, now: Long, previous: Session): Session = parsing {
    val o = JSONObject(text)
    previous.changed(userOf(o.getJSONObject("user")), o.getString("accessToken"), now + o.getLong("expiresIn") * 1000)
}

/** `GET /user`'s answer. */
internal fun accountOf(text: String): Account = parsing {
    val o = JSONObject(text)
    Account(
        user = userOf(o.getJSONObject("user")),
        identities = list(o.optJSONArray("identities")) {
            Identity(it.getString("provider"), optString(it, "email"), it.getLong("createdAt"), optLong(it, "lastUsedAt"), it.optString("id", ""))
        },
        passkeys = list(o.optJSONArray("passkeys")) { passkeyOf(it) },
    )
}

/** `POST /passkey/register/finish`'s answer, `{ passkey }`. */
internal fun registeredPasskey(text: String): Passkey = parsing { passkeyOf(JSONObject(text).getJSONObject("passkey")) }

/** `POST /passkey/…/start`'s answer: the challenge's id, and WebAuthn's options as JSON text for Credential Manager. */
internal fun challengeOf(text: String): Pair<String, String> = parsing {
    val o = JSONObject(text)
    o.getString("challengeId") to o.getJSONObject("options").toString()
}

private fun passkeyOf(o: JSONObject) = Passkey(o.getString("id"), optString(o, "name"), o.getLong("createdAt"), optLong(o, "lastUsedAt"))

private fun <T> list(array: JSONArray?, read: (JSONObject) -> T): List<T> =
    if (array == null) emptyList() else List(array.length()) { read(array.getJSONObject(it)) }

// isNull, not optString: Android's optString reads a JSON null as "null".
private fun optString(o: JSONObject, name: String): String? = if (o.isNull(name)) null else o.getString(name)

private fun optLong(o: JSONObject, name: String): Long? = if (o.isNull(name)) null else o.getLong(name)

private inline fun <T> parsing(read: () -> T): T =
    try {
        read()
    } catch (e: JSONException) {
        throw DirectAuthException("bad_response", message = "The server's answer isn't a direct-auth server's: ${e.message}", cause = e)
    }
