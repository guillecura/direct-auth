package io.directauth

import android.app.Activity
import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.browser.customtabs.CustomTabsIntent
import androidx.credentials.CreateCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.google.android.libraries.identity.googleid.GoogleIdTokenParsingException
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.Locale

/**
 * Sign-in with a direct-auth server, and the session that follows:
 *
 * ```kotlin
 * // One for the app, made in Application.onCreate: it reads the session kept from the last launch.
 * val auth = DirectAuth(this, "https://api.example.com/auth")
 *
 * auth.signInWithGoogle(activity, webClientId = "1234-abc.apps.googleusercontent.com")
 * auth.startEmail("ana@example.com")              // the server mails a code
 * auth.verifyEmail("ana@example.com", "123456")   // and the code signs her in
 * auth.signInWithPasskey(activity)
 * auth.registerPasskey(activity)                  // signed in: a passkey for the next time
 *
 * auth.user.collect { user -> … }                 // null when signed out
 * val token = auth.accessToken()                  // for the app's API: refreshed a minute before it ends
 * auth.signOut()
 * auth.deleteAccount()
 * ```
 *
 * With supabase-kt (Supabase trusting the server as a Third-Party Auth issuer), the client asks for the token before
 * each request, in place of its own Auth plugin (the two don't go together):
 *
 * ```kotlin
 * val supabase = createSupabaseClient(supabaseUrl = "https://<ref>.supabase.co", supabaseKey = "<publishable key>") {
 *     install(Postgrest)
 *     accessToken = { auth.accessToken() }
 * }
 * ```
 *
 * The session is kept encrypted in the app's SharedPreferences, under an AES key in the Android Keystore. Make one
 * DirectAuth per server and keep it: two would each refresh the same session, and the server would read the second
 * refresh as a stolen token and end it.
 *
 * Sign in with Apple has no native form on Android, so this client has none. The server still takes Apple's tokens
 * from a web flow (`POST /apple`), for an app that runs Apple's sign-in on the web itself.
 *
 * Every call throws a [DirectAuthException] when it fails: the server's reason, or this client's.
 */
class DirectAuth(context: Context, baseUrl: String) {
    private val app = context.applicationContext
    // One session per server: two DirectAuth for two servers each keep their own.
    private val keeper = SessionKeeper(HttpTransport(baseUrl), KeystoreStore(app, sessionStoreName(baseUrl)))
    private val random = SecureRandom()
    private val githubPrefs = app.getSharedPreferences("io.directauth.github", Context.MODE_PRIVATE)
    // What waits for GitHub's way back survives the app being stopped while the browser is open.
    private val gitHub = GitHubFlow(
        keep = { v -> githubPrefs.edit().apply { if (v == null) remove("pending") else putString("pending", v) }.commit() },
        kept = { githubPrefs.getString("pending", null) },
    )

    /** The signed-in user, null when signed out: it turns null by itself when the server ends the session. */
    val user: StateFlow<User?> get() = keeper.user

    /** The session on this phone, null when signed out. */
    val session: StateFlow<Session?> get() = keeper.session

    /** A session is kept on this phone (it may still turn out ended at its next refresh). */
    val isSignedIn: Boolean get() = keeper.session.value != null

    // MARK: Google

    /**
     * Google's sign-in through Credential Manager: an ID token for [webClientId] (the OAuth client of type "Web
     * application" in the Google Cloud project, the one the server's Google audience lists, not the Android one),
     * sent to `POST /google` with the nonce it carries.
     *
     * With [button] false (the default) it shows the bottom sheet of the Google accounts on the phone; true is for a
     * tap on a "Sign in with Google" button, and shows Google's own dialog, which can also add an account.
     */
    suspend fun signInWithGoogle(activity: Activity, webClientId: String, button: Boolean = false): Session {
        val (idToken, nonce) = googleToken(activity, webClientId, button)
        return keeper.signIn("/google", JSONObject().put("idToken", idToken).put("nonce", nonce).toString())
    }

    private suspend fun googleToken(activity: Activity, webClientId: String, button: Boolean): Pair<String, String> {
        val nonce = nonce()
        val option = if (button) {
            GetSignInWithGoogleOption.Builder(webClientId).setNonce(nonce).build()
        } else {
            GetGoogleIdOption.Builder()
                .setServerClientId(webClientId)
                .setFilterByAuthorizedAccounts(false)
                .setNonce(nonce)
                .build()
        }
        val result = get(activity, GetCredentialRequest.Builder().addCredentialOption(option).build())
        val credential = result.credential
        if (credential !is CustomCredential || credential.type != GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL) {
            throw DirectAuthException("credential_failed", message = "Credential Manager answered a ${credential.type}, not Google's ID token")
        }
        val idToken = try {
            GoogleIdTokenCredential.createFrom(credential.data).idToken
        } catch (e: GoogleIdTokenParsingException) {
            throw DirectAuthException("credential_failed", message = "Google's ID token couldn't be read", cause = e)
        }
        return idToken to nonce
    }

    /** Adds Google to the signed-in account, as [signInWithGoogle] asks for it. `identity_in_use` (409) when it signs someone else in. */
    suspend fun linkGoogle(activity: Activity, webClientId: String, button: Boolean = false): User {
        val (idToken, nonce) = googleToken(activity, webClientId, button)
        return keeper.change("POST", "/link/google", JSONObject().put("idToken", idToken).put("nonce", nonce).toString())
    }

    // MARK: GitHub

    /**
     * GitHub, step one: opens GitHub's sign-in in a Custom Tab for the OAuth app [clientId]. Its callback URL,
     * [redirectUri], is an App Link (or a scheme) of this app that opens an activity; that activity hands the URL it
     * was opened with to [finishGitHub] (or [linkGitHub]). The state and the PKCE verifier wait in the meantime.
     */
    fun startGitHub(activity: Activity, clientId: String, redirectUri: String) {
        CustomTabsIntent.Builder().build().launchUrl(activity, Uri.parse(gitHub.start(clientId, redirectUri)))
    }

    /** GitHub, step two: signs in with what GitHub's redirect gave ([callback], the activity's `intent.data`). */
    suspend fun finishGitHub(callback: Uri): Session = keeper.signIn("/github", gitHub.finish(callback.toString()))

    /** Like [finishGitHub], adding GitHub to the signed-in account. `identity_in_use` (409) when it signs someone else in. */
    suspend fun linkGitHub(callback: Uri): User = keeper.change("POST", "/link/github", gitHub.finish(callback.toString()))

    // MARK: Guests, linking, passwords

    /**
     * An account with nothing to sign in with yet (`POST /guest`), for an app that lets people in first. Linking a way
     * in later keeps its id and everything the app stored under it.
     */
    suspend fun signInAsGuest(name: String? = null): Session =
        keeper.signIn("/guest", JSONObject().putOpt("name", name).toString())

    /**
     * A guest moved from Supabase Auth, back in: [supabaseRefreshToken] is the refresh token of the anonymous session
     * supabase-kt kept. Call it once, at the new version's first start and before anything else, then forget the
     * Supabase session: same user id, same data. `invalid_token` (401) when it can't (claimed already, expired, or
     * no longer a guest).
     */
    suspend fun claimGuest(supabaseRefreshToken: String): Session =
        keeper.signIn("/guest/claim", JSONObject().put("supabaseRefreshToken", supabaseRefreshToken).toString())

    /** Adds an address to the signed-in account, with the code [startEmail] sent to it. */
    suspend fun linkEmail(email: String, code: String): User =
        keeper.change("POST", "/link/email", JSONObject().put("email", email).put("code", code).toString())

    /** Adds Sign in with Apple, from a token the app got itself (Apple's JS on the web, say), with the raw nonce it asked with. */
    suspend fun linkApple(idToken: String, nonce: String, authorizationCode: String? = null): User =
        keeper.change("POST", "/link/apple", JSONObject().put("idToken", idToken).put("nonce", nonce).putOpt("authorizationCode", authorizationCode).toString())

    /** Changes the account's address, with the code [startEmail] sent to the new one. */
    suspend fun changeEmail(email: String, code: String): User =
        keeper.change("POST", "/email/change", JSONObject().put("email", email).put("code", code).toString())

    /** Removes a way in ([Identity.id] from [fetchUser]); never the last (`last_way_in`). */
    suspend fun unlink(identityId: String): User =
        keeper.change("DELETE", "/identity/${java.net.URLEncoder.encode(identityId, "UTF-8")}", null)

    /** Email and password. A wrong password and an unknown address answer alike: `invalid_credentials`. */
    suspend fun signInWithPassword(email: String, password: String): Session =
        keeper.signIn("/password/signin", JSONObject().put("email", email).put("password", password).toString())

    /** After [startEmail]: the code proves the address, and the account is made with this password. */
    suspend fun signUpWithPassword(email: String, code: String, password: String): Session =
        keeper.signIn("/password/signup", JSONObject().put("email", email).put("code", code).put("password", password).toString())

    /** After [startEmail]: a new password, and every other device signed out. */
    suspend fun resetPassword(email: String, code: String, password: String): Session =
        keeper.signIn("/password/reset", JSONObject().put("email", email).put("code", code).put("password", password).toString())

    /** Sets or changes the signed-in user's password (needs a recent sign-in: `reauth_needed`). */
    suspend fun setPassword(password: String): User =
        keeper.change("POST", "/password", JSONObject().put("password", password).toString())

    suspend fun removePassword(): User = keeper.change("DELETE", "/password", null)

    // MARK: Codes

    /**
     * Sends a six-digit code to [email] (`POST /email/start`), written in [locale]. It answers the same whether or not
     * the address has an account.
     */
    suspend fun startEmail(email: String, locale: String? = Locale.getDefault().toLanguageTag()) {
        keeper.call("POST", "/email/start", JSONObject().put("email", email).putOpt("locale", locale).toString())
    }

    /** Signs in with the code [startEmail] sent (`POST /email/verify`). */
    suspend fun verifyEmail(email: String, code: String): Session =
        keeper.signIn("/email/verify", JSONObject().put("email", email).put("code", code).toString())

    /** Sends a code by SMS to [phone] as the person typed it (`POST /sms/start`); the server cleans it into E.164. */
    suspend fun startSms(phone: String, locale: String? = Locale.getDefault().toLanguageTag()) {
        keeper.call("POST", "/sms/start", JSONObject().put("phone", phone).putOpt("locale", locale).toString())
    }

    /** Signs in with the code [startSms] sent (`POST /sms/verify`). */
    suspend fun verifySms(phone: String, code: String): Session =
        keeper.signIn("/sms/verify", JSONObject().put("phone", phone).put("code", code).toString())

    // MARK: Passkeys

    /**
     * Signs in with one of the app's passkeys: the server's challenge (`POST /passkey/signin/start`) goes to
     * Credential Manager as it came, and its answer back to `POST /passkey/signin/finish`.
     *
     * Passkeys belong to the server's relying party (the project's domain), so the app needs that domain's
     * `/.well-known/assetlinks.json` to list it with `delegate_permission/common.get_login_creds`. They need Android 9
     * and later.
     */
    suspend fun signInWithPasskey(activity: Activity): Session {
        val (challengeId, options) = challengeOf(keeper.call("POST", "/passkey/signin/start", "{}"))
        val result = get(activity, GetCredentialRequest.Builder().addCredentialOption(GetPublicKeyCredentialOption(options)).build())
        val credential = result.credential as? PublicKeyCredential
            ?: throw DirectAuthException("credential_failed", message = "Credential Manager answered a ${result.credential.type}, not a passkey")
        val body = JSONObject()
            .put("challengeId", challengeId)
            .put("credential", JSONObject(credential.authenticationResponseJson))
        return keeper.signIn("/passkey/signin/finish", body.toString())
    }

    /**
     * Makes a passkey for the signed-in user: `POST /passkey/register/start`, Credential Manager's creation with the
     * options as they came, and `POST /passkey/register/finish` with its answer. [name] labels it in the user's list
     * ([fetchUser]). The same app and domain setup as [signInWithPasskey].
     */
    suspend fun registerPasskey(activity: Activity, name: String? = null): Passkey {
        val (challengeId, options) = challengeOf(keeper.authorized("POST", "/passkey/register/start", "{}"))
        val response = create(activity, CreatePublicKeyCredentialRequest(options)) as? CreatePublicKeyCredentialResponse
            ?: throw DirectAuthException("credential_failed", message = "Credential Manager answered something other than a passkey")
        val body = JSONObject()
            .put("challengeId", challengeId)
            .put("credential", JSONObject(response.registrationResponseJson))
            .putOpt("name", name)
        return registeredPasskey(keeper.authorized("POST", "/passkey/register/finish", body.toString()))
    }

    /** Removes the user's passkey [id] from the server (`DELETE /passkey/<id>`); the phone's copy stays until deleted there. */
    suspend fun deletePasskey(id: String) {
        keeper.authorized("DELETE", "/passkey/${URLEncoder.encode(id, "UTF-8")}", null)
    }

    // MARK: The session

    /**
     * An access token for the app's API, good for at least another minute: the one kept, or a new one from
     * `POST /refresh`, the rotated refresh token kept before it returns. Many callers at once share one refresh.
     *
     * Null when signed out, or when the server just ended the session (signed out everywhere, the account deleted, a
     * refresh token used twice): [user] turns null then. When the server couldn't be reached (`network`, after one
     * more try) or refused for a while (`rate_limited`), the token kept is returned while it still works; past its
     * end that throws the [DirectAuthException]. The session stays for the next try either way.
     */
    suspend fun accessToken(): String? =
        try {
            keeper.accessToken()
        } catch (e: DirectAuthException) {
            if (e.sessionEnded) null else throw e
        }

    /**
     * A new access token now, for when the app's API refused the one it had (401): null when signed out or ended, as
     * [accessToken]. A refresh another caller made meanwhile counts.
     */
    suspend fun refresh(): String? {
        val stale = keeper.session.value?.accessToken ?: return null
        return try {
            keeper.refresh(stale)
        } catch (e: DirectAuthException) {
            if (e.sessionEnded) null else throw e
        }
    }

    /** The user, how they sign in and their passkeys (`GET /user`); the user is kept for [user] too. */
    suspend fun fetchUser(): Account {
        val asked = keeper.session.value?.sessionId
        val account = accountOf(keeper.authorized("GET", "/user", null))
        // Signed out, or in as someone else, meanwhile: this account isn't the session's now.
        keeper.updateUser(account.user, asked)
        return account
    }

    /**
     * Signs out (`POST /signout`): this session, or with [everywhere] every session of the user, on every device.
     * The phone forgets the session whatever the server answered; when the server couldn't be reached it throws after,
     * and the session stays valid there until it runs out unused.
     */
    suspend fun signOut(everywhere: Boolean = false) {
        if (keeper.session.value == null) return
        try {
            keeper.authorized("POST", "/signout", JSONObject().put("everywhere", everywhere).toString())
        } catch (e: DirectAuthException) {
            // Ended already, or signed out meanwhile: what was asked is done.
            if (!e.sessionEnded && e.reason != "signed_out" && e.reason != "unauthorized") {
                keeper.clear()
                throw e
            }
        }
        keeper.clear()
    }

    /**
     * Deletes the account and everything the server keeps of it (`DELETE /user`), and forgets the session. An account
     * made with Sign in with Apple whose Apple token the server doesn't have answers `apple_code_needed` (409): the
     * app then passes an [appleAuthorizationCode] from Sign in with Apple on the web. Needs a recent sign-in: past it
     * the server answers `reauth_needed` (401), and the app signs the user in again before asking once more.
     */
    suspend fun deleteAccount(appleAuthorizationCode: String? = null) {
        val body = JSONObject().putOpt("appleAuthorizationCode", appleAuthorizationCode).toString()
        keeper.authorized("DELETE", "/user", body)
        keeper.clear()
    }

    // MARK: Credential Manager

    private suspend fun get(activity: Activity, request: GetCredentialRequest): GetCredentialResponse =
        try {
            CredentialManager.create(activity).getCredential(activity, request)
        } catch (e: GetCredentialCancellationException) {
            throw DirectAuthException("cancelled", message = "The person closed the sign-in sheet", cause = e)
        } catch (e: NoCredentialException) {
            throw DirectAuthException("no_credential", message = "Credential Manager had no account or passkey to offer", cause = e)
        } catch (e: GetCredentialException) {
            throw DirectAuthException("credential_failed", message = "Credential Manager failed: ${e.type} ${e.errorMessage ?: ""}".trim(), cause = e)
        }

    private suspend fun create(activity: Activity, request: CreateCredentialRequest) =
        try {
            CredentialManager.create(activity).createCredential(activity, request)
        } catch (e: CreateCredentialCancellationException) {
            throw DirectAuthException("cancelled", message = "The person closed the passkey sheet", cause = e)
        } catch (e: CreateCredentialException) {
            throw DirectAuthException("credential_failed", message = "Credential Manager failed: ${e.type} ${e.errorMessage ?: ""}".trim(), cause = e)
        }

    /** 32 random bytes, base64url: Google puts it in the ID token as given, and the server checks it there. */
    private fun nonce(): String {
        val bytes = ByteArray(32).also(random::nextBytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }
}

/** The name a server's session is kept under: one per server URL. */
internal fun sessionStoreName(baseUrl: String) = "session ${baseUrl.trimEnd('/')}"
