package io.directauth

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * The calls to a direct-auth server, over HttpURLConnection: no HTTP library to bring along for them.
 *
 * `DELETE /user` carries a JSON body. That is safe on every Android this library runs on: the platform's
 * HttpURLConnection is OkHttp's (com.android.okhttp), which allows a body on DELETE from Android 7, this library's
 * minSdk (direct-push's client says more).
 */
/**
 * A refresh's wait, to connect and to read: 4 s. Tried once more when no answer came, the second try is on its way
 * within 8 s of the first reaching the server, inside the server's 10 s in which one refresh token, used again, gets
 * the same successor. Longer, and the retry would look like a stolen token's copy, and end the session.
 */
internal const val REFRESH_TIMEOUT_MS = 4_000

internal class HttpTransport(baseUrl: String, private val timeoutMs: Int = 15_000) : Transport {
    private val base = baseUrl.trimEnd('/')

    override suspend fun call(method: String, path: String, body: String?, accessToken: String?): Response =
        withContext(Dispatchers.IO) {
            try {
                val connection = URL(base + path).openConnection() as HttpURLConnection
                try {
                    connection.requestMethod = method
                    // A refresh is short, and tried once more when it gets no answer: a short wait each time.
                    val timeout = if (path == "/refresh") minOf(timeoutMs, REFRESH_TIMEOUT_MS) else timeoutMs
                    connection.connectTimeout = timeout
                    connection.readTimeout = timeout
                    // Only with a body: HttpURLConnection turns a GET that may write into a POST.
                    connection.doOutput = body != null
                    if (body != null) connection.setRequestProperty("Content-Type", "application/json")
                    connection.setRequestProperty("Accept", "application/json")
                    if (accessToken != null) connection.setRequestProperty("Authorization", "Bearer $accessToken")
                    if (body != null) connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                    val status = connection.responseCode
                    val stream = if (status in 200..299) connection.inputStream else connection.errorStream
                    val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                    Response(status, text, connection.getHeaderField("Retry-After"))
                } finally {
                    connection.disconnect()
                }
            } catch (e: IOException) {
                // The URL and the error's text, never the body: it may carry a code or a token.
                throw DirectAuthException("network", message = "$method $base$path: ${e.message ?: e}", cause = e)
            }
        }
}
