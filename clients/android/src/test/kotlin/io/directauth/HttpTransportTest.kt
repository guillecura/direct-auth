package io.directauth

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

class HttpTransportTest {
    /**
     * A refresh whose answer never comes is tried once more, and the second try has to reach the server inside its
     * 10 s grace, counted from the first: the wait to read, plus a reconnect as long at worst, plus the way there.
     */
    @Test fun aRetriedRefreshReachesTheServerInsideItsGrace() = runBlocking<Unit> {
        val arrived = mutableListOf<Long>()
        val held = mutableListOf<Socket>()
        val listener = ServerSocket(0)
        val server = thread {
            runCatching {
                while (true) {
                    val socket = listener.accept()
                    synchronized(arrived) { arrived += System.nanoTime() }
                    held += socket // read, never answered
                }
            }
        }
        try {
            val keeper = SessionKeeper(HttpTransport("http://127.0.0.1:${listener.localPort}"), object : SessionStore {
                var text: String? = sessionOf(sessionJson(), now = 0).json()
                override fun read() = text
                override fun write(text: String?) { this.text = text }
            }) { 0L }
            runCatching { keeper.refresh("a1") }
            val gapMs = synchronized(arrived) { (arrived[1] - arrived[0]) / 1_000_000 }
            assertTrue("the retry ${gapMs} ms after the first", 2 * gapMs + 1_500 < 10_000)
        } finally {
            listener.close()
            held.forEach { it.close() }
            server.join(1_000)
        }
    }
}
