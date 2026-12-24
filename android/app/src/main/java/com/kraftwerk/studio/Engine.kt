package com.kraftwerk.studio

import android.os.SystemClock
import java.io.IOException
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread

/**
 * libkraftwerk.so: kraftwerk-server as a library
 * (tools/kraftwerk-server/AndroidEngine.cpp).
 */
class Engine(private val ready: (port: Int) -> Unit) {
    /**
     * Runs the server; returns its exit code when it ends. Once per process:
     * its options are global. [environment] holds NAME, VALUE pairs.
     */
    external fun run(args: Array<String>, environment: Array<String>): Int

    /**
     * What it does in the background: "" or "PERCENT TEXT", -1 if it is not
     * known how far. Only once it is ready.
     */
    external fun activity(): String

    /** Called by the library, on the thread of [run], once it listens. */
    @Suppress("unused")
    private fun onReady(port: Int) = ready(port)

    /**
     * An HTTPS request for the engine, which has no TLS of its own: the
     * system's, with its certificates. [texts]: url, method, bearer token,
     * accept, user agent. The body goes to [onData]. Returns the status, or 0
     * with the reason in [failure].
     */
    @Suppress("unused")
    private fun https(
        texts: Array<ByteArray>, json: ByteArray?, connectSeconds: Int, totalSeconds: Int,
        redirects: Boolean, request: Long, failure: ByteArray,
    ): Int {
        val (url, method, bearer, accept, agent) = texts.map { it.decodeToString() }
        val end = SystemClock.elapsedRealtime() + totalSeconds * 1000L
        var watcher: Thread? = null
        val done = CountDownLatch(1)
        try {
            val c = URL(url).openConnection() as? HttpsURLConnection ?: throw IOException("not an https URL")
            // A read waits as long as the server thinks: this ends it.
            watcher = thread {
                while (!done.await(300, TimeUnit.MILLISECONDS))
                    if (isCancelled(request) || SystemClock.elapsedRealtime() > end) {
                        c.disconnect()
                        break
                    }
            }
            c.connectTimeout = connectSeconds * 1000
            c.requestMethod = method
            // Only from https to https.
            c.instanceFollowRedirects = redirects && bearer.isEmpty()
            c.setRequestProperty("User-Agent", agent)
            // No gzip: an answer that is written word by word would come in lumps.
            c.setRequestProperty("Accept-Encoding", "identity")
            if (accept.isNotEmpty()) c.setRequestProperty("Accept", accept)
            if (bearer.isNotEmpty()) c.setRequestProperty("Authorization", "Bearer $bearer")
            if (json != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.setFixedLengthStreamingMode(json.size)
                c.outputStream.use { it.write(json) }
            }
            val status = c.responseCode
            val buffer = ByteArray(1 shl 16)
            (if (status < 400) c.inputStream else c.errorStream)?.use {
                while (true) {
                    val n = it.read(buffer)
                    if (n < 0) break
                    if (n > 0 && !onData(request, buffer, n)) break
                }
            }
            c.disconnect()
            return status
        } catch (e: Exception) {
            val why = if (SystemClock.elapsedRealtime() > end) "timeout" else e.message ?: e.toString()
            why.encodeToByteArray().let { it.copyInto(failure, 0, 0, minOf(it.size, failure.size)) }
            return 0
        } finally {
            // [request] is gone after the return.
            done.countDown()
            watcher?.join()
        }
    }

    private external fun onData(request: Long, data: ByteArray, n: Int): Boolean
    private external fun isCancelled(request: Long): Boolean

    companion object {
        init {
            System.loadLibrary("kraftwerk")
        }
    }
}
