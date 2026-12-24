package com.kraftwerk.studio

import android.content.ContentResolver
import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.provider.OpenableColumns
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.GregorianCalendar
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * A file to open: its name, and how to write it. It goes to the engine like
 * a file chosen in the web UI (/api/upload), streamed, never whole in memory;
 * the same content gets the same path and so its project again.
 */
class Upload(name: String, private val write: (OutputStream) -> Unit) {
    // The name comes from other apps: no path, quotes or control characters.
    val name = name.substringAfterLast('/').substringAfterLast('\\')
        .filter { it >= ' ' && it != '"' && it != '\u007f' }.take(120)
        .ifBlank { "file" }.let { if (it == "." || it == "..") "file" else it }

    /** Sends and opens it; throws an IOException with the reason if not. */
    fun send(origin: String, token: String) {
        val c = URL("$origin/api/upload").openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"
            c.doOutput = true
            c.connectTimeout = 10_000
            c.setChunkedStreamingMode(1 shl 16)
            c.setRequestProperty("Authorization", "Bearer $token")
            c.setRequestProperty("Content-Type", "multipart/form-data; boundary=$BOUNDARY")
            c.outputStream.buffered(1 shl 16).use { out ->
                out.write(("--$BOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; " +
                    "filename=\"$name\"\r\nContent-Type: application/octet-stream\r\n\r\n").toByteArray())
                write(out)
                out.write("\r\n--$BOUNDARY--\r\n".toByteArray())
            }
            if (c.responseCode == 200) return
            val body = c.errorStream?.use { it.readBytes().decodeToString() }.orEmpty()
            throw IOException(runCatching { JSONObject(body).getString("error") }.getOrDefault("error ${c.responseCode}"))
        } finally {
            c.disconnect()
        }
    }

    companion object {
        // Longer than chance: 128 fixed bits that no file is made to hold.
        private const val BOUNDARY = "kraftwerk-3f1c9a7be5d04c62a8f7710d2be94e15"

        /** A file another app shares; null for anything but its content. */
        fun of(uri: Uri, resolver: ContentResolver): Upload? {
            // file: URIs could name this app's own files.
            if (uri.scheme != ContentResolver.SCHEME_CONTENT) return null
            val name = runCatching {
                resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                    ?.use { if (it.moveToFirst()) it.getString(0) else null }
            }.getOrNull() ?: uri.lastPathSegment ?: "file"
            return Upload(name) { out ->
                (resolver.openInputStream(uri) ?: throw IOException("no content")).use { it.copyTo(out, 1 shl 16) }
            }
        }

        /** An installed app: its APK, or a bundle of its split APKs. */
        fun of(app: ApplicationInfo, context: Context): Upload {
            val version = context.packageManager.getPackageInfo(app.packageName, 0).versionName
            val name = app.packageName + if (version.isNullOrBlank()) "" else "-$version"
            val splits = app.splitSourceDirs.orEmpty()
            if (splits.isEmpty())
                return Upload("$name.apk") { out -> File(app.sourceDir).inputStream().use { it.copyTo(out, 1 shl 16) } }
            return Upload("$name.apks") { out ->
                // APKs are compressed already. A fixed time: the same app
                // gives the same bytes.
                val zip = ZipOutputStream(out)
                zip.setLevel(Deflater.NO_COMPRESSION)
                val time = GregorianCalendar(2000, 0, 1).timeInMillis
                for (path in listOf(app.sourceDir) + splits) {
                    zip.putNextEntry(ZipEntry(File(path).name).also { it.time = time })
                    File(path).inputStream().use { it.copyTo(zip, 1 shl 16) }
                    zip.closeEntry()
                }
                zip.finish()
            }
        }
    }
}
