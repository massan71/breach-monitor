package net.redpill.app

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

/** Checks the published data every few hours and notifies new watchlist matches. No server needed. */
class WatchWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        try {
            val d = JSONObject(fetch(MainActivity.HOME + "data.json"))
            val generated = d.optString("generated")
            val personal = Prefs.personalTerms(applicationContext)
            val stamp = generated + "|" + (personal?.joinToString("\n") ?: "default").hashCode()
            if (stamp == Prefs.lastGenerated(applicationContext)) return@withContext Result.success()
            // A changed watchlist starts a fresh baseline instead of notifying every old match.
            val termsChanged = Prefs.lastGenerated(applicationContext)?.substringAfter('|') != stamp.substringAfter('|')

            val matches = if (personal != null) Watch.compute(d, personal) else Watch.precomputed(d)
            val seen = Prefs.seen(applicationContext)
            val fresh = matches.filter { it.key !in seen }
            // First run: remember what is already there instead of flooding the user.
            if (Prefs.seeded(applicationContext) && !termsChanged) Notifier.notifyMatches(applicationContext, fresh)
            Prefs.setSeeded(applicationContext)
            // Keep only keys still present (plus the new ones) so the set does not grow forever.
            Prefs.setSeen(applicationContext, matches.map { it.key }.toSet())
            Prefs.setLastGenerated(applicationContext, stamp)
            Result.success()
        } catch (e: Exception) {
            if (runAttemptCount < 3) Result.retry() else Result.failure()
        }
    }

    private fun fetch(url: String): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 20_000
        c.readTimeout = 60_000
        c.setRequestProperty("Cache-Control", "no-cache")
        c.setRequestProperty("Accept-Encoding", "gzip")
        try {
            if (c.responseCode != 200) throw IllegalStateException("HTTP ${c.responseCode}")
            val input = if ("gzip".equals(c.contentEncoding, true)) java.util.zip.GZIPInputStream(c.inputStream) else c.inputStream
            return input.bufferedReader().use { it.readText() }
        } finally { c.disconnect() }
    }

    companion object {
        private const val NAME = "redpill-watch"

        fun schedule(ctx: Context) {
            val req = PeriodicWorkRequestBuilder<WatchWorker>(3, TimeUnit.HOURS, 1, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.KEEP, req)
        }
    }
}
