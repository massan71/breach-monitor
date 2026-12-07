package net.redpill.app

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

object Notifier {
    const val CHANNEL = "watchlist"
    const val EXTRA_URL = "net.redpill.app.URL"
    private const val GROUP = "net.redpill.app.WATCH"
    private const val MAX_SINGLE = 5

    fun ensureChannel(ctx: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val ch = NotificationChannel(CHANNEL, ctx.getString(R.string.channel_watch), NotificationManager.IMPORTANCE_DEFAULT)
        ch.description = ctx.getString(R.string.channel_watch_desc)
        ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
    }

    private fun openApp(ctx: Context, req: Int): PendingIntent {
        val i = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        return PendingIntent.getActivity(ctx, req, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun openLink(ctx: Context, url: String, req: Int): PendingIntent {
        if (!url.startsWith("https://")) return openApp(ctx, req)
        val i = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return PendingIntent.getActivity(ctx, req, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun notifyMatches(ctx: Context, items: List<Match>) {
        if (items.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        ensureChannel(ctx)
        val nm = NotificationManagerCompat.from(ctx)
        val color = ContextCompat.getColor(ctx, R.color.rp_red)
        items.take(MAX_SINGLE).forEach { m ->
            val id = m.key.hashCode()
            val n = NotificationCompat.Builder(ctx, CHANNEL)
                .setSmallIcon(R.drawable.ic_notification)
                .setColor(color)
                .setContentTitle("${m.kind} · ${m.term}")
                .setContentText(m.title)
                .setStyle(NotificationCompat.BigTextStyle().bigText(m.title))
                .setContentIntent(openLink(ctx, m.url, id))
                .addAction(0, "Open Red Pill", openApp(ctx, id + 1))
                .setGroup(GROUP)
                .setAutoCancel(true)
                .build()
            try { nm.notify(id, n) } catch (_: SecurityException) { }
        }
        val summary = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(color)
            .setContentTitle("${items.size} new watchlist match${if (items.size == 1) "" else "es"}")
            .setContentText(items.take(3).joinToString(", ") { it.term }.let { if (items.size > 3) "$it…" else it })
            .setStyle(NotificationCompat.InboxStyle().also { s -> items.take(6).forEach { s.addLine("${it.term}: ${it.title}") } })
            .setContentIntent(openApp(ctx, 0))
            .setGroup(GROUP)
            .setGroupSummary(true)
            .setAutoCancel(true)
            .build()
        try { nm.notify(0, summary) } catch (_: SecurityException) { }
    }
}
