package net.redpill.app

import android.content.Context
import org.json.JSONArray

object Prefs {
    private const val FILE = "redpill"
    private fun p(ctx: Context) = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /** Personal watchlist saved in the dashboard (null = use the shared default list). */
    fun personalTerms(ctx: Context): List<String>? {
        val raw = p(ctx).getString("terms", null) ?: return null
        return try { JSONArray(raw).let { a -> (0 until a.length()).map { a.getString(it) } } } catch (_: Exception) { null }
    }

    fun setPersonalTerms(ctx: Context, terms: List<String>?) {
        val e = p(ctx).edit()
        if (terms == null) e.remove("terms") else e.putString("terms", JSONArray(terms).toString())
        e.apply()
    }

    fun seen(ctx: Context): MutableSet<String> = HashSet(p(ctx).getStringSet("seen", emptySet()) ?: emptySet())
    fun setSeen(ctx: Context, s: Set<String>) { p(ctx).edit().putStringSet("seen", s).apply() }
    fun seeded(ctx: Context) = p(ctx).getBoolean("seeded", false)
    fun setSeeded(ctx: Context) { p(ctx).edit().putBoolean("seeded", true).apply() }
    fun lastGenerated(ctx: Context): String? = p(ctx).getString("generated", null)
    fun setLastGenerated(ctx: Context, g: String) { p(ctx).edit().putString("generated", g).apply() }
}
