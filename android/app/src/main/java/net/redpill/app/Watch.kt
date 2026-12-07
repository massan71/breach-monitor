package net.redpill.app

import org.json.JSONArray
import org.json.JSONObject

data class Match(val term: String, val kind: String, val title: String, val date: String, val url: String) {
    val key get() = "$kind|$title"
}

/** Same matching rules as the dashboard (site/index.html, watchCompute). */
object Watch {
    private fun pattern(t: String) =
        Regex("(?<![\\w])" + Regex.escape(t) + "(?![\\w])", RegexOption.IGNORE_CASE)

    private fun JSONObject.s(k: String) = optString(k, "").let { if (it == "null") "" else it }

    private fun JSONObject.firstUrl(): String {
        val u = s("url")
        if (u.startsWith("http")) return u
        val src = optJSONArray("sources") ?: return ""
        for (i in 0 until src.length()) {
            val su = src.optJSONObject(i)?.s("url") ?: ""
            if (su.startsWith("http")) return su
        }
        return ""
    }

    private fun JSONObject.arr(k: String): List<JSONObject> {
        val a = optJSONArray(k) ?: return emptyList()
        return (0 until a.length()).mapNotNull { a.optJSONObject(it) }
    }

    fun compute(d: JSONObject, terms: List<String>): List<Match> {
        val pats = terms.filter { it.isNotBlank() }.map { it to pattern(it) }
        val out = ArrayList<Match>()
        fun chk(kind: String, it: JSONObject, text: String, title: String, url: String = it.s("url")) {
            for ((t, p) in pats) if (p.containsMatchIn(text)) {
                out.add(Match(t, kind, title, it.s("date"), url)); return
            }
        }
        d.arr("ransomware").forEach { v ->
            chk("Ransomware", v, listOf(v.s("victim"), v.s("domain"), v.s("description")).joinToString(" "),
                "${v.s("victim")} (${v.s("group")})", v.firstUrl())
        }
        d.arr("cves").forEach { c -> chk("CVE", c, c.s("description"), "${c.s("id")} ${c.s("severity")}".trim()) }
        d.arr("kev").forEach { k ->
            chk("KEV", k, listOf(k.s("vendor"), k.s("product"), k.s("title")).joinToString(" "),
                "${k.s("id")} ${k.s("vendor")} ${k.s("product")}")
        }
        for (kind in listOf("advisories", "news", "intel", "phishing")) d.arr(kind).forEach { n ->
            if (!(kind == "advisories" && n.s("category") == "Vendor"))
                chk(kind.replaceFirstChar { it.uppercase() }, n, n.s("title"), n.s("title"))
        }
        d.arr("exploits").forEach { e -> chk("Exploit", e, e.s("title") + " " + e.s("description"), e.s("title")) }
        d.arr("breaches").forEach { b -> chk("Data breach", b, b.s("name") + " " + b.s("domain"), b.s("name")) }
        return out.sortedByDescending { it.date }
    }

    /** Matches for the shared default list, precomputed by the GitHub Action. */
    fun precomputed(d: JSONObject): List<Match> {
        val a: JSONArray = d.optJSONArray("watch") ?: return emptyList()
        return (0 until a.length()).mapNotNull { a.optJSONObject(it) }.map {
            Match(it.optString("term"), it.optString("kind"), it.optString("title"), it.optString("date"), it.optString("url"))
        }
    }
}
