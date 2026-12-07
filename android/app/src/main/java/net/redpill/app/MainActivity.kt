package net.redpill.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.DownloadManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.URLUtil
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.browser.customtabs.CustomTabColorSchemeParams
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.swiperefreshlayout.widget.SwipeRefreshLayout
import org.json.JSONArray

class MainActivity : ComponentActivity() {

    private lateinit var web: WebView
    private lateinit var swipe: SwipeRefreshLayout
    private lateinit var offline: View

    private val askNotifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val bg = ContextCompat.getColor(this, R.color.rp_bg)

        web = WebView(this).apply {
            setBackgroundColor(bg)
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.cacheMode = WebSettings.LOAD_DEFAULT
            settings.mediaPlaybackRequiresUserGesture = true
            settings.userAgentString = settings.userAgentString + " RedPillAndroid/" + BuildConfigInfo.versionName(this@MainActivity)
            webViewClient = Client()
            webChromeClient = WebChromeClient()
            setDownloadListener { url, ua, cd, mime, _ -> download(url, ua, cd, mime) }
        }
        swipe = SwipeRefreshLayout(this).apply {
            setColorSchemeColors(ContextCompat.getColor(this@MainActivity, R.color.rp_red))
            setProgressBackgroundColorSchemeColor(Color.rgb(30, 33, 40))
            addView(web, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
            setOnRefreshListener { web.reload() }
            // Only pull to refresh when the page itself is scrolled to the top.
            setOnChildScrollUpCallback { _, _ -> web.scrollY > 0 }
        }
        offline = buildOfflineView()
        val root = FrameLayout(this).apply {
            setBackgroundColor(bg)
            addView(swipe)
            addView(offline)
        }
        // Android 15 draws apps edge to edge: keep the page clear of the status and navigation bars.
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
        setContentView(root)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (web.canGoBack()) web.goBack() else finish()
            }
        })

        if (savedInstanceState != null) web.restoreState(savedInstanceState)
        else web.loadUrl(startUrl(intent))

        Notifier.ensureChannel(this)
        WatchWorker.schedule(this)
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        web.loadUrl(startUrl(intent))
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        web.saveState(outState)
    }

    override fun onPause() {
        super.onPause()
        syncWatchlist()
    }

    private fun startUrl(i: Intent?): String {
        val data = i?.data?.toString()
        if (data != null && isOwn(data)) return data
        val target = i?.getStringExtra(Notifier.EXTRA_URL)
        if (target != null && isOwn(target)) return target
        return HOME
    }

    /** Copy the personal watchlist the page keeps in localStorage, so background checks use the same terms. */
    private fun syncWatchlist() {
        web.evaluateJavascript("(function(){return localStorage.getItem('rp_watch')})()") { raw ->
            // raw is a JSON-encoded string ("null" when not set)
            val value = try {
                if (raw == null || raw == "null") null else org.json.JSONTokener(raw).nextValue() as? String
            } catch (e: Exception) { null }
            val terms = try { value?.let { JSONArray(it) } } catch (e: Exception) { null }
            Prefs.setPersonalTerms(this, terms?.let { a -> (0 until a.length()).map { a.optString(it) }.filter { it.isNotBlank() } })
        }
    }

    private fun isOwn(url: String) = url.startsWith(HOME) || url == HOME.trimEnd('/')

    private fun openExternal(uri: Uri) {
        val scheme = uri.scheme ?: ""
        if (scheme == "http" || scheme == "https") {
            val colors = CustomTabColorSchemeParams.Builder()
                .setToolbarColor(ContextCompat.getColor(this, R.color.rp_bg)).build()
            try {
                CustomTabsIntent.Builder().setDefaultColorSchemeParams(colors).setShowTitle(true).build()
                    .launchUrl(this, uri)
                return
            } catch (_: Exception) { }
        }
        try { startActivity(Intent(Intent.ACTION_VIEW, uri)) } catch (_: Exception) { }
    }

    private fun download(url: String, ua: String?, cd: String?, mime: String?) {
        if (!url.startsWith("http")) return
        try {
            val name = URLUtil.guessFileName(url, cd, mime)
            val req = DownloadManager.Request(Uri.parse(url))
                .addRequestHeader("User-Agent", ua ?: "")
                .setMimeType(mime)
                .setTitle(name)
                .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                .setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name)
            (getSystemService(DOWNLOAD_SERVICE) as DownloadManager).enqueue(req)
        } catch (_: Exception) {
            openExternal(Uri.parse(url))
        }
    }

    private fun buildOfflineView(): View {
        val pad = (24 * resources.displayMetrics.density).toInt()
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(pad, pad, pad, pad)
            setBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.rp_bg))
            visibility = View.GONE
            addView(TextView(this@MainActivity).apply {
                setText(R.string.offline)
                setTextColor(Color.rgb(200, 204, 212))
                textSize = 16f
                gravity = Gravity.CENTER
            })
            addView(Button(this@MainActivity).apply {
                setText(R.string.retry)
                setOnClickListener {
                    offline.visibility = View.GONE
                    web.reload()
                }
            })
        }
    }

    private inner class Client : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val url = request.url.toString()
            if (isOwn(url)) return false
            openExternal(request.url)
            return true
        }

        override fun onPageFinished(view: WebView, url: String?) {
            swipe.isRefreshing = false
            syncWatchlist()
        }

        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
            if (request.isForMainFrame) {
                swipe.isRefreshing = false
                offline.visibility = View.VISIBLE
            }
        }

        override fun onPageStarted(view: WebView, url: String?, favicon: android.graphics.Bitmap?) {
            offline.visibility = View.GONE
        }
    }

    companion object {
        const val HOME = "https://massan71.github.io/breach-monitor/"
    }
}

object BuildConfigInfo {
    fun versionName(ctx: android.content.Context): String = try {
        ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "1"
    } catch (_: Exception) { "1" }
}
