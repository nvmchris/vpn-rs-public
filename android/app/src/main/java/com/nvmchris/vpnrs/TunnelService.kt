package com.nvmchris.vpnrs

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import kotlin.concurrent.thread

/** Runs the tunnel. Also started by the system for "Always-on VPN". */
class TunnelService : VpnService() {
    companion object {
        const val ACTION_STOP = "com.nvmchris.vpnrs.STOP"
        private const val PREFS = "vpn-rs"
        private const val KEY_CONFIG = "config"

        @Volatile
        var status = "Disconnected"
            private set

        /** Called on the main thread when [status] changes. */
        var listener: ((String) -> Unit)? = null

        fun loadConfig(ctx: Context): String? =
            ctx.getSharedPreferences(PREFS, MODE_PRIVATE).getString(KEY_CONFIG, null)

        fun saveConfig(ctx: Context, config: String) =
            ctx.getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_CONFIG, config).apply()

        private fun report(s: String) {
            status = s
            Handler(Looper.getMainLooper()).post { listener?.invoke(s) }
        }
    }

    private var worker: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Native.stop()
            return START_NOT_STICKY
        }
        if (worker?.isAlive == true) return START_STICKY
        val config = loadConfig(this)
        if (config.isNullOrBlank()) {
            report("No config")
            stopSelf()
            return START_NOT_STICKY
        }
        worker = thread(name = "vpn-rs") { tunnel(config) }
        return START_STICKY
    }

    private fun tunnel(config: String) {
        try {
            report("Connecting…")
            val info = Native.parseConfig(config).lines().filter { '=' in it }
                .map { it.substringBefore('=') to it.substringAfter('=') }
            val builder = Builder().setSession("vpn-rs").setMtu(1420)
            var port = 0
            for ((key, value) in info) {
                when (key) {
                    "address" -> builder.addAddress(value.substringBefore('/'), value.substringAfter('/').toInt())
                    "route" -> builder.addRoute(value.substringBefore('/'), value.substringAfter('/').toInt())
                    "dns" -> builder.addDnsServer(value)
                    "port" -> port = value.toInt()
                }
            }
            val sock = Native.createSocket(port)
            check(protect(sock)) { "cannot protect the UDP socket" }
            val tun = checkNotNull(builder.establish()) { "VPN permission missing" }
            report("Tunnel running")
            val error = Native.run(tun.detachFd(), config)
            report(if (error == null) "Disconnected" else "Error: $error")
        } catch (e: Exception) {
            report("Error: ${e.message}")
        }
        stopSelf()
    }

    /** The user or another VPN app took over. */
    override fun onRevoke() {
        Native.stop()
    }

    override fun onDestroy() {
        Native.stop()
        super.onDestroy()
    }
}
