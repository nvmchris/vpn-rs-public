package com.nvmchris.vpnrs

/** Rust tunnel core (src/android.rs). */
object Native {
    init {
        System.loadLibrary("vpn_rs")
    }

    /** Validate [config]; returns `key=value` lines (address, port, route, dns). Throws if invalid. */
    @JvmStatic external fun parseConfig(config: String): String

    /** Bind the tunnel's UDP socket; returns its fd for VpnService.protect(). */
    @JvmStatic external fun createSocket(port: Int): Int

    /** Run the tunnel on [tunFd] (ownership passes to Rust) until [stop]; returns an error or null. */
    @JvmStatic external fun run(tunFd: Int, config: String): String?

    @JvmStatic external fun stop()
}
