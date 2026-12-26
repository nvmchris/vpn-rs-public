package com.nvmchris.vpnrs

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : ComponentActivity() {
    private lateinit var status: TextView
    private lateinit var config: EditText

    private val vpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK) startTunnel()
        }

    private val scanQr = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let {
            config.setText(it)
            TunnelService.saveConfig(this, it)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        config = findViewById(R.id.config)
        config.setText(TunnelService.loadConfig(this).orEmpty())

        findViewById<Button>(R.id.scan).setOnClickListener {
            scanQr.launch(
                ScanOptions()
                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                    .setPrompt("Scan the QR code from `vpn qr client.toml`")
                    .setBeepEnabled(false)
                    .setOrientationLocked(false)
            )
        }
        findViewById<Button>(R.id.connect).setOnClickListener {
            TunnelService.saveConfig(this, config.text.toString())
            val consent = VpnService.prepare(this)
            if (consent != null) vpnPermission.launch(consent) else startTunnel()
        }
        findViewById<Button>(R.id.disconnect).setOnClickListener {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
        }
    }

    override fun onResume() {
        super.onResume()
        status.text = TunnelService.status
        TunnelService.listener = { status.text = it }
    }

    override fun onPause() {
        TunnelService.listener = null
        super.onPause()
    }

    private fun startTunnel() {
        startService(Intent(this, TunnelService::class.java))
    }
}
