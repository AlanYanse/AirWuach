package de.seemoo.at_tracking_detection.capture

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.PowerManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class RawAdvert(val timestampUs: Long, val address: String, val addressType: Int,
                val eventType: Int, val rssi: Int, val data: ByteArray)

/** Any packet origin: internal chip today, USB HCI dongle or SDR later. */
interface PacketSourceInterface {
    fun packets(): Flow<RawAdvert>
}

class RootBtsnoopSource(
    private val context: Context,
    private val logPath: String = "/sdcard/btsnoop_hci.log"
) : PacketSourceInterface {

    @SuppressLint("MissingPermission", "WakelockTimeout")
    override fun packets(): Flow<RawAdvert> = callbackFlow {
        val daemon = context.applicationInfo.nativeLibraryDir + "/libairwuachd.so"
        val pid = android.os.Process.myPid()
        val command = "dumpsys deviceidle whitelist +${context.packageName} >/dev/null; " +
                "exec '$daemon' '$logPath' $pid"
        val process = ProcessBuilder("su", "-c", command).start()
        val lock = (context.getSystemService(Context.POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "airwuach:capture")
        lock.acquire()

        // The snoop log only records; a scan must be running for adverts to arrive.
        val scanner = BluetoothAdapter.getDefaultAdapter()?.bluetoothLeScanner
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) = Unit
        }
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        launch {
            while (isActive) {
                scanner?.startScan(null, settings, callback)
                delay(25 * 60_000L) // Android 7 downgrades scans after 30 min
                scanner?.stopScan(callback)
            }
        }
        launch(Dispatchers.IO) {
            process.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line -> parse(line)?.let { trySend(it) } }
            }
            close()
        }
        awaitClose {
            process.destroy()
            scanner?.stopScan(callback)
            lock.release()
        }
    }.flowOn(Dispatchers.IO)

    private fun parse(line: String): RawAdvert? {
        val f = line.split(' ')
        if (f.size != 7 || f[0] != "ADV") return null
        return RawAdvert(f[1].toLong(), f[2], f[3].toInt(), f[4].toInt(), f[5].toInt(),
            f[6].chunked(2).map { it.toInt(16).toByte() }.toByteArray())
    }
}
