package zone.epix.app

import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ExecutorService
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Restrict listeners to directly attached Wi-Fi interfaces, never cellular, VPN or wildcard. */
internal data class WifiEndpoint(val address: Inet4Address, val prefix: Int) {
    fun contains(peer: InetAddress): Boolean {
        if (peer !is Inet4Address || prefix !in 1..30 || peer == address) return false
        val mask = -1 shl (32 - prefix)
        val local = ByteBuffer.wrap(address.address).int
        val remote = ByteBuffer.wrap(peer.address).int
        val host = remote and mask.inv()
        return local and mask == remote and mask && host != 0 && host != mask.inv()
    }

    companion object {
        private val wifiName = Regex("(wlan|ap|swlan|softap)[0-9]+")
        fun available(): List<WifiEndpoint> = try {
            Collections.list(NetworkInterface.getNetworkInterfaces())
                .filter { wifiName.matches(it.name) && it.isUp && !it.isLoopback }
                .flatMap { it.interfaceAddresses }
                .mapNotNull { entry ->
                    val ip = entry.address as? Inet4Address
                    val prefix = entry.networkPrefixLength.toInt()
                    if (ip != null && ip.isSiteLocalAddress && prefix in 1..30) WifiEndpoint(ip, prefix) else null
                }.distinct().take(2)
        } catch (_: IOException) {
            emptyList()
        } catch (_: SecurityException) {
            emptyList()
        }
    }
}

/**
 * A new key for every L2CAP connection binds a short-lived TCP probe to this
 * specific BLE exchange. Rust still authenticates every peer and its content.
 * No hotspot passphrase, SSID, permanent identifier or Rust payload is sent
 * during negotiation. A legacy caller never enters this exchange.
 */
internal object WifiUpgrade {
    private val entropy = SecureRandom()
    private val sample = ByteArray(2048)
    private const val PROBE = 0x7f
    private const val OFFER_LENGTH = 45

    fun proof(key: ByteArray, challenge: ByteArray, server: Boolean): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val domain = if (server) "epix-wifi-server-v1" else "epix-wifi-client-v1"
        mac.update(domain.toByteArray(Charsets.US_ASCII))
        return mac.doFinal(challenge)
    }

    private class Candidate(val network: WifiEndpoint, val listener: ServerSocket) : Closeable {
        private val closed = AtomicBoolean()
        private val pending = AtomicReference<Socket?>()
        private val verified = AtomicReference<Socket?>()

        fun accept(key: ByteArray) {
            try {
                val socket = listener.accept()
                pending.set(socket)
                if (closed.get() || !network.contains(socket.inetAddress)) return
                socket.tcpNoDelay = true
                socket.soTimeout = 2500
                val challenge = ByteArray(16).also(entropy::nextBytes)
                val output = socket.getOutputStream()
                output.write(challenge + proof(key, challenge, true))
                val reply = ByteArray(32)
                DataInputStream(socket.getInputStream()).readFully(reply)
                if (!MessageDigest.isEqual(reply, proof(key, challenge, false))) return
                socket.soTimeout = 0
                // Publish ownership before the client can select this probe over BLE.
                if (!pending.compareAndSet(socket, null)) return
                verified.set(socket)
                if (closed.get()) { close(); return }
                output.write(byteArrayOf(1) + sample)
            } catch (_: IOException) {
                close()
            } finally {
                runCatching { listener.close() }
                pending.getAndSet(null)?.let { runCatching { it.close() } }
            }
        }

        fun take(): Socket? = verified.getAndSet(null)

        override fun close() {
            closed.set(true)
            runCatching { listener.close() }
            pending.getAndSet(null)?.let { runCatching { it.close() } }
            verified.getAndSet(null)?.let { runCatching { it.close() } }
        }
    }

    private fun listen(network: WifiEndpoint): ServerSocket? {
        val socket = try { ServerSocket() } catch (_: IOException) { return null }
        return try {
            socket.bind(InetSocketAddress(network.address, 0), 1)
            socket.soTimeout = 6500
            socket
        } catch (_: IOException) {
            socket.close()
            null
        } catch (_: SecurityException) {
            socket.close()
            null
        }
    }

    /** The enclosing BLE handshake owns the read deadline and closes the control stream on stop. */
    fun select(
        input: InputStream,
        output: OutputStream,
        networks: List<WifiEndpoint>,
        executor: ExecutorService,
        bind: (WifiEndpoint) -> ServerSocket? = ::listen,
    ): Socket? {
        val key = ByteArray(32).also(entropy::nextBytes)
        val candidates = networks.take(2).mapNotNull { network -> bind(network)?.let { Candidate(network, it) } }
        try {
            val offer = ByteBuffer.allocate(OFFER_LENGTH).put(key).put(candidates.size.toByte())
            for (candidate in candidates) {
                offer.put(candidate.network.address.address).putShort(candidate.listener.localPort.toShort())
                executor.execute { candidate.accept(key) }
            }
            output.write(offer.array())
            output.flush()
            var selected = input.read()
            if (selected == PROBE) {
                output.write(sample)
                output.flush()
                selected = input.read()
            }
            if (selected !in 0..candidates.size) throw IOException("Invalid Wi-Fi selection")
            val socket = candidates.getOrNull(selected - 1)?.take()
            try {
                output.write(if (socket == null) 0 else selected)
                output.flush()
                return socket
            } catch (failure: Exception) {
                socket?.close()
                throw failure
            }
        } finally {
            candidates.forEach { it.close() }
        }
    }
}

/** The radio pump has one writer. Inspect it from the existing network
 * watchdog so a peer with a full TCP receive buffer cannot pin the slot. */
internal class WifiOutput(private val socketOutput: OutputStream) : OutputStream() {
    @Volatile private var started: Long? = null

    fun stalled(now: Long = System.nanoTime()): Boolean {
        val since = started ?: return false
        return now - since >= java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
    }

    override fun write(value: Int) = write(byteArrayOf(value.toByte()))

    override fun write(data: ByteArray, offset: Int, length: Int) {
        started = System.nanoTime()
        try {
            socketOutput.write(data, offset, length)
        } finally {
            started = null
        }
    }

    override fun flush() = socketOutput.flush()
    override fun close() = socketOutput.close()
}
