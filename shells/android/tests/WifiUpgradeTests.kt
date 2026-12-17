package zone.epix.app

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private fun ipv4(ip: String) = InetAddress.getByName(ip) as Inet4Address
private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
private fun reject(block: () -> Unit) {
    try { block(); error("Malformed negotiation was accepted") } catch (_: IOException) { }
}

private fun vectors() {
    val key = ByteArray(32) { it.toByte() }
    val challenge = ByteArray(16) { (0xa0 + it).toByte() }
    check(WifiUpgrade.proof(key, challenge, true).hex() ==
        "ac28bb80a695a0f1fc3d342366a930a4d52689739dbe37ff8f4f19c88b063f9b")
    check(WifiUpgrade.proof(key, challenge, false).hex() ==
        "ff04a09636663af50416931e915af696539f3617aefd22fbc3b7968e34a3d0d5")
    val nonce = BleMeshProtocol.serverNonce(0x0102030405060708L)
    check(BleMeshProtocol.advertisement(129, nonce).hex() == "010081e941570405060708")
    val upgraded = "EPIXWIF1".toByteArray(Charsets.US_ASCII) + BleMeshProtocol.hello(42).copyOfRange(8, 16)
    val input = ByteArrayInputStream(upgraded + byteArrayOf(23))
    check(BleMeshProtocol.greeting(input, true) == BleMeshProtocol.Greeting(42, true))
    check(input.read() == 23)
    check(!BleMeshProtocol.greeting(ByteArrayInputStream(BleMeshProtocol.hello(42)), true).wifi)
    reject { BleMeshProtocol.greeting(ByteArrayInputStream(upgraded), false) }
    reject { BleMeshProtocol.greeting(ByteArrayInputStream(upgraded.copyOf(15)), true) }
}

private fun localSubnets() {
    val subnet = WifiEndpoint(ipv4("192.168.7.3"), 24)
    check(subnet.contains(ipv4("192.168.7.1")))
    for (ip in listOf("192.168.7.3", "192.168.7.0", "192.168.7.255", "192.168.8.1", "127.0.0.1")) {
        check(!subnet.contains(ipv4(ip)))
    }
    check(!subnet.contains(InetAddress.getByName("::1")))
    for (prefix in listOf(-1, 0, 31, 32)) check(!subnet.copy(prefix = prefix).contains(ipv4("192.168.7.1")))
}

private fun controlOnly(executor: ExecutorService) {
    for (invalid in listOf(byteArrayOf(), byteArrayOf(1), byteArrayOf(-1), byteArrayOf(127), byteArrayOf(127, 127))) {
        reject { WifiUpgrade.select(ByteArrayInputStream(invalid), ByteArrayOutputStream(), emptyList(), executor) }
    }
    val request = ByteArrayInputStream(byteArrayOf(127, 0, 31))
    val reply = ByteArrayOutputStream()
    val network = WifiEndpoint(ipv4("192.168.7.3"), 24)
    check(WifiUpgrade.select(request, reply, listOf(network), executor) { null } == null)
    val wire = reply.toByteArray()
    check(wire.size == 45 + 2048 + 1 && wire.drop(32).all { it == 0.toByte() })
    check(request.read() == 31)
}

private enum class Result { WIFI, BLE, INVALID_PROOF, PROOF_TIMEOUT, WRONG_SUBNET }

/** BLE control bytes are supplied synchronously. The TCP probe uses a real loopback
 * socket and the production accept worker. Simulate two interface addresses since
 * macOS by default only permits binding 127.0.0.1 on the loopback interface. */
private fun loopback(executor: ExecutorService, result: Result) {
    val host = ipv4("127.0.0.1")
    val second = if (result == Result.WRONG_SUBNET) "192.168.7.3" else "127.0.0.3"
    val networks = listOf("127.0.0.2", second, "127.0.0.4").map { WifiEndpoint(ipv4(it), 24) }
    val listeners = mutableListOf<ServerSocket>()
    val reply = ByteArrayOutputStream()
    Socket().use { client ->
        val input = object : InputStream() {
            var step = 0
            override fun read(): Int {
                if (++step == 1) return 127
                check(step == 2)
                val offer = ByteBuffer.wrap(reply.toByteArray())
                check(offer.remaining() == 45 + 2048 && listeners.size == 2)
                val key = ByteArray(32).also { offer.get(it) }
                check(offer.get().toInt() == 2)
                for ((slot, listener) in listeners.withIndex()) {
                    check(offer.int == ByteBuffer.wrap(networks[slot].address.address).int)
                    check((offer.short.toInt() and 0xffff) == listener.localPort)
                }
                check(ByteArray(2048).also { offer.get(it) }.all { it == 0.toByte() })
                client.soTimeout = 6000
                client.connect(InetSocketAddress(host, listeners[1].localPort), 2000)
                probe(client, key, result)
                // An unverified selection must yield a zero acknowledgement.
                return if (result == Result.BLE) 0 else 2
            }
        }
        val selected = WifiUpgrade.select(input, reply, networks, executor) {
            ServerSocket(0, 1, host).also { listeners.add(it) }
        }
        selected.use { server ->
            check(listeners.all { it.isClosed })
            check(reply.size() == 45 + 2048 + 1)
            val ack = reply.toByteArray().last().toInt()
            if (result == Result.WIFI) {
                check(ack == 2 && server != null && server.soTimeout == 0)
                server.soTimeout = 2000
                client.getOutputStream().write(37)
                check(server.getInputStream().read() == 37)
                server.getOutputStream().write(55)
                check(client.getInputStream().read() == 55)
            } else {
                check(server == null && ack == 0)
                check(client.getInputStream().read() == -1)
            }
        }
    }
}

private fun probe(client: Socket, key: ByteArray, result: Result) {
    val input = DataInputStream(client.getInputStream())
    if (result == Result.WRONG_SUBNET) {
        check(input.read() == -1)
        return
    }
    val greeting = ByteArray(48).also { input.readFully(it) }
    val challenge = greeting.copyOfRange(0, 16)
    val server = greeting.copyOfRange(16, 48)
    check(server.contentEquals(WifiUpgrade.proof(key, challenge, true)))
    if (result == Result.PROOF_TIMEOUT) {
        val started = System.nanoTime()
        check(input.read() == -1)
        check(System.nanoTime() - started >= TimeUnit.SECONDS.toNanos(2))
        return
    }
    if (result == Result.INVALID_PROOF) {
        client.getOutputStream().write(server) // A reflected server proof cannot stand in for a client.
        check(input.read() == -1)
        return
    }
    client.getOutputStream().write(WifiUpgrade.proof(key, challenge, false))
    check(input.read() == 1)
    check(ByteArray(2048).also { input.readFully(it) }.all { it == 0.toByte() })
}

private fun stalledOutput() {
    lateinit var output: WifiOutput
    output = WifiOutput(object : java.io.OutputStream() {
        override fun write(value: Int) {
            check(!output.stalled())
            check(output.stalled(System.nanoTime() + TimeUnit.SECONDS.toNanos(11)))
            if (value == 1) throw IOException("socket closed")
        }
    })
    output.write(byteArrayOf(0))
    check(!output.stalled(Long.MAX_VALUE))
    reject { output.write(1) }
    check(!output.stalled(Long.MAX_VALUE))
}

internal fun wifiUpgradeChecks() {
    stalledOutput()
    vectors()
    localSubnets()
    val executor = Executors.newFixedThreadPool(2)
    try {
        controlOnly(executor)
        for (result in Result.entries) loopback(executor, result)
    } finally {
        executor.shutdownNow()
        check(executor.awaitTermination(3, TimeUnit.SECONDS))
    }
    println("Wi-Fi upgrade wire and loopback checks passed")
}
